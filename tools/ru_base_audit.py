#!/usr/bin/env python3
"""Offline + kernel coverage audit of the Smart Route RU base.

Reads the curated hosting ASN list, resolves every announced IPv4 prefix
(RIPEstat, with a freshness-guarded on-disk cache) and checks each prefix
against merged_v4.cidr / forced_exit_v4.cidr. Then, when kernel hosts are
given, probes one representative IP per prefix inside every split container
on those hosts with `ip route get <ip> from <source>` and records the device.

A prefix is reported as covered, forced, missing, exit0 or unknown. Any
missing prefix and any RU prefix that resolves to exit0 is a violation.
No website is scanned: only registry metadata and the kernel routing table
are read.

Outputs into reports/ru-base-audit-YYYYMMDD/:
  summary.md, asns.csv, violations.csv, remediation.cidr, run.log
"""

import argparse
import csv
import datetime
import hashlib
import ipaddress
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.request

RIPESTAT = ("https://stat.ripe.net/data/announced-prefixes/data.json"
            "?resource=AS%s")
DEFAULT_ASNS = os.path.join('reports', 'ru-hosting-150', 'asns.json')
DEFAULT_CACHE = os.path.join('reports', 'ru-hosting-150', 'prefixes_cache.json')
DEFAULT_MERGED = '/etc/smartroute/merged_v4.cidr'
DEFAULT_FORCED = '/etc/smartroute/forced_exit_v4.cidr'
DEFAULT_KERNEL_SOURCE = '10.8.1.1'
DEFAULT_MAX_CACHE_AGE_HOURS = 48
CACHE_VERSION = 2
DIRECT_DEVS = ('eth0', 'eth1')


def now_utc():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def parse_utc(value):
    if not value:
        return None
    try:
        if value.endswith('Z'):
            value = value[:-1] + '+00:00'
        moment = datetime.datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment


def sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(65536), b''):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def read_nets(path):
    """Read a CIDR file; missing file is an error, garbage is fatal."""
    nets = []
    with open(path, encoding='utf-8') as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            try:
                net = ipaddress.IPv4Network(line, strict=False)
            except ValueError as exc:
                raise SystemExit('%s:%d: invalid IPv4 CIDR %r'
                                 % (path, lineno, line)) from exc
            nets.append(net)
    return list(ipaddress.collapse_addresses(nets))


def load_asns(path):
    with open(path, encoding='utf-8') as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise SystemExit('%s: expected a list of ASN records' % path)
    rows = []
    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            asn = int(item.get('asn'))
        except (TypeError, ValueError):
            continue
        if asn > 0:
            rows.append({'asn': asn, 'holder': str(item.get('holder') or '')})
    return rows


def normalise_cache(doc):
    """Accept v2 {'entries': ...} and the legacy flat {ASN: [prefixes]}.

    Legacy entries have no fetched_at, so offline runs mark them as stale
    instead of silently treating them as fresh.
    """
    if isinstance(doc, dict) and isinstance(doc.get('entries'), dict):
        entries = {}
        for key, value in doc['entries'].items():
            if isinstance(value, dict):
                entries[str(key)] = {
                    'prefixes': list(value.get('prefixes') or []),
                    'fetched_at': value.get('fetched_at'),
                }
            elif isinstance(value, list):
                entries[str(key)] = {'prefixes': list(value), 'fetched_at': None}
        return {'version': CACHE_VERSION, 'entries': entries,
                'fetched_at': doc.get('fetched_at')}
    entries = {}
    if isinstance(doc, dict):
        for key, value in doc.items():
            if isinstance(value, list):
                entries[str(key)] = {'prefixes': list(value), 'fetched_at': None}
    return {'version': 1, 'entries': entries, 'fetched_at': None}


def load_cache(path):
    try:
        with open(path, encoding='utf-8') as fh:
            return normalise_cache(json.load(fh))
    except (OSError, ValueError):
        return {'version': CACHE_VERSION, 'entries': {}, 'fetched_at': None}


def save_cache(path, cache):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    doc = {'version': CACHE_VERSION, 'fetched_at': now_utc(),
           'entries': cache.get('entries') or {}}
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write('\n')
    os.replace(tmp, path)


def entry_age_hours(entry):
    moment = parse_utc((entry or {}).get('fetched_at'))
    if moment is None:
        return None
    return max(0.0, (datetime.datetime.now(datetime.timezone.utc)
                     - moment).total_seconds() / 3600.0)


def fetch_prefixes(asn, timeout=60):
    url = RIPESTAT % asn
    req = urllib.request.Request(url, headers={'User-Agent': 'ru-base-audit/2'})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = getattr(resp, 'status', None) or resp.getcode()
        if code != 200:
            raise RuntimeError('HTTP %s' % code)
        doc = json.loads(resp.read().decode('utf-8', 'replace'))
    nets = []
    for item in (doc.get('data') or {}).get('prefixes') or []:
        prefix = item.get('prefix') if isinstance(item, dict) else item
        if not prefix:
            continue
        try:
            net = ipaddress.IPv4Network(str(prefix), strict=False)
        except ValueError:
            continue
        nets.append(net)
    if not nets:
        raise RuntimeError('RIPEstat returned no IPv4 prefixes')
    return nets
class CoverageIndex:
    """Supernet lookup in at most 33 set probes per prefix."""

    def __init__(self, nets):
        self.by_len = {}
        for net in nets:
            self.by_len.setdefault(net.prefixlen, set()).add(
                int(net.network_address))

    def covers(self, net):
        addr = int(net.network_address)
        for plen in range(net.prefixlen, -1, -1):
            key = (addr >> (32 - plen)) << (32 - plen)
            if key in self.by_len.get(plen, ()):
                return True
        return False


def probe_ip(net):
    """One representative host address per prefix (network+1, /32 itself)."""
    return str(net.network_address + (1 if net.num_addresses > 1 else 0))


PROBE_SCRIPT = r'''src=$1
while IFS= read -r ip; do
  [ -n "$ip" ] || continue
  out=$(ip route get "$ip" from "$src" 2>/dev/null) || { echo "$ip UNKNOWN"; continue; }
  dev=$(printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  echo "$ip ${dev:-UNKNOWN}"
done'''


def ssh_run(host, command, timeout, input_text=None):
    # Binary stdin: text mode on Windows would turn "\n" into "\r\n", and the
    # remote `read -r ip` would keep a trailing CR that breaks `ip route get`.
    data = input_text.encode('utf-8') if input_text is not None else None
    proc = subprocess.run(
        ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10',
         host, command],
        input=data, capture_output=True, timeout=timeout)
    proc.stdout = (proc.stdout or b'').decode('utf-8', 'replace')
    proc.stderr = (proc.stderr or b'').decode('utf-8', 'replace')
    return proc


def kernel_label(spec):
    """Human host label: `host-a` or `panel:host-c` -> `host-c`."""
    if spec.startswith('panel:'):
        return spec.split(':', 1)[1].strip().lower()
    return spec


class CliRunner:
    def __init__(self, host):
        self.host = host

    def run(self, command, timeout, input_text=None):
        return ssh_run(self.host, command, timeout, input_text=input_text)

    def close(self):
        pass


class PanelRunner:
    """SSH через панельный SSHManager: host-c не имеет CLI-алиаса/ключа."""

    def __init__(self, target):
        self.manager = self._connect(target)

    @staticmethod
    def _connect(target):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if root not in sys.path:
            sys.path.insert(0, root)
        data_path = os.path.join(root, 'data.json')
        with open(data_path, encoding='utf-8') as fh:
            data = json.load(fh)
        wanted = target.strip().lower()
        matches = [server for server in data.get('servers', [])
                   if wanted in (str(server.get('uid') or '').lower(),
                                 str(server.get('host') or '').lower(),
                                 str(server.get('name') or '').lower())]
        if len(matches) != 1:
            raise RuntimeError('panel target %r matches %d servers'
                               % (target, len(matches)))
        server = matches[0]
        from credential_store import CredentialStore, default_key_path
        from managers.ssh_manager import SSHManager
        password, private_key = CredentialStore(
            default_key_path(data_path)).resolve(server)
        manager = SSHManager(
            host=server['host'], port=server.get('ssh_port', 22),
            username=server['username'], password=password,
            private_key=private_key)
        manager.connect(force=True)
        return manager

    def run(self, command, timeout, input_text=None):
        out, err, code = self.manager.run_command(
            command, timeout=timeout, stdin_input=input_text)
        return subprocess.CompletedProcess(
            args=[command], returncode=code, stdout=out or '', stderr=err or '')

    def close(self):
        try:
            self.manager.disconnect()
        except Exception:
            pass


def make_runner(spec):
    if spec.startswith('panel:'):
        return PanelRunner(spec.split(':', 1)[1])
    return CliRunner(spec)


def kernel_discover(host, runner=None):
    """Split containers = markers on the host intersected with running ones."""
    runner = runner or CliRunner(host)
    proc = runner.run(
        "ls /etc/smartroute/instances 2>/dev/null; echo '---'; "
        "docker ps --format '{{.Names}}' 2>/dev/null",
        timeout=45)
    if proc.returncode != 0:
        raise RuntimeError('ssh/docker discovery failed: %s'
                           % (proc.stderr or proc.stdout or 'unknown error').strip())
    head, _, tail = proc.stdout.partition('---')
    markers = [line.strip() for line in head.splitlines() if line.strip()]
    running = {line.strip() for line in tail.splitlines() if line.strip()}
    containers = [name for name in markers if name in running]
    if not containers:
        raise RuntimeError('no running split containers (markers=%d, running=%d)'
                           % (len(markers), len(running)))
    return containers


def kernel_probe_host(host, probes, source=DEFAULT_KERNEL_SOURCE, timeout=900,
                      runner=None):
    """Return {probe_ip: {dev,...}} and the container/error metadata."""
    runner = runner or CliRunner(host)
    containers = kernel_discover(host, runner)
    per_ip = {}
    errors = []
    for container in containers:
        command = 'docker exec -i %s sh -c %s sh %s' % (
            shlex.quote(container), shlex.quote(PROBE_SCRIPT), shlex.quote(source))
        try:
            proc = runner.run(command, timeout=timeout,
                              input_text='\n'.join(probes) + '\n')
        except Exception as exc:  # noqa: BLE001 - reported per container
            errors.append('%s/%s: %s' % (host, container, exc))
            continue
        if proc.returncode != 0:
            errors.append('%s/%s: exit %d %s' % (
                host, container, proc.returncode,
                (proc.stderr or '').strip()[:200]))
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            ip, dev = parts[0], parts[1]
            per_ip.setdefault(ip, set()).add(dev)
    return {'containers': containers, 'results': per_ip, 'errors': errors}


def kernel_probe(hosts, probes, source=DEFAULT_KERNEL_SOURCE, timeout=900,
                 log=print):
    """Probe every prefix on every requested host; aggregate by prefix."""
    # Several announced prefixes can share the same network+1 (overlapping
    # announcements from different ASNs). Keep all of them instead of losing
    # one to a dict collision, otherwise the lost prefix looks "missing".
    ip_to_prefixes = {}
    for net in probes:
        ip_to_prefixes.setdefault(probe_ip(net), []).append(str(net))
    probe_ips = list(ip_to_prefixes)
    by_prefix = {}
    meta = {'hosts': {}, 'errors': [], 'source': source, 'labels': []}
    for spec in hosts:
        label = kernel_label(spec)
        meta['labels'].append(label)
        runner = None
        try:
            runner = make_runner(spec)
            result = kernel_probe_host(label, probe_ips, source=source,
                                       timeout=timeout, runner=runner)
        except Exception as exc:  # noqa: BLE001 - host failure is reported
            meta['hosts'][label] = {'containers': [], 'errors': [str(exc)]}
            meta['errors'].append('%s: %s' % (label, exc))
            log('WARNING: kernel probe %s (%s) failed: %s' % (spec, label, exc))
            continue
        finally:
            if runner is not None:
                runner.close()
        meta['hosts'][label] = {
            'containers': result['containers'], 'errors': result['errors']}
        meta['errors'].extend(result['errors'])
        for ip, devs in result['results'].items():
            for prefix in ip_to_prefixes.get(ip) or []:
                by_prefix.setdefault(prefix, {})[label] = sorted(devs)
        log('kernel %s: %d containers, %d probe answers, %d errors'
            % (label, len(result['containers']), len(result['results']),
               len(result['errors'])))
    return by_prefix, meta


def kernel_state(prefix_value, by_prefix, hosts):
    """(dev_label, has_exit0, has_unknown) for one prefix."""
    per_host = by_prefix.get(prefix_value) or {}
    labels = []
    has_exit0 = has_unknown = False
    for host in hosts:
        devs = per_host.get(host)
        if not devs:
            labels.append('%s:missing' % host)
            has_unknown = True
            continue
        labels.append('%s:%s' % (host, '+'.join(devs)))
        if 'exit0' in devs:
            has_exit0 = True
        if any(dev not in DIRECT_DEVS + ('exit0',) for dev in devs):
            has_unknown = True
    return ';'.join(labels), has_exit0, has_unknown


def audit(asn_rows, cache, merged_nets, forced_nets, *, offline=False,
          timeout=60, log=print, kernel_map=None, kernel_hosts=(),
          max_cache_age_hours=DEFAULT_MAX_CACHE_AGE_HOURS):
    """Return (rows, violations, remediation, stats)."""
    index = CoverageIndex(merged_nets)
    entries = cache.setdefault('entries', {})
    rows, violations, remediation = [], [], []
    stats = {'fetch_errors': 0, 'cache_stale': 0, 'cache_missing': 0,
             'max_cache_age_hours': max_cache_age_hours,
             'kernel_hosts': list(kernel_hosts)}
    kernel_hosts = tuple(kernel_hosts)

    def classify(net):
        dev_label, exit0, unknown = kernel_state(str(net), kernel_map or {},
                                                 kernel_hosts)
        return dev_label, exit0, unknown

    for item in asn_rows:
        asn, holder = item['asn'], item['holder']
        key = str(asn)
        entry = entries.get(key) or {'prefixes': [], 'fetched_at': None}
        prefixes, source, error = None, 'cache', None
        if not offline:
            try:
                fetched = fetch_prefixes(asn, timeout=timeout)
                entry = {'prefixes': [str(net) for net in fetched],
                         'fetched_at': now_utc()}
                entries[key] = entry
                prefixes = fetched
                source = 'ripestat'
            except Exception as exc:  # noqa: BLE001 - reported, not swallowed
                error = 'fetch failed: %s' % exc
                stats['fetch_errors'] += 1
        if prefixes is None:
            error = entry.get('last_error') or error
            age = entry_age_hours(entry)
            cached = entry.get('prefixes') or []
            parsed = []
            for value in cached:
                try:
                    parsed.append(ipaddress.IPv4Network(str(value), strict=False))
                except ValueError:
                    continue
            if age is None or age > max_cache_age_hours:
                stats['cache_stale'] += 1
                if offline:
                    stats['fetch_errors'] += 1
                error = (error + '; ' if error else '') + (
                    'cache has no fetched_at' if age is None
                    else 'cache is %.1fh old' % age)
                stale = True
            else:
                stale = False
            if parsed:
                prefixes = parsed
                source = 'cache-stale' if stale else 'cache'
            else:
                stats['cache_missing'] += 1
                if offline:
                    stats['fetch_errors'] += 1
                rows.append({
                    'asn': asn, 'holder': holder, 'announced': 0,
                    'covered': 0, 'forced': 0, 'missing': 0,
                    'exit0': 0, 'unknown': 0, 'kernel_dev': 'n/a',
                    'action': 'no_data', 'source': source,
                    'error': error or 'no cached prefixes',
                })
                violations.append({
                    'asn': asn, 'holder': holder, 'prefix': '',
                    'type': 'no_data',
                    'reason': error or 'no announced prefixes (cache empty)',
                })
                continue
        covered = forced = missing = exit0_count = unknown_count = 0
        for net in prefixes:
            dev_label, has_exit0, has_unknown = classify(net)
            if any(net.overlaps(f) for f in forced_nets):
                forced += 1
                violations.append({
                    'asn': asn, 'holder': holder, 'prefix': str(net),
                    'type': 'forced', 'dev': dev_label,
                    'reason': 'intentional forced-exit overlap (owner exception)',
                })
                continue
            if not index.covers(net):
                missing += 1
                remediation.append(net)
                violations.append({
                    'asn': asn, 'holder': holder, 'prefix': str(net),
                    'type': 'missing', 'dev': dev_label,
                    'reason': 'not covered by merged_v4.cidr',
                })
                continue
            covered += 1
            if has_exit0:
                exit0_count += 1
                violations.append({
                    'asn': asn, 'holder': holder, 'prefix': str(net),
                    'type': 'exit0', 'dev': dev_label,
                    'reason': 'covered by merged_v4.cidr but kernel uses exit0',
                })
            elif has_unknown:
                unknown_count += 1
                violations.append({
                    'asn': asn, 'holder': holder, 'prefix': str(net),
                    'type': 'unknown', 'dev': dev_label,
                    'reason': 'kernel probe missing or unexpected dev',
                })
        action = 'ok' if not missing and not exit0_count and not unknown_count \
            else 'violation'
        rows.append({
            'asn': asn, 'holder': holder, 'announced': len(prefixes),
            'covered': covered, 'forced': forced, 'missing': missing,
            'exit0': exit0_count, 'unknown': unknown_count,
            'kernel_dev': ('exit0' if exit0_count else
                           'unknown' if unknown_count else
                           'direct' if kernel_hosts else 'n/a'),
            'action': action, 'source': source, 'error': error,
        })
        log('AS%d %s: announced=%d covered=%d forced=%d missing=%d exit0=%d unknown=%d (%s)'
            % (asn, holder, len(prefixes), covered, forced, missing,
               exit0_count, unknown_count, source))
    return rows, violations, remediation, stats
def resolve_all(asn_rows, cache, *, offline=False, timeout=60, log=print):
    """Fill the cache for every ASN; report network failures explicitly."""
    entries = cache.setdefault('entries', {})
    stats = {'fetch_errors': 0, 'resolved': 0}
    for item in asn_rows:
        if offline:
            break
        asn = item['asn']
        key = str(asn)
        entry = entries.setdefault(key, {'prefixes': [], 'fetched_at': None})
        try:
            fetched = fetch_prefixes(asn, timeout=timeout)
            entries[key] = {'prefixes': [str(net) for net in fetched],
                            'fetched_at': now_utc(), 'last_error': None}
            stats['resolved'] += 1
        except Exception as exc:  # noqa: BLE001 - reported per ASN
            entry['last_error'] = 'fetch failed: %s' % exc
            stats['fetch_errors'] += 1
            log('WARNING: AS%d fetch failed: %s' % (asn, exc))
    return stats


def write_reports(out_dir, rows, violations, remediation, meta, log_lines):
    os.makedirs(out_dir, exist_ok=True)
    asns_path = os.path.join(out_dir, 'asns.csv')
    with open(asns_path, 'w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(fh, fieldnames=[
            'asn', 'holder', 'announced', 'covered', 'forced', 'missing',
            'exit0', 'unknown', 'kernel_dev', 'action', 'source', 'error'])
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    vio_path = os.path.join(out_dir, 'violations.csv')
    with open(vio_path, 'w', encoding='utf-8', newline='') as fh:
        writer = csv.DictWriter(
            fh, fieldnames=['asn', 'holder', 'prefix', 'type', 'dev', 'reason'])
        writer.writeheader()
        for row in violations:
            writer.writerow(row)
    rem_path = os.path.join(out_dir, 'remediation.cidr')
    with open(rem_path, 'w', encoding='utf-8') as fh:
        for net in sorted(ipaddress.collapse_addresses(remediation),
                          key=lambda n: (int(n.network_address), n.prefixlen)):
            fh.write(str(net) + '\n')
    total_announced = sum(row['announced'] for row in rows)
    total_covered = sum(row['covered'] for row in rows)
    total_forced = sum(row['forced'] for row in rows)
    total_missing = sum(row['missing'] for row in rows)
    total_exit0 = sum(row['exit0'] for row in rows)
    total_unknown = sum(row['unknown'] for row in rows)
    kernel_requested = bool(meta.get('kernel_hosts'))
    kernel = meta.get('kernel') or {}
    kernel_errors = list(kernel.get('errors') or [])
    missing_rows = [v for v in violations if v['type'] in ('missing', 'no_data')]
    kernel_ok = (not kernel_requested) or (not kernel_errors
                                           and total_exit0 == 0
                                           and total_unknown == 0)
    result = 'PASS' if (total_missing == 0 and not missing_rows and kernel_ok) \
        else 'FAIL'
    cache = meta.get('cache_stats') or {}
    summary = [
        '# RU base coverage audit %s' % meta['generated_at'],
        '',
        '- result: **%s**' % result,
        '- merged: `%s` sha256=%s prefixes=%d'
        % (meta['merged'], meta['merged_sha256'], meta['merged_count']),
        '- forced_exit: `%s` sha256=%s prefixes=%d'
        % (meta['forced'], meta['forced_sha256'], meta['forced_count']),
        '- asns: %d (%s)' % (len(rows), meta['asns_path']),
        '- announced=%d covered=%d forced=%d missing=%d exit0=%d unknown=%d'
        % (total_announced, total_covered, total_forced, total_missing,
           total_exit0, total_unknown),
        '- coverage=%.2f%% (missing, exit0 or unknown = violation)'
        % ((100.0 * total_covered / total_announced) if total_announced else 0.0),
        '- cache: version=%s stale=%d missing=%d fetch_errors=%d max_age=%sh'
        % (meta.get('cache_version'), cache.get('cache_stale', 0),
           cache.get('cache_missing', 0), cache.get('fetch_errors', 0),
           cache.get('max_cache_age_hours', '-')),
        '- kernel: %s' % ('requested hosts=' + ','.join(meta['kernel_hosts'])
                          if kernel_requested else 'not requested'),
    ]
    for host in meta.get('kernel_hosts') or []:
        info = (kernel.get('hosts') or {}).get(host) or {}
        summary.append('- kernel %s: containers=%d errors=%d'
                       % (host, len(info.get('containers') or []),
                          len(info.get('errors') or [])))
    summary += ['', '## Violations (explicit)', '']
    if not violations:
        summary.append('None: every announced prefix is covered or an owner exception.')
    for vio in violations:
        summary.append('- AS%d %s %s [%s] dev=%s: %s'
                       % (vio['asn'], vio['holder'], vio['prefix'] or '(no data)',
                          vio['type'], vio.get('dev') or 'n/a', vio['reason']))
    summary += ['', '## Per-ASN', '',
                '| ASN | holder | announced | covered | forced | missing | exit0 | unknown | kernel | action |',
                '|---|---|---|---|---|---|---|---|---|---|']
    for row in rows:
        summary.append('| %d | %s | %d | %d | %d | %d | %d | %d | %s | %s |' % (
            row['asn'], row['holder'].replace('|', '/'), row['announced'],
            row['covered'], row['forced'], row['missing'], row['exit0'],
            row['unknown'], row['kernel_dev'], row['action']))
    summary += ['', 'kernel_dev `n/a` means the kernel pass was not requested;',
                '`missing` on a host means no probe answer for that prefix.']
    summary_path = os.path.join(out_dir, 'summary.md')
    with open(summary_path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(summary) + '\n')
    log_path = os.path.join(out_dir, 'run.log')
    with open(log_path, 'w', encoding='utf-8', newline='\n') as fh:
        for line in [json.dumps(meta, ensure_ascii=False, sort_keys=True),
                     'argv=%s' % ' '.join(meta.get('argv') or [])] + log_lines:
            fh.write(str(line) + '\n')
    return {'summary': summary_path, 'asns': asns_path,
            'violations': vio_path, 'remediation': rem_path,
            'run_log': log_path, 'result': result,
            'announced': total_announced, 'covered': total_covered,
            'forced': total_forced, 'missing': total_missing,
            'exit0': total_exit0, 'unknown': total_unknown}
def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Offline + kernel coverage audit of the Smart Route RU base')
    parser.add_argument('--asns', default=DEFAULT_ASNS)
    parser.add_argument('--cache', default=DEFAULT_CACHE)
    parser.add_argument('--merged', default=DEFAULT_MERGED)
    parser.add_argument('--forced', default=DEFAULT_FORCED)
    parser.add_argument('--out', default=None)
    parser.add_argument('--offline', action='store_true',
                        help='use only the cached announced prefixes')
    parser.add_argument('--timeout', type=int, default=60,
                        help='per-ASN RIPEstat timeout, seconds')
    parser.add_argument('--max-cache-age-hours', type=int,
                        default=DEFAULT_MAX_CACHE_AGE_HOURS)
    parser.add_argument('--kernel-host', action='append', default=[],
                        help='SSH host or panel:<uid|name|host> (repeatable)')
    parser.add_argument('--kernel-source', default=DEFAULT_KERNEL_SOURCE)
    parser.add_argument('--kernel-timeout', type=int, default=900)
    args = parser.parse_args(argv)
    out_dir = args.out or os.path.join(
        'reports', 'ru-base-audit-' + time.strftime('%Y%m%d'))
    log_lines = []
    logger = lambda message: (print(message), log_lines.append(message))  # noqa: E731
    if not os.path.exists(args.merged):
        raise SystemExit(
            'merged list not found: %s (copy the host merged_v4.cidr or pass '
            '--merged; refusing to report coverage without it)' % args.merged)
    merged_nets = read_nets(args.merged)
    forced_nets = read_nets(args.forced) if os.path.exists(args.forced) else []
    asn_rows = load_asns(args.asns)
    cache = load_cache(args.cache)
    resolved = ({'fetch_errors': 0, 'resolved': 0} if args.offline else
                resolve_all(asn_rows, cache, offline=False,
                            timeout=args.timeout, log=logger))
    probes = []
    seen = set()
    for entry in (cache.get('entries') or {}).values():
        for value in entry.get('prefixes') or []:
            try:
                net = ipaddress.IPv4Network(str(value), strict=False)
            except ValueError:
                continue
            if str(net) not in seen:
                seen.add(str(net))
                probes.append(net)
    kernel_map, kernel_meta = ({}, {'hosts': {}, 'errors': []})
    if args.kernel_host:
        kernel_map, kernel_meta = kernel_probe(
            args.kernel_host, probes, source=args.kernel_source,
            timeout=args.kernel_timeout, log=logger)
    kernel_labels = [kernel_label(spec) for spec in args.kernel_host]
    rows, violations, remediation, stats = audit(
        asn_rows, cache, merged_nets, forced_nets, offline=True,
        timeout=args.timeout, log=logger, kernel_map=kernel_map,
        kernel_hosts=kernel_labels,
        max_cache_age_hours=args.max_cache_age_hours)
    stats['fetch_errors'] += resolved['fetch_errors']
    stats['kernel'] = kernel_meta
    if not args.offline:
        try:
            save_cache(args.cache, cache)
        except OSError as exc:
            logger('WARNING: cache write failed: %s' % exc)
    meta = {
        'generated_at': now_utc(),
        'merged': os.path.abspath(args.merged),
        'merged_sha256': sha256_file(args.merged),
        'merged_count': len(merged_nets),
        'forced': os.path.abspath(args.forced),
        'forced_sha256': sha256_file(args.forced),
        'forced_count': len(forced_nets),
        'asns_path': os.path.abspath(args.asns),
        'asns_sha256': sha256_file(args.asns),
        'asn_count': len(asn_rows),
        'cache': os.path.abspath(args.cache),
        'cache_version': cache.get('version'),
        'cache_stats': stats,
        'offline': bool(args.offline),
        'kernel_hosts': kernel_labels,
        'kernel_specs': list(args.kernel_host),
        'kernel_source': args.kernel_source,
        'kernel': kernel_meta,
        'argv': list(sys.argv if argv is None else argv),
    }
    result = write_reports(out_dir, rows, violations, remediation, meta,
                           log_lines)
    print('%s: announced=%d covered=%d forced=%d missing=%d exit0=%d unknown=%d -> %s'
          % (out_dir, result['announced'], result['covered'],
             result['forced'], result['missing'], result['exit0'],
             result['unknown'], result['result']))
    return 0 if result['result'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())



