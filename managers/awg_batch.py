"""Batched per-peer lifecycle actions for AWG family instances.

One fresh config + clientsTable read under the manager's per-container
clientsTable lock, exact peer-block edits only, one private host staging file,
one container-side stage + private backup + SHA-check + atomic mv, one
syncconf, one config read-back and one live-peer set read for the whole group,
then one clientsTable write and (only when the rules changed) one tc pass.

``AWGManager`` itself is not changed: this module calls its existing helpers
while holding the same ``_clients_table_lock`` and marking the same
``_TABLE_WRITE_STATE`` target as its ``_serialized_table_write`` decorator.
"""
import ipaddress
import logging
import posixpath
import re
import secrets
import shlex
import time
from datetime import datetime

from managers import awg_manager as _awg_manager
from managers.awg_manager import AWG_DEFAULTS
from peer_lifecycle_lock import check_remote_fence

logger = logging.getLogger(__name__)

BATCH_LIMIT = 25
BATCH_ACTIONS = ('delete', 'enable', 'disable')

_SECTION_RE = re.compile(r'^[ \t]*\[([^\]]+)\][ \t]*(?:#.*)?$')
_PUBLIC_KEY_RE = re.compile(r'^[ \t]*PublicKey[ \t]*=[ \t]*([^\s#]+)', re.I)
_PRESHARED_KEY_RE = re.compile(r'^[ \t]*PresharedKey[ \t]*=[ \t]*([^\s#]+)', re.I)
_ALLOWED_IPS_RE = re.compile(r'^[ \t]*AllowedIPs[ \t]*=[ \t]*(.*)$', re.I)


def _interface_addresses(lines):
    """wg-quick accepts comma- or whitespace-separated Address entries."""
    for line in lines:
        key, _, value = line.partition('#')[0].partition('=')
        if key.strip().lower() != 'address':
            continue
        value = re.sub(r'\s*/\s*', '/', value)
        for token in value.replace(',', ' ').split():
            try:
                yield ipaddress.ip_address(token.partition('/')[0])
            except ValueError:
                continue


def _peer_addresses(text):
    """WireGuard strips whitespace inside AllowedIPs; only commas separate routes."""
    for token in _peer_allowed_ips(text).split(','):
        try:
            yield ipaddress.ip_address(''.join(token.partition('/')[0].split()))
        except ValueError:
            continue


def _split_sections(text):
    """Split config text into raw sections without rewriting their content."""
    text = (text or '').replace('\r\n', '\n')
    sections = []
    current = None
    for line in text.splitlines(keepends=True):
        match = _SECTION_RE.match(line.rstrip('\r\n'))
        if match:
            current = {'name': match.group(1).strip(), 'lines': [line]}
            sections.append(current)
        elif current is None:
            current = {'name': None, 'lines': [line]}
            sections.append(current)
        else:
            current['lines'].append(line)
    for section in sections:
        section['text'] = ''.join(section['lines'])
        section['kind'] = 'peer' if (section['name'] or '').lower() == 'peer' else 'other'
        section['key'] = _peer_key(section['text']) if section['kind'] == 'peer' else None
        addresses = (_peer_addresses(section['text']) if section['kind'] == 'peer'
                     else _interface_addresses(section['lines']))
        section['ipv4s'], section['ipv6s'] = set(), []
        for address in addresses:
            if address.version == 4:
                section['ipv4s'].add(str(address))
            else:
                section['ipv6s'].append(address)
    return sections


def _peer_key(text):
    for line in (text or '').splitlines():
        match = _PUBLIC_KEY_RE.match(line)
        if match:
            return match.group(1)
    return None


def _peer_allowed_ips(text):
    values = []
    for line in (text or '').splitlines():
        match = _ALLOWED_IPS_RE.match(line)
        if match:
            value = match.group(1).split('#', 1)[0].strip()
            if value:
                values.append(value)
    return ', '.join(values)


def _enable_config_addresses(sections):
    """Use the same snapshot for collision checks and IPv6 derivation on restore."""
    interface_ips, used_ipv6 = set(), set()
    gateway = ''
    for section in sections:
        if section['kind'] != 'peer':
            interface_ips.update(section['ipv4s'])
            if not gateway and section['ipv6s']:
                gateway = str(section['ipv6s'][0])
        used_ipv6.update(section['ipv6s'])
    return interface_ips, used_ipv6, gateway


def _peer_psk(text):
    for line in (text or '').splitlines():
        match = _PRESHARED_KEY_RE.match(line)
        if match:
            return match.group(1)
    return None


def _render_peer_block(client_id, psk, allowed_ips):
    lines = ['[Peer]', f'PublicKey = {client_id}']
    if psk:
        lines.append(f'PresharedKey = {psk}')
    lines.append(f'AllowedIPs = {allowed_ips}')
    return '\n'.join(lines) + '\n'


def _block_signature(text):
    return (text or '').replace('\r\n', '\n').strip('\n')


def parse_live_peers(output):
    """`wg show <iface> peers` prints one public key per line."""
    return {line.strip() for line in (output or '').splitlines() if line.strip()}


def _subnet_prefix(manager, protocol):
    try:
        base = manager._get_subnet_base(protocol)
        parts = str(base).split('.')
        if len(parts) == 4:
            return '.'.join(parts[:3])
    except Exception:
        pass
    parts = str(AWG_DEFAULTS.get('subnet_address') or '10.8.1.0').split('.')
    return '.'.join(parts[:3])


def _read_live_counters(manager, protocol):
    """One fresh exact counter snapshot for every peer of the instance.

    Returns (counters_by_public_key, snapshot_ok). A missing/failed snapshot
    never becomes a zero counter and never triggers a second read.
    """
    try:
        snapshot = manager.get_traffic_snapshot(protocol)
    except (TimeoutError, ConnectionError):
        raise
    except Exception:
        check_remote_fence()
        logger.warning('Batch live counter snapshot unavailable for %s',
                       manager._container_name(protocol))
        return {}, False
    peers = snapshot.get('peers') if isinstance(snapshot, dict) else None
    if not isinstance(peers, dict):
        return {}, False
    counters = {}
    for key, value in peers.items():
        if not isinstance(key, str) or not isinstance(value, dict):
            continue
        rx, tx = value.get('rx_bytes'), value.get('tx_bytes')
        if type(rx) is int and type(tx) is int and rx >= 0 and tx >= 0:
            counters[key] = rx + tx
    return counters, True


def _accounting_state(client_id, counters, snapshot_ok, row, config_keys):
    """Return (observed_bytes, quiescent) for a linked peer.

    A row flag enabled=false is never treated as quiescent while the config
    still contains the peer or while the live snapshot still has a counter.
    Without a successful snapshot, absence of the peer is not assumed: the
    caller gets can_force unless the peer was proven absent by the snapshot.
    """
    config_present = client_id in config_keys
    live_present = snapshot_ok and client_id in counters
    observed = counters.get(client_id) if snapshot_ok else None
    if config_present or live_present:
        return observed, False
    if not snapshot_ok:
        return None, False
    if row is not None:
        ud = row.get('userData') or {}
        return observed, not bool(ud.get('enabled', True))
    # No table row, no config block, and a successful snapshot without this
    # key proves the peer is absent from the live interface.
    return observed, True


def _result(client_id, status, code=None, error=None, **extra):
    result = {'client_id': client_id, 'status': status}
    if code is not None:
        result['code'] = code
    if error is not None:
        result['error'] = error
    result.update(extra)
    return result


def _all_failed(client_ids, code, error):
    return {
        'results': [_result(cid, 'failed', code, error) for cid in client_ids],
        'observed': {},
        'quiescent': {},
    }


def _update_dict(target, updates):
    changed = False
    for key, value in updates.items():
        if target.get(key) != value:
            target[key] = value
            changed = True
    return changed


def _build_new_config(config, action, plans):
    sections = _split_sections(config)
    if action in ('disable', 'delete'):
        removals = {cid for cid, plan in plans.items() if plan.get('config_change')}
        return ''.join(
            section['text'] for section in sections
            if not (section['kind'] == 'peer' and section['key'] in removals))
    text = ''.join(section['text'] for section in sections)
    for plan in plans.values():
        if not plan.get('config_change'):
            continue
        if text and not text.endswith('\n'):
            text += '\n'
        if text and not text.endswith('\n\n'):
            text += '\n'
        text += plan['block']
    return text


def _try_remote_sha(ssh, container, config_path):
    """SHA-256 of the live config on the remote host, or None if unavailable.

    It is read BEFORE the config text: a concurrent external edit between the
    hash and the text read can only cause a fail-closed mismatch at commit,
    never an overwrite. SSH stdout is stripped, so a host-side hash is
    preferred over hashing stripped output.
    """
    try:
        out, _err, code = ssh.run_sudo_command(
            f"docker exec -i {container} sha256sum {config_path}")
    except (TimeoutError, ConnectionError):
        raise
    except Exception:
        return None
    if code < 0:
        raise TimeoutError('SSH result unknown')
    if code != 0:
        return None
    parts = (out or '').strip().split()
    if parts and re.fullmatch(r'[0-9a-f]{64}', parts[0]):
        return parts[0]
    return None


def _prepare_private_host_file(ssh):
    """Create a 0700 directory and an existing 0600 file before SFTP."""
    directory = '/tmp/amnezia-peer-batch.' + secrets.token_hex(16)
    host_file = posixpath.join(directory, 'config')
    q = shlex.quote
    command = (
        'umask 077 && mkdir -m 700 -- ' + q(directory) +
        ' && : > ' + q(host_file) +
        ' && chmod 700 -- ' + q(directory) +
        ' && chmod 600 -- ' + q(host_file)
    )
    _out, _err, code = ssh.run_command(command)
    if code < 0:
        raise TimeoutError('SSH result unknown')
    if code != 0:
        raise RuntimeError('Could not create private staging for the AWG config')
    return directory, host_file


def _commit_script(config_path, stage_path, backup_path, expected_sha):
    return '\n'.join([
        'set -eu',
        f'trap "rm -f -- {stage_path}" EXIT',
        f'test -f {stage_path} && test ! -L {stage_path}',
        f'chmod 600 -- {stage_path}',
        f'CURRENT=$(sha256sum {config_path} | cut -d " " -f1)',
        f'[ "$CURRENT" = "{expected_sha}" ] || exit 4',
        f'test ! -e {backup_path} && test ! -L {backup_path}',
        'umask 077',
        f'cp -- {config_path} {backup_path}',
        f'chmod 600 -- {backup_path}',
        f'BACKUP_HASH=$(sha256sum {backup_path} | cut -d " " -f1)',
        '[ "$BACKUP_HASH" = "$CURRENT" ] || exit 5',
        f'mv -f -- {stage_path} {config_path}',
    ])


def _write_config_and_sync(manager, ssh, protocol, container, config_path,
                            expected_sha, new_norm):
    """Stage privately, back up privately, check snapshot, atomically mv, sync.

    Returns None on success or (status, code, error). A lost SSH reply raises
    TimeoutError so the lifecycle interlock fences the panel; a failed stage
    never retries blindly.
    """
    directory = None
    try:
        try:
            directory, host_file = _prepare_private_host_file(ssh)
        except (TimeoutError, ConnectionError):
            raise
        except Exception:
            logger.warning('Batch private staging failed for %s', container)
            return ('uncertain', 'config_write_failed',
                    'Could not create private staging for the server configuration.')
        try:
            ssh.upload_file(new_norm, host_file)
        except (TimeoutError, ConnectionError):
            raise
        except Exception:
            logger.warning('Batch config upload failed for %s', container)
            return ('uncertain', 'config_write_failed',
                    'Could not upload the server configuration.')

        stage_path = posixpath.join(
            posixpath.dirname(config_path),
            f'.{posixpath.basename(config_path)}.batch.{secrets.token_hex(8)}.tmp')
        backup_path = (
            f'{config_path}.bak.{datetime.now().strftime("%Y%m%d_%H%M%S")}'
            f'_{secrets.token_hex(4)}')

        _out, _err, code = ssh.run_sudo_command(
            f"docker cp {host_file} {container}:{stage_path}")
        if code < 0:
            raise TimeoutError('SSH result unknown')
        if code != 0:
            logger.warning('Batch config stage copy failed for %s (exit %s)',
                           container, code)
            return ('uncertain', 'config_write_failed',
                    'Could not stage the server configuration in the container.')

        script = _commit_script(config_path, stage_path, backup_path, expected_sha)
        _out, _err, code = ssh.run_sudo_command(
            f"docker exec -i {container} sh -c {shlex.quote(script)}")
        if code < 0:
            raise TimeoutError('SSH result unknown')
        if code != 0:
            logger.warning('Batch config commit failed for %s (exit %s)',
                           container, code)
            if code == 4:
                return ('uncertain', 'config_changed_externally',
                        'The server configuration changed after it was read; the batch was not applied.')
            return ('uncertain', 'config_write_failed',
                    'The server configuration write could not be confirmed.')
    finally:
        if directory:
            try:
                ssh.run_command('rm -rf -- ' + shlex.quote(directory))
            except Exception:
                pass

    _sync_out, _sync_err, sync_code = manager._syncconf_with_heal(protocol)
    if sync_code < 0:
        raise TimeoutError('SSH result unknown')
    if sync_code != 0:
        logger.warning('Batch syncconf failed for %s (exit %s)',
                       container, sync_code)
        return ('uncertain', 'syncconf_failed',
                'Applying the AWG configuration to the live interface failed.')
    try:
        manager._invalidate_config_cache(protocol)
    except Exception:
        pass
    return None


def _verify_group(ssh, container, wg_bin, iface, config_path, plans):
    rb_out, _rb_err, rb_code = ssh.run_sudo_command(
        f"docker exec -i {container} cat {config_path}")
    if rb_code < 0:
        raise TimeoutError('SSH result unknown')
    if rb_code != 0 or not (rb_out or '').strip():
        return set(), {cid: ('config_readback_failed',
                              'Could not read back the server configuration.')
                        for cid in plans}
    live_out, _live_err, live_code = ssh.run_sudo_command(
        f"docker exec -i {container} {wg_bin} show {iface} peers")
    if live_code < 0:
        raise TimeoutError('SSH result unknown')
    if live_code != 0:
        return set(), {cid: ('live_peers_unavailable',
                              'Could not read the live peer list.')
                        for cid in plans}
    readback_sections = _split_sections(rb_out)
    readback_by_key = {}
    for section in readback_sections:
        if section['kind'] == 'peer' and section['key']:
            readback_by_key.setdefault(section['key'], []).append(section['text'])
    live_keys = parse_live_peers(live_out)
    verified = set()
    errors = {}
    for cid, plan in plans.items():
        expected = bool(plan['expected_present'])
        config_present = cid in readback_by_key
        live_present = cid in live_keys
        if config_present != expected or live_present != expected:
            errors[cid] = (
                'verification_failed',
                'Peer was not confirmed %s in the AWG configuration and live interface.'
                % ('present' if expected else 'absent'))
            continue
        preserved = plan.get('preserve_block')
        if preserved is not None:
            if len(readback_by_key.get(cid) or []) != 1 or any(
                    _block_signature(text) != _block_signature(preserved)
                    for text in readback_by_key.get(cid) or []):
                errors[cid] = (
                    'verification_failed',
                    'The existing [Peer] block was not preserved unchanged.')
                continue
        verified.add(cid)
    return verified, errors


def _index_client_rows(table):
    """Keep the first row for lookups, but never trust a non-unique key."""
    rows_by_id, duplicate_ids = {}, set()
    for row in table:
        if not isinstance(row, dict):
            continue
        cid = row.get('clientId')
        if not isinstance(cid, str) or not cid:
            continue
        if cid in rows_by_id:
            duplicate_ids.add(cid)
        else:
            rows_by_id[cid] = row
    return rows_by_id, duplicate_ids


def _plan_enable(manager, protocol, client_ids, table, rows_by_id,
                 duplicate_ids, sections, blocks_by_key):
    peer_sections = [section for section in sections if section['kind'] == 'peer']
    interface_ips, used_ipv6, gateway = _enable_config_addresses(sections)
    results, plans = {}, {}
    allocated_ips, planned_active_ips = set(), set()
    server_psk, psk_loaded = None, False
    configured = {s['key'] for s in peer_sections if s['key'] and s['ipv4s']}
    # A lookup by key loses reservations from later rows with the same ID.
    reservations, limits, ipv6_limits = manager._enable_reservations(table, configured - duplicate_ids)

    for cid in client_ids:
        if cid in duplicate_ids:
            results[cid] = _result(cid, 'failed', 'duplicate_client_row',
                                    'More than one clients table row has this client ID.')
            continue
        row = rows_by_id.get(cid)
        if row is None:
            results[cid] = _result(cid, 'failed', 'client_not_found',
                                    'Client was not found in the clients table.')
            continue
        blocks = blocks_by_key.get(cid) or []
        if len(blocks) > 1:
            results[cid] = _result(
                cid, 'failed', 'duplicate_peer_blocks',
                'More than one [Peer] block exists for this client; resolve the duplicates manually.')
            continue
        ud = row.get('userData') or {}
        addresses = manager._client_ipv4_addresses(ud)
        if len(addresses) > 1:
            results[cid] = _result(
                cid, 'failed', 'address_ambiguous',
                'Cannot enable client: IP address is ambiguous; resolve it manually.')
            continue
        client_ip = next(iter(addresses)) if addresses else ''

        if blocks:
            # Already present: never rewrite its [Peer] (Endpoint, keepalive,
            # AllowedIPs and PSK stay exactly as they are). Verify consistency
            # and live presence; a mismatch is refused, never repaired silently.
            block_ipv4s = blocks[0]['ipv4s']
            if addresses and block_ipv4s and addresses != block_ipv4s:
                results[cid] = _result(
                    cid, 'failed', 'peer_state_mismatch',
                    'Cannot enable client: the clients table address and the [Peer] block disagree.')
                continue
            if 'psk' in ud:
                saved_psk = _peer_psk(blocks[0]['text'])
                if (ud.get('psk') or '') != (saved_psk or ''):
                    results[cid] = _result(
                        cid, 'failed', 'peer_state_mismatch',
                        'Cannot enable client: the clients table PSK and the [Peer] block disagree.')
                    continue
            if not client_ip and len(block_ipv4s) == 1:
                client_ip = next(iter(block_ipv4s))

            active_ips = set(interface_ips)
            for section in peer_sections:
                if section['key'] != cid:
                    active_ips |= section['ipv4s']
            conflict = manager._enable_reservation_error(client_ip, cid, reservations, limits)
            if conflict or client_ip in active_ips or client_ip in planned_active_ips:
                results[cid] = _result(
                    cid, 'failed', 'address_conflict',
                    conflict or f'Cannot enable client: IP {client_ip} is already in use; resolve the conflict manually.')
                continue
            plans[cid] = {
                'expected_present': True,
                'config_change': False,
                'preserve_block': blocks[0]['text'],
                'table_op': 'update',
                'updates': {'enabled': True},
            }
            if client_ip:
                planned_active_ips.add(client_ip)
            continue

        # Not present in config: this peer is genuinely being enabled.
        if not client_ip:
            if (not ud.get('clientPrivateKey')
                    or any(ud.get(k) for k in ('clientIp', 'allowedIps',
                                                'allowed_ip', 'allowed_ips'))):
                results[cid] = _result(
                    cid, 'failed', 'address_unavailable',
                    'Cannot enable client: IP address is unavailable; cannot safely reassign it.')
                continue
            used = set(interface_ips)
            for section in peer_sections:
                used |= section['ipv4s']
            for other in table:
                used |= manager._client_ipv4_addresses(other.get('userData') or {})
            used |= allocated_ips
            prefix = _subnet_prefix(manager, protocol)
            free_ip = None
            for octet in range(2, 255):
                candidate = f'{prefix}.{octet}'
                if candidate not in used:
                    free_ip = candidate
                    break
            if not free_ip:
                results[cid] = _result(cid, 'failed', 'no_free_address',
                                        'No free IP address is left in the subnet.')
                continue
            client_ip = free_ip
            allocated_ips.add(client_ip)

        conflict = manager._enable_reservation_error(client_ip, cid, reservations, limits)
        if conflict:
            results[cid] = _result(cid, 'failed', 'address_conflict', conflict)
            continue
        active_ips = set(interface_ips)
        for section in peer_sections:
            if section['key'] != cid:
                active_ips |= section['ipv4s']
        if client_ip in active_ips or client_ip in planned_active_ips:
            results[cid] = _result(
                cid, 'failed', 'address_conflict',
                f'Cannot enable client: IP {client_ip} is occupied in the active server config; resolve the conflict manually.')
            continue

        psk = ud.get('psk', '')
        psk_added = False
        if 'psk' not in ud:
            if not ud.get('clientPrivateKey'):
                results[cid] = _result(
                    cid, 'failed', 'psk_unavailable',
                    'Cannot enable client: preshared key (PSK) is unknown; restore the original key or explicitly record no PSK.')
                continue
            if not psk_loaded:
                try:
                    server_psk = manager._get_server_psk(protocol)
                except (TimeoutError, ConnectionError):
                    raise
                except Exception:
                    server_psk = None
                psk_loaded = True
            if server_psk is None:
                results[cid] = _result(
                    cid, 'failed', 'psk_unavailable',
                    'Cannot enable client: the server preshared key could not be read.')
                continue
            psk = server_psk
            psk_added = True

        client_ipv6 = ud.get('clientIpv6', '') or manager._derive_client_ipv6(
            protocol, client_ip, gateway)
        if client_ipv6:
            try:
                manager._reserve_enable_ipv6(client_ipv6, used_ipv6, cid, ipv6_limits)
            except RuntimeError as exc:
                results[cid] = _result(cid, 'failed', 'address_conflict', str(exc))
                continue
        allowed_ips = f'{client_ip}/32' + (
            f', {client_ipv6}/128' if client_ipv6 else '')
        updates = {'clientIp': client_ip, 'allowedIps': allowed_ips, 'enabled': True}
        if client_ipv6:
            updates['clientIpv6'] = client_ipv6
        if psk_added:
            updates['psk'] = psk
        plans[cid] = {
            'expected_present': True,
            'config_change': True,
            'block': _render_peer_block(cid, psk, allowed_ips),
            'table_op': 'update',
            'updates': updates,
        }
        planned_active_ips.add(client_ip)
    return plans, results


def _plan_disable(manager, client_ids, rows_by_id, duplicate_ids, blocks_by_key):
    results, plans = {}, {}
    for cid in client_ids:
        if cid in duplicate_ids:
            results[cid] = _result(cid, 'failed', 'duplicate_client_row',
                                    'More than one clients table row has this client ID.')
            continue
        row = rows_by_id.get(cid)
        blocks = blocks_by_key.get(cid) or []
        if len(blocks) > 1:
            results[cid] = _result(
                cid, 'failed', 'duplicate_peer_blocks',
                'More than one [Peer] block exists for this client; resolve the duplicates manually.')
            continue
        if row is None and not blocks:
            results[cid] = _result(cid, 'failed', 'client_not_found',
                                    'Client was not found in the config or clients table.')
            continue
        updates = {'enabled': False}
        new_row = None
        if blocks:
            block_text = blocks[0]['text']
            allowed_ips = _peer_allowed_ips(block_text)
            if not allowed_ips:
                results[cid] = _result(
                    cid, 'failed', 'peer_block_incomplete',
                    'Cannot disable client: AllowedIPs was not found in the [Peer] block.')
                continue
            client_ip = manager._extract_ipv4(allowed_ips)
            if client_ip:
                updates['clientIp'] = client_ip
            # Preserve ALL original AllowedIPs (including IPv6-only) and PSK.
            updates['allowedIps'] = allowed_ips
            saved_psk = _peer_psk(block_text)
            updates['psk'] = saved_psk if saved_psk is not None else ''
            if row is None:
                new_row = {
                    'clientName': f'External ({client_ip})' if client_ip else 'External (native app)',
                    'externalClient': True,
                }
        plans[cid] = {
            'expected_present': False,
            'config_change': bool(blocks),
            'table_op': 'update' if row is not None else 'create_external',
            'updates': updates,
            'new_row': new_row or {},
        }
    return plans, results


def _plan_delete(manager, client_ids, rows_by_id, duplicate_ids, blocks_by_key,
                  accounting_ids, counters, snapshot_ok, config_keys):
    results, plans = {}, {}
    observed, quiescent = {}, {}
    for cid in client_ids:
        if cid in duplicate_ids:
            results[cid] = _result(cid, 'failed', 'duplicate_client_row',
                                    'More than one clients table row has this client ID.')
            continue
        row = rows_by_id.get(cid)
        blocks = blocks_by_key.get(cid) or []
        linked = cid in accounting_ids
        if linked:
            observed_bytes, is_quiescent = _accounting_state(
                cid, counters, snapshot_ok, row, config_keys)
            observed[cid] = observed_bytes
            quiescent[cid] = is_quiescent
            if observed_bytes is None and not is_quiescent:
                results[cid] = _result(cid, 'failed', 'final_counter_read_failed',
                                        'Could not read the final traffic counter.',
                                        can_force=True)
                continue
        if row is None and not blocks:
            if linked:
                plans[cid] = {
                    'expected_present': False,
                    'config_change': False,
                    'table_op': None,
                }
                continue
            results[cid] = _result(cid, 'failed', 'client_not_found',
                                    'Client was not found in the config or clients table.')
            continue
        plans[cid] = {
            'expected_present': False,
            'config_change': bool(blocks),
            'table_op': 'remove' if row is not None else None,
        }
    return plans, results, observed, quiescent


def _batch_locked(manager, ssh, protocol, container, config_path, wg_bin, iface,
                   action, client_ids, accounting_ids, rejected_ids):
    expected_sha = _try_remote_sha(ssh, container, config_path)
    try:
        config_out, _err, config_code = ssh.run_sudo_command(
            f"docker exec -i {container} cat {config_path}")
    except (TimeoutError, ConnectionError):
        raise
    except Exception:
        config_out, config_code = '', 1
    if config_code < 0:
        raise TimeoutError('SSH result unknown')
    if config_code != 0 or not (config_out or '').strip():
        return _all_failed(client_ids, 'config_read_failed',
                            'Could not read the AWG server configuration.')

    try:
        manager._server_config_cache[protocol] = (time.time(), config_out)
    except Exception:
        pass

    try:
        table = manager._get_clients_table(protocol)
    except (TimeoutError, ConnectionError):
        raise
    except Exception:
        return _all_failed(client_ids, 'clients_table_read_failed',
                            'Could not read the clients table.')
    if not isinstance(table, list):
        return _all_failed(client_ids, 'clients_table_read_failed',
                            'The clients table has an unsupported format.')

    rows_by_id, duplicate_ids = _index_client_rows(table)
    sections = _split_sections(config_out)
    peer_sections = [section for section in sections if section['kind'] == 'peer']
    blocks_by_key = {}
    for section in peer_sections:
        if section['key']:
            blocks_by_key.setdefault(section['key'], []).append(section)
    config_keys = set(blocks_by_key)

    results = {}
    for cid, reason in (rejected_ids or {}).items():
        if cid in client_ids:
            results[cid] = _result(
                cid, 'failed', 'ambiguous_ownership',
                reason or 'Multiple connections reference this peer; resolve the ownership ambiguity manually.')
    active_ids = [cid for cid in client_ids if cid not in (rejected_ids or {})]

    counters, snapshot_ok = {}, False
    if action == 'delete' and accounting_ids:
        counters, snapshot_ok = _read_live_counters(manager, protocol)

    plans, observed, quiescent = {}, {}, {}
    if action == 'enable':
        plans, plan_results = _plan_enable(
            manager, protocol, active_ids, table, rows_by_id, duplicate_ids,
            sections, blocks_by_key)
    elif action == 'disable':
        plans, plan_results = _plan_disable(
            manager, client_ids=active_ids, rows_by_id=rows_by_id,
            duplicate_ids=duplicate_ids, blocks_by_key=blocks_by_key)
    else:
        plans, plan_results, observed, quiescent = _plan_delete(
            manager, active_ids, rows_by_id, duplicate_ids, blocks_by_key,
            accounting_ids, counters, snapshot_ok, config_keys)
    results.update(plan_results)

    if not plans:
        return {
            'results': [results[cid] for cid in client_ids],
            'observed': observed,
            'quiescent': quiescent,
        }

    if any(plan.get('config_change') for plan in plans.values()):
        new_config = _build_new_config(config_out, action, plans)
        old_norm = manager._normalize_server_config(config_out)
        new_norm = manager._normalize_server_config(new_config)
    else:
        old_norm = new_norm = None

    if old_norm is not None and new_norm != old_norm:
        if expected_sha is None:
            failure = ('failed', 'config_snapshot_unavailable',
                       'Could not verify the current server configuration.')
        else:
            failure = _write_config_and_sync(
                manager, ssh, protocol, container, config_path,
                expected_sha, new_norm)
        if failure is not None:
            status, code, error = failure
            for cid in plans:
                results[cid] = _result(cid, status, code, error)
            return {
                'results': [results[cid] for cid in client_ids],
                'observed': observed,
                'quiescent': quiescent,
            }

    verified, verification_errors = _verify_group(
        ssh, container, wg_bin, iface, config_path, plans)

    limits_before = manager._canonical_bwlimit_lines(table)
    table_changed, table_affected = False, set()
    for cid in client_ids:
        if cid not in plans:
            continue
        if cid not in verified:
            code, error = verification_errors.get(
                cid, ('verification_failed', 'Peer state could not be verified.'))
            results[cid] = _result(cid, 'uncertain', code, error)
            continue
        plan = plans[cid]
        op = plan.get('table_op')
        changed = False
        if op in ('update', 'disable'):
            row = rows_by_id.get(cid)
            if row is None:
                verified.discard(cid)
                results[cid] = _result(
                    cid, 'uncertain', 'clients_table_write_failed',
                    'The clients table row disappeared before the write.')
                continue
            changed = _update_dict(
                row.setdefault('userData', {}), plan.get('updates') or {})
        elif op == 'create_external':
            new_user_data = dict(plan.get('new_row') or {})
            new_user_data.update(plan.get('updates') or {})
            table.append({'clientId': cid, 'userData': new_user_data})
            changed = True
        elif op == 'remove':
            present = [item for item in table
                       if isinstance(item, dict) and item.get('clientId') == cid]
            if present:
                table[:] = [item for item in table
                             if not (isinstance(item, dict)
                                     and item.get('clientId') == cid)]
                changed = True
        if changed:
            table_changed = True
            table_affected.add(cid)

    if table_changed:
        limits_after = manager._canonical_bwlimit_lines(table)
        try:
            warning = manager._save_clients_table(
                protocol, table, apply_bw_limits=limits_after != limits_before)
        except (TimeoutError, ConnectionError):
            raise
        except Exception:
            logger.warning('Batch clientsTable write failed for %s', container)
            for cid in table_affected:
                verified.discard(cid)
                results[cid] = _result(
                    cid, 'uncertain', 'clients_table_write_failed',
                    'The clients table update could not be confirmed.')
            warning = None
    else:
        warning = None

    for cid in verified:
        extra = {'warning': warning} if warning else {}
        results[cid] = _result(cid, 'success', **extra)

    return {
        'results': [results[cid] for cid in client_ids],
        'observed': observed,
        'quiescent': quiescent,
    }


def batch_peer_action(manager, protocol, action, client_ids, accounting_ids=(),
                       rejected_ids=None):
    """Run one homogeneous AWG peer action as a single remote transaction.

    ``accounting_ids`` names client IDs with exactly one ownership row: for
    delete their final live counter is read from one snapshot per instance.
    ``rejected_ids`` (client_id -> reason) is excluded before any mutation.
    """
    if action not in BATCH_ACTIONS:
        raise ValueError('Unsupported batch action')
    client_ids = list(client_ids)
    accounting_ids = set(accounting_ids or ())
    ssh = manager.ssh
    host = getattr(ssh, 'host', '') or 'unknown'
    container = manager._container_name(protocol)
    lock = _awg_manager._clients_table_lock(host, container)
    with lock:
        previous = getattr(_awg_manager._TABLE_WRITE_STATE, 'target', None)
        _awg_manager._TABLE_WRITE_STATE.target = (host, container)
        try:
            config_path = manager._resolve_config_path(protocol)
            wg_bin = manager._wg_binary(protocol)
            iface = manager._interface_name(protocol, config_path)
            return _batch_locked(
                manager, ssh, protocol, container, config_path, wg_bin, iface,
                action, client_ids, accounting_ids, rejected_ids or {})
        finally:
            _awg_manager._TABLE_WRITE_STATE.target = previous
            try:
                manager._invalidate_config_cache(protocol)
            except Exception:
                pass
