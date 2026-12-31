import json
import logging
import os
import re
import shlex
import tarfile
import tempfile
import time

logger = logging.getLogger(__name__)


def _warp_throwaway_key():
    """A WireGuard private key that is valid to the core and to nobody else."""
    import warp_service as ws
    return ws.warp_throwaway_key()


class BackupManager:
    """Create/list downloadable protocol backups on the remote server.

    Backups are intentionally allowlisted per protocol and include only files
    needed to recreate protocol state: host config directories, matching
    container config directories when present, and docker inspect metadata.
    """

    BACKUP_ROOT = '/opt/amnezia/backups'
    MAX_UPLOAD_BYTES = 32 * 1024 * 1024
    BACKUP_FORMAT = 'amnezia-web-panel-protocol-v1'

    def __init__(self, ssh_manager):
        self.ssh = ssh_manager

    @staticmethod
    def proto_base(protocol):
        return str(protocol or '').split('__', 1)[0]

    @staticmethod
    def proto_instance(protocol):
        match = re.search(r'__(\d+)$', str(protocol or ''))
        return int(match.group(1)) if match else 1

    @staticmethod
    def safe_protocol(protocol):
        safe = re.sub(r'[^a-zA-Z0-9_.-]+', '_', str(protocol or '').replace('__', '-'))
        return safe.strip('._-') or 'protocol'

    @staticmethod
    def safe_filename(filename):
        name = str(filename or '')
        if not re.fullmatch(r'[A-Za-z0-9_.-]+\.tar\.gz', name):
            return None
        return name

    @classmethod
    def normalize_member_name(cls, name):
        name = str(name or '').replace('\\', '/')
        while name.startswith('./'):
            name = name[2:]
        if name in ('', '.'):
            return ''
        if name != 'backup-info.json':
            name = name.strip('/')
        else:
            name = name.lstrip('/')
        return name

    @classmethod
    def is_ignored_member_name(cls, name):
        """Skip macOS AppleDouble / Finder noise that tar may include."""
        base = os.path.basename(cls.normalize_member_name(name) or name.replace('\\', '/'))
        return base.startswith('._') or base in ('.DS_Store', 'Thumbs.db')

    @classmethod
    def is_allowed_member_path(cls, name):
        """Return True if a tar member path stays inside the backup layout."""
        name = cls.normalize_member_name(name)
        # Root entry produced by `tar -C work_dir -czf archive .`
        if name == '':
            return True
        if not name or '\0' in name:
            return False
        if name.startswith('/') or name.startswith('~'):
            return False
        parts = [p for p in name.split('/') if p not in ('', '.')]
        if not parts or any(p == '..' for p in parts):
            return False
        top = parts[0]
        if top == 'backup-info.json':
            return len(parts) == 1
        return top in ('host', 'container', 'docker')

    @classmethod
    def is_allowed_link_target(cls, member_name, linkname):
        linkname = str(linkname or '').replace('\\', '/')
        if not linkname or linkname.startswith('/') or linkname.startswith('~'):
            return False
        member_dir = os.path.dirname(cls.normalize_member_name(member_name))
        resolved = os.path.normpath(os.path.join(member_dir or '.', linkname)).replace('\\', '/')
        if resolved.startswith('../') or resolved == '..':
            return False
        return cls.is_allowed_member_path(resolved)

    def _paths_for(self, protocol, container_name):
        base = self.proto_base(protocol)
        idx = self.proto_instance(protocol)
        paths = {
            'host': [],
            'container': [],
        }

        def inst_path(path, suffix_fmt='-{idx}'):
            return path if idx <= 1 else f"{path}{suffix_fmt.format(idx=idx)}"

        if base in ('awg', 'awg2', 'awg3', 'awg_legacy'):
            paths['host'] = ['/opt/amnezia/awg', f'/opt/amnezia/{container_name}']
            paths['container'] = ['/opt/amnezia/awg', '/opt/amnezia/start.sh']
        elif base == 'wireguard':
            paths['host'] = ['/opt/amnezia/wireguard', f'/opt/amnezia/{container_name}']
            paths['container'] = ['/opt/amnezia/wireguard', '/opt/amnezia/start.sh']
        elif base == 'xray':
            config_dir = inst_path('/opt/amnezia/xray')
            paths['host'] = [config_dir, f'/opt/amnezia/{container_name}']
            paths['container'] = [config_dir]
        elif base == 'telemt':
            remote_dir = inst_path('/opt/amnezia/telemt')
            paths['host'] = [remote_dir]
            paths['container'] = [remote_dir]
        elif base == 'dns':
            paths['host'] = ['/opt/amnezia/dns']
            paths['container'] = ['/opt/amnezia/dns']
        elif base == 'adguard':
            paths['host'] = ['/opt/amnezia/adguard']
            paths['container'] = ['/opt/adguardhome/conf', '/opt/adguardhome/work']
        elif base == 'socks5':
            # /etc/3proxy в контейнерах — read-only bind-mount каталога с
            # хоста. Поэтому восстановление идёт только через host-пути:
            # `docker exec rm -rf /etc/3proxy` падает с «Device or resource
            # busy», а содержимое и так читается из смонтированного каталога.
            config_dir = inst_path('/opt/amnezia/socks5proxy')
            http_config_dir = inst_path('/opt/amnezia/httpproxy')
            paths['host'] = [config_dir, http_config_dir]
            paths['container'] = []
        elif base == 'naive':
            # Host files are authoritative for both sing-box and Caddy. The
            # second container only shares the core network namespace.
            paths['host'] = ['/opt/amnezia/naive']
            paths['container'] = []
        elif base == 'nginx':
            paths['host'] = ['/opt/amnezia/nginx']
            paths['container'] = ['/etc/nginx/conf.d', '/usr/share/nginx/html']
        elif base == 'exit':
            paths['host'] = [f'/opt/amnezia/{container_name}']
            paths['container'] = ['/opt/amnezia/exit', '/opt/amnezia/start.sh']
        else:
            paths['host'] = [f'/opt/amnezia/{base}']
            paths['container'] = [f'/opt/amnezia/{base}']

        return paths

    def _backup_containers(self, protocol, container_name):
        """Контейнеры, из которых в бэкап копируется /etc/3proxy.

        Для socks5 это SOCKS5-контейнер и, если он есть, HTTP-контейнер:
        у каждого свой конфиг, объединённый каталог на хосте их не заменяет.
        """
        names = [str(container_name or '')]
        if self.proto_base(protocol) == 'socks5':
            idx = self.proto_instance(protocol)
            http_name = ('amnezia-httpproxy' if idx <= 1
                         else f'amnezia-httpproxy-{idx}')
            if http_name not in names:
                names.append(http_name)
        return [name for name in names if name]

    def list_backups(self, protocol):
        safe_proto = self.safe_protocol(protocol)
        backup_dir = f'{self.BACKUP_ROOT}/{safe_proto}'
        root_q = shlex.quote(self.BACKUP_ROOT)
        dir_q = shlex.quote(backup_dir)
        # Entire pipeline must run under sudo: `sudo mkdir && find` leaves find as cloud.
        # The root and protocol directories are always explicitly 0700, never
        # left to the remote umask; existing owners and files are untouched.
        inner = (
            f"umask 077 && mkdir -p -m 0700 -- {root_q} {dir_q} && "
            f"chmod 0700 -- {root_q} {dir_q} && "
            f"find {dir_q} -maxdepth 1 -type f -name '*.tar.gz' "
            "-printf '%f|%s|%T@\\n' 2>/dev/null | sort -t '|' -k3,3nr"
        )
        cmd = f"bash -c {shlex.quote(inner)}"
        out, err, code = self.ssh.run_sudo_command(cmd)
        if code != 0:
            return {'status': 'error', 'message': err or out or 'Failed to list backups'}
        backups = []
        for line in (out or '').splitlines():
            parts = line.split('|')
            if len(parts) != 3:
                continue
            name, size, mtime = parts
            backups.append({
                'name': name,
                'size': int(float(size or 0)),
                'mtime': float(mtime or 0),
            })
        return {'status': 'success', 'protocol': protocol, 'backups': backups}

    def create_backup(self, protocol, container_name):
        safe_proto = self.safe_protocol(protocol)
        backup_dir = f'{self.BACKUP_ROOT}/{safe_proto}'
        paths = self._paths_for(protocol, container_name)
        host_paths = ' '.join(shlex.quote(p) for p in paths['host'])
        container_paths = ' '.join(shlex.quote(p) for p in paths['container'])
        protocol_q = shlex.quote(str(protocol))
        safe_proto_q = shlex.quote(safe_proto)
        container_q = shlex.quote(str(container_name or ''))
        backup_dir_q = shlex.quote(backup_dir)
        backup_root_q = shlex.quote(self.BACKUP_ROOT)
        warp_throwaway_q = shlex.quote(_warp_throwaway_key())
        containers_words = ' '.join(
            shlex.quote(name) for name in self._backup_containers(protocol, container_name))

        script = f"""
set -eu
umask 077
protocol={protocol_q}
safe_proto={safe_proto_q}
container={container_q}
backup_root={backup_root_q}
backup_dir={backup_dir_q}
warp_throwaway={warp_throwaway_q}
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
work_dir=$(mktemp -d /tmp/amnezia-backup-${{safe_proto}}.XXXXXX)
archive_tmp=""
cleanup() {{
  if [ -n "$archive_tmp" ]; then rm -f -- "$archive_tmp"; fi
  rm -rf "$work_dir"
}}
trap cleanup EXIT
mkdir -p -m 0700 -- "$backup_root" "$backup_dir"
chmod 0700 -- "$backup_root" "$backup_dir"
mkdir -p -- "$work_dir/host" "$work_dir/container" "$work_dir/docker"
cat > "$work_dir/backup-info.json" <<EOF
{{
  "protocol": "$protocol",
  "container": "$container",
  "created_at_utc": "$timestamp",
  "backup_format": "amnezia-web-panel-protocol-v1"
}}
EOF
copy_host_path() {{
  src="$1"
  if [ -e "$src" ]; then
    mkdir -p "$work_dir/host$(dirname "$src")"
    cp -a "$src" "$work_dir/host$src"
  fi
}}
copy_container_path() {{
  cname="$1"
  src="$2"
  if [ -n "$cname" ] && docker inspect "$cname" >/dev/null 2>&1; then
    if [ "$cname" = "$container" ]; then
      dest_root="$work_dir/container"
    else
      dest_root="$work_dir/docker/$cname"
    fi
    mkdir -p "$dest_root$(dirname "$src")"
    docker cp "$cname:$src" "$dest_root$src" >/dev/null 2>&1 || true
  fi
}}
for p in {host_paths}; do copy_host_path "$p"; done
for c in {containers_words}; do
  for p in {container_paths}; do copy_container_path "$c" "$p"; done
done
for root in "$work_dir/host" "$work_dir/container"; do
  rm -rf "$root/opt/amnezia/awg/warp" "$root/opt/amnezia/exit/warp" "$root"/opt/amnezia/xray*/warp "$root/opt/amnezia/naive/warp"
  rm -f "$root/opt/amnezia/awg/"warp-link-*
done
# The WARP tunnel lives in a core's JSON configuration, private key included,
# while the identity itself (warp/) is never archived.
# The key must not be either: it is replaced with a syntactically valid
# throwaway, so the restored instance keeps the outbound and stays cut off
# until the panel binds it to a fresh identity.
scrub_file() {{
  # via a sibling file and back, so owner and mode of the original survive
  sed "$1" "$2" > "$2.awp-scrub" && cat "$2.awp-scrub" > "$2"
  rm -f "$2.awp-scrub"
}}
for f in "$work_dir"/host/opt/amnezia/xray*/server.json "$work_dir"/host/opt/amnezia/naive/config.json; do
  [ -f "$f" ] || continue
  grep -q '"warp-out"' "$f" || continue
  account="$(dirname "${{f#"$work_dir/host"}}")/warp/account.toml"
  # wgcf writes the file through go-toml, which quotes values in single
  # quotes; a double-quoted one is read all the same
  key="$(sed -n "s/^private_key *= *['\\\"]\\([^'\\\"]*\\)['\\\"].*/\\1/p" "$account" 2>/dev/null | head -n 1)"
  if printf '%s\\n' "$key" | grep -Eq '^[A-Za-z0-9+/=]{{43,44}}$'; then
    # every staged copy of the live key, wherever it landed
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      scrub_file "s|$key|$warp_throwaway|g" "$hit"
    done < <(grep -rlIF -- "$key" "$work_dir" || true)
    if grep -rqIF -- "$key" "$work_dir"; then
      echo "WARP: the private key survived the backup scrub" >&2
      exit 1
    fi
  fi
  # Always parse the archived configuration too: it may carry a key different
  # from the current identity file, and only the panel WARP outbound (found
  # by its tag) loses its key; an operator's own WireGuard outbound keeps it.
  if ! command -v python3 >/dev/null 2>&1; then
      echo "WARP: python3 is needed to take the WARP key out of the backup and is not installed" >&2
      exit 1
    fi
    for copy in "$f" "$work_dir/container${{f#"$work_dir/host"}}"; do
      [ -f "$copy" ] || continue
      python3 - "$copy" "$copy.awp-scrub" "$warp_throwaway" <<'PYEOF' || exit 1
import json
import os
import sys

source, sibling, throwaway = sys.argv[1:4]
try:
    with open(source, 'r', encoding='utf-8') as handle:
        config = json.load(handle)
except (OSError, ValueError) as exc:
    sys.exit('WARP: cannot read %s to take the key out: %s' % (source, exc))
scrubbed = False
for key in ('outbounds', 'endpoints'):
    for outbound in (config.get(key) if isinstance(config, dict) else None) or []:
        if not isinstance(outbound, dict) or outbound.get('tag') != 'warp-out':
            continue
        settings = outbound.get('settings')
        if isinstance(settings, dict) and 'secretKey' in settings:
            settings['secretKey'] = throwaway
            scrubbed = True
        elif 'private_key' in outbound:
            outbound['private_key'] = throwaway
            scrubbed = True
if not scrubbed:
    sys.exit(0)
with open(sibling, 'w', encoding='utf-8') as handle:
    json.dump(config, handle, indent=2)
    handle.write(chr(10))
# through the sibling and back, so owner and mode of the original survive
with open(sibling, 'rb') as fresh, open(source, 'r+b') as original:
    original.write(fresh.read())
    original.truncate()
os.remove(sibling)
PYEOF
  done
done
for c in {containers_words}; do
  if [ -n "$c" ] && docker inspect "$c" >/dev/null 2>&1; then
    if [ "$c" = "$container" ]; then
      docker inspect "$c" > "$work_dir/docker/inspect.json" 2>/dev/null || true
      docker logs --tail 300 "$c" > "$work_dir/docker/logs-tail.txt" 2>&1 || true
    else
      docker inspect "$c" > "$work_dir/docker/inspect-$c.json" 2>/dev/null || true
      docker logs --tail 300 "$c" > "$work_dir/docker/logs-tail-$c.txt" 2>&1 || true
    fi
  fi
done
archive="$backup_dir/${{safe_proto}}-${{timestamp}}.tar.gz"
# Временный архив создаётся ВНЕ $work_dir: файл внутри архивируемого каталога
# меняет его содержимое/mtime, и tar завершается с "file changed as we read it".
archive_tmp=$(mktemp "$backup_dir/.${{safe_proto}}-${{timestamp}}.XXXXXX")
tar -C "$work_dir" -czf "$archive_tmp" .
chmod 0600 -- "$archive_tmp"
mv -- "$archive_tmp" "$archive"
archive_tmp=""
printf '%s\n' "$archive"
""".strip()

        out, err, code = self.ssh.run_sudo_script(script, timeout=180)
        if code != 0:
            return {'status': 'error', 'message': err or out or 'Failed to create backup'}
        path = (out or '').strip().splitlines()[-1] if (out or '').strip() else ''
        name = path.rsplit('/', 1)[-1] if path else ''
        if not name or not path.startswith(self.BACKUP_ROOT):
            return {'status': 'error', 'message': err or out or 'Backup archive was not created'}
        return {'status': 'success', 'protocol': protocol, 'backup': {'name': name, 'path': path}}

    @classmethod
    def inspect_archive(cls, path):
        """Validate layout/metadata of a protocol backup archive.

        Rejects tar-slip paths, absolute members, and link targets that escape
        the allowlisted backup tree before any remote extract runs.
        """
        try:
            with tarfile.open(path, 'r:gz') as archive:
                members = archive.getmembers()
                if not members:
                    return {'status': 'error', 'message': 'Invalid backup archive'}
                info_member = None
                for member in members:
                    if cls.is_ignored_member_name(member.name):
                        continue
                    if not cls.is_allowed_member_path(member.name):
                        return {'status': 'error', 'message': 'Backup archive contains unsafe paths'}
                    normalized = cls.normalize_member_name(member.name)
                    if normalized == '':
                        if not member.isdir():
                            return {'status': 'error', 'message': 'Backup archive contains unsafe paths'}
                        continue
                    if member.issym() or member.islnk():
                        if not cls.is_allowed_link_target(member.name, member.linkname):
                            return {'status': 'error', 'message': 'Backup archive contains unsafe paths'}
                    elif not (member.isfile() or member.isdir()):
                        return {'status': 'error', 'message': 'Backup archive contains unsupported entries'}
                    if normalized == 'backup-info.json':
                        if not member.isfile() or member.size > 65536:
                            return {'status': 'error', 'message': 'Invalid backup archive'}
                        info_member = member
                if info_member is None:
                    return {'status': 'error', 'message': 'Invalid backup archive'}
                raw = archive.extractfile(info_member)
                if raw is None:
                    return {'status': 'error', 'message': 'Invalid backup archive'}
                info = json.loads(raw.read().decode('utf-8'))
        except (tarfile.TarError, OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return {'status': 'error', 'message': 'Invalid backup archive'}
        if not isinstance(info, dict):
            return {'status': 'error', 'message': 'Invalid backup archive'}
        if str(info.get('backup_format') or '') != cls.BACKUP_FORMAT:
            return {'status': 'error', 'message': 'Unsupported backup format'}
        return {'status': 'success', 'info': info}

    def _fetch_remote_archive(self, remote_path):
        """Copy a remote backup to a local temp file for validation."""
        filename = os.path.basename(remote_path)
        safe_name = self.safe_filename(filename)
        if not safe_name:
            return None, 'Invalid backup filename'
        try:
            uid, gid = self.ssh.remote_identity()
        except Exception as exc:
            return None, str(exc) or 'Could not determine remote SSH identity'
        try:
            with self.ssh.private_staging(sudo_cleanup=True) as staging_dir:
                tmp_remote = staging_dir + '/' + safe_name
                quoted_remote = shlex.quote(remote_path)
                quoted_tmp = shlex.quote(tmp_remote)
                # One privileged shell for the whole chain: `sudo <a> && <b>`
                # elevates only `<a>`, so the copy out of the root-owned backup
                # directory would fail with "Permission denied" on every
                # non-root server. The copy is chowned to the SFTP user and
                # made 0600 before it is read: the SFTP user can read it and
                # no other local account can.
                copy_cmd = (
                    f"test -f {quoted_remote} && cp -- {quoted_remote} {quoted_tmp}"
                    f" && chown {uid}:{gid} -- {quoted_tmp}"
                    f" && chmod 0600 -- {quoted_tmp}"
                )
                _, err, code = self.ssh.run_sudo_command(
                    f"sh -c {shlex.quote(copy_cmd)}"
                )
                if code != 0:
                    return None, err or 'Backup not found'
                fd, local_path = tempfile.mkstemp(
                    prefix='amnezia-backup-validate-', suffix='.tar.gz')
                os.close(fd)
                try:
                    with self.ssh.sftp_transfer() as sftp:
                        sftp.get(tmp_remote, local_path)
                    return local_path, None
                except Exception as exc:
                    try:
                        os.remove(local_path)
                    except OSError:
                        pass
                    return None, str(exc) or 'Failed to read backup archive'
        except Exception as exc:
            # Cleanup/staging errors must never mask the result: callers get
            # (None, reason) instead of an exception after a dropped transport.
            return None, str(exc) or 'Backup not found'

    def upload_backup(self, protocol, filename, local_path):
        inspected = self.inspect_archive(local_path)
        if inspected.get('status') != 'success':
            return inspected
        info = inspected.get('info') or {}
        archived_proto = str(info.get('protocol') or '')
        if archived_proto != str(protocol):
            return {'status': 'error', 'message': 'Backup protocol mismatch'}

        safe_proto = self.safe_protocol(protocol)
        safe_name = self.safe_filename(os.path.basename(filename or ''))
        stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
        if not safe_name:
            safe_name = f'{safe_proto}-{stamp}.tar.gz'
        backup_dir = f'{self.BACKUP_ROOT}/{safe_proto}'
        dest = f'{backup_dir}/{safe_name}'
        dest_q = shlex.quote(dest)
        _, _, exists_code = self.ssh.run_sudo_command(f'test -f {dest_q}')
        if exists_code == 0:
            safe_name = f'{safe_proto}-{stamp}.tar.gz'
            dest = f'{backup_dir}/{safe_name}'
            dest_q = shlex.quote(dest)
        try:
            with self.ssh.private_staging(sudo_cleanup=True) as staging_dir:
                tmp_remote = staging_dir + '/' + safe_name
                tmp_q = shlex.quote(tmp_remote)
                with self.ssh.sftp_transfer() as sftp:
                    sftp.put(local_path, tmp_remote)
                # The staged file is 0600 before any privileged read/move;
                # a chmod failure aborts the upload without touching dest.
                _, _, chmod_code = self.ssh.run_command(
                    f'chmod 0600 -- {tmp_q}')
                if chmod_code != 0:
                    return {'status': 'error', 'message': 'Failed to protect staged backup'}
                root_q = shlex.quote(self.BACKUP_ROOT)
                backup_dir_q = shlex.quote(backup_dir)
                inner = (
                    f'umask 077 && mkdir -p -m 0700 -- {root_q} {backup_dir_q} && '
                    f'chmod 0700 -- {root_q} {backup_dir_q} && '
                    f'mv -- {tmp_q} {dest_q}'
                )
                out, err, code = self.ssh.run_sudo_command(
                    f'bash -c {shlex.quote(inner)}')
                if code != 0:
                    return {'status': 'error', 'message': err or out or 'Failed to upload backup'}
        except Exception as exc:
            return {'status': 'error', 'message': str(exc) or 'Failed to upload backup'}
        return {'status': 'success', 'protocol': protocol, 'backup': {'name': safe_name, 'path': dest}}

    def delete_backup(self, protocol, filename):
        safe_proto = self.safe_protocol(protocol)
        safe_name = self.safe_filename(filename)
        if not safe_name:
            return {'status': 'error', 'message': 'Invalid backup filename'}
        remote_path = f'{self.BACKUP_ROOT}/{safe_proto}/{safe_name}'
        quoted = shlex.quote(remote_path)
        inner = f'test -f {quoted} && rm -f {quoted}'
        out, err, code = self.ssh.run_sudo_command(f'bash -c {shlex.quote(inner)}')
        if code != 0:
            return {'status': 'error', 'message': err or out or 'Backup not found'}
        return {'status': 'success', 'protocol': protocol, 'filename': safe_name}

    def restore_backup(self, protocol, container_name, filename):
        safe_proto = self.safe_protocol(protocol)
        safe_name = self.safe_filename(filename)
        if not safe_name:
            return {'status': 'error', 'message': 'Invalid backup filename'}
        backup_dir = f'{self.BACKUP_ROOT}/{safe_proto}'
        remote_path = f'{backup_dir}/{safe_name}'
        local_path, fetch_err = self._fetch_remote_archive(remote_path)
        if not local_path:
            return {'status': 'error', 'message': fetch_err or 'Backup not found'}
        try:
            inspected = self.inspect_archive(local_path)
            if inspected.get('status') != 'success':
                return inspected
            info = inspected.get('info') or {}
            if str(info.get('protocol') or '') != str(protocol):
                return {'status': 'error', 'message': 'Backup protocol mismatch'}
            warp_outbound = (self._archive_warp_bound(local_path)
                             if self.proto_base(protocol) in ('xray', 'naive') else False)
        finally:
            try:
                os.remove(local_path)
            except OSError:
                pass

        paths = self._paths_for(protocol, container_name)
        filename_q = shlex.quote(safe_name)
        backup_dir_q = shlex.quote(backup_dir)
        container_q = shlex.quote(str(container_name or ''))

        previous_ingress = None
        if self.proto_base(protocol) == 'naive':
            try:
                from managers.naive_manager import NaiveManager
                previous_ingress = NaiveManager(self.ssh, 'naive')._current_ingress_ip()
            except Exception:
                logger.warning('Could not read the previous NaiveProxy ingress binding',
                               exc_info=True)

        host_restore_cmds = ''
        for dest in paths['host']:
            dest_q = shlex.quote(dest)
            src = f'$work_dir/host{dest}'
            # Replace host path when present in backup; remove when absent
            # so restore is idempotent with the archived state.
            host_restore_cmds += (
                f'if [ -d "{src}" ]; then\n'
                f'  mkdir -p "$(dirname {dest_q})"\n'
                f'  [ -e {dest_q} ] && rm -rf {dest_q}\n'
                f'  cp -a "{src}" {dest_q}\n'
                f'elif [ -e {dest_q} ]; then\n'
                f'  rm -rf {dest_q}\n'
                f'fi\n'
            )

        container_restore_cmds = ''
        for dest in paths['container']:
            dest_q = shlex.quote(dest)
            # Prefer container snapshot; fall back to host copy of the same path.
            # Replace via tar-stream so contents are fully overwritten (docker cp
            # of a directory is easy to get wrong / nest).
            container_restore_cmds += f"""
src="$work_dir/container{dest}"
host_src="$work_dir/host{dest}"
dest={dest_q}
if [ ! -d "$src" ] && [ -d "$host_src" ]; then
  src="$host_src"
fi
if [ -d "$src" ]; then
  docker exec "$container" rm -rf "$dest"
  docker exec "$container" mkdir -p "$dest"
  tar -C "$src" -cf - . | docker exec -i "$container" tar -C "$dest" -xf -
elif [ -f "$src" ] || [ -f "$host_src" ]; then
  if [ ! -f "$src" ]; then src="$host_src"; fi
  docker exec "$container" mkdir -p "$(dirname "$dest")"
  docker cp "$src" "$container:$dest"
else
  docker exec "$container" rm -rf "$dest"
fi
"""

        # socks5 хранит конфиг в двух каталогах, а перезапускается только
        # контейнер, переданный в container_name. Без второго рестарта
        # amnezia-httpproxy продолжал бы работать по старому конфигу.
        extra_restart_cmds = ''
        if self.proto_base(protocol) == 'socks5':
            idx = self.proto_instance(protocol)
            http_name = ('amnezia-httpproxy' if idx <= 1
                         else f'amnezia-httpproxy-{idx}')
            # Для socks5__2 контейнеры называются -2; и не перезапускаем
            # тот же контейнер, который уже перезапустил основной блок.
            if http_name != str(container_name or ''):
                http_q = shlex.quote(http_name)
                extra_restart_cmds = f"""if docker inspect {http_q} >/dev/null 2>&1; then
  docker restart {http_q} >/dev/null 2>&1 || true
fi
"""
        elif self.proto_base(protocol) == 'naive':
            # The core restart alone does not reload a restored Caddyfile.
            extra_restart_cmds = """if docker inspect amnezia-naive-caddy >/dev/null 2>&1; then
  docker restart amnezia-naive-caddy >/dev/null 2>&1
fi
"""

        # Defense in depth: refuse absolute / traversal members before extract,
        # then keep extraction rooted under $work_dir.
        script = f"""
set -eu
umask 077
container={container_q}
backup_dir={backup_dir_q}
archive="$backup_dir/{filename_q}"
work_dir=$(mktemp -d /tmp/amnezia-restore-XXXXXX)
cleanup() {{ rm -rf "$work_dir"; }}
trap cleanup EXIT

if [ ! -f "$archive" ]; then
  echo "Backup not found: $archive" >&2
  exit 1
fi

while IFS= read -r member; do
  case "$member" in
    *..*|/*|~*)
      echo "Unsafe archive member: $member" >&2
      exit 1
      ;;
  esac
  member="${{member#./}}"
  base="${{member##*/}}"
  case "$base" in
    ._*|.DS_Store|Thumbs.db) continue ;;
  esac
  case "$member" in
    ''|.) continue ;;
    backup-info.json|host|host/*|container|container/*|docker|docker/*) ;;
    *)
      echo "Unsafe archive member: $member" >&2
      exit 1
      ;;
  esac
done < <(tar -tzf "$archive")

tar -C "$work_dir" -xzf "$archive"
# Fail closed if anything landed outside the work dir (symlink escapes, etc.).
while IFS= read -r -d '' path; do
  case "$path" in
    "$work_dir"|"$work_dir"/*) ;;
    *)
      echo "Extract escaped work dir: $path" >&2
      exit 1
      ;;
  esac
done < <(find "$work_dir" -print0)

{host_restore_cmds}

if [ -n "$container" ] && docker inspect "$container" >/dev/null 2>&1; then
  if ! docker start "$container" >/dev/null 2>&1; then
    echo "Failed to start container $container for restore" >&2
    exit 1
  fi
  # Stop VPN interfaces before replacing on-disk config so awg/wg do not
  # keep old peers alive across a partial file replace.
  docker exec "$container" sh -c '
    for p in /opt/amnezia/awg/awg0.conf /opt/amnezia/awg/wg0.conf /opt/amnezia/wireguard/wg0.conf; do
      [ -f "$p" ] || continue
      awg-quick down "$p" 2>/dev/null || true
      wg-quick down "$p" 2>/dev/null || true
    done
    true
  ' >/dev/null 2>&1 || true
{container_restore_cmds}
  if ! docker restart "$container" >/dev/null 2>&1; then
    echo "Failed to restart container $container after restore" >&2
    exit 1
  fi
fi

{extra_restart_cmds}
echo "restore_success"
""".strip()

        out, err, code = self.ssh.run_sudo_script(script, timeout=180)
        if code != 0:
            return {'status': 'error', 'message': err or out or 'Failed to restore backup'}
        if self.proto_base(protocol) == 'naive':
            error = self._reconcile_naive_restore(previous_ingress)
            if error:
                return {'status': 'error', 'message': error}
        result = {'status': 'success', 'protocol': protocol, 'filename': filename}
        if warp_outbound:
            # The archive carries the WARP outbound without the identity it
            # belongs to: the caller has to show the instance as cut off.
            result['warp_outbound'] = True
        return result

    def _reconcile_naive_restore(self, previous_ingress):
        """Make sure restored NaiveProxy containers publish the archived port.

        The shell restore only restarts containers that already exist. A
        missing pair, a stopped container or a port that differs from the
        restored state.json is recreated with the previous ingress binding.
        """
        try:
            from managers.naive_manager import NaiveManager
            manager = NaiveManager(self.ssh, 'naive')
            state = manager._read_state(required=True)
            port = int(state.get('port') or manager.DEFAULT_PORT)
        except Exception as exc:
            return f'NaiveProxy state is unavailable after restore: {exc}'
        running = []
        for name in (manager.container_name, manager.caddy_container_name):
            out, _, code = self.ssh.run_sudo_command(
                f"docker inspect -f '{{{{.State.Running}}}}' {name}")
            running.append(code == 0 and (out or '').strip().lower() == 'true')
        published = set()
        out, _, code = self.ssh.run_sudo_command(
            f'docker port {manager.container_name} 443/tcp')
        if code == 0:
            for line in (out or '').splitlines():
                line = line.strip()
                if ':' in line:
                    published.add(line.rpartition(':')[2].strip())
        if all(running) and str(port) in published:
            return None
        try:
            manager.recreate_container(ingress_ip=previous_ingress)
        except Exception as exc:
            return f'NaiveProxy containers were not restored: {exc}'
        return None

    @staticmethod
    def _archive_warp_bound(path):
        """Whether an archived core configuration carries the WARP outbound
        (create_backup leaves it in, with a key that belongs to nobody)."""
        import warp_service as ws
        try:
            with tarfile.open(path, 'r:gz') as archive:
                for member in archive.getmembers():
                    name = BackupManager.normalize_member_name(member.name)
                    if not member.isfile() or member.size > 8 * 1024 * 1024:
                        continue
                    if not re.fullmatch(
                            r'(host|container)/opt/amnezia/(?:xray[^/]*/server|naive/config)\.json',
                            name):
                        continue
                    raw = archive.extractfile(member)
                    if raw is None:
                        continue
                    config = json.loads(raw.read().decode('utf-8'))
                    if isinstance(config, dict) and ws.config_warp_bound(config):
                        return True
        except Exception:
            logger.exception('Could not inspect the archived core configuration for a WARP outbound')
        return False
