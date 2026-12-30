"""Run-scoped helpers for fast, privacy-preserving subscription rebuilds.

Nothing here outlives one rebuild: remote configuration is never cached across
runs, and subscription payloads are staged in a private remote directory.
"""
import hashlib
import re
import shlex


_TOKEN_FILE_RE = re.compile(r'([0-9a-f]{32})(?:\.shadowrocket)?$')
_BASE64_RE = re.compile(r'[A-Za-z0-9+/]*={0,2}$')


# These methods are read-only for the managers' get_client_config call. The
# cache lives on a manager instance created for one rebuild only.
READ_METHODS = {
    'xray': (
        '_get_clients_table', '_get_meta_json', '_get_server_json',
        '_read_vlessenc_pair', '_read_remote_file', '_detect_layout',
    ),
    'naive': ('_read_state',),
    'awg': (
        '_get_clients_table', '_get_server_config', '_get_server_public_key',
        '_get_server_psk', '_get_awg_params_from_config',
        '_get_subnet_ipv6_ip', '_get_client_ipv6', '_resolve_config_path',
    ),
}


def _protocol_base(protocol):
    return str(protocol or '').split('__', 1)[0]


def _memoize(method):
    cache = {}

    def cached(*args, **kwargs):
        key = (args, tuple(sorted(kwargs.items())))
        if key not in cache:
            cache[key] = method(*args, **kwargs)
        return cache[key]

    return cached


def memoize_manager_reads(manager, protocol):
    """Collapse repeated remote reads within one protocol instance."""
    base = _protocol_base(protocol)
    names = READ_METHODS.get(base, READ_METHODS['awg'] if base.startswith('awg') else ())
    for name in names:
        method = getattr(manager, name, None)
        if callable(method):
            setattr(manager, name, _memoize(method))
    return manager


class SubscriptionBuildContext:
    """Managers and WARP snapshots shared by all users in one rebuild."""

    def __init__(self):
        self.managers = {}
        self.warp_contexts = {}

    @staticmethod
    def _server_key(server):
        return server.get('uid') or (
            server.get('host'), server.get('ssh_port', 22), server.get('username'))

    def manager(self, ssh, server, protocol, factory):
        key = (self._server_key(server), protocol)
        if key not in self.managers:
            manager = factory(ssh, protocol)
            self.managers[key] = memoize_manager_reads(manager, protocol)
        return self.managers[key]

    def warp_context(self, server, protocol, loader):
        key = (self._server_key(server), protocol)
        if key not in self.warp_contexts:
            self.warp_contexts[key] = loader(server, protocol)
        return self.warp_contexts[key]


class SubscriptionFileBatch:
    """Compare and install a whole subscription directory in a few SSH calls.

    The manifest contains only generated base64 payloads and fixed token file
    names. It is uploaded to the SSH manager's private 0700 staging directory;
    no payload is placed in a remote command line.
    """

    def __init__(self, ssh, sub_dir):
        self.ssh = ssh
        self.sub_dir = sub_dir
        self.desired = {}
        self.initial_hashes = self._read_hashes()

    def _read_hashes(self):
        quoted_dir = shlex.quote(self.sub_dir)
        out, err, code = self.ssh.run_sudo_command(
            f'mkdir -p -- {quoted_dir} && '
            f'{{ sha256sum {quoted_dir}/* 2>/dev/null || true; }}',
            timeout=60)
        if code != 0:
            raise RuntimeError(f'Could not inspect subscription directory: {err or out}')
        hashes = {}
        for line in (out or '').splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2 or not re.fullmatch(r'[0-9a-f]{64}', parts[0]):
                continue
            name = parts[1].strip().rsplit('/', 1)[-1].lstrip('*')
            if _TOKEN_FILE_RE.fullmatch(name):
                hashes[name] = parts[0]
        return hashes

    @staticmethod
    def _content_hash(content):
        return hashlib.sha256(content.encode('utf-8')).hexdigest()

    def stage(self, token, payload, shadowrocket_payload):
        files = {token: payload, token + '.shadowrocket': shadowrocket_payload}
        unchanged = all(
            self.initial_hashes.get(name) == self._content_hash(content)
            for name, content in files.items())
        self.desired.update(files)
        return unchanged

    def _install_manifest(self, changed):
        lines = []
        for name, content in sorted(changed.items()):
            if not _TOKEN_FILE_RE.fullmatch(name) or not _BASE64_RE.fullmatch(content):
                raise ValueError('Unsafe subscription manifest entry')
            lines.append(name + '\t' + content)
        return '\n'.join(lines) + ('\n' if lines else '')

    def commit(self, valid_tokens=None):
        changed = {
            name: content for name, content in self.desired.items()
            if self.initial_hashes.get(name) != self._content_hash(content)
        }
        stale = []
        if valid_tokens is not None:
            valid = set(valid_tokens)
            stale = [name for name in self.initial_hashes
                     if (_TOKEN_FILE_RE.fullmatch(name).group(1) not in valid
                         and name not in self.desired)]
        if not changed and not stale:
            return {'changed': 0, 'removed': 0}

        remove_command = ''
        if stale:
            remove_command = '\nrm -f -- ' + ' '.join(
                shlex.quote(f'{self.sub_dir}/{name}') for name in sorted(stale)) + '\n'
        if not changed:
            _, err, code = self.ssh.run_sudo_command(remove_command, timeout=60)
            if code != 0:
                raise RuntimeError(f'Could not prune subscriptions: {err}')
            return {'changed': 0, 'removed': len(stale)}

        manifest = self._install_manifest(changed)
        with self.ssh.private_staging(sudo_cleanup=True) as staging:
            manifest_path = staging + '/subscriptions.tsv'
            self.ssh.upload_file(manifest, manifest_path)
            quoted_dir = shlex.quote(self.sub_dir)
            script = f'''set -eu
mkdir -p -- {quoted_dir}
while IFS="$(printf '\\t')" read -r name payload; do
    [ -n "$name" ] || continue
    printf '%s' "$payload" | base64 -d > {shlex.quote(staging)}/"$name"
    chmod 0644 {shlex.quote(staging)}/"$name"
    mv -f -- {shlex.quote(staging)}/"$name" {quoted_dir}/"$name"
done < {shlex.quote(manifest_path)}
{remove_command}'''
            out, err, code = self.ssh.run_sudo_command(script, timeout=120)
            if code != 0:
                raise RuntimeError(f'Could not install subscriptions: {err or out}')
        return {'changed': len(changed), 'removed': len(stale)}
