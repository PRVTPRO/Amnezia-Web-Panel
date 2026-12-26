"""Transfer the official x86-64 archive over SSH after a direct network timeout."""
import base64
import hashlib
import re
import shlex
import urllib.request


_SHA256 = '5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7'
_URL = 'https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-linux-x86_64.tgz'


def relay_download(ssh, directory, timeout):
    """Only accept the known archive and the per-install private directory."""
    if not re.fullmatch(r'/tmp/amnezia-diag-install-[a-f0-9]{16}', directory):
        raise ValueError('invalid install directory')
    arch, _, rc = ssh.run_command('uname -m', timeout=10)
    if rc or arch.strip() not in ('x86_64', 'amd64'):
        raise RuntimeError('No verified archive for this architecture')
    with urllib.request.urlopen(_URL, timeout=min(timeout, 30)) as response:
        archive = response.read(4 * 1024 * 1024)
    if hashlib.sha256(archive).hexdigest() != _SHA256:
        raise ValueError('Ookla archive checksum mismatch')
    path = directory + '/speedtest.tgz'
    ssh.upload_file_sudo(base64.b64encode(archive).decode('ascii'), path + '.b64')
    verify = (
        f'set -e; umask 077; base64 -d {path}.b64 > {path}; '
        f'echo "{_SHA256}  {path}" | sha256sum -c -'
    )
    return ssh.run_sudo_command('sh -c ' + shlex.quote(verify), timeout=timeout)
