"""Install the bundled Worker on an explicitly verified SSH node."""

from enum import StrEnum
import ipaddress
from pathlib import Path
import re
import secrets
import shlex
import time
from urllib.parse import urlsplit

import httpx
import paramiko

from .ssh_manager import SSHManager
from .worker_client import WorkerClient, worker_url

ROOT = Path(__file__).resolve().parent.parent
WORKER_FILES = ('Dockerfile', '__init__.py', '__main__.py', 'docker.py', 'events.py', 'server.py')



class InstallFailure(StrEnum):
    OUTPUT = 'worker_install_output'
    TIMEOUT = 'worker_install_timeout'
    REQUIREMENTS = 'worker_install_requirements'
    NODE_BUSY = 'worker_install_node_busy'
    CONFLICT = 'worker_install_conflict'
    DOCKER_BUILD = 'worker_install_docker_build'
    DOCKER_START = 'worker_install_docker_start'
    STORAGE = 'worker_install_storage'
    FILES = 'worker_install_files'
    STAGING = 'worker_install_staging'
    SSH_CONNECT = 'worker_install_ssh_connect'
    SUDO = 'worker_install_sudo'
    SSH_TRUST = 'worker_install_ssh_trust'
    HTTPS = 'worker_install_https'
    NOT_READY = 'worker_install_not_ready'


class InstallError(Exception):
    """An installer failure identified by a panel translation key."""


def private_bind_ip(value):
    address = ipaddress.IPv4Address(value)
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        raise ValueError('Enter a real IPv4 address assigned to the node')
    return str(address)


def run(ssh, command, *, sudo=False, timeout=30):
    password = None
    if sudo and ssh.username != 'root':
        password = ssh.password
        command = ('sudo -S -p "" -- ' if password else 'sudo -n -- ') + command
    stdin, stdout, _ = ssh.client.exec_command('exec ' + command, timeout=timeout)
    channel = stdout.channel
    try:
        channel.set_combine_stderr(True)
        if password:
            stdin.write(password + '\n')
            stdin.flush()
        channel.shutdown_write()
        result = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if channel.recv_ready():
                result.extend(channel.recv(4096))
                if len(result) > 16384:
                    raise InstallError(InstallFailure.OUTPUT)
            elif channel.exit_status_ready():
                return channel.recv_exit_status(), result.decode('utf-8', errors='replace').replace('\r\n', '\n').strip()
            else:
                time.sleep(0.05)
        raise InstallError(InstallFailure.TIMEOUT)
    finally:
        channel.close()


ERRORS = {
    20: InstallFailure.REQUIREMENTS,
    21: InstallFailure.NODE_BUSY,
    22: InstallFailure.CONFLICT,
    23: InstallFailure.DOCKER_BUILD,
    24: InstallFailure.DOCKER_START,
    25: InstallFailure.STORAGE,
}


def install_worker(server, port, bind_ip, *, ssh_factory):
    host = urlsplit(worker_url(server['host'], port)).hostname
    if not host:
        raise ValueError('Invalid node host')
    bind_ip = private_bind_ip(bind_ip)

    args = (bind_ip, str(port), 'IP:' + bind_ip)
    try:
        sources = {name: (ROOT / 'worker' / name).read_text(encoding='utf-8')
                   for name in ('install.sh', *WORKER_FILES)}
    except OSError as exc:
        raise InstallError(InstallFailure.FILES) from exc
    ssh: SSHManager = ssh_factory()
    stage = '/tmp/amnezia-worker-' + secrets.token_hex(16)
    try:
        ssh.connect()

        code, _ = run(ssh, f'mkdir -m 700 -- {stage}')
        if code:
            raise InstallError(InstallFailure.STAGING)
        try:
            client = ssh.client
            if client is None:
                raise InstallError(InstallFailure.SSH_CONNECT)
            with client.open_sftp() as sftp:
                channel = sftp.get_channel()
                if channel is not None:
                    channel.settimeout(30)
                for name, content in sources.items():
                    with sftp.file(f'{stage}/{name}', 'wx') as remote:
                        remote.write(content)
            command = 'bash ' + shlex.join([stage + '/install.sh', *args])
            code, output = run(ssh, command, sudo=True, timeout=240)
            if code:
                raise InstallError(ERRORS.get(code, InstallFailure.SUDO))
        finally:
            try:
                run(ssh, f'rm -rf -- {stage}')
            except (InstallError, EOFError, OSError, paramiko.SSHException):
                pass
    except (EOFError, OSError, paramiko.SSHException) as exc:
        raise InstallError(InstallFailure.SSH_TRUST) from exc
    finally:
        ssh.disconnect()
    try:
        result = output.split('AMNEZIA_WORKER_RESULT\n', 1)[1]
        token, certificate = result.split('\n', 1)
        settings = {'port': port, 'address': bind_ip, 'certificate': certificate, 'token': token}
        worker = WorkerClient(bind_ip, settings)
        for attempt in range(3):
            try:
                worker.get('health')
                return settings
            except (httpx.TransportError, httpx.HTTPStatusError):
                if attempt == 2:
                    raise
                time.sleep(1)
    except (IndexError, ValueError, OSError, httpx.HTTPError) as exc:
        raise InstallError(InstallFailure.HTTPS) from exc
    raise InstallError(InstallFailure.NOT_READY)
