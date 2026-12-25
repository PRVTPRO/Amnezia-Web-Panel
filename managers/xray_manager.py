import json
import copy
import os
import random
import uuid
import logging
import base64
import functools
import re
import shlex
import threading
from datetime import datetime
import urllib.parse
from managers import docker_image_cleanup

import warp_service as ws

from managers.awg_manager import AWGManager

from managers.awg_manager import AWGManager
from managers.clients_table import save_clients_table

logger = logging.getLogger(__name__)

XRAY_CORE_VERSION = "v26.12.22"


def _random_range(low_min, low_max, span_min, span_max):
    """A "low-high" range string whose bounds are drawn per install."""
    low = random.randint(low_min, low_max)
    return f"{low}-{low + random.randint(span_min, span_max)}"


def _shifted_range(low, high, span_min, span_max):
    """A "low-high" range string hovering around the given bounds: each
    bound is shifted independently by ±(span_min..span_max)."""
    def shifted(base):
        return base + random.choice((-1, 1)) * random.randint(span_min, span_max)
    a, b = sorted((shifted(low), shifted(high)))
    return f"{a}-{b}"


def _xhttp_extra():
    """XHTTP tuning per the current classic anti-DPI profile (mode
    stream-one), proven on weak mobile clients: the wide maxConcurrency
    ranges of the previous profile made old phones drop the tunnel
    mid-session. Keeping the connection count in the 1-2 band is also a
    popular DPI-evasion choice in its own right - one or two long-lived
    connections look like an ordinary browser HTTP/2 session instead of
    a multiplexed tunnel.

    xmux deliberately carries a single connection knob: some clients
    reject an xmux object with two knobs at once, even when one is 0.
    maxConnections is a band rather than a fixed count (the core draws
    it once per client session), so the connection count is not a fixed
    pattern. maxConcurrency stays absent, which means no per-connection
    stream cap (mux.go caps only when the value is positive) - the
    profile is reuse-heavy, not serial. hKeepAlivePeriod stays absent
    too: that is the core default keepalive, exactly what an explicit
    0 meant. The reuse knobs hover around their profile numbers, each
    bound shifted ± its own span per install, so servers do not share
    one padding/muxing profile."""
    return {
        "xPaddingBytes": _random_range(50, 300, 500, 1200),
        "scStreamUpServerSecs": _random_range(10, 30, 40, 60),
        "xmux": {
            "maxConnections": "1-2",
            "cMaxReuseTimes": _shifted_range(64, 128, 10, 20),
            "hMaxRequestTimes": _shifted_range(400, 600, 50, 100),
            "hMaxReusableSecs": _shifted_range(1200, 1800, 150, 350),
        },
    }


def _xhttp_cdn_extra():
    """Client/server XHTTP settings for a TLS-terminating CDN.

    The CDN can inspect HTTP, so the default Referer/x_padding marker, UUID
    session identifiers, and sequential path components are deliberately not
    used. VLESS Encryption is enabled separately by the installer.
    """
    return {
        "headers": {
            "User-Agent": "firefox",
            "Accept": "application/json, text/plain, */*",
            "X-Requested-With": "XMLHttpRequest",
        },
        "xPaddingBytes": _random_range(100, 300, 500, 900),
        "xPaddingObfsMode": True,
        "xPaddingMethod": "tokenish",
        "xPaddingPlacement": "header",
        "xPaddingHeader": "X-Trace-Token",
        "sessionIDPlacement": "cookie",
        "sessionIDKey": "_session_id",
        "sessionIDTable": "Base62",
        "sessionIDLength": _random_range(24, 24, 8, 8),
        "seqPlacement": "header",
        "seqKey": "X-Request-Sequence",
        # Stay below the 1 MiB request-body limit imposed by some CDNs.
        "scMaxEachPostBytes": _random_range(128 * 1000, 256 * 1000, 64 * 1000, 128 * 1000),
        # When any xmux knob is explicit, the core no longer fills in the
        # others. Specify a complete, small connection pool.
        "xmux": {
            "maxConnections": "1-2",
            "hMaxRequestTimes": _shifted_range(600, 900, 50, 100),
            "hMaxReusableSecs": _shifted_range(1800, 3000, 150, 350),
        },
    }


def _stream_transport(stream):
    """Return the canonical transport name for current and legacy configs.

    New Xray configs identify XHTTP with ``streamSettings.method``. Older
    configs and share links use ``network``, with ``splithttp`` as the former
    name. An explicit method takes precedence over a stale network value.
    """
    if not isinstance(stream, dict):
        return 'tcp'
    transport = stream.get('method') or stream.get('network') or 'tcp'
    if not isinstance(transport, str):
        return 'tcp'
    transport = transport.lower()
    return 'xhttp' if transport == 'splithttp' else transport


def _xhttp_settings(stream, create=False):
    """Read either spelling of the XHTTP settings without discarding one."""
    settings = stream.get('xhttpSettings')
    if not isinstance(settings, dict):
        settings = stream.get('splithttpSettings')
    if not isinstance(settings, dict):
        settings = {}
        if create:
            stream['xhttpSettings'] = settings
    return settings


def _client_flow(inbound):
    """Vision flow for raw TCP, or any transport with VLESS Encryption."""
    if not inbound:
        return ""
    stream = inbound.get('streamSettings', {}) or {}
    settings = inbound.get('settings', {}) or {}
    network = _stream_transport(stream)
    decryption = settings.get('decryption')
    encryption_on = isinstance(decryption, str) and decryption not in ('', 'none')
    if encryption_on or network == 'tcp':
        return "xtls-rprx-vision"
    return ""

# uname -m -> asset suffix of the Xray-core Linux release archive
XRAY_ARCH_ZIPS = {'x86_64': '64', 'aarch64': 'arm64-v8a', 'armv7l': 'arm32-v7a'}

# Panel-side serialization for clientsTable read-modify-write: the page polls
# get_clients while add/toggle/rename run, and the last save wins with a
# stale snapshot unless the whole RMW holds one lock (see wireguard_manager).
_XRAY_TABLE_LOCKS = {}
_XRAY_TABLE_LOCKS_GUARD = threading.Lock()


def _xray_clients_table_lock(host, container_name):
    with _XRAY_TABLE_LOCKS_GUARD:
        return _XRAY_TABLE_LOCKS.setdefault((host, container_name), threading.Lock())


def _serialized_table_write(method):
    """Hold the per-container table lock for the whole read-modify-write."""
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        host = getattr(self.ssh, 'host', '') or 'unknown'
        with _xray_clients_table_lock(host, self.container_name):
            return method(self, *args, **kwargs)
    return wrapper
# uTLS client hello fingerprints a VLESS link may request. The Reality server
# does not pin this value, so it is a per-link property, not a container
# setting.
XRAY_FINGERPRINTS = ('chrome', 'firefox', 'safari', 'ios', 'android', 'edge',
                     '360', 'qq', 'random', 'randomized')
XRAY_DEFAULT_FINGERPRINT = 'firefox'
# Key pair minted by `xray vlessenc` for the VLESS Encryption layer:
# server-side decryption string + client-side encryption string.
VLESS_ENC_KEY_FILE = 'xray_vlessenc.key'

# Xray recognizes these values as complete browser HTTP-header profiles, not
# literal User-Agent strings. Keep the HTTP profile aligned with the uTLS
# fingerprint; otherwise a Firefox ClientHello can carry Chrome headers.
XHTTP_BROWSER_HEADER_PROFILES = frozenset({'chrome', 'firefox', 'safari', 'edge'})


def _xhttp_client_extra(extra, fingerprint):
    """Return per-link XHTTP settings with a matching browser HTTP profile.

    The server-side object is never mutated. A custom User-Agent is left
    alone, while absent or core profile names follow the selected fingerprint.
    """
    result = copy.deepcopy(extra) if isinstance(extra, dict) else {}
    if fingerprint not in XHTTP_BROWSER_HEADER_PROFILES:
        return result
    headers = result.setdefault('headers', {})
    if not isinstance(headers, dict):
        return result
    current = headers.get('User-Agent')
    if not current or current in XHTTP_BROWSER_HEADER_PROFILES:
        headers['User-Agent'] = fingerprint
    return result

# ---- safe configuration apply --------------------------------------------
# server.json carries the Reality private key and the VLESS Encryption
# secret: it is staged and stored readable by root only.
CONFIG_MODE = 0o600
# How the throwaway validation container sees a staged candidate. Told
# nothing, the core guesses the format from the name's extension and refuses
# a name it does not know without reading the file, so it ends in .json and
# the format is passed to it explicitly as well.
_CANDIDATE = '/tmp/.server.candidate.json'
# What a core container is granted; the validation container gets the same,
# so that it builds the configuration under the conditions of the live one.
PRIVILEGES = '--privileged --cap-add=NET_ADMIN'
# Exit codes of `docker run` itself (125: daemon or image, 126/127: the
# command could not be invoked): the core was never asked.
_DOCKER_RUN_FAILURES = (125, 126, 127)
# What the live-config reader exits with when there is no file to read. The
# script picks it, so nothing else answers with it: `cat` and `test` exit 1
# for a file they may not read just as for a missing one, and so does a sudo
# that was refused.
NO_LIVE_CONFIG = 3
# What a config write is told to do with the VLESS Encryption key file,
# which has to stay in step with the configuration: leave it, replace its
# text, or remove it (None).
KEEP = object()
# Restart verification: one poll per second; the core counts as back after
# START_STABLE consecutive "running" polls with an unmoved restart counter.
START_POLLS = 6
START_STABLE = 2
_CRASH_STATES = ('restarting', 'exited', 'dead', 'removing')


class XrayConfigRejected(RuntimeError):
    """The core cannot build a configuration; nothing was changed."""


class XrayControlError(RuntimeError):
    """A command could not be run on the server, or its answer could not be
    read, so its outcome is unknown. This says nothing about the
    configuration: the SSH layer answers -1 when a command did not run to an
    exit status, and a state that cannot be read is never assumed healthy."""


class XrayStartError(RuntimeError):
    """The core is not confirmed running after its container was restarted."""


def _why(err, code):
    """The remote reason of a failed command, or its exit status."""
    return (err or '').strip() or f'exit code {code}'


def _failed(done, doing, err, code):
    """The error for a command that did not do what it was asked. A command
    without an exit status may well have done its job: that is unknown, not
    failed. `done` names the action for a failure ("install the file"),
    `doing` for an unknown outcome ("installing the file")."""
    if code < 0:
        return XrayControlError(f'Could not confirm {doing}: ' + _why(err, code))
    return RuntimeError(f'Could not {done}: ' + _why(err, code))


def _core_verdict(text, limit=400):
    """The core's own last word from `xray run -test` output or the
    container log: the line that says why it refused to start."""
    lines = [line.strip() for line in (text or '').splitlines() if line.strip()]
    for line in reversed(lines):
        if 'Failed to start' in line:
            return line[-limit:]
    return lines[-1][-limit:] if lines else 'no error output'

class XrayManager:
    """Manages Xray (VLESS-Reality) protocol installation and client management."""
    
    PROTOCOL = 'xray'
    CONTAINER_NAME = 'amnezia-xray'
    IMAGE_NAME = 'amneziavpn/amnezia-xray' # or we can build it
    
    def __init__(self, ssh_manager, protocol='xray'):
        self.ssh = ssh_manager
        self.protocol = protocol or self.PROTOCOL
        self.base_protocol = str(self.protocol).split('__', 1)[0]
        self.instance = self._instance_index(self.protocol)
        self.container_name = self._container_name(self.protocol)
        self.image_name = self._image_name(self.protocol)
        # The client id of the WARP identity, and whether Cloudflare has
        # been asked for it (see warp_client_id).
        self._client_id = ''
        self._client_id_asked = False

    def _instance_index(self, protocol):
        parts = str(protocol or '').split('__', 1)
        if len(parts) == 2:
            try:
                return max(1, int(parts[1]))
            except ValueError:
                return 1
        return 1

    def _container_name(self, protocol=None):
        idx = self._instance_index(protocol or self.protocol)
        base_name = self.CONTAINER_NAME
        return base_name if idx <= 1 else f'{base_name}-{idx}'

    def _image_name(self, protocol=None):
        idx = self._instance_index(protocol or self.protocol)
        base_name = self.IMAGE_NAME
        return base_name if idx <= 1 else f'{base_name}-{idx}'

    def _config_dir(self):
        return '/opt/amnezia/xray' if self.instance <= 1 else f'/opt/amnezia/xray-{self.instance}'

    def _config_path(self):
        return f'{self._config_dir()}/server.json'

    @staticmethod
    def _cdn_certificate_files(domain):
        """Container paths for the certificate issued by the NGINX module."""
        base = f'/etc/letsencrypt/live/{domain}'
        return f'{base}/fullchain.pem', f'{base}/privkey.pem'

    def _require_cdn_certificate(self, domain):
        """Fail before touching an existing installation if TLS is not ready."""
        cert, key = self._cdn_certificate_files(domain)
        host_cert = '/opt/amnezia/nginx/letsencrypt' + cert.removeprefix('/etc/letsencrypt')
        host_key = '/opt/amnezia/nginx/letsencrypt' + key.removeprefix('/etc/letsencrypt')
        _, err, code = self.ssh.run_sudo_command(
            f'test -s {shlex.quote(host_cert)} && test -s {shlex.quote(host_key)}')
        if code != 0:
            raise RuntimeError(
                f'XHTTP CDN requires an existing NGINX certificate for {domain}: '
                f'{host_cert} and {host_key} must be readable')

    def _uses_cdn_certificate(self):
        """Whether recreation must retain the read-only certificate mount."""
        config = self._get_server_json() or {}
        try:
            inbound = next(b for b in config.get('inbounds', [])
                           if b.get('protocol') == 'vless')
            stream = inbound.get('streamSettings', {}) or {}
            certificates = (stream.get('tlsSettings', {}) or {}).get('certificates') or []
            return stream.get('security') == 'tls' and any(
                str(item.get('certificateFile', '')).startswith('/etc/letsencrypt/')
                and str(item.get('keyFile', '')).startswith('/etc/letsencrypt/')
                for item in certificates if isinstance(item, dict))
        except (AttributeError, StopIteration):
            return False

    def _list_xray_files(self):
        """List filenames in the on-disk Xray config directory."""
        out, _, code = self.ssh.run_sudo_command(f"ls -1 {self._config_dir()} 2>/dev/null")
        if code != 0:
            return []
        return [f for f in out.strip().split('\n') if f]

    def _detect_layout(self):
        """Pick which on-disk layout this installation uses.

        'native' — official Amnezia client layout: xray_private.key,
        xray_public.key, xray_short_id.key, xray_uuid.key plus a clientsTable
        file without an extension.
        'panel'  — legacy web-panel layout: meta.json + clientsTable.json.

        On a fresh node with no Xray files yet, defaults to 'native' so new
        installs produce the same artifacts as the official client.
        """
        if hasattr(self, '_cached_layout'):
            return self._cached_layout
        files = set(self._list_xray_files())
        if {'xray_private.key', 'xray_public.key'} & files:
            layout = 'native'
        elif 'meta.json' in files:
            layout = 'panel'
        else:
            layout = 'native'
        self._cached_layout = layout
        return layout

    def _clients_table_filename(self):
        return 'clientsTable' if self._detect_layout() == 'native' else 'clientsTable.json'

    def _clients_table_path(self):
        return f'{self._config_dir()}/{self._clients_table_filename()}'

    def _read_remote_file(self, path):
        """Read a remote text file, preferring the running container's view."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec {self.container_name} cat {path} 2>/dev/null"
        )
        if code != 0 or not out:
            out, _, code = self.ssh.run_sudo_command(f"cat {path} 2>/dev/null")
        if code != 0 or not out.strip():
            return None
        return out

    def _derive_pubkey_from_priv(self, priv_key):
        """Derive the Reality public key from a private key via the xray binary.
        Used as a fallback when xray_public.key is missing or unreadable.
        """
        if not priv_key:
            return ''
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec {self.container_name} /usr/bin/xray x25519 -i {priv_key}"
        )
        if code != 0 or not out.strip():
            out, _, code = self.ssh.run_sudo_command(
                f"docker run --rm --entrypoint=\"\" {self.image_name} /usr/bin/xray x25519 -i {priv_key}"
            )
        if code != 0 or not out:
            return ''
        for line in out.split('\n'):
            if 'Public' in line and ':' in line:
                return line.split(':', 1)[1].strip()
        return ''

    def _get_default_xray_uuid(self):
        """UUID of the install-time default client (xray_uuid.key) — meaningful only
        for native-layout installs. Imports skip this UUID, mirroring the official
        Amnezia client behaviour (see usersController.cpp::getXrayClients).
        """
        if self._detect_layout() != 'native':
            return ''
        out = self._read_remote_file(f"{self._config_dir()}/xray_uuid.key")
        return (out or '').strip()

    # ===================== INSTALLATION =====================

    def check_docker_installed(self):
        out, err, code = self.ssh.run_command("docker --version 2>/dev/null")
        if code != 0: return False
        out2, _, code2 = self.ssh.run_command("systemctl is-active docker 2>/dev/null || service docker status 2>/dev/null")
        return 'active' in out2 or 'running' in out2.lower()

    def check_container_running(self):
        _st_fn = getattr(self.ssh, 'docker_container_state', None)
        if _st_fn:
            _st = _st_fn(self.container_name)
            if _st is not None:
                return _st[1]
        out, _, _ = self.ssh.run_sudo_command(
            f"docker ps --filter name=^{self.container_name}$ --format '{{{{.Status}}}}'"
        )
        return 'Up' in out

    def _invalidate_snapshot(self):
        fn = getattr(self.ssh, 'docker_ps_invalidate', None)
        if fn:
            try:
                fn()
            except Exception:
                pass

    def check_protocol_installed(self):
        _st_fn = getattr(self.ssh, 'docker_container_state', None)
        if _st_fn:
            _st = _st_fn(self.container_name)
            if _st is not None:
                return _st[0]
        out, _, _ = self.ssh.run_sudo_command(
            f"docker ps -a --filter name=^{self.container_name}$ --format '{{{{.Names}}}}'"
        )
        return self.container_name in out.strip().split('\n')

    def get_server_status(self, protocol):
        exists = self.check_protocol_installed()
        running = self.check_container_running()
        clients = self.get_clients() if exists else []
        meta = self._get_meta_json() if exists else {}
        return {
            'container_exists': exists,
            'container_running': running,
            'clients_count': len(clients),
            'port': meta.get('port')
        }

    def get_core_version(self):
        """Xray-core version the running container reports, or None."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec {self.container_name} /usr/bin/xray version 2>/dev/null")
        if code != 0:
            return None
        match = re.search(r'^Xray\s+(\S+)', out or '', re.MULTILINE)
        return match.group(1) if match else None

    def get_node_arch(self):
        """Machine architecture of the node, for the release archive name.

        Returns the raw ``uname -m`` value (``''`` when the probe failed):
        the caller decides whether it is a supported one. Defaulting an
        unknown machine to x86_64 here would install a wrong binary and
        still report success.
        """
        out, _, _ = self.ssh.run_command("uname -m")
        return (out or '').strip()

    def _release_arch(self):
        """(machine, asset suffix) for this node, or an explicit refusal.

        Every path that builds the Xray image goes through here, so an
        unknown architecture can never silently get the x86_64 archive.
        """
        machine = self.get_node_arch()
        arch = XRAY_ARCH_ZIPS.get(machine)
        if not arch:
            raise RuntimeError(
                'srv_xray_arch_unsupported: %r (supported: %s)'
                % (machine or 'unknown', ', '.join(sorted(XRAY_ARCH_ZIPS))))
        return machine, arch

    def _custom_container_networks(self):
        """User-defined networks attached to the live container.

        `docker run` always starts the replacement on the default bridge.
        Additional attachments are not part of the image or the config volume,
        so capture them before removing the old container. In particular,
        self-steal Reality uses amnezia-selfsteal-net to resolve the NGINX
        container name; losing it leaves the VPN connected but without data.
        """
        out, err, code = self.ssh.run_sudo_command(
            f"docker inspect --format '{{{{json .NetworkSettings.Networks}}}}' "
            f"{shlex.quote(self.container_name)}")
        if code != 0:
            raise RuntimeError(
                f"Could not read the container networks: {_why(err, code)}")
        try:
            networks = json.loads((out or '').strip() or '{}')
        except ValueError as exc:
            raise RuntimeError('Could not parse the container networks') from exc
        if not isinstance(networks, dict):
            raise RuntimeError('Could not parse the container networks')
        return sorted(name for name in networks
                      if name not in ('bridge', 'host', 'none'))

    def _restore_container_networks(self, networks):
        """Reattach networks captured before a container recreation."""
        for network in networks:
            _, err, code = self.ssh.run_sudo_command(
                f"docker network connect {shlex.quote(network)} "
                f"{shlex.quote(self.container_name)}")
            if code != 0:
                raise RuntimeError(
                    f"Could not reconnect Docker network {network}: "
                    f"{_why(err, code)}")

    def _wait_for_core(self, target_version=None, timeout_sec=30):
        """One bounded remote poll for a freshly started core.

        The first check runs immediately (no fixed panel-side sleep), then
        the remote loop sleeps 1s between checks, bounded by ``timeout_sec``.
        Ready only when the container reports running and — if a target is
        given — the exact target version; a growing restart counter fails
        fast as a crash-loop. Returns ``(ready, version, verdict)``.
        This does not replace ``_restart_core`` and its stability checks.

        If the very first RestartCount read fails (rc0=-1), growth cannot be
        judged against it: the first readable sample becomes the baseline
        and that same iteration may not report READY (one confirming poll
        must follow). Independently, State.Status of restarting/dead/
        removing is a crash-loop signal even when RestartCount stays
        unreadable — same crash states ``_restart_core`` treats as fatal.
        """
        target = (target_version or '').lstrip('v')
        # Version token is embedded unquoted (charset-checked) so the value
        # stays readable in the sent command; anything odd becomes empty.
        if not re.fullmatch(r'[0-9][0-9A-Za-z.\-]*', target or ''):
            target = ''
        script = (
            f'name={shlex.quote(self.container_name)}; '
            f'target={target}; '
            'rc0=$(docker inspect -f \'{{.RestartCount}}\' "$name" 2>/dev/null); '
            'case "$rc0" in \'\'|*[!0-9]*) rc0=-1;; esac; '
            'last_state=\'\'; last_ver=\'\'; i=0; '
            f'while [ $i -lt {int(timeout_sec)} ]; do '
            'last_state=$(docker inspect -f \'{{.State.Running}}\' "$name" 2>/dev/null); '
            'st=$(docker inspect -f \'{{.State.Status}}\' "$name" 2>/dev/null); '
            'case "$st" in restarting|dead|removing) '
            'echo "TIMEOUT crash-loop state=$st"; exit 1;; esac; '
            'rc=$(docker inspect -f \'{{.RestartCount}}\' "$name" 2>/dev/null); '
            'case "$rc" in \'\'|*[!0-9]*) rc=-1;; esac; '
            'adopt=0; '
            'if [ "$rc0" -lt 0 ] && [ "$rc" -ge 0 ]; then rc0=$rc; adopt=1; fi; '
            'if [ "$rc0" -ge 0 ] && [ "$rc" -gt "$rc0" ]; then '
            'echo "TIMEOUT crash-loop restarts $rc0->$rc"; exit 1; fi; '
            'if [ "$last_state" = "true" ] && [ "$adopt" = 0 ] && [ "$rc0" -ge 0 ]; then '
            'last_ver=$(docker exec "$name" /usr/bin/xray version 2>/dev/null '
            '| sed -n \'s/^Xray \\(v*[0-9][^ ]*\\).*/\\1/p\' | head -n 1); '
            'last_ver=${last_ver#v}; '
            'if [ -z "$target" ] || [ "$last_ver" = "$target" ]; then '
            'echo "READY $last_ver"; exit 0; fi; fi; '
            'i=$((i+1)); '
            f'if [ $i -lt {int(timeout_sec)} ]; then sleep 1; fi; '
            'done; '
            'echo "TIMEOUT state=$last_state version=$last_ver"; exit 1'
        )
        out, err, code = self.ssh.run_sudo_command(
            f'bash -c {shlex.quote(script)}', timeout=int(timeout_sec) + 30)
        verdict = ''
        for line in (out or '').splitlines():
            if line.startswith('READY'):
                parts = line.split()
                return True, (parts[1] if len(parts) > 1 else ''), line.strip()
            if line.startswith('TIMEOUT'):
                verdict = line.strip()
        return False, None, verdict or (err or f'exit code {code}').strip()

    def update_core(self, target_release, progress=None, ingress_ip=None):
        """Rebuild the image with ``target_release`` and recreate the container.

        The config, keys and clientsTable live in the config_dir volume and
        survive the recreation untouched. User-defined Docker networks are
        captured before the swap and reattached to either the new container or
        the rollback container. The previous image is kept under a
        ``:previous`` tag until the new container is seen running the target
        version; a failed start rolls the container back to it.

        ``progress(stage, message)`` mirrors the stages to an install op.
        """

        def report(stage, message):
            if progress:
                progress(stage, message)

        # Older installs predate the host-tuning call in install_protocol:
        # bring the host up to BBR on the way (idempotent, silent fallback).
        report('host', 'applying host network tuning (BBR)')
        AWGManager(self.ssh).setup_host_tuning()

        current = self.get_core_version()
        report('version', f"current core: {current or 'unknown'}")
        if current and current.lstrip('v') == target_release.lstrip('v'):
            return {'status': 'success', 'updated': False,
                    'version': current, 'log': [f"core is already {current}"]}

        machine, arch = self._release_arch()
        report('arch', f"node architecture: {machine} (asset: {arch})")
        networks = self._custom_container_networks()

        # Keep the running image until the new one is proven working.
        self.ssh.run_sudo_command(
            f"docker tag {self.image_name} {self.image_name}:previous")

        dockerfile_folder = f"/opt/amnezia/{self.container_name}"
        self.ssh.run_sudo_command(f"mkdir -p {dockerfile_folder}")
        self.ssh.upload_file_sudo(
            self._dockerfile_content(release=target_release, arch=arch),
            f"{dockerfile_folder}/Dockerfile", mode=0o600)
        report('build', f"building the image with Xray-core {target_release}")
        _, err, code = self.ssh.run_sudo_command(
            f"docker build --no-cache "
            f"--build-arg XRAY_RELEASE={target_release} "
            f"--build-arg XRAY_ARCH={arch} "
            f"-t {self.image_name} {dockerfile_folder}", timeout=600)
        if code != 0:
            raise RuntimeError(f"Failed to build the new image: {err}")

        report('verify', 'checking the new binary inside the image')
        out, _, code = self.ssh.run_sudo_command(
            f"docker run --rm --entrypoint=\"\" {self.image_name} "
            f"/usr/bin/xray version")
        if code != 0 or f"Xray {target_release.lstrip('v')}" not in (out or ''):
            raise RuntimeError("the new image does not run the target Xray-core")

        # The live server.json is authoritative for the port.
        meta = self._get_meta_json() or {}
        port = meta.get('port')
        if not port:
            raise RuntimeError("Xray port is unknown; cannot recreate the container")
        config_dir = self._config_dir()
        run_cmd = self._container_run_cmd(port, ingress_ip)

        report('swap', f"recreating {self.container_name} (a few seconds of downtime)")
        # С момента stop снимок больше не описывает контейнер: любая ветка
        # ниже (failed run, rollback, успех, исключение poll) обязана
        # инвалидировать его в finally.
        try:
            self.ssh.run_sudo_command(f"docker stop {self.container_name}")
            self.ssh.run_sudo_command(f"docker rm -fv {self.container_name}")
            _, err, code = self.ssh.run_sudo_command(run_cmd)
            if code != 0:
                raise RuntimeError(f"Failed to run the new container: {err}")
            self._restore_container_networks(networks)

            report('check', 'waiting for the core to start')
            ready, version_now, verdict = self._wait_for_core(
                target_release.lstrip('v'))
            if not ready or (version_now or '').lstrip('v') != target_release.lstrip('v'):
                report('error', f"the new core did not start ({verdict or version_now or 'nothing'}); rolling back")
                self.ssh.run_sudo_command(f"docker rm -fv {self.container_name}")
                self.ssh.run_sudo_command(
                    f"docker tag {self.image_name}:previous {self.image_name}")
                _, err, code = self.ssh.run_sudo_command(run_cmd)
                if code != 0:
                    raise RuntimeError(f"rollback failed: {err}")
                self._restore_container_networks(networks)
                return {
                    'status': 'error',
                    'message': (f"Xray-core {target_release} did not start; "
                                f"the previous core ({current or 'unknown'}) is running again"),
                    'version': current,
                    'updated': False,
                }
        finally:
            self._invalidate_snapshot()

        # Success: retire the backup tag (the old image becomes dangling).
        self.ssh.run_sudo_command(f"docker rmi {self.image_name}:previous")
        report('done', f"Xray-core is now {target_release}")
        return {
            'status': 'success',
            'updated': True,
            'version': target_release.lstrip('v'),
            'previous': current,
            'log': [f"updated {current or '?'} -> {target_release}"],
        }

    def get_port_usage(self):
        """Running state and client count for the server header IP chips.

        A light probe: no stats query and no meta/key reads.
        """
        running = self.check_container_running()
        return {'running': running,
                'clients': len(self._get_clients_table()) if running else 0}

    def _dockerfile_content(self, release=None, arch='64'):
        config_dir = self._config_dir()
        release = release or XRAY_CORE_VERSION
        return f"""FROM alpine:3.15
RUN apk add --no-cache curl unzip bash openssl netcat-openbsd dumb-init rng-tools xz iptables ip6tables
RUN apk --update upgrade --no-cache
RUN mkdir -p {config_dir}
ARG XRAY_RELEASE="{release}"
ARG XRAY_ARCH="{arch}"
RUN curl -L -H "Cache-Control: no-cache" -o /root/xray.zip "https://github.com/XTLS/Xray-core/releases/download/${{XRAY_RELEASE}}/Xray-linux-${{XRAY_ARCH}}.zip" && \\
    unzip /root/xray.zip -d /usr/bin/ && \\
    chmod a+x /usr/bin/xray && \\
    rm /root/xray.zip

# Tune network
RUN echo "fs.file-max = 51200" >> /etc/sysctl.conf && \\
    echo "net.core.rmem_max = 67108864" >> /etc/sysctl.conf && \\
    echo "net.core.wmem_max = 67108864" >> /etc/sysctl.conf && \\
    echo "net.core.netdev_max_backlog = 250000" >> /etc/sysctl.conf && \\
    echo "net.core.somaxconn = 4096" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_syncookies = 1" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_tw_reuse = 1" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_tw_recycle = 0" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_fin_timeout = 30" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_keepalive_time = 1200" >> /etc/sysctl.conf && \\
    echo "net.ipv4.ip_local_port_range = 10000 65000" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_max_syn_backlog = 8192" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_max_tw_buckets = 5000" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_fastopen = 3" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_mem = 25600 51200 102400" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_rmem = 4096 87380 67108864" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_wmem = 4096 65536 67108864" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_mtu_probing = 1" >> /etc/sysctl.conf && \\
    echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.conf

RUN mkdir -p /etc/security && \\
    echo "* soft nofile 51200" >> /etc/security/limits.conf && \\
    echo "* hard nofile 51200" >> /etc/security/limits.conf

RUN echo '#!/bin/bash' > /opt/amnezia/start.sh && \\
    echo 'sysctl -p /etc/sysctl.conf 2>/dev/null' >> /opt/amnezia/start.sh && \\
    echo '/usr/bin/xray -config {config_dir}/server.json' >> /opt/amnezia/start.sh && \\
    chmod a+x /opt/amnezia/start.sh

ENTRYPOINT [ "dumb-init", "/opt/amnezia/start.sh" ]
"""

    def _container_run_cmd(self, port, ingress_ip=None):
        """The docker run command for the xray container. ingress_ip pins
        the published ports to one host address, so the egress address
        stops exposing the VPN listener."""
        from managers.port_validation import validate_port
        port = validate_port(port)
        bind = f"{ingress_ip}:" if ingress_ip else ""
        mapping = f"{bind}{port}:{port}"
        cert_mount = (
            '-v /opt/amnezia/nginx/letsencrypt:/etc/letsencrypt:ro \\\n'
            if self._uses_cdn_certificate() else '')
        return f"""docker run -d \\
--restart always \\
{PRIVILEGES} \\
-p {shlex.quote(mapping + '/tcp')} \\
-p {shlex.quote(mapping + '/udp')} \\
-v {self._config_dir()}:{self._config_dir()} \\
{cert_mount}--name {self.container_name} \\
{self.image_name}"""

    def recreate_container(self, ingress_ip=None):
        """Recreate the container in place (same image, config volume
        survives) - applies the ingress binding without a full core
        update. Brief downtime. If the bound run fails (e.g. the address
        is not on the host), the container is restored without the
        binding first, then the error is raised - the VPN must not stay
        down because of a failed publish."""
        meta = self._get_meta_json() or {}
        port = meta.get('port')
        if not port:
            raise RuntimeError("Xray port is unknown; cannot recreate the container")
        from managers.port_validation import validate_port
        port = validate_port(port)
        try:
            self.ssh.run_sudo_command(f"docker stop {self.container_name}")
            self.ssh.run_sudo_command(f"docker rm -fv {self.container_name}")
            _, err, code = self.ssh.run_sudo_command(
                self._container_run_cmd(port, ingress_ip))
            if code != 0 and ingress_ip:
                _, plain_err, plain_code = self.ssh.run_sudo_command(
                    self._container_run_cmd(port))
                if plain_code != 0:
                    raise RuntimeError(f"Failed to run the container: {err}")
                raise RuntimeError(
                    f"Failed to publish the ports on {ingress_ip} ({err}) - "
                    "the container was restored without the binding")
            if code != 0:
                raise RuntimeError(f"Failed to run the container: {err}")
            self.ssh.run_sudo_command(
                f"docker network connect amnezia-dns-net {self.container_name} || true")
            ready, _version, verdict = self._wait_for_core()
            if not ready:
                raise RuntimeError(
                    "the container did not start after the recreation"
                    + (f" ({verdict})" if verdict else ""))
            return {'port': int(port)}
        finally:
            self._invalidate_snapshot()

    def install_protocol(self, port=443, site_name='yahoo.com', transport='tcp',
                         ingress_ip=None, vless_encryption=None):
        # Контейнер создаётся/пересоздаётся в любом месте ниже, в том числе
        # на failed-путях после stop/rm: снимок обязан перечитаться в finally,
        # иначе следующий статус видит старое состояние.
        try:
            return self._install_protocol_impl(
                port, site_name, transport, ingress_ip, vless_encryption)
        finally:
            self._invalidate_snapshot()

    def _install_protocol_impl(self, port=443, site_name='yahoo.com', transport='tcp',
                         ingress_ip=None, vless_encryption=None):
        """Full installation of Xray.

        transport: 'tcp' keeps TCP+Reality+Vision, 'xhttp' selects direct
        XHTTP+Reality, and 'xhttp-cdn' selects XHTTP+TLS behind a CDN.
        """
        if transport not in ('tcp', 'xhttp', 'xhttp-cdn'):
            raise ValueError(f"Unsupported Xray transport: {transport}")
        if vless_encryption is None:
            vless_encryption = transport == 'xhttp'
        if vless_encryption and transport not in ('xhttp', 'xhttp-cdn'):
            raise ValueError("VLESS Encryption requires the XHTTP transport")
        from managers.port_validation import validate_port
        port = validate_port(port)
        if transport == 'xhttp-cdn':
            from managers.nginx_manager import NginxManager
            site_name = NginxManager(self.ssh)._validate_domain(site_name)
            # This preflight intentionally precedes removal of a working core.
            self._require_cdn_certificate(site_name)
        # Resolve the architecture BEFORE touching the old container: an
        # unknown machine must fail while the working install is still there.
        _machine, arch = self._release_arch()
        results = []

        if not self.check_docker_installed():
            results.append("Installing Docker...")
            # Using same install method as AWGManager or assume it's installed
            pass

        results.append("Removing old container if exists...")
        if self.check_protocol_installed():
            self.remove_container()

        results.append("Building Docker image...")
        config_dir = self._config_dir()
        dockerfile_folder = f"/opt/amnezia/{self.container_name}"
        dockerfile_content = self._dockerfile_content(arch=arch)
        self.ssh.run_sudo_command(f"mkdir -p {dockerfile_folder}")
        self.ssh.upload_file_sudo(dockerfile_content, f"{dockerfile_folder}/Dockerfile", mode=0o600)
        
        old_image_id = docker_image_cleanup.image_id(self.ssh, self.image_name)
        _, err, code = self.ssh.run_sudo_command(
            f"docker build --no-cache -t {self.image_name} {dockerfile_folder}", timeout=300
        )
        if code != 0: raise RuntimeError(f"Failed to build container: {err}")
        # The tag now points at the new build; the previous image of this very
        # instance would otherwise stay behind as <none>:<none>.
        docker_image_cleanup.drop_replaced_image(
            self.ssh, self.image_name, old_image_id)

        results.append("Generating keys and config...")
        # We generate a base config using a temp container or directly if host has openssl
        
        # Xray keypair generation using a temporary run overriding the entrypoint
        keypair_cmd = f"docker run --rm --entrypoint=\"\" {self.image_name} /usr/bin/xray x25519"
        out_kp, err_kp, code_kp = self.ssh.run_sudo_command(keypair_cmd)
        if code_kp != 0: raise RuntimeError(f"Failed to generate x25519 keys: {err_kp}")
        
        priv_key = ""
        pub_key = ""
        for line in out_kp.split('\n'):
            if "Private" in line: priv_key = line.split(":", 1)[1].strip()
            if "Public" in line: pub_key = line.split(":", 1)[1].strip()

        short_id_cmd = f"docker run --rm --entrypoint=\"\" {self.image_name} openssl rand -hex 8"
        out_sid, _, _ = self.ssh.run_sudo_command(short_id_cmd)
        short_id = out_sid.strip()

        vlessenc_pair = None
        if vless_encryption or transport == 'xhttp-cdn':
            # The container is not running yet: mint the pair in the image so
            # the very first server.json and every later link share it.
            out_enc, err_enc, code_enc = self.ssh.run_sudo_command(
                f"docker run --rm --entrypoint=\"\" {self.image_name} "
                "/usr/bin/xray vlessenc")
            if code_enc != 0 or not (out_enc or '').strip():
                raise RuntimeError(f'vlessenc failed: {err_enc or out_enc}')
            vlessenc_pair = self._parse_vlessenc_output(out_enc)

        # Generate initial server.json with Stats and API enabled
        reality_settings = {
            "dest": f"{site_name}:443",
            "serverNames": [site_name],
            "privateKey": priv_key,
            "shortIds": [short_id]
        }
        # XHTTP presents the traffic as ordinary HTTP/2 requests instead of
        # a raw TCP stream; the path is randomized per install as well.
        if transport == 'xhttp-cdn':
            cert, key = self._cdn_certificate_files(site_name)
            stream_settings = {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {
                    "path": '/' + uuid.uuid4().hex,
                    "host": site_name,
                    "mode": "packet-up",
                    "extra": _xhttp_cdn_extra(),
                },
                "tlsSettings": {
                    "alpn": ["h2", "http/1.1"],
                    "certificates": [{"certificateFile": cert, "keyFile": key}],
                },
            }
        elif transport == 'xhttp':
            stream_settings = {
                "network": "xhttp",
                "security": "reality",
                "xhttpSettings": {
                    "path": '/' + uuid.uuid4().hex[:16],
                    "host": site_name,
                    "mode": "stream-one",
                    "extra": _xhttp_extra(),
                },
                "realitySettings": reality_settings,
            }
        else:
            stream_settings = {
                "network": "tcp",
                "security": "reality",
                "realitySettings": reality_settings,
            }
        server_json = {
            "log": {"loglevel": "error"},
            "stats": {},
            "api": {
                "services": ["StatsService", "LoggerService", "HandlerService"],
                "tag": "api"
            },
            "policy": {
                "levels": {
                    "0": {"statsUserUplink": True, "statsUserDownlink": True}
                },
                "system": {
                    "statsInboundUplink": True, "statsInboundDownlink": True,
                    "statsOutboundUplink": True, "statsOutboundDownlink": True
                }
            },
            "inbounds": [
                {
                    "port": int(port),
                    "protocol": "vless",
                    "tag": "proxy",
                    "settings": {
                        "clients": [],
                        "decryption": vlessenc_pair[0] if vlessenc_pair else "none"
                    },
                    "streamSettings": stream_settings,
                    # routeOnly: the sniffed domain feeds routing rules only,
                    # the connection still dials the original destination.
                    "sniffing": {
                        "enabled": True,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": True
                    },
                },
                {
                    "listen": "127.0.0.1",
                    "port": 10085,
                    "protocol": "dokodemo-door",
                    "settings": {"address": "127.0.0.1"},
                    "tag": "api"
                }
            ],
            # Pin egress to IPv4: on a dual-stack host a silent AAAA route
            # leaks the server's second address.
            "outbounds": [{"protocol": "freedom", "domainStrategy": "UseIPv4"}],
            "routing": {
                "rules": [
                    {
                        "inboundTag": ["api"],
                        "outboundTag": "api",
                        "type": "field"
                    }
                ]
            }
        }
        
        self.ssh.run_sudo_command(f"mkdir -p {config_dir}")
        # server.json carries the Reality private key, and the key file is
        # the key itself: root-only from the moment they land.
        self.ssh.upload_file_sudo(json.dumps(server_json, indent=2),
                                  f"{config_dir}/server.json", mode=CONFIG_MODE)
        if vless_pair:
            self.ssh.upload_file_sudo(
                json.dumps({'decryption': vless_pair[0], 'encryption': vless_pair[1]}, indent=2),
                f"{config_dir}/{VLESS_ENC_KEY_FILE}", mode=CONFIG_MODE)
        # Native layout — separate key files matching the official Amnezia client install.
        # Everything lands in THIS instance's config_dir: a second instance
        # (xray__2 -> /opt/amnezia/xray-2) must not share the base keys.
        # See client/server_scripts/xray/configure_container.sh for the canonical layout.
        self.ssh.upload_file_sudo(priv_key + '\n', f"{config_dir}/xray_private.key",
                                  mode=CONFIG_MODE)
        self.ssh.upload_file_sudo(pub_key + '\n', f"{config_dir}/xray_public.key", mode=CONFIG_MODE)
        self.ssh.upload_file_sudo(short_id + '\n', f"{config_dir}/xray_short_id.key", mode=CONFIG_MODE)
        if vlessenc_pair:
            self.ssh.upload_file_sudo(json.dumps({
                'decryption': vlessenc_pair[0],
                'encryption': vlessenc_pair[1],
            }, indent=2), f"{config_dir}/{VLESS_ENC_KEY_FILE}", mode=CONFIG_MODE)
        # xray_uuid.key marks the install-time "default" client whose ID gets skipped on
        # auto-import. Panel installs do not reserve such a client, so we leave it empty.
        self.ssh.upload_file_sudo('\n', f"{config_dir}/xray_uuid.key", mode=CONFIG_MODE)
        self.ssh.upload_file_sudo("[]", f"{config_dir}/clientsTable", mode=CONFIG_MODE)

        # Host-level BBR (same routine as AWG installs): the container's own
        # start.sh sets congestion control in its network namespace, but that
        # only works when the tcp_bbr module is loaded on the host — and the
        # host qdisc stays cubic without this.
        results.append("Applying host network tuning (BBR)...")
        AWGManager(self.ssh).setup_host_tuning()
        results.append("Host network tuning applied")

        results.append("Checking the configuration with the core...")
        self._prove_config(f"{config_dir}/server.json")

        results.append("Starting container...")
        run_cmd = self._container_run_cmd(port, ingress_ip)

        _, err, code = self.ssh.run_sudo_command(run_cmd)
        if code != 0: raise RuntimeError(f"Failed to run container: {err}")

        # Try to connect to network if needed
        self.ssh.run_sudo_command(f"docker network connect amnezia-dns-net {self.container_name} || true")

        results.append("Xray configured and running")
        return {'status': 'success', 'protocol': self.protocol, 'port': port, 'log': results}

    def remove_container(self):
        try:
            commands = (
                (f"docker stop {self.container_name}", 'no such container'),
                (f"docker rm -fv {self.container_name}", 'no such container'),
            )
            for command, absent_marker in commands:
                out, err, code = self.ssh.run_sudo_command(command)
                detail = (err or out or '').strip()
                if code != 0 and absent_marker not in detail.lower():
                    raise RuntimeError(f"Xray uninstall failed: {detail or f'exit code {code}'}")
            # Images are named per instance (amnezia-xray, amnezia-xray-2, ...), so
            # the image belongs to this instance and must go with it. Re-tagged or
            # shared images are still safe: never remove one another container uses.
            if not self._image_in_use():
                out, err, code = self.ssh.run_sudo_command(f"docker rmi {self.image_name}")
                detail = (err or out or '').strip().lower()
                if (code != 0 and 'no such image' not in detail
                        and 'image is being used' not in detail):
                    raise RuntimeError(
                        f"Xray uninstall failed: {detail or f'exit code {code}'}")
            # The build context carries a single generated Dockerfile; the next
            # install recreates it from scratch (--no-cache --pull). Drop it so an
            # uninstalled instance leaves no /opt/amnezia/<container> directory.
            self.ssh.run_sudo_command(f"rm -rf /opt/amnezia/{self.container_name}")
            return True
        finally:
            self._invalidate_snapshot()

    def _image_in_use(self):
        """True when some container on the host still runs/uses our image."""
        out, _, code = self.ssh.run_sudo_command(
            "docker ps -a --format '{{.Image}}'")
        if code != 0:
            return False
        return self.image_name in (out or '').split()

    # ===================== CLIENT MANAGEMENT =====================

    def _get_server_json(self, timeout=None):
        """Read server.json — tries inside container first, falls back to host path."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec {self.container_name} cat {self._config_path()}",
            timeout=timeout or 60
        )
        if code != 0:
            out, _, code = self.ssh.run_sudo_command(
                f"cat {self._config_path()}", timeout=timeout or 60)
        if code != 0 or not out.strip():
            return None
        return json.loads(out)

    def _save_server_json(self, data):
        return self._write_server_json(data, restart=True)

    def _stage_config(self, text, name='server.json'):
        """Put `text` beside the live file `name` as a private staging file
        (mode 600, unique name). Nothing is replaced yet."""
        stage = f'{self._config_dir()}/.{name}.{uuid.uuid4().hex}.tmp'
        self.ssh.upload_file_sudo(text, stage, mode=CONFIG_MODE)
        return stage

    def _vlessenc_path(self):
        return f'{self._config_dir()}/{VLESS_ENC_KEY_FILE}'

    def _config_test_command(self, host_file):
        """`xray run -test` for a config file, in a throwaway container built
        from the live image with the live privileges and config directory.
        It makes the core load and build the configuration, which is all it
        does: the core exits before any listener starts, so a failure at
        start-up is caught by the restart watch, not here. The container has
        a network namespace of its own, so the build happens under the
        conditions of a fresh start, and a kernel-tun outbound cannot
        collide with the running core."""
        return (
            f'docker run --rm {PRIVILEGES} '
            f'-v {shlex.quote(self._config_dir())}:{shlex.quote(self._config_dir())}:ro '
            f'-v {shlex.quote(host_file)}:{_CANDIDATE}:ro '
            f'--entrypoint="" {self.image_name} '
            f'/usr/bin/xray run -test -c {_CANDIDATE} -format json')

    def _prove_config(self, host_file):
        """Refuse a configuration the core cannot build, before anything
        live is touched. `xray run -test` reports a build failure on stdout
        and exits with a code of its own. Anything else - the panel losing
        the answer, or docker failing to run the check at all - is not a
        verdict about the configuration."""
        out, err, code = self.ssh.run_sudo_command(self._config_test_command(host_file))
        if code < 0 or code in _DOCKER_RUN_FAILURES:
            # docker says why on stderr; the core on stdout.
            raise XrayControlError(
                'Could not check the configuration with the core: '
                + (_why(err, code) if code < 0
                   else _core_verdict((err or '') + '\n' + (out or ''))))
        if code != 0:
            raise XrayConfigRejected(
                'Xray rejected the configuration: '
                + _core_verdict((err or '') + '\n' + (out or '')))

    def _config_dir_mounted(self):
        """Whether the container reads its config from the host directory
        (every container the panel creates does)."""
        out, err, code = self.ssh.run_sudo_command(
            f"docker inspect -f '{{{{range .Mounts}}}}{{{{.Destination}}}}"
            f"{{{{println}}}}{{{{end}}}}' {shlex.quote(self.container_name)} 2>/dev/null")
        if code < 0:
            raise XrayControlError(
                'Could not inspect the Xray container: ' + _why(err, code))
        return code == 0 and self._config_dir() in (out or '').split()

    def _commit_config(self, stage):
        """Move the staged file over the live one with a rename, so a failed
        write can never leave a truncated config behind."""
        try:
            if not self._config_dir_mounted():
                # A container keeping its own copy needs it updated as well.
                out, err, code = self.ssh.run_sudo_command(
                    f'docker cp -- {shlex.quote(stage)} '
                    f'{shlex.quote(self.container_name + ":" + self._config_path())}')
                if code != 0:
                    raise _failed('copy the configuration into the container',
                                  'copying the configuration into the container',
                                  out or err, code)
            _, err, code = self.ssh.run_sudo_command(
                f'mv -f -- {shlex.quote(stage)} {shlex.quote(self._config_path())}')
            if code != 0:
                raise _failed('install the new configuration',
                              'installing the new configuration', err, code)
        except Exception:
            self.ssh.run_sudo_command(f'rm -f -- {shlex.quote(stage)}')
            raise

    def _read_file_text(self, path, what):
        """A file's content, or None when there is none: a file the host
        reports missing or one that holds nothing. Any other failed read
        raises, naming the file as `what`: a file that cannot be read is
        exactly the one that must not be taken for absent."""
        quoted = shlex.quote(path)
        script = (f'if [ -e {quoted} ]; then cat {quoted}; '
                  f'else exit {NO_LIVE_CONFIG}; fi')
        out, err, code = self.ssh.run_sudo_command('sh -c ' + shlex.quote(script))
        if code == NO_LIVE_CONFIG:
            return None
        if code != 0:
            raise XrayControlError(f'Could not read {what}: ' + _why(err, code))
        return out if (out or '').strip() else None

    def _read_config_text(self):
        """The live server.json's content; None when there is nothing to
        restore."""
        return self._read_file_text(self._config_path(), 'the live configuration')

    def _set_vlessenc(self, text):
        """Make the VLESS Encryption key file hold `text`, as a private file
        staged beside it first, or remove it when `text` is None. Raises
        when that cannot be confirmed, and leaves no staging file behind."""
        if text is None:
            _, err, code = self.ssh.run_sudo_command(
                f'rm -f -- {shlex.quote(self._vlessenc_path())}')
            if code != 0:
                raise _failed('remove the VLESS Encryption key file',
                              'removing the VLESS Encryption key file', err, code)
            return
        stage = self._stage_config(text, VLESS_ENC_KEY_FILE)
        try:
            _, err, code = self.ssh.run_sudo_command(
                f'mv -f -- {shlex.quote(stage)} {shlex.quote(self._vlessenc_path())}')
        except Exception:
            self.ssh.run_sudo_command(f'rm -f -- {shlex.quote(stage)}')
            raise
        if code != 0:
            self.ssh.run_sudo_command(f'rm -f -- {shlex.quote(stage)}')
            raise _failed('install the VLESS Encryption key file',
                          'installing the VLESS Encryption key file', err, code)

    def _put_vlessenc_back(self, text, cause):
        """Put the key file back the way it was read. Failing at that is a
        file out of step with its configuration, so it is never quiet."""
        try:
            self._set_vlessenc(text)
        except Exception as exc:
            raise RuntimeError(
                'The VLESS Encryption key file could not be put back after the '
                'configuration was not installed (' + str(exc) + ')') from cause

    def _container_state(self):
        """(status, restart count) of the container. Raises when docker
        cannot be asked or answers something else: an unreadable state is
        never reported as a healthy one."""
        out, err, code = self.ssh.run_sudo_command(
            f"docker inspect -f '{{{{.State.Status}}}} {{{{.RestartCount}}}}' "
            f"{shlex.quote(self.container_name)} 2>/dev/null")
        parts = (out or '').split()
        if code != 0 or len(parts) != 2 or not parts[1].isdigit():
            raise XrayControlError(
                'Could not read the Xray container state'
                + (': ' + _why(err, code) if code < 0 else ''))
        return parts[0], int(parts[1])

    def _restart_core(self):
        """Stop the container, start it again and make sure the core is back.
        A config the core cannot start makes the container crash-loop under
        --restart always, so "running" alone proves nothing: the restart
        counter has to stay put as well. An explicit stop also breaks a
        crash-loop the instance may already be in, which is the state it is
        in when a broken config gets fixed.

        Every ending without a confirmed core raises XrayStartError, and
        that includes a state the panel could not read: an unverified start
        is never passed off as a success."""
        try:
            for _ in range(START_POLLS):
                self.ssh.run_sudo_command(f'docker stop {shlex.quote(self.container_name)}')
                try:
                    status, seen = self._container_state()
                except XrayControlError:
                    status, seen = None, None
                if status is not None and status not in ('running', 'paused', 'restarting'):
                    break
                self.ssh.run_sudo_command('sleep 1')
            else:
                raise XrayStartError(
                    'Xray could not be confirmed stopped: the container is '
                    'still up or its state could not be read')

            _, err, code = self.ssh.run_sudo_command(
                f'docker start {shlex.quote(self.container_name)}')
            if code > 0:
                raise XrayStartError(
                    'Xray did not come back (could not start the container: '
                    + _why(err, code) + ')')
            # A lost answer to the start is no failure in itself: the polls
            # below are what decides.
            stable, unverified = 0, None
            for _ in range(START_POLLS):
                _, _, paused = self.ssh.run_sudo_command('sleep 1')
                if paused != 0:
                    # A poll right after a pause that never happened proves
                    # nothing: a crashing core would not have had the time.
                    continue
                try:
                    status, count = self._container_state()
                except XrayControlError as exc:
                    stable, unverified = 0, exc
                    continue
                if status in _CRASH_STATES or count > seen:
                    out, _, _ = self.ssh.run_sudo_command(
                        f'docker logs --tail 30 {shlex.quote(self.container_name)} 2>&1')
                    raise XrayStartError(
                        'Xray did not come back (' + _core_verdict(out) + ')')
                seen = count
                stable = stable + 1 if status == 'running' else 0
                if stable >= START_STABLE:
                    return
            if unverified is not None:
                raise XrayStartError(
                    'Xray could not be confirmed running (' + str(unverified) + ')')
            raise XrayStartError('Xray did not come back (still starting)')
        except XrayControlError as exc:
            raise XrayStartError(
                'Xray could not be confirmed running (' + str(exc) + ')') from exc
        finally:
            # stop/start меняет видимое состояние: успешный и failed restart
            # одинаково обязаны сбросить снимок (логику проверок не трогаем).
            self._invalidate_snapshot()

    def _restore_config(self, text, sidecar=KEEP):
        """Put back a configuration that was running a moment ago - it needs
        no proof - and bring the core up on it. The VLESS Encryption key
        file goes back with it, when one was named: after the configuration,
        so that the restart policy brings the core up on the old one first
        should putting the key file back fail."""
        self._commit_config(self._stage_config(text))
        if sidecar is not KEEP:
            self._set_vlessenc(sidecar)
        self._restart_core()

    def _write_server_json(self, data, restart=True, sidecar=KEEP):
        """Apply a new server.json without ever leaving the instance worse
        off. The candidate is staged as a private file, checked against the
        core with `xray run -test`, renamed over the live file and - when
        the core must restart - watched until it is back. Whatever goes
        wrong before the rename changes nothing; whatever goes wrong after
        it, on a core that was running, gets the previous configuration
        restored before the error surfaces.

        The VLESS Encryption key file has to stay in step with the
        configuration: links carry the layer only when both say it is on.
        `sidecar` says what becomes of it - KEEP leaves it, a text replaces
        it, None removes it - and it is changed with the configuration and
        put back with it, so that the two are never restored apart. A
        rename that loses its answer is not guessed at: the previous pair
        is put back and the core is brought up on it."""
        stage = self._stage_config(json.dumps(data, indent=2))
        try:
            self._prove_config(stage)
            # A core that was down before the write has nothing to fall back
            # to: the config being replaced is the broken one.
            was_running = self._container_state()[0] if restart else None
            previous = (self._read_config_text()
                        if restart or sidecar is not KEEP else None)
            previous_sidecar = (self._read_file_text(
                self._vlessenc_path(), 'the VLESS Encryption key file')
                if sidecar is not KEEP else KEEP)
        except Exception:
            self.ssh.run_sudo_command(f'rm -f -- {shlex.quote(stage)}')
            raise
        can_restore = was_running == 'running' and previous is not None
        if sidecar is not KEEP:
            # The key file goes first: should the configuration then not
            # install, putting it back is all it takes.
            try:
                self._set_vlessenc(sidecar)
            except Exception as exc:
                # Nothing else was touched: the key file goes back to the
                # one that matches the configuration still in place.
                self.ssh.run_sudo_command(f'rm -f -- {shlex.quote(stage)}')
                self._put_vlessenc_back(previous_sidecar, exc)
                raise
        installed = False
        try:
            self._commit_config(stage)
            installed = True
            if restart:
                self._restart_core()
        except Exception as exc:
            detail = str(exc)
            # A rename without an answer may or may not have happened.
            unknown = not installed and isinstance(exc, XrayControlError)
            if can_restore and (installed or (sidecar is not KEEP and unknown)):
                self._restore_after_failure(
                    exc, previous, previous_sidecar if sidecar is not KEEP else KEEP)
                raise RuntimeError(
                    detail + '; the previous configuration was restored and is running') from exc
            if sidecar is not KEEP and not installed:
                if unknown:
                    # Changed for a configuration that may or may not be in
                    # place, with nothing to restore against.
                    raise RuntimeError(
                        detail + '; the VLESS Encryption key file was changed for the '
                        'new configuration and may be out of step with the one in place'
                    ) from exc
                # The configuration is known not to be in, and the core was
                # not restarted: the key file goes back, and that is all.
                self._put_vlessenc_back(previous_sidecar, exc)
            if installed:
                raise RuntimeError(detail) from exc
            raise

    def _restore_after_failure(self, failure, previous, sidecar=KEEP):
        """After a failed write on a core that was running: put the previous
        configuration back, with the key file when one was named, and bring
        the core up on them. Raises with the outcome when that fails too;
        `failure` stays the cause."""
        try:
            self._restore_config(previous, sidecar)
        except XrayStartError as restore_exc:
            # Put back, but not confirmed running on it.
            raise RuntimeError(
                'Xray could not be confirmed running after the previous '
                'configuration was restored (' + str(restore_exc) + ')') from failure
        except Exception as restore_exc:
            # Not even put back: the instance is not what it was.
            raise RuntimeError(
                'The write failed (' + str(failure)
                + '), and the previous state could not be fully restored ('
                + str(restore_exc) + ')') from failure

    def _get_vless_inbound(self, config):
        for inbound in config.get('inbounds', []):
            if inbound.get('protocol') == 'vless':
                return inbound
        return None

    def _get_vless_inbound_tag(self, config):
        inbound = self._get_vless_inbound(config)
        return inbound.get('tag') if inbound else None

    def _run_xray_api_json(self, subcommand, payload):
        tmp_name = f"/tmp/_xray_api_{uuid.uuid4().hex}.json"
        container_tmp = tmp_name
        try:
            # the payload carries a client's credentials
            self.ssh.upload_file_sudo(json.dumps(payload, indent=2), tmp_name,
                                      mode=CONFIG_MODE)
            _, err, code = self.ssh.run_sudo_command(
                f"docker cp {tmp_name} {self.container_name}:{container_tmp}"
            )
            if code != 0:
                return False, err
            out, err, code = self.ssh.run_sudo_command(
                f"docker exec -i {self.container_name} /usr/bin/xray api {subcommand} "
                f"-server=127.0.0.1:10085 {container_tmp}"
            )
            return code == 0, err or out
        finally:
            self.ssh.run_sudo_command(f"rm -f {tmp_name}")
            self.ssh.run_sudo_command(f"docker exec -i {self.container_name} rm -f {container_tmp} 2>/dev/null || true")

    def _xray_api_add_user(self, config, client):
        tag = self._get_vless_inbound_tag(config)
        if not tag:
            return False
        _ib = self._get_vless_inbound(config) or {}
        payload = {
            "inbounds": [{
                "tag": tag,
                "port": _ib.get('port', 443),
                "listen": "0.0.0.0",
                "protocol": "vless",
                "settings": {
                    "clients": [client],
                    "decryption": "none",
                }
            }]
        }
        ok, message = self._run_xray_api_json('adu', payload)
        if not ok or 'Added 0 user' in (message or ''):
            logger.warning(f"Xray API add user failed: {message}")
            return False
        return True

    def _xray_api_remove_user(self, config, client_id):
        tag = self._get_vless_inbound_tag(config)
        if not tag:
            return False
        cmd = (
            f"docker exec -i {self.container_name} /usr/bin/xray api rmu "
            f"-server=127.0.0.1:10085 "
            f"-tag={shlex.quote(tag)} {shlex.quote(client_id)}"
        )
        out, err, code = self.ssh.run_sudo_command(cmd)
        if code != 0:
            logger.warning(f"Xray API remove user failed: {err or out}")
            return False
        return True

    def _get_meta_json(self):
        """Read protocol metadata. Supports both layouts.

        Native layout pulls keys from xray_*.key files. Panel layout reads
        meta.json. Either way, port and site_name come from server.json since
        that is the authoritative runtime config — meta.json may go stale if
        the user edits server.json directly via the panel.
        """
        config = self._get_server_json() or {}

        port = None
        site_name = None
        rs = {}
        try:
            ib = next(b for b in config.get('inbounds', []) if b.get('protocol') == 'vless')
            port = ib.get('port')
            stream = ib.get('streamSettings', {}) or {}
            rs = stream.get('realitySettings', {}) or {}
            names = rs.get('serverNames') or []
            if names:
                site_name = names[0]
            elif stream.get('security') == 'tls':
                tls = stream.get('tlsSettings', {}) or {}
                xhttp = stream.get('xhttpSettings', {}) or {}
                site_name = tls.get('serverName') or xhttp.get('host')
        except StopIteration:
            pass

        if self._detect_layout() == 'native':
            priv = (self._read_remote_file(f"{self._config_dir()}/xray_private.key") or '').strip()
            pub = (self._read_remote_file(f"{self._config_dir()}/xray_public.key") or '').strip()
            sid = (self._read_remote_file(f"{self._config_dir()}/xray_short_id.key") or '').strip()
            if not priv:
                priv = rs.get('privateKey', '')
            if not sid:
                sids = rs.get('shortIds') or []
                sid = sids[0] if sids else ''
            if not pub:
                pub = self._derive_pubkey_from_priv(priv)
            pair = self._read_vlessenc_pair()
            return {
                'private_key': priv,
                'public_key': pub,
                'short_id': sid,
                'port': port,
                'site_name': site_name or 'yahoo.com',
                'vless_client_encryption': pair.get('encryption', ''),
            }

        # Panel (legacy) layout
        out = self._read_remote_file(f"{self._config_dir()}/meta.json")
        meta = {}
        if out:
            try:
                meta = json.loads(out)
            except Exception:
                meta = {}
        if port is not None:
            meta['port'] = port
        if site_name:
            meta['site_name'] = site_name
        if not meta.get('private_key'):
            meta['private_key'] = rs.get('privateKey', '')
        if not meta.get('short_id'):
            sids = rs.get('shortIds') or []
            if sids:
                meta['short_id'] = sids[0]
        if not meta.get('public_key') and meta.get('private_key'):
            meta['public_key'] = self._derive_pubkey_from_priv(meta['private_key'])
        pair = self._read_vlessenc_pair()
        meta.setdefault('vless_client_encryption', pair.get('encryption', ''))
        return meta

    def _read_vlessenc_pair(self):
        """The matched decryption/encryption strings minted by vlessenc."""
        raw = self._read_remote_file(f"{self._config_dir()}/{VLESS_ENC_KEY_FILE}")
        if not (raw or '').strip():
            return {}
        try:
            pair = json.loads(raw)
        except ValueError:
            return {}
        return pair if isinstance(pair, dict) else {}

    def _get_clients_table(self, strict=False):
        """Read clientsTable, trying both layout filenames.

        Strict recovery reads distinguish a valid empty table from an unreadable
        or malformed one; ordinary UI reads retain the legacy empty fallback.
        """
        layout = self._detect_layout()
        primary = 'clientsTable' if layout == 'native' else 'clientsTable.json'
        fallback = 'clientsTable.json' if layout == 'native' else 'clientsTable'
        if strict:
            for fname in dict.fromkeys((primary, fallback)):
                path = f"{self._config_dir()}/{fname}"
                out, _, code = self.ssh.run_sudo_command(
                    f"docker exec {self.container_name} cat {path} 2>/dev/null")
                if code != 0:
                    out, _, code = self.ssh.run_sudo_command(f"cat {path} 2>/dev/null")
                if code != 0:
                    continue
                if not (out or '').strip():
                    return []
                try:
                    table = json.loads(out)
                except (TypeError, ValueError) as error:
                    raise RuntimeError('Xray clients table is not valid JSON') from error
                if not isinstance(table, list):
                    raise RuntimeError('Xray clients table has an invalid structure')
                return table
            raise RuntimeError('Xray clients table is unavailable')
        for fname in (primary, fallback):
            out = self._read_remote_file(f"{self._config_dir()}/{fname}")
            if not out or not out.strip():
                continue
            try:
                return json.loads(out)
            except Exception:
                continue
        return []

    def _save_clients_table(self, data):
        """Write clientsTable to the file matching the current layout, in the
        container and on the host bind-mount.

        Delegated to the shared checked writer (private host staging, atomic
        rename inside the container, one previous snapshot kept as
        <path>.panel-backup). Callers hold the per-container table lock.
        """
        save_clients_table(self.ssh, self.container_name, self._clients_table_path(), data)

    def _upgrade_config_for_stats(self, config, restart=True):
        """Injects API/Stats blocks and connection hardening into older
        Xray configs transparently."""
        dirty = False
        if 'stats' not in config:
            config['stats'] = {}
            dirty = True
        if 'api' not in config:
            config['api'] = {"services": ["StatsService", "LoggerService", "HandlerService"], "tag": "api"}
            dirty = True
        else:
            services = config['api'].setdefault('services', [])
            if 'HandlerService' not in services:
                services.append('HandlerService')
                dirty = True
        if 'policy' not in config:
            config['policy'] = {
                "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
                "system": {"statsInboundUplink": True, "statsInboundDownlink": True, "statsOutboundUplink": True, "statsOutboundDownlink": True}
            }
            dirty = True
        if 'routing' not in config:
            config['routing'] = {"rules": [{"inboundTag": ["api"], "outboundTag": "api", "type": "field"}]}
            dirty = True
            
        has_api_inbound = any(ib.get('tag') == 'api' for ib in config.get('inbounds', []))
        if not has_api_inbound:
            config.setdefault('inbounds', []).append({
                "listen": "127.0.0.1",
                "port": 10085,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
                "tag": "api"
            })
            dirty = True
            
        for ib in config.get('inbounds', []):
            if ib.get('protocol') == 'vless':
                if not ib.get('tag'):
                    ib['tag'] = 'proxy'
                    dirty = True
                for c in ib.get('settings', {}).get('clients', []):
                    if 'email' not in c:
                        c['email'] = c['id']
                        dirty = True

        # Hardening for older installs: sniffing gives domain-based routing
        # rules the real destination even for TUN clients that dial IPs, and
        # pinning the freedom egress to IPv4 stops a silent AAAA leak on
        # dual-stack hosts. A sniffing block or strategy the user already
        # set is left untouched.
        for ib in config.get('inbounds', []):
            if ib.get('protocol') == 'vless' and not isinstance(ib.get('sniffing'), dict):
                ib['sniffing'] = {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic"],
                    "routeOnly": True
                }
                dirty = True
        for ob in config.get('outbounds', []):
            if ob.get('protocol') == 'freedom' and 'domainStrategy' not in ob:
                ob['domainStrategy'] = 'UseIPv4'
                dirty = True

        if dirty:
            self._write_server_json(config, restart=restart)
        return dirty

    def _query_xray_stats(self):
        """Query Xray API for traffic stats using xray api command."""
        out, _, code = self.ssh.run_sudo_command(
            f"docker exec -i {self.container_name} /usr/bin/xray api statsquery -server=127.0.0.1:10085"
        )
        if code != 0 or not out.strip():
            return {}
        
        try:
            stats_raw = json.loads(out)
        except Exception:
            return {}

        results = {}
        # Output format: {"stat": [{"name": "user>>>uid>>>traffic>>>downlink", "value": "123"}, ...]}
        for item in stats_raw.get('stat', []):
            name_parts = item.get('name', '').split('>>>')
            if len(name_parts) == 4 and name_parts[0] == 'user':
                uid = name_parts[1]
                t_type = name_parts[3] # uplink or downlink
                val = int(item.get('value', 0))
                
                if uid not in results:
                    results[uid] = {'rx': 0, 'tx': 0}
                
                if t_type == 'downlink':
                    results[uid]['rx'] = val
                elif t_type == 'uplink':
                    results[uid]['tx'] = val
                    
        return results

    def _format_bytes(self, size):
        # Format bytes to string like AWG (e.g., 1.50 MiB)
        power = 2**10
        n = 0
        powers = {0: 'B', 1: 'KiB', 2: 'MiB', 3: 'GiB', 4: 'TiB'}
        while size > power:
            size /= power
            n += 1
        v = round(size, 2)
        if v == int(v):
            v = int(v)
        return f"{v} {powers.get(n, 'B')}"

    @_serialized_table_write
    def get_clients(self, protocol=None, strict=True):
        # strict by default: this read feeds auto-import and lastSeen
        # persistence, and a transient SSH failure answered with an empty
        # table would be written back over the real one (issue #182).
        config = self._get_server_json()
        if not config:
            if strict:
                raise RuntimeError('Xray live config is unavailable')
            return []

        try:
            self._upgrade_config_for_stats(config, restart=False)
        except Exception:
            # A read must not fail on the write side: the in-memory config
            # is upgraded either way, and the next real change reports why
            # the file could not be persisted.
            logger.warning("Xray config upgrade could not be persisted", exc_info=True)

        # Collect all client IDs currently registered in the Xray server config
        xray_clients = []
        for ib in config.get('inbounds', []):
            if ib.get('protocol') == 'vless':
                xray_clients.extend(ib.get('settings', {}).get('clients', []))

        clients_table = self._get_clients_table(strict=strict)
        table_ids = {c['clientId'] for c in clients_table}

        # Auto-import clients present in server.json but missing from clientsTable
        # (e.g. added via the native Amnezia phone/desktop app). Skip the install-time
        # default UUID for native-layout installs — the official client treats it as
        # the device of the user who installed the server, not a manageable client.
        default_uuid = self._get_default_xray_uuid()
        updated = False
        for xc in xray_clients:
            uid = xc.get('id')
            if not uid or uid in table_ids or uid == default_uuid:
                continue
            clients_table.append({
                'clientId': uid,
                'userData': {
                    'clientName': f'Imported_{uid[:8]}',
                    'creationDate': datetime.now().isoformat(),
                    'enabled': True
                }
            })
            table_ids.add(uid)
            updated = True
            logger.info(f"Auto-imported Xray client {uid[:8]} from server.json")

        if updated:
            self._save_clients_table(clients_table)

        stats = self._query_xray_stats()

        # The stats API only reports cumulative per-client counters, so "last
        # activity" is derived here: counters that grew since the previous
        # poll mean the client exchanged traffic in between. The counters are
        # persisted alongside the stamped lastSeen; when they shrink (a
        # container restart resets them), they are re-baselined instead so
        # growth from zero registers as fresh activity later on.
        stats_dirty = False
        for c in clients_table:
            uid = c.get('clientId', '')
            if uid not in stats:
                continue
            user_data = c.setdefault('userData', {})
            rx = stats[uid]['rx']
            tx = stats[uid]['tx']
            prev_total = ((user_data.get('dataReceivedBytes') or 0)
                          + (user_data.get('dataSentBytes') or 0))
            if rx + tx > prev_total:
                user_data['lastSeen'] = datetime.now().isoformat()
                stats_dirty = True
            if rx > 0 or tx > 0:
                if (user_data.get('dataReceivedBytes') != rx
                        or user_data.get('dataSentBytes') != tx):
                    user_data['dataReceived'] = self._format_bytes(rx)
                    user_data['dataSent'] = self._format_bytes(tx)
                    user_data['dataReceivedBytes'] = rx
                    user_data['dataSentBytes'] = tx
                    stats_dirty = True
            elif rx + tx < prev_total:
                user_data['dataReceivedBytes'] = rx
                user_data['dataSentBytes'] = tx
                stats_dirty = True

        if stats_dirty:
            self._save_clients_table(clients_table)

        return clients_table


    def get_client_config(self, protocol, client_id, server_host, port, public_port=None,
                          fingerprint=None):
        clients = self._get_clients_table()
        client = next((c for c in clients if c['clientId'] == client_id), None)
        if not client: return None

        meta = self._get_meta_json()
        if not meta: return None

        config = self._get_server_json()
        sni = meta.get('site_name', 'yahoo.com')
        stream = {}
        security = 'reality'
        settings_node = {}
        runtime_flow = ''
        if config:
            try:
                inbound = config['inbounds'][0]
                stream = inbound.get('streamSettings', {}) or {}
                security = stream.get('security') or 'reality'
                if security == 'tls':
                    tls = stream.get('tlsSettings', {}) or {}
                    xhttp = stream.get('xhttpSettings', {}) or {}
                    sni = tls.get('serverName') or xhttp.get('host') or sni
                else:
                    sni = stream['realitySettings']['serverNames'][0]
                settings_node = inbound.get('settings', {}) or {}
                runtime_flow = next((c.get('flow', '') for c in settings_node.get('clients', [])
                                     if c.get('id') == client_id), '')
            except (StopIteration, KeyError, TypeError, IndexError):
                pass

        # The link is derived from the live server.json streamSettings, so a
        # transport the panel did not install (hand-edited config) still
        # produces a usable link. The flow comes from the runtime client
        # entry: with the VLESS Encryption layer Vision rides XHTTP too.
        network = _stream_transport(stream)
        # The instance-level fingerprint chosen in the panel beats the default;
        # an unknown value (hand-edited data.json) falls back instead of
        # reaching the link.
        fp = fingerprint if fingerprint in XRAY_FINGERPRINTS else XRAY_DEFAULT_FINGERPRINT
        if security == 'tls':
            params = [
                "security=tls",
                f"sni={urllib.parse.quote(sni, safe='')}",
                f"fp={fp}",
            ]
        else:
            params = [
                "security=reality",
                f"pbk={meta['public_key']}",
                f"sni={urllib.parse.quote(sni, safe='')}",
                f"fp={fp}",
                f"sid={meta['short_id']}",
                "spx=%2F",
            ]

        if network == 'xhttp':
            settings = _xhttp_settings(stream)
            params.insert(0, "type=xhttp")
            params.append("path=" + urllib.parse.quote(settings.get('path', '/') or '/', safe=''))
            params.append("host=" + urllib.parse.quote(settings.get('host') or sni, safe=''))
            if settings.get('mode'):
                params.append("mode=" + urllib.parse.quote(str(settings['mode']), safe=''))
            extra = _xhttp_client_extra(settings.get('extra'), fp)
            if extra:
                # Share links carry extra as compact, percent-encoded JSON.
                # Browser headers follow this link's fingerprint, without
                # changing the shared server-side settings object.
                params.append("extra=" + urllib.parse.quote(
                    json.dumps(extra, separators=(',', ':')), safe=''))
        else:
            params.insert(0, "type=" + urllib.parse.quote(str(network), safe=''))
        # The runtime client entry is authoritative for the flow: it carries
        # xtls-rprx-vision on raw TCP presets and, with the VLESS Encryption
        # layer enabled, on XHTTP as well. An empty flow means none.
        if runtime_flow:
            params.append("flow=" + urllib.parse.quote(runtime_flow, safe=''))
        decryption = settings_node.get('decryption')
        if isinstance(decryption, str) and decryption not in ('', 'none'):
            # The second encryption layer rides every link of this inbound,
            # and only the matching client string makes a link the core
            # accepts. So none is issued while the key file is missing or
            # out of step with the live configuration: a link without the
            # parameter would be silently unusable.
            pair = self._read_vlessenc_pair()
            if pair.get('decryption') != decryption or not pair.get('encryption'):
                raise RuntimeError(
                    'VLESS Encryption is on for this instance, but its key file '
                    'is missing or does not match the live configuration; '
                    'no client link can be issued')
            params.append("encryption=" + urllib.parse.quote(str(pair['encryption']), safe=''))
        # Format URL
        # vless://{id}@{host}:{port}?type=tcp&security=reality&pbk={public_key}&sni={sni}&fp=chrome&sid={short_id}&spx=%2F&flow=xtls-rprx-vision#{name}

        name = client.get('userData', {}).get('clientName', 'vpn')
        encoded_name = urllib.parse.quote(name)

        # CDN clients connect to the public domain, not to the origin IP.
        link_host = sni if security == 'tls' else server_host
        url = (
            # meta.json is synced from the live server.json, so it beats the
            # port the panel remembers; an explicit public port beats both.
            f"vless://{client_id}@{link_host}:{public_port or meta.get('port', port)}"
            f"?{'&'.join(params)}#{encoded_name}"
        )
        return url

    def get_runtime_client_ids(self):
        """UUIDs registered in the live server.json vless inbounds.

        The authoritative "can this peer carry traffic" state: the
        clientsTable view can lag a hand-edited config and may keep a row
        enabled long after the peer left the runtime."""
        config = self._get_server_json()
        if not config:
            raise RuntimeError('Xray live config is unavailable')
        return [c.get('id')
                for ib in config.get('inbounds', []) if ib.get('protocol') == 'vless'
                for c in ib.get('settings', {}).get('clients', [])]

    def get_reality_state(self):
        """Current transport and Reality target of the VLESS inbound."""
        config = self._get_server_json()
        if not config:
            return None
        inbound = self._get_vless_inbound(config)
        if not inbound:
            return None
        stream = inbound.get('streamSettings', {}) or {}
        reality = stream.get('realitySettings', {}) or {}
        names = reality.get('serverNames') or []
        return {
            'network': _stream_transport(stream),
            'dest': reality.get('dest'),
            'sni': names[0] if names else None,
        }

    def get_vless_encryption_state(self):
        """Whether the VLESS Encryption layer is on, and the transport it
        rides (the toggle applies to XHTTP only)."""
        config = self._get_server_json()
        if not config:
            raise RuntimeError('Xray live config is unavailable')
        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError('Xray VLESS inbound not found')
        stream = inbound.get('streamSettings', {}) or {}
        decryption = inbound.get('settings', {}).get('decryption')
        enabled = isinstance(decryption, str) and decryption not in ('', 'none')
        return {'enabled': enabled,
                'transport': _stream_transport(stream),
                'decryption': decryption if isinstance(decryption, str) else ''}

    @staticmethod
    def _parse_vlessenc_output(out):
        """Parse JSON and human-readable output from current/older cores."""
        try:
            data = json.loads(out)
        except (TypeError, ValueError):
            data = None
        if isinstance(data, dict) and data.get('decryption') and data.get('encryption'):
            return str(data['decryption']), str(data['encryption'])
        decryption = re.search(r'decryption["\s:]+([^\s"]+)', out or '')
        encryption = re.search(r'encryption["\s:]+([^\s"]+)', out or '')
        if decryption and encryption:
            return decryption.group(1), encryption.group(1)
        raise RuntimeError('could not parse the vlessenc output')

    def _generate_vlessenc_pair(self):
        """Run `xray vlessenc` and return (decryption, encryption)."""
        out, err, code = self.ssh.run_sudo_command(
            f"docker exec {self.container_name} /usr/bin/xray vlessenc")
        if code != 0 or not (out or '').strip():
            raise RuntimeError(f'vlessenc failed: {err or out}')
        return self._parse_vlessenc_output(out)

    def set_vless_encryption(self, enable):
        """Toggle the VLESS Encryption layer (Vision over XHTTP).

        Enabling mints a matched decryption/encryption pair with
        `xray vlessenc`, stores it in the key file, points the inbound's
        decryption at the server string, sets every client's flow to
        Vision and restarts. Disabling reverts to decryption 'none' and
        empty flows. The key file and server.json are written as one: a
        configuration that is refused, or a core that does not come back,
        leaves the key file as it was or puts it back, so that issued
        links keep matching the running core. Existing client configs are
        invalidated: every user must re-import the subscription, and only
        up-to-date Xray-core clients carry the layer."""
        config = self._get_server_json()
        if not config:
            raise RuntimeError('Xray live config is unavailable')
        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError('Xray VLESS inbound not found')
        stream = inbound.get('streamSettings', {}) or {}
        if _stream_transport(stream) != 'xhttp':
            raise RuntimeError(
                'VLESS Encryption requires the XHTTP transport')
        settings = inbound.setdefault('settings', {})
        clients = settings.setdefault('clients', [])
        if enable:
            decryption, encryption = self._generate_vlessenc_pair()
            settings['decryption'] = decryption
            for client in clients:
                client['flow'] = 'xtls-rprx-vision'
            # The matched pair travels with the configuration: the write
            # installs both or puts both back.
            sidecar = json.dumps({'decryption': decryption,
                                  'encryption': encryption}, indent=2)
        else:
            settings['decryption'] = 'none'
            for client in clients:
                client['flow'] = ''
            sidecar = None
        self._write_server_json(config, restart=True, sidecar=sidecar)
        return self.get_vless_encryption_state()

    def apply_selfsteal(self, domain, dest):
        """Point Reality at the local NGINX site (self-steal SNI).

        The site must already answer with a valid certificate for the
        domain — failed probes are forwarded there, so the mask only
        holds while the site is real. dest uses the docker name when the
        containers share a network, so it survives re-creation.
        """
        config = self._get_server_json()
        if not config:
            raise RuntimeError("Xray server config not found.")
        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError("Xray VLESS inbound not found.")
        stream = inbound.get('streamSettings', {}) or {}
        reality = stream.get('realitySettings') or {}
        if not reality:
            raise RuntimeError("Reality is not configured on this instance.")
        reality['dest'] = dest
        reality['serverNames'] = [domain]
        # XHTTP carries the mask in the Host header as well. Preserve a
        # hand-written legacy splithttpSettings block instead of shadowing it.
        if _stream_transport(stream) == 'xhttp':
            _xhttp_settings(stream, create=True)['host'] = domain
        self._write_server_json(config, restart=True)
        return {'dest': dest, 'sni': domain, 'network': _stream_transport(stream)}

    def _persist_clients_change(self, config, added=(), removed=()):
        """Write the config after a hot client change made through the
        runtime API. Should the write fail, the live change is taken back
        so the running core and the config file stay in step."""
        try:
            self._write_server_json(config, restart=False)
        except Exception:
            for client in added:
                if not self._xray_api_remove_user(config, client['id']):
                    logger.warning("Xray client %s stays live after a failed config write",
                                   client['id'][:8])
            for client in removed:
                if not self._xray_api_add_user(config, client):
                    logger.warning("Xray client %s stays disabled after a failed config write",
                                   client['id'][:8])
            raise

    @_serialized_table_write
    def add_client(self, protocol, client_name, server_host, port, public_port=None,
                   warp_ctx=None, fingerprint=None):
        client_id = str(uuid.uuid4())
        
        config = self._get_server_json()
        if not config: raise RuntimeError("Xray server config not found.")

        self._upgrade_config_for_stats(config, restart=False)

        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError("Xray VLESS inbound not found.")

        # Ensure clients structure exists
        clients_node = inbound.setdefault('settings', {}).setdefault('clients', [])
        client = {
            "id": client_id,
            "flow": _client_flow(inbound),
            "email": client_id
        }
        if not self._xray_api_add_user(config, client):
            raise RuntimeError(
                "Xray runtime API is not available for hot user updates. "
                "The server config was upgraded, but the container must be restarted once to enable HandlerService. "
                "Restart the Xray container manually and try again."
            )
        clients_node.append(client)
        self._persist_clients_change(config, added=[client])

        # Update table
        clients_table = self._get_clients_table(strict=True)
        clients_table.append({
            'clientId': client_id,
            'userData': {
                'clientName': client_name,
                'creationDate': datetime.now().isoformat(),
                'enabled': True
            }
        })
        self._save_clients_table(clients_table)

        return {
            'client_id': client_id,
            'config': self.get_client_config(protocol, client_id, server_host, port, public_port,
                                             fingerprint=fingerprint)
        }

    @_serialized_table_write
    def toggle_client(self, protocol, client_id, enable):
        config = self._get_server_json()
        self._upgrade_config_for_stats(config, restart=False)
        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError("Xray VLESS inbound not found.")
        clients_node = inbound.setdefault('settings', {}).setdefault('clients', [])
        added, removed = [], []

        # If toggling on and not present, we can re-add it from clientsTable
        if enable:
            if not any(c['id'] == client_id for c in clients_node):
                client = {
                    "id": client_id,
                    "flow": _client_flow(inbound),
                    "email": client_id
                }
                if not self._xray_api_add_user(config, client):
                    raise RuntimeError("Xray runtime API failed to enable the client without restarting the container.")
                clients_node.append(client)
                added.append(client)
        else:
            if not self._xray_api_remove_user(config, client_id):
                raise RuntimeError("Xray runtime API failed to disable the client without restarting the container.")
            removed = [c for c in clients_node if c['id'] == client_id]
            inbound['settings']['clients'] = [c for c in clients_node if c['id'] != client_id]

        self._persist_clients_change(config, added, removed)

        clients_table = self._get_clients_table(strict=True)
        for c in clients_table:
            if c['clientId'] == client_id:
                c.setdefault('userData', {})['enabled'] = enable
        self._save_clients_table(clients_table)

    @_serialized_table_write
    def remove_client(self, protocol, client_id):
        config = self._get_server_json()
        self._upgrade_config_for_stats(config, restart=False)
        inbound = self._get_vless_inbound(config)
        if not inbound:
            raise RuntimeError("Xray VLESS inbound not found.")
        clients_node = inbound.setdefault('settings', {}).setdefault('clients', [])
        removed = [c for c in clients_node if c['id'] == client_id]
        if not self._xray_api_remove_user(config, client_id):
            raise RuntimeError("Xray runtime API failed to remove the client without restarting the container.")
        inbound['settings']['clients'] = [c for c in clients_node if c['id'] != client_id]
        self._persist_clients_change(config, removed=removed)

        clients_table = self._get_clients_table(strict=True)
        clients_table = [c for c in clients_table if c['clientId'] != client_id]
        self._save_clients_table(clients_table)
        return True

    @_serialized_table_write
    def rename_client(self, protocol, client_id, new_name):
        """Rename a client. The display name lives in clientsTable
        (userData.clientName) and is embedded into the VLESS URL fragment on
        the fly, so updating the table is enough — UUID, keys and server.json
        stay untouched and existing links keep working.

        The shared writer commits with `docker exec`, so a stopped instance
        is rejected up front with a clear message instead of a generic
        staging failure.
        """
        if not self.check_container_running():
            raise RuntimeError(
                'Xray container is not running - start the instance to rename its clients')
        clients_table = self._get_clients_table(strict=True)
        client = next((c for c in clients_table if c.get('clientId') == client_id), None)
        if client is None:
            raise RuntimeError('Client not found')
        client.setdefault('userData', {})['clientName'] = new_name
        self._save_clients_table(clients_table)
        return {'status': 'success', 'name': new_name}

    # ----- Cloudflare WARP egress (issue #398, v1) ---------------------------
    #
    # The identity lives beside server.json, in <config dir>/warp: the same
    # account.toml and warp0.conf an AmneziaWG instance keeps, so a profile
    # registered for one can serve the other. This contour adds client_id to
    # it, for a device that gets through only with the bytes of its
    # registration; every other sends zeros, as any WireGuard device does
    # (see warp_client_id). The tunnel is the core's own WireGuard outbound,
    # and warp_service says what "bound" makes of a configuration. Nothing
    # here puts the private key on a command line.

    # Seconds the one request of the live probe may take: the tunnel answers
    # or it does not.
    WARP_PROBE_CURL = 12
    # The identity proof asks a core that has just started: as many attempts
    # as a fresh identity reasonably gets to complete its first handshake,
    # each bounded, so a dead one is refuted in under a minute and a half.
    WARP_PROBE_TRIES = 8
    WARP_PROBE_ATTEMPT = 6

    def warp_dir(self):
        return '%s/warp' % self._config_dir()

    def _in_container(self, script, timeout=60):
        """Run a shell snippet inside the instance container as root."""
        command = 'docker exec %s sh -c %s' % (
            shlex.quote(self.container_name), shlex.quote(str(script)))
        return self.ssh.run_sudo_command(command, timeout=timeout)

    def _identity_file(self, name, quiet=False, timeout=None):
        """One identity file, '' when it cannot be read.

        Inside the container first: that is where the registration wrote it,
        and a container that keeps its own copy of the configuration, or a
        panel user allowed nothing but docker, has no other way to it. Then
        the host directory, which is there when the container is stopped.
        A file the container has not got is not looked for on the host: the
        directory is one and the same, mounted or copied whole. Only the
        file name reaches the command line; the content comes back over the
        SSH channel, and nothing of it reaches the log. ``quiet`` for a file
        that may well be absent: nothing is logged then.
        """
        path = shlex.quote('%s/%s' % (self.warp_dir(), name))
        inside = 'docker exec %s cat %s' % (shlex.quote(self.container_name), path)
        refused = []
        for command in (inside, 'cat %s' % path):
            out, err, code = self.ssh.run_sudo_command(
                command, timeout=timeout or 60)
            if code == 0 and (out or '').strip():
                return out.strip()
            # What a refused read leaves: the reason names the file and who
            # refused it, and is all the log may say about it.
            refused.append(((err or '').strip()
                            or ('empty' if code == 0 else 'exit %s' % code))[:120])
            if 'No such file' in (err or ''):
                break
        if not quiet:
            logger.warning('warp identity of %s: %s cannot be read: %s',
                           self.protocol, name, '; '.join(refused))
        return ''

    def warp_identity(self, timeout=None):
        """(account.toml, warp0.conf) kept for this instance; '' for a file
        that cannot be read."""
        return (self._identity_file('account.toml', timeout=timeout),
                self._identity_file('warp0.conf', timeout=timeout))

    def warp_has_identity(self):
        """True when both credential files can be read."""
        return all(self._identity_file(name)
                   for name in ('account.toml', 'warp0.conf'))

    def warp_forget_identity(self):
        """Remove the identity of this instance: on the host, and inside the
        container for one that keeps its own copy. One of the two is enough;
        neither is an error."""
        target = shlex.quote(self.warp_dir())
        _, err, host = self.ssh.run_sudo_command('rm -rf %s' % target)
        # The container refuses for one that is stopped or gone, and then
        # the directory on the host above is all there was to remove.
        _, cerr, inner = self.ssh.run_sudo_command(
            'docker exec %s rm -rf %s' % (shlex.quote(self.container_name), target))
        if host != 0 and inner != 0:
            raise RuntimeError('Could not remove the WARP identity: '
                               + (err or cerr or '').strip()[:200])

    # The client id of the registration, kept in a file of the identity
    # directory: the device, its client id, and -- once zeros were refused
    # for the device and the id's bytes carried -- the word ``required``. It
    # is what the device sends from then on; without that word it sends
    # zeros, as any WireGuard device does (see warp_service.warp_reserved).
    #
    # ``ask`` answers from the file, or from Cloudflare for a device whose id
    # is not there yet: inside the container, where account.toml is and where
    # the registration talked to Cloudflare from, with the request wgcf
    # itself makes to read a device back, headers and TLS 1.2 included, since
    # the API answers a client it does not recognise with a 403. The token
    # stays in the container: it goes from the file into the request, on
    # curl's stdin and never as the argument of a process, and nowhere else;
    # what comes back is deleted once the one field has
    # been taken from it. What is kept is kept under the device id it belongs
    # to, so a client id left by an earlier account is never sent for a new
    # one. ``required`` and ``zeros`` say which of the two the device sends.
    _WARP_CLIENT_ID = r'''umask 077
dir=__DIR__
tok="$(sed -n "s/^access_token *= *['\"]\([^'\"]*\)['\"].*/\1/p" "$dir/account.toml" 2>/dev/null | head -n 1)"
id="$(sed -n "s/^device_id *= *['\"]\([^'\"]*\)['\"].*/\1/p" "$dir/account.toml" 2>/dev/null | head -n 1)"
client=""
if [ -s "$dir/client_id" ] && [ "$(head -n 1 "$dir/client_id" 2>/dev/null)" = "$id" ]; then
  client="$(sed -n 2p "$dir/client_id")"
fi
if [ "__MODE__" != ask ]; then
  if [ -z "$client" ]; then echo "no client id is kept for this account"; exit 0; fi
  printf '%s\n%s\n' "$id" "$client" > "$dir/client_id.new"
  if [ "__MODE__" = required ]; then echo required >> "$dir/client_id.new"; fi
  mv -f "$dir/client_id.new" "$dir/client_id"
  echo "device=$id"
  echo "client_id=$client"
  exit 0
fi
if [ -n "$client" ]; then echo "device=$id"; echo "client_id=$client"; exit 0; fi
if [ -z "$tok" ] || [ -z "$id" ]; then echo "account.toml has no token or no device id"; exit 0; fi
# The token goes to curl on stdin, in a config it reads: as an argument it
# would be read off the process by anything in the container while it runs.
status="$(printf 'header = "Authorization: Bearer %s"\n' "$tok" | curl -s -m 20 --http1.1 --tlsv1.2 --tls-max 1.2 -o /tmp/.warp-device.json -w '%{http_code}' -K - -H 'User-Agent: okhttp/3.12.1' -H 'CF-Client-Version: a-6.3-1922' "https://api.cloudflareclient.com/v0a1922/reg/$id" 2>/dev/null)"
client="$(grep -o '"client_id": *"[^"]*"' /tmp/.warp-device.json 2>/dev/null | head -n 1 | cut -d'"' -f4)"
rm -f /tmp/.warp-device.json
if [ -z "$client" ]; then echo "Cloudflare told no client id (http ${status:-000})"; exit 0; fi
printf '%s\n%s\n' "$id" "$client" > "$dir/client_id"
echo "device=$id"
echo "client_id=$client"
'''

    def _client_id_run(self, mode):
        """Run the client id script in ``mode``; the client id it names, ''
        when it names none. What the script says then carries the reason --
        the status Cloudflare answered with, or a file that is not the
        account's -- and never the token the request went with."""
        script = (self._WARP_CLIENT_ID
                  .replace('__DIR__', shlex.quote(self.warp_dir()))
                  .replace('__MODE__', mode))
        out, err, code = self._in_container(script, timeout=60)
        device = re.search(r'(?m)^device=(\S+)[ \t]*$', out or '')
        found = re.search(r'(?m)^client_id=(\S+)[ \t]*$', out or '')
        if not (device and found):
            logger.warning('warp identity of %s: %s: %s', self.protocol,
                           'the client id did not change' if mode != 'ask'
                           else 'no client id',
                           self._probe_detail(out, err, code))
            return ''
        return found.group(1)

    def _known_client_id(self, account):
        """The client id whose bytes the device sends, '' when it sends
        zeros: what is kept with ``account``, under the device id of that
        account and no other, and only with the word that says zeros were
        refused. No request to Cloudflare."""
        kept = (self._identity_file('client_id', quiet=True) or '').split()
        device = self._device_id(account)
        # Three words: the device, its client id, ``required``.
        if len(kept) != 3 or kept[2] != 'required' \
                or not device or kept[0] != device:
            return ''
        return kept[1]

    @staticmethod
    def _device_id(account):
        match = re.search(r"(?m)^\s*device_id\s*=\s*['\"]([0-9A-Fa-f-]{36})['\"]",
                          account or '')
        return match.group(1) if match else ''

    def warp_client_id(self):
        """The client id Cloudflare registered this device with; '' when it
        is not known.

        Kept with the identity, and asked of Cloudflare once per manager
        when it is not there: an identity registered before the panel began
        to write it down, or by wgcf alone, has none, and Cloudflare still
        tells it to whoever holds the account's token. Only a proof that
        zeros were refused asks: the answer costs a request to Cloudflare,
        and neither the status nor a tunnel that zeros carry needs it.
        """
        if not self._client_id_asked:
            self._client_id_asked = True
            self._client_id = self._client_id_run('ask')
        return self._client_id

    def warp_sends(self, required):
        """Say what the device sends from now on: the bytes of its
        registration, when ``required`` is true, or zeros. True when the
        file could say so; it cannot for a device whose client id is not
        kept."""
        return bool(self._client_id_run('required' if required else 'zeros'))

    def warp_outbound(self, timeout=None):
        """The core's WireGuard outbound for the identity kept here."""
        account, profile = self.warp_identity(timeout)
        try:
            return ws.warp_outbound(profile, account,
                                    self._known_client_id(account))
        except ws.SrvWarpError:
            # Which half is missing is all the log may say: never the files.
            logger.warning('warp identity of %s is unusable: account.toml %s, '
                           'warp0.conf %s', self.protocol,
                           'read' if account else 'missing',
                           'read' if profile else 'missing')
            raise

    def warp_bound(self):
        """Whether the live configuration egresses through the tunnel."""
        return ws.config_warp_bound(self._get_server_json() or {})

    def warp_stale(self, timeout=None):
        """(bound, stale): whether the live configuration egresses through
        the tunnel, and whether its outbound no longer is the identity on
        disk, as after a restore from backup or a new registration."""
        config = self._get_server_json(timeout)
        if config is None:
            # Unreadable is not "no tunnel": the caller must treat the live
            # state as unknown, not copy an identity that may be active.
            raise RuntimeError('Xray live config is unavailable')
        live = [item for item in config.get('outbounds') or []
                if ws.is_warp_outbound(item)]
        if not live:
            return False, False
        try:
            return True, live[0] != self.warp_outbound(timeout)
        except ws.SrvWarpError:
            # No readable identity behind a bound configuration: the tunnel
            # cannot work until the instance is bound again.
            return True, True

    def _live_config(self):
        config = self._get_server_json()
        if not config:
            raise RuntimeError('Xray live config is unavailable')
        return config

    def warp_bind(self):
        """Egress through the tunnel from now on.

        The configuration is proven with the core, installed and the restart
        watched before this returns (see _write_server_json); a core that
        does not come back gets the previous one restored.
        """
        config = self._live_config()
        ws.apply_warp_binding(config, self.warp_outbound())
        self._write_server_json(config, restart=True)

    def warp_unbind(self):
        """Egress directly again. False when nothing was bound."""
        config = self._live_config()
        if not ws.remove_warp_binding(config):
            return False
        self._write_server_json(config, restart=True)
        return True

    def warp_keep_bound(self, config):
        """A configuration on its way to the file while the instance is
        linked: the outbound, probe and rules go back in, whatever an editor
        did to them. Otherwise a pasted older configuration would drop the
        tunnel and put client traffic back on the server's own address.
        """
        ws.apply_warp_binding(config, self.warp_outbound())

    def warp_probe(self, timeout=None):
        """Whether the live core's tunnel carries traffic.

        One request through the loopback proxy, answered by Cloudflare's
        trace: ``warp=on`` only when it arrived through WARP. ``ok`` is False
        for every other answer, including none at all.
        """
        wait = int(timeout or self.WARP_PROBE_CURL)
        out, err, code = self._in_container(
            'curl -s -m %d -x http://127.0.0.1:%d %s'
            % (wait, ws.WARP_PROBE_PORT, ws.WARP_PROBE_URL),
            timeout=wait + 15)
        through, ip = ws.warp_probe_verdict(out)
        return {'ok': through, 'ip': ip, 'detail': self._probe_detail(out, err, code)}

    @staticmethod
    def _probe_detail(text, err='', code=0):
        """Why a probe said no, in a form that is safe to log: what came back
        without the address the request arrived from, its end first."""
        text = (text or err or '').strip()
        if not text:
            return 'no answer (curl exit %s)' % code
        return '; '.join(line for line in text.splitlines()
                         if not line.startswith('ip='))[-300:]

    def live_config(self):
        """A copy of the live configuration, as it is now."""
        return copy.deepcopy(self._live_config())

    def warp_restore(self, config):
        """Put ``config`` back as the live configuration. False when it is
        the live one already, so that a rollback costs no restart."""
        if self._live_config() == config:
            return False
        self._write_server_json(copy.deepcopy(config), restart=True)
        return True

    # A throwaway container from the instance's own image runs a core with
    # that one outbound and nothing else; one request goes through its
    # tunnel; the container is gone. It runs on the instance's own network
    # stack, where the live core runs: what a proof finds there is what the
    # live core will find. The first server answered "no handshake" from a
    # container on the default bridge, while a tunnel of the instance's own
    # worked on that host. The core logs at debug level, since a WireGuard
    # handshake that is not answered says nothing at any other; the lines
    # of its worker routines are left out of the detail. The configuration
    # arrives on a quoted heredoc of a script that ``run_sudo_script``
    # uploads over SFTP. The key never reaches a command line, and the log
    # never carries a key: the core does not print one.
    WARP_PROOF_LOG_LINES = 30
    WARP_PROOF_DETAIL_CHARS = 1000
    # The stamp before every line of the core's log: some 27 characters
    # each, which the lines that say something need more.
    _LOG_STAMP = re.compile(r'^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+ ')

    _WARP_IDENTITY_PROBE = """docker run --rm -i --network container:__CONTAINER__ --entrypoint="" __IMAGE__ sh -c '
umask 077
cat > /tmp/.warp-probe.json
/usr/bin/xray run -c /tmp/.warp-probe.json -format json >/tmp/.warp-probe.log 2>&1 &
core=$!
i=0
code=0
while [ "$i" -lt __TRIES__ ]; do
  curl -s -m __CURL__ -x http://127.0.0.1:__PORT__ __URL__ > /tmp/.warp-trace 2>/dev/null && break
  code=$?
  sleep 1
  i=$((i+1))
done
echo __WARP_TRACE__
cat /tmp/.warp-trace 2>/dev/null
echo __WARP_FACTS__
echo "curl=$code"
echo "core=$(kill -0 "$core" 2>/dev/null && echo running || echo dead)"
echo "endpoint=$(nslookup __HOST__ 2>/dev/null | grep -E "^Address:" | grep -v ":53$" | sed -E "s/^Address:[[:space:]]*//" | tr "\\n" " ")"
echo "resolv=$(grep -E "^nameserver" /etc/resolv.conf 2>/dev/null | tr "\\n" " ")"
echo "direct=$(curl -s -m 5 __URL__ 2>/dev/null | grep -E "^(warp|colo|loc)=" | tr "\\n" " ")"
echo "dial=$(grep -E "(dialing to|replace destination with) udp:" /tmp/.warp-probe.log 2>/dev/null | tail -n 1 | sed -E "s/.*udp://")"
echo __WARP_CORE__
tail -n __LINES__ /tmp/.warp-probe.log 2>/dev/null
echo __WARP_END__
kill "$core" 2>/dev/null
' <<'__WARP_PROBE_CONFIG__'
__CONFIG__
__WARP_PROBE_CONFIG__
"""

    @classmethod
    def _proof_sections(cls, text):
        """What the proof script printed, by the marker lines it put between
        the parts."""
        sections, name = {}, None
        for line in str(text or '').splitlines():
            if line.startswith('__WARP_') and line.endswith('__'):
                name = line[7:-2].lower()
                sections.setdefault(name, [])
            elif name:
                sections[name].append(line)
        return {key: '\n'.join(lines) for key, lines in sections.items()}

    def warp_prove_identity(self, outbound, timeout=None):
        """Prove an identity works before the live configuration changes.

        A dead identity fails here and nowhere else: had it gone into the
        live configuration, the instance would have been cut off until the
        link was undone. ``warp-out`` from a freshly registered or imported
        identity is the argument. The live core does its own handshake with
        the same identity afterwards.

        ``detail`` is what a refusal has to go on: the bytes sent in the
        reserved field, the address the core dialled, whether the container
        reaches Cloudflare without the tunnel, and the end of the core's own
        log.

        The identity is proved as it sends: zeros, as every WireGuard device
        does, unless zeros were refused for it once and the bytes of its
        registration carried. Refused, it gets one more chance with the
        other of the two, and should that carry, it is what the instance
        sends from then on. The other of zeros is not there for a device
        whose client id Cloudflare tells of to nobody.
        """
        proof = self._prove(outbound, timeout)
        if proof['ok'] or not proof['ran']:
            return proof
        other, required = self._other_bytes(outbound)
        if other is None:
            return proof
        second = self._prove(other, timeout)
        if not second['ok']:
            return {'ok': False, 'ip': '',
                    'detail': '%s | %s' % (proof['detail'], second['detail'])}
        if self.warp_sends(required):
            # Said once, where the operator's log has it: the tunnel does
            # not say which of the two it sends.
            logger.warning('warp identity of %s: %s; it sends %s from now on',
                           self.protocol,
                           'zeros were refused' if required
                           else 'the bytes of its registration were refused',
                           'the bytes of its registration' if required
                           else 'zeros')
        return second

    def _other_bytes(self, outbound):
        """The same outbound with the other bytes in the reserved field, and
        whether those are the bytes of the registration; ``(None, False)``
        when there are no other bytes to try.

        For a device that sends zeros the others are its registration's,
        which may cost a request to Cloudflare (see warp_client_id); for
        one that sends those, they are zeros.
        """
        other = copy.deepcopy(outbound)
        if other['settings'].get('reserved'):
            del other['settings']['reserved']
            return other, False
        client_id = self.warp_client_id()
        if not client_id:
            return None, False
        try:
            other['settings']['reserved'] = ws.warp_reserved(client_id)
        except ws.SrvWarpError:
            # What Cloudflare told is no client id the core can send.
            logger.warning('warp identity of %s: the client id it was told '
                           'is not three bytes', self.protocol)
            return None, False
        return other, True

    def _prove(self, outbound, timeout=None):
        """One throwaway core, one request through its tunnel, the verdict."""
        tries = int(timeout or self.WARP_PROBE_TRIES)
        attempt = self.WARP_PROBE_ATTEMPT
        probe = {'log': {'loglevel': 'debug', 'access': 'none'}, 'inbounds': [],
                 'outbounds': [], 'routing': {'rules': []}}
        ws.apply_warp_binding(probe, outbound, probe_port=ws.WARP_PROOF_PORT)
        endpoint = outbound['settings']['peers'][0]['endpoint']
        script = (self._WARP_IDENTITY_PROBE
                  .replace('__CONTAINER__', shlex.quote(self.container_name))
                  .replace('__IMAGE__', shlex.quote(self.image_name))
                  .replace('__TRIES__', str(max(1, tries)))
                  .replace('__CURL__', str(attempt))
                  .replace('__PORT__', str(ws.WARP_PROOF_PORT))
                  .replace('__URL__', shlex.quote(ws.WARP_PROBE_URL))
                  # what the tunnel's endpoint is a name of
                  .replace('__HOST__', shlex.quote(endpoint.rsplit(':', 1)[0]))
                  .replace('__LINES__', str(self.WARP_PROOF_LOG_LINES))
                  # the line on its own: the heredoc delimiter must stay
                  .replace('__CONFIG__\n', json.dumps(probe) + '\n'))
        out, err, code = self.ssh.run_sudo_script(
            script, timeout=tries * (attempt + 1) + 30)
        sections = self._proof_sections(out)
        # ``ran``: the script printed its markers. Without them nothing was
        # tried, another attempt would get as far, and the channel's own
        # words are all there is to say.
        ran = bool(sections)
        if not ran:
            return {'ok': False, 'ip': '', 'ran': False,
                    'detail': self._probe_detail(out, err, code)}
        through, ip = ws.warp_probe_verdict(sections.get('trace', ''))
        # The facts stay whole, and say what was sent; the core's log is
        # what is cut, at its start.
        facts = 'reserved=%s %s' % (outbound['settings'].get('reserved') or [0, 0, 0],
                                    ' '.join(sections.get('facts', '').split()))
        core = '; '.join(
            line for line in (self._LOG_STAMP.sub('', item.strip())
                              for item in sections.get('core', '').splitlines())
            if line and 'Routine:' not in line
            and not line.startswith('ip='))[-self.WARP_PROOF_DETAIL_CHARS:]
        detail = ' | '.join(part for part in (facts, core) if part)
        return {'ok': through, 'ip': ip, 'detail': detail, 'ran': True}
