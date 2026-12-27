"""NaiveProxy MVP backed by sing-box and Caddy.

sing-box owns authentication and per-user V2Ray counters. Caddy shares its
network namespace, terminates TLS/HTTP2 and serves the editable fallback site.
Panel metadata and cumulative traffic live outside the core configuration so a
core restart cannot erase usage or client credentials.
"""

import functools
import html
import json
import logging
import os
import re
import secrets
import shlex
import threading
import urllib.parse
from datetime import datetime, timezone

from managers.port_validation import validate_port

logger = logging.getLogger(__name__)

_LOCKS = {}
_LOCKS_GUARD = threading.Lock()
_STATS_UNSET = object()


def _lock_for(host):
    with _LOCKS_GUARD:
        return _LOCKS.setdefault(host or 'unknown', threading.RLock())


def _serialized(method):
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with _lock_for(getattr(self.ssh, 'host', '')):
            return method(self, *args, **kwargs)
    return wrapper


def _q(value):
    return shlex.quote(str(value))


def _nonnegative_int(value, field):
    if value in (None, ''):
        return None
    if isinstance(value, bool):
        raise ValueError(f'{field} must be a non-negative integer')
    try:
        result = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f'{field} must be a non-negative integer') from exc
    if result < 0 or result > 2**63 - 1:
        raise ValueError(f'{field} must be between 0 and 2^63-1')
    return result or None


class NaiveManager:
    PROTOCOL = 'naive'
    CONTAINER_NAME = 'amnezia-naive'
    CADDY_CONTAINER_NAME = 'amnezia-naive-caddy'
    IMAGE_NAME = 'amnezia-naive-sing-box:v1.14.11-with-v2ray-api'
    CADDY_IMAGE_NAME = 'caddy:2.11.9-alpine'
    GRPCURL_IMAGE_NAME = 'ghcr.io/fullstorydev/grpcurl:v1.9.4'
    BASE_DIR = '/opt/amnezia/naive'
    BUILD_DIR = f'{BASE_DIR}/build'
    DOCKERFILE_PATH = f'{BUILD_DIR}/Dockerfile'
    CONFIG_PATH = f'{BASE_DIR}/config.json'
    STATE_PATH = f'{BASE_DIR}/state.json'
    CADDYFILE_PATH = f'{BASE_DIR}/Caddyfile'
    INDEX_PATH = f'{BASE_DIR}/html/index.html'
    STATS_PROTO_PATH = f'{BASE_DIR}/stats.proto'
    DEFAULT_PORT = 443
    BOOTSTRAP_USER = 'panel-bootstrap'

    def __init__(self, ssh, protocol='naive'):
        self.ssh = ssh
        self.protocol = self.PROTOCOL
        self.container_name = self.CONTAINER_NAME
        self.caddy_container_name = self.CADDY_CONTAINER_NAME
        self.remote_dir = self.BASE_DIR

    # ---------- files, state and status ----------

    def _read_file(self, path):
        out, _, code = self.ssh.run_sudo_command(f'cat {_q(path)} 2>/dev/null')
        return out if code == 0 else ''

    def _write_file(self, path, content, mode=0o600):
        parent = path.rsplit('/', 1)[0]
        _, err, code = self.ssh.run_sudo_command(f'mkdir -p {_q(parent)}')
        if code != 0:
            raise RuntimeError(f'Could not create {parent}: {err}')
        self.ssh.upload_file_sudo(content, path, mode=mode)

    def _default_state(self, domain='', email='', port=DEFAULT_PORT):
        return {
            'version': 1,
            'domain': domain,
            'email': email,
            'port': int(port),
            'bootstrap_password': secrets.token_urlsafe(32),
            'stats_direction_version': 2,
            'clients': {},
        }

    def _read_state(self, required=False):
        raw = self._read_file(self.STATE_PATH)
        if not raw.strip():
            if required:
                raise RuntimeError('NaiveProxy state is unavailable')
            return None
        try:
            state = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise RuntimeError('NaiveProxy state is not valid JSON') from exc
        if not isinstance(state, dict) or not isinstance(state.get('clients'), dict):
            raise RuntimeError('NaiveProxy state has an invalid format')
        state.setdefault('version', 1)
        state.setdefault('port', self.DEFAULT_PORT)
        state.setdefault('bootstrap_password', secrets.token_urlsafe(32))
        for client_id, client in state['clients'].items():
            client.setdefault('name', client_id)
            client.setdefault('enabled', True)
            client.setdefault('quota', None)
            client.setdefault('dataReceivedBytes', 0)
            client.setdefault('dataSentBytes', 0)
            client.setdefault('rawReceivedBytes', 0)
            client.setdefault('rawSentBytes', 0)
            client.setdefault('creationDate', '')
        return state

    def _write_state(self, state):
        self._write_file(
            self.STATE_PATH,
            json.dumps(state, ensure_ascii=False, indent=2, allow_nan=False) + '\n')

    @staticmethod
    def _validate_domain(domain):
        domain = str(domain or '').strip().lower().rstrip('.')
        if (not domain or len(domain) > 253 or '.' not in domain
                or not re.fullmatch(r'[a-z0-9.-]+', domain)
                or any(not label or len(label) > 63 or label.startswith('-')
                       or label.endswith('-') for label in domain.split('.'))):
            raise ValueError('A valid NaiveProxy domain is required')
        return domain

    @staticmethod
    def _validate_email(email):
        email = str(email or '').strip()
        if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
            raise ValueError("A valid Let's Encrypt email is required")
        return email

    @staticmethod
    def _site_url(domain, port):
        suffix = '' if int(port) == 443 else f':{int(port)}'
        return f'https://{domain}{suffix}'

    def check_docker_installed(self):
        out, _, code = self.ssh.run_command('docker --version 2>/dev/null')
        if code != 0 or not out.strip():
            return False
        status, _, _ = self.ssh.run_command(
            'systemctl is-active docker 2>/dev/null || service docker status 2>/dev/null')
        return 'active' in status or 'running' in status.lower()

    def check_protocol_installed(self, protocol_type='naive'):
        state_fn = getattr(self.ssh, 'docker_container_state', None)
        if state_fn:
            state = state_fn(self.container_name)
            if state is not None:
                return state[0]
        out, _, _ = self.ssh.run_sudo_command(
            f"docker ps -a --filter name=^{self.container_name}$ --format '{{{{.Names}}}}'")
        return self.container_name in (out or '').splitlines()

    def check_container_running(self, protocol_type='naive'):
        state_fn = getattr(self.ssh, 'docker_container_state', None)
        if state_fn:
            core = state_fn(self.container_name)
            caddy = state_fn(self.caddy_container_name)
            if core is not None and caddy is not None:
                return bool(core[1] and caddy[1])
        script = (
            f"test \"$(docker inspect -f '{{{{.State.Running}}}}' {self.container_name} 2>/dev/null)\" = true && "
            f"test \"$(docker inspect -f '{{{{.State.Running}}}}' {self.caddy_container_name} 2>/dev/null)\" = true")
        _, _, code = self.ssh.run_sudo_command(script)
        return code == 0

    def get_port_usage(self):
        """Running state and client count for the server header IP chips."""
        running = self.check_container_running()
        clients = len(self._read_state(required=True).get('clients') or {}) if running else 0
        return {'running': running, 'clients': clients}

    def _invalidate_snapshot(self):
        fn = getattr(self.ssh, 'docker_ps_invalidate', None)
        if fn:
            try:
                fn()
            except Exception:
                pass

    def get_server_status(self, protocol_type='naive'):
        exists = self.check_protocol_installed(protocol_type)
        state = self._read_state() if exists else None
        if not state:
            state = self._default_state()
        domain = state.get('domain') or ''
        return {
            'container_exists': exists,
            'container_running': self.check_container_running(protocol_type) if exists else False,
            'clients_count': len(state.get('clients') or {}),
            'port': int(state.get('port') or self.DEFAULT_PORT),
            'domain': domain,
            'email': state.get('email'),
            'site_url': self._site_url(domain, state.get('port') or self.DEFAULT_PORT) if domain else None,
            'protocol': self.PROTOCOL,
            'base_protocol': self.PROTOCOL,
            'instance': 1,
            'container_name': self.container_name,
            'caddy_container_name': self.caddy_container_name,
        }

    # ---------- generated configuration ----------

    @staticmethod
    def _active_users(state):
        return [
            {'username': client_id, 'password': client['password']}
            for client_id, client in (state.get('clients') or {}).items()
            if client.get('enabled', True)
        ]

    def _build_singbox_config(self, state):
        users = self._active_users(state)
        stats_users = [user['username'] for user in users]
        if not users:
            users = [{
                'username': self.BOOTSTRAP_USER,
                'password': state['bootstrap_password'],
            }]
        return {
            'log': {'level': 'warn', 'timestamp': True},
            'inbounds': [{
                'type': 'naive',
                'tag': 'naive-in',
                'listen': '127.0.0.1',
                'listen_port': 8080,
                'network': 'tcp',
                'users': users,
            }],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            'experimental': {
                'v2ray_api': {
                    'listen': '127.0.0.1:8081',
                    'stats': {
                        'enabled': True,
                        'inbounds': ['naive-in'],
                        'outbounds': ['direct'],
                        'users': stats_users,
                    },
                },
            },
        }

    def _build_caddyfile(self, domain, email, port):
        domain = self._validate_domain(domain)
        email = self._validate_email(email)
        port = validate_port(port)
        authority = domain if port == 443 else f'{domain}:{port}'
        return f"""{{
    email {email}
    auto_https disable_redirects
    servers {{
        protocols h1 h2
    }}
}}

http://{domain} {{
    redir https://{authority}{{uri}} permanent
}}

{domain} {{
    @naive method CONNECT
    reverse_proxy @naive h2c://127.0.0.1:8080 {{
        # Caddy strips hop-by-hop Proxy-Authorization before proxying.
        # Restore it from the original request for sing-box authentication.
        header_up Proxy-Authorization {{http.request.header.Proxy-Authorization}}
        # Do not advertise the reverse-proxy hop to either side.
        header_up -Via
        header_down -Via
        flush_interval -1
    }}
    root * /srv
    file_server
}}

# A regular HTTP/2 CONNECT uses the destination as :authority, not the proxy
# domain. Route those requests explicitly; a host-only site block would return
# an empty 200 without ever passing authentication and traffic to sing-box.
:443 {{
    @naive method CONNECT
    handle @naive {{
        reverse_proxy h2c://127.0.0.1:8080 {{
            header_up Proxy-Authorization {{http.request.header.Proxy-Authorization}}
            header_up -Via
            header_down -Via
            flush_interval -1
        }}
    }}
    handle {{
        respond 404
    }}
}}
"""

    @staticmethod
    def _default_index(domain):
        title = html.escape(domain or 'NaiveProxy')
        return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
    body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; }}
    main {{ text-align: center; padding: 32px; }}
    h1 {{ font-size: clamp(2rem, 6vw, 4rem); margin: 0 0 12px; }}
    p {{ color: #94a3b8; }}
  </style>
</head>
<body><main><h1>Welcome</h1><p>{title}</p></main></body>
</html>
"""

    def _get_server_config(self, protocol_type='naive'):
        return self._read_file(self.CONFIG_PATH)

    def _validate_core_config(self):
        _, err, code = self.ssh.run_sudo_command(
            f'docker run --rm -v {self.BASE_DIR}:/etc/sing-box:ro '
            f'{self.IMAGE_NAME} check -c /etc/sing-box/config.json', timeout=60)
        if code != 0:
            raise ValueError(f'Invalid sing-box configuration: {err or "validation failed"}')

    def _validate_caddyfile(self):
        _, err, code = self.ssh.run_sudo_command(
            f'docker run --rm -v {self.CADDYFILE_PATH}:/etc/caddy/Caddyfile:ro '
            f'{self.CADDY_IMAGE_NAME} caddy validate '
            '--config /etc/caddy/Caddyfile --adapter caddyfile', timeout=60)
        if code != 0:
            raise ValueError(f'Invalid Caddy configuration: {err or "validation failed"}')

    def _restart_core(self):
        # Caddy may be down while the core is still forwarding traffic. Always
        # try the final read: a stopped core simply makes the stats query fail.
        self._collect_stats(self._read_state(required=True))
        _, err, code = self.ssh.run_sudo_command(f'docker restart {self.container_name}', timeout=60)
        if code != 0:
            self._invalidate_snapshot()
            raise RuntimeError(f'Could not restart sing-box: {err}')
        # Caddy shares the core network namespace and must be restarted after
        # it. Otherwise the fallback site and TLS endpoint stay disconnected
        # from the new sing-box network namespace until a manual restart.
        _, err, code = self.ssh.run_sudo_command(
            f'docker restart {self.caddy_container_name}', timeout=60)
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(f'Could not restart Caddy: {err}')

    def _apply_state(self, state, restart=True):
        old = self._get_server_config()
        config = self._build_singbox_config(state)
        self._write_file(self.CONFIG_PATH, json.dumps(config, indent=2) + '\n')
        try:
            self._validate_core_config()
        except Exception:
            if old:
                self._write_file(self.CONFIG_PATH, old)
            raise
        self._write_state(state)
        if restart and self.check_protocol_installed():
            self._restart_core()

    def save_server_config(self, protocol_type='naive', config_text=''):
        """Apply advanced JSON edits while retaining managed users and stats."""
        state = self._read_state(required=True)
        try:
            candidate = json.loads(config_text)
        except (TypeError, ValueError) as exc:
            raise ValueError(f'Invalid JSON configuration: {exc}') from exc
        if not isinstance(candidate, dict):
            raise ValueError('sing-box configuration must be a JSON object')
        managed = self._build_singbox_config(state)
        inbounds = candidate.get('inbounds')
        if not isinstance(inbounds, list) or not any(
                isinstance(item, dict) and item.get('type') == 'naive' for item in inbounds):
            raise ValueError('The Naive inbound must be preserved')
        for index, inbound in enumerate(inbounds):
            if isinstance(inbound, dict) and inbound.get('type') == 'naive':
                inbounds[index] = managed['inbounds'][0]
        candidate['experimental'] = managed['experimental']
        old = self._get_server_config()
        self._write_file(self.CONFIG_PATH, json.dumps(candidate, indent=2) + '\n')
        try:
            self._validate_core_config()
            self._restart_core()
        except Exception:
            if old:
                self._write_file(self.CONFIG_PATH, old)
                self.ssh.run_sudo_command(f'docker restart {self.container_name} || true')
                self.ssh.run_sudo_command(f'docker restart {self.caddy_container_name} || true')
            raise
        return True

    # ---------- installation and fallback site ----------

    def _start_containers(self, port):
        self.ssh.run_sudo_command(f'docker rm -fv {self.caddy_container_name} || true')
        self.ssh.run_sudo_command(f'docker rm -fv {self.container_name} || true')
        core_cmd = (
            f'docker run -d --restart always --name {self.container_name} '
            f'-p 80:80/tcp -p {int(port)}:443/tcp '
            f'-v {self.BASE_DIR}:/etc/sing-box:ro '
            f'{self.IMAGE_NAME} run -c /etc/sing-box/config.json')
        _, err, code = self.ssh.run_sudo_command(core_cmd, timeout=60)
        if code != 0:
            raise RuntimeError(f'Failed to start sing-box: {err}')
        caddy_cmd = (
            f'docker run -d --restart always --name {self.caddy_container_name} '
            f'--network container:{self.container_name} '
            f'-v {self.BASE_DIR}/caddy/data:/data '
            f'-v {self.BASE_DIR}/caddy/config:/config '
            f'-v {self.CADDYFILE_PATH}:/etc/caddy/Caddyfile:ro '
            f'-v {self.BASE_DIR}/html:/srv:ro '
            f'{self.CADDY_IMAGE_NAME} caddy run --config /etc/caddy/Caddyfile --adapter caddyfile')
        _, err, code = self.ssh.run_sudo_command(caddy_cmd, timeout=60)
        if code != 0:
            self.ssh.run_sudo_command(f'docker rm -fv {self.container_name} || true')
            raise RuntimeError(f'Failed to start Caddy: {err}')

    def _build_core_image(self):
        """Build the official core with its optional V2Ray Stats API enabled."""
        dockerfile_path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                       'protocol_naive', 'Dockerfile')
        with open(dockerfile_path, encoding='utf-8') as source:
            self._write_file(self.DOCKERFILE_PATH, source.read())
        _, err, code = self.ssh.run_sudo_command(
            f'docker build --pull -t {self.IMAGE_NAME} {self.BUILD_DIR}', timeout=900)
        if code != 0:
            raise RuntimeError(f'Failed to build sing-box with V2Ray Stats API: {err}')

    def install_protocol(self, protocol_type='naive', port=None, domain=None, email=None):
        try:
            previous = self._read_state() or self._default_state()
            domain = self._validate_domain(domain or previous.get('domain'))
            email = self._validate_email(email or previous.get('email'))
            port = validate_port(previous.get('port') if port is None else port)
            if port == 80:
                raise ValueError("Port 80 is reserved for Let's Encrypt validation")
            previous.update(domain=domain, email=email, port=port)
            for image in (self.CADDY_IMAGE_NAME, self.GRPCURL_IMAGE_NAME):
                _, err, code = self.ssh.run_sudo_command(f'docker pull {image}', timeout=300)
                if code != 0:
                    raise RuntimeError(f'Failed to pull {image}: {err}')
            self.ssh.run_sudo_command(
                f'mkdir -p {self.BASE_DIR}/html {self.BASE_DIR}/caddy/data {self.BASE_DIR}/caddy/config')
            self._write_file(self.CADDYFILE_PATH, self._build_caddyfile(domain, email, port))
            self._validate_caddyfile()
            if not self._read_file(self.INDEX_PATH):
                self._write_file(self.INDEX_PATH, self._default_index(domain), mode=0o644)
            proto_path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                      'protocol_naive', 'stats.proto')
            with open(proto_path, encoding='utf-8') as source:
                self._write_file(self.STATS_PROTO_PATH, source.read())
            self._build_core_image()
            self._apply_state(previous, restart=False)
            self._start_containers(port)
            return {
                'status': 'success',
                'protocol': self.PROTOCOL,
                'base_protocol': self.PROTOCOL,
                'instance': 1,
                'container_name': self.container_name,
                'caddy_container_name': self.caddy_container_name,
                'port': port,
                'domain': domain,
                'email': email,
                'site_url': self._site_url(domain, port),
                'message': 'NaiveProxy (sing-box) installed',
                'log': [
                    f'sing-box: {self.IMAGE_NAME}',
                    f'Caddy: {self.CADDY_IMAGE_NAME}',
                    f'NaiveProxy HTTPS endpoint: {domain}:{port}/TCP',
                    'Port 80/TCP is used for ACME HTTP-01 validation',
                    'HTTP/3/QUIC is disabled in this MVP',
                ],
            }
        finally:
            self._invalidate_snapshot()

    def remove_container(self, protocol_type='naive'):
        try:
            self.ssh.run_sudo_command(f'docker rm -fv {self.caddy_container_name} || true')
            self.ssh.run_sudo_command(f'docker rm -fv {self.container_name} || true')
            self.ssh.run_sudo_command(f'rm -rf {self.BASE_DIR}')
            return True
        finally:
            self._invalidate_snapshot()

    def start_containers(self):
        _, err, code = self.ssh.run_sudo_command(f'docker start {self.container_name}')
        if code == 0:
            _, err, code = self.ssh.run_sudo_command(f'docker start {self.caddy_container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to start NaiveProxy')

    def stop_containers(self):
        self._collect_stats(self._read_state(required=True))
        self.ssh.run_sudo_command(f'docker stop {self.caddy_container_name}')
        _, err, code = self.ssh.run_sudo_command(f'docker stop {self.container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to stop NaiveProxy')

    def restart_containers(self):
        self._collect_stats(self._read_state(required=True))
        _, err, code = self.ssh.run_sudo_command(f'docker restart {self.container_name}')
        if code == 0:
            _, err, code = self.ssh.run_sudo_command(f'docker restart {self.caddy_container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to restart NaiveProxy')

    def get_site_index(self, protocol_type='naive'):
        return self._read_file(self.INDEX_PATH)

    def save_site_index(self, protocol_type='naive', html=''):
        self._write_file(self.INDEX_PATH, html or '', mode=0o644)
        return True

    # ---------- V2Ray statistics and cumulative usage ----------

    def _query_stats(self):
        payload = json.dumps({'patterns': ['user>>>'], 'reset': False}, separators=(',', ':'))
        cmd = (
            f'docker run --rm --user root --network container:{self.container_name} '
            f'-v {self.STATS_PROTO_PATH}:/proto/stats.proto:ro '
            f'{self.GRPCURL_IMAGE_NAME} -plaintext '
            '-import-path /proto -proto stats.proto '
            f'-d {_q(payload)} 127.0.0.1:8081 '
            'v2ray.core.app.stats.command.StatsService/QueryStats')
        out, err, code = self.ssh.run_sudo_command(cmd, timeout=30)
        if code != 0:
            logger.warning('NaiveProxy statistics unavailable: %s', (err or '').strip()[:200])
            return None
        try:
            response = json.loads(out)
            entries = response.get('stat') or []
            if not isinstance(entries, list):
                return None
            stats = {}
            pattern = re.compile(r'^user>>>(.*?)>>>traffic>>>(uplink|downlink)$')
            for entry in entries:
                match = pattern.fullmatch(str(entry.get('name') or ''))
                if not match:
                    continue
                value = entry.get('value', 0)
                if isinstance(value, bool):
                    return None
                value = int(value or 0)
                if value < 0:
                    return None
                bucket = stats.setdefault(match.group(1), {'rx': 0, 'tx': 0})
                # Panel rx/tx are from the server's perspective: a client's
                # uplink is server-received traffic; its downlink is server-sent.
                bucket['rx' if match.group(2) == 'uplink' else 'tx'] = value
            return stats
        except (TypeError, ValueError, AttributeError):
            logger.warning('NaiveProxy statistics response is malformed')
            return None

    def _collect_stats(self, state, stats=_STATS_UNSET):
        """Fold raw core counters into persistent totals; never zero on error."""
        if not state:
            return False
        if stats is _STATS_UNSET:
            stats = self._query_stats()
        if stats is None:
            return False
        changed = False
        if state.get('stats_direction_version') != 2:
            # Before direction version 2, raw and cumulative downlink/uplink
            # values were stored under the opposite panel direction. Swap both
            # pairs once so historical totals and the next delta stay correct.
            for client in (state.get('clients') or {}).values():
                for received_key, sent_key in (
                        ('dataReceivedBytes', 'dataSentBytes'),
                        ('rawReceivedBytes', 'rawSentBytes')):
                    client[received_key], client[sent_key] = (
                        client.get(sent_key), client.get(received_key))
            state['stats_direction_version'] = 2
            changed = True
        now = datetime.now(timezone.utc).isoformat()
        for client_id, client in (state.get('clients') or {}).items():
            # Disabled users are still present in the old core until the
            # pending restart: collect their final deltas too. Afterwards an
            # absent counter simply resets the raw baseline, not the total.
            current = stats.get(client_id, {'rx': 0, 'tx': 0})
            for total_key, raw_key, current_key in (
                    ('dataReceivedBytes', 'rawReceivedBytes', 'rx'),
                    ('dataSentBytes', 'rawSentBytes', 'tx')):
                previous_raw = int(client.get(raw_key) or 0)
                raw = current[current_key]
                delta = raw - previous_raw if raw >= previous_raw else raw
                if delta:
                    client[total_key] = int(client.get(total_key) or 0) + delta
                    client['lastSeen'] = now
                    changed = True
                if previous_raw != raw:
                    client[raw_key] = raw
                    changed = True
            client['traffic_valid'] = True
            client['statsUpdatedAt'] = now
        self._write_state(state)
        return changed

    @staticmethod
    def _format_bytes(value):
        value = int(value or 0)
        units = ('B', 'KB', 'MB', 'GB', 'TB', 'PB')
        amount = float(value)
        for unit in units:
            if amount < 1024 or unit == units[-1]:
                return f'{amount:.2f} {unit}' if unit != 'B' else f'{value} B'
            amount /= 1024

    # ---------- clients, links and quotas ----------

    @staticmethod
    def _client_id(name):
        base = re.sub(r'[^a-zA-Z0-9_.-]', '', str(name or '').replace(' ', '_'))[:64]
        return base or f'user_{secrets.token_hex(4)}'

    @staticmethod
    def _quota(params):
        return _nonnegative_int(params.get('naive_quota'), 'naive_quota')

    @_serialized
    def get_clients(self, protocol_type='naive'):
        state = self._read_state(required=True)
        stats = self._query_stats()
        stats_valid = stats is not None
        if stats_valid:
            self._collect_stats(state, stats=stats)
        disabled = []
        clients = []
        for client_id, client in state['clients'].items():
            quota = _nonnegative_int(client.get('quota'), 'quota')
            received = int(client.get('dataReceivedBytes') or 0)
            sent = int(client.get('dataSentBytes') or 0)
            enabled = bool(client.get('enabled', True))
            if enabled and quota is not None and received + sent >= quota:
                client['enabled'] = enabled = False
                disabled.append(client_id)
            user_data = {
                'clientName': client.get('name') or client_id,
                'creationDate': client.get('creationDate') or '',
                'enabled': enabled,
                'naive_quota': quota,
                'quota': quota,
                'dataReceivedBytes': received,
                'dataSentBytes': sent,
                'dataReceived': self._format_bytes(received),
                'dataSent': self._format_bytes(sent),
                'traffic_valid': stats_valid,
            }
            if client.get('lastSeen'):
                user_data['lastSeen'] = client['lastSeen']
            clients.append({
                'clientId': client_id,
                'clientName': client.get('name') or client_id,
                'enabled': enabled,
                'creationDate': client.get('creationDate') or '',
                'userData': user_data,
            })
        if disabled:
            self._apply_state(state, restart=True)
        return clients

    def _client_link(self, state, client_id, client, server_host, port,
                     public_port=None, public_host=None):
        domain = public_host or state.get('domain') or server_host
        endpoint_port = public_port or state.get('port') or port or self.DEFAULT_PORT
        username = urllib.parse.quote(client_id, safe='')
        password = urllib.parse.quote(str(client['password']), safe='')
        name = urllib.parse.quote(str(client.get('name') or client_id), safe='')
        return f'naive+https://{username}:{password}@{domain}:{int(endpoint_port)}#{name}'

    def get_client_config(self, protocol_type='naive', client_id='', server_host='', port='',
                          public_port=None, **kwargs):
        state = self._read_state(required=True)
        client = state['clients'].get(client_id)
        if not client:
            return None
        return self._client_link(
            state, client_id, client, server_host, port, public_port,
            public_host=kwargs.get('public_host'))

    @_serialized
    def add_client(self, protocol_type='naive', name='', server_host='', port='',
                   public_port=None, **kwargs):
        state = self._read_state(required=True)
        client_id = self._client_id(name)
        base = client_id
        suffix = 1
        while client_id in state['clients'] or client_id == self.BOOTSTRAP_USER:
            client_id = f'{base}_{suffix}'
            suffix += 1
        quota = self._quota(kwargs)
        client = {
            'name': str(name or client_id),
            'password': str(kwargs.get('secret') or secrets.token_urlsafe(24)),
            'enabled': True,
            'quota': quota,
            'creationDate': datetime.now(timezone.utc).isoformat(),
            'dataReceivedBytes': 0,
            'dataSentBytes': 0,
            'rawReceivedBytes': 0,
            'rawSentBytes': 0,
        }
        state['clients'][client_id] = client
        self._apply_state(state, restart=True)
        link = self._client_link(
            state, client_id, client, server_host, port, public_port,
            public_host=kwargs.get('public_host'))
        return {'client_id': client_id, 'config': link, 'vpn_link': link}

    @_serialized
    def edit_client(self, protocol_type='naive', client_id='', new_params=None):
        state = self._read_state(required=True)
        client = state['clients'].get(client_id)
        if not client:
            raise RuntimeError('Client not found')
        params = new_params or {}
        if 'naive_quota' in params:
            client['quota'] = self._quota(params)
        if params.get('secret'):
            client['password'] = str(params['secret'])
        self._apply_state(state, restart=True)
        return {'status': 'success'}

    @_serialized
    def toggle_client(self, protocol_type='naive', client_id='', enable=True, **kwargs):
        state = self._read_state(required=True)
        client = state['clients'].get(client_id)
        if not client:
            raise RuntimeError('Client not found')
        if enable and client.get('quota'):
            used = int(client.get('dataReceivedBytes') or 0) + int(client.get('dataSentBytes') or 0)
            if used >= int(client['quota']):
                raise RuntimeError('Client quota is exhausted; increase or remove the quota first')
        client['enabled'] = bool(enable)
        self._apply_state(state, restart=True)
        return {'status': 'success'}

    @_serialized
    def remove_client(self, protocol_type='naive', client_id=''):
        state = self._read_state(required=True)
        if client_id not in state['clients']:
            raise RuntimeError('Client not found')
        del state['clients'][client_id]
        self._apply_state(state, restart=True)
        return True

    @_serialized
    def rename_client(self, protocol_type='naive', client_id='', new_name=''):
        state = self._read_state(required=True)
        client = state['clients'].get(client_id)
        if not client:
            raise RuntimeError('Client not found')
        client['name'] = str(new_name or client_id)
        self._write_state(state)
        return {'status': 'success', 'name': client['name']}
