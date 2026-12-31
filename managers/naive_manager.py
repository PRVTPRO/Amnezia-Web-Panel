"""NaiveProxy MVP backed by sing-box and Caddy.

sing-box owns authentication and per-user V2Ray counters. Caddy shares its
network namespace, terminates TLS/HTTP2 and serves the editable fallback site.
Panel metadata and cumulative traffic live outside the core configuration so a
core restart cannot erase usage or client credentials.
"""

import copy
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

from managers.awg_manager import AWGManager
from managers.port_validation import validate_port
from managers import singbox_warp
import warp_service as ws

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
    BUILD_LOG_PATH = f'{BUILD_DIR}/build.log'
    CONFIG_PATH = f'{BASE_DIR}/config.json'
    STATE_PATH = f'{BASE_DIR}/state.json'
    CADDYFILE_PATH = f'{BASE_DIR}/Caddyfile'
    INDEX_PATH = f'{BASE_DIR}/html/index.html'
    STATS_PROTO_PATH = f'{BASE_DIR}/stats.proto'
    DEFAULT_PORT = 443
    BOOTSTRAP_USER = 'panel-bootstrap'

    def __init__(self, ssh, protocol='naive'):
        if protocol not in (None, '', self.PROTOCOL):
            raise ValueError('NaiveProxy supports only the canonical naive protocol key')
        self.ssh = ssh
        self.protocol = self.PROTOCOL
        self.container_name = self.CONTAINER_NAME
        self.caddy_container_name = self.CADDY_CONTAINER_NAME
        self.remote_dir = self.BASE_DIR
        self._warp_client_id_value = ''
        self._warp_client_id_value_asked = False

    def _container_name(self, protocol=None):
        return self.container_name

    def _config_path(self, protocol=None):
        return self.CONFIG_PATH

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

    def _remove_file(self, path):
        self.ssh.run_sudo_command(f'rm -f {_q(path)}')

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

    PRIVATE_ROUTE_RULES = (
        {'action': 'resolve'},
        {'ip_is_private': True, 'action': 'reject'},
        {'domain': ['localhost'], 'action': 'reject'},
        {'domain_suffix': ['.localhost', '.local', '.internal', '.home.arpa'],
         'action': 'reject'},
    )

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
            'dns': {'servers': [{'type': 'local', 'tag': 'panel-dns'}]},
            'inbounds': [{
                'type': 'naive',
                'tag': 'naive-in',
                'listen': '127.0.0.1',
                'listen_port': 8080,
                'network': 'tcp',
                'users': users,
            }],
            'outbounds': [{'type': 'direct', 'tag': 'direct'}],
            'route': {
                'default_domain_resolver': {'server': 'panel-dns'},
                'rules': copy.deepcopy(list(self.PRIVATE_ROUTE_RULES)),
            },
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

    @classmethod
    def _ensure_private_rules(cls, config):
        """Keep the private-address reject rules ahead of operator rules."""
        route = config.get('route')
        if not isinstance(route, dict):
            route = {}
        rules = route.get('rules')
        if not isinstance(rules, list):
            rules = []
        managed = list(cls.PRIVATE_ROUTE_RULES)
        kept = [rule for rule in rules if rule not in managed]
        route['rules'] = copy.deepcopy(managed) + kept
        dns = config.get('dns')
        if not isinstance(dns, dict) or not dns.get('servers'):
            config['dns'] = {'servers': [{'type': 'local', 'tag': 'panel-dns'}]}
            route.setdefault('default_domain_resolver',
                             {'server': 'panel-dns'})
        config['route'] = route

    def _merge_live_config(self, live, state):
        """Update only panel-managed fields, keeping operator edits."""
        config = copy.deepcopy(live)
        managed = self._build_singbox_config(state)
        if not isinstance(config.get('log'), dict):
            config['log'] = copy.deepcopy(managed['log'])
        inbounds = config.get('inbounds')
        if not isinstance(inbounds, list):
            inbounds = []
        managed_inbound = copy.deepcopy(managed['inbounds'][0])
        replaced = False
        merged_inbounds = []
        for item in inbounds:
            if isinstance(item, dict) and item.get('type') == 'naive':
                if replaced:
                    continue
                merged = copy.deepcopy(item)
                merged.update(managed_inbound)
                merged_inbounds.append(merged)
                replaced = True
            else:
                merged_inbounds.append(item)
        if not replaced:
            merged_inbounds.insert(0, managed_inbound)
        config['inbounds'] = merged_inbounds

        experimental = config.get('experimental')
        if not isinstance(experimental, dict):
            experimental = {}
        v2ray_api = experimental.get('v2ray_api')
        managed_v2 = copy.deepcopy(managed['experimental']['v2ray_api'])
        if isinstance(v2ray_api, dict):
            merged_v2 = copy.deepcopy(v2ray_api)
            merged_v2.update(managed_v2)
            experimental['v2ray_api'] = merged_v2
        else:
            experimental['v2ray_api'] = managed_v2
        config['experimental'] = experimental

        if not isinstance(config.get('outbounds'), list) or not config['outbounds']:
            config['outbounds'] = copy.deepcopy(managed['outbounds'])
        dns = config.get('dns')
        if not isinstance(dns, dict) or not dns.get('servers'):
            config['dns'] = copy.deepcopy(managed['dns'])
        self._ensure_private_rules(config)

        if ws.config_warp_managed(live):
            panel_outbound = next(
                (item for key in ('endpoints', 'outbounds')
                 for item in live.get(key) or []
                 if ws.is_warp_outbound(item)), None)
            if panel_outbound is not None:
                singbox_warp.apply_warp_binding(
                    config, copy.deepcopy(panel_outbound))
        return config

    def _config_for_apply(self, state, old_text):
        if not old_text or not old_text.strip():
            return self._build_singbox_config(state)
        try:
            live = json.loads(old_text)
        except (TypeError, ValueError) as exc:
            raise RuntimeError('NaiveProxy config is not valid JSON') from exc
        if not isinstance(live, dict):
            raise RuntimeError('NaiveProxy config must be a JSON object')
        return self._merge_live_config(live, state)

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

    @_serialized
    def _get_server_config(self, protocol_type='naive'):
        return self._read_file(self.CONFIG_PATH)

    def _get_server_json(self, timeout=None):
        out, _, code = self.ssh.run_sudo_command(
            f'docker exec {self.container_name} cat {self.CONFIG_PATH}',
            timeout=timeout or 60)
        if code != 0:
            out, _, code = self.ssh.run_sudo_command(
                f'cat {self.CONFIG_PATH}', timeout=timeout or 60)
        if code != 0 or not (out or '').strip():
            return None
        try:
            config = json.loads(out)
        except (TypeError, ValueError) as exc:
            raise RuntimeError('NaiveProxy live config is not valid JSON') from exc
        return config if isinstance(config, dict) else None

    def _live_config(self):
        config = self._get_server_json()
        if config is None:
            raise RuntimeError('NaiveProxy live config is unavailable')
        return config

    @_serialized
    def _write_server_json(self, config, restart=True):
        old = self._get_server_config()
        self._write_file(self.CONFIG_PATH, json.dumps(config, indent=2) + '\n')
        try:
            self._validate_core_config()
            if restart:
                self._restart_core()
        except Exception:
            if old:
                self._write_file(self.CONFIG_PATH, old)
                if restart:
                    self.ssh.run_sudo_command(
                        f'docker restart {self.container_name} || true')
                    self.ssh.run_sudo_command(
                        f'docker restart {self.caddy_container_name} || true')
            raise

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

    def _restart_containers_best_effort(self):
        self.ssh.run_sudo_command(
            f'docker restart {self.container_name} || true')
        self.ssh.run_sudo_command(
            f'docker restart {self.caddy_container_name} || true')

    @_serialized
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
        self._reset_raw_baselines()

    @_serialized
    def _apply_state(self, state, restart=True):
        old_config = self._get_server_config()
        old_state = self._read_file(self.STATE_PATH)
        config = self._config_for_apply(state, old_config)
        self._write_file(self.CONFIG_PATH, json.dumps(config, indent=2) + '\n')
        try:
            self._validate_core_config()
        except Exception:
            if old_config:
                self._write_file(self.CONFIG_PATH, old_config)
            else:
                self._remove_file(self.CONFIG_PATH)
            raise
        try:
            self._write_state(state)
            if restart and self.check_protocol_installed():
                self._restart_core()
        except Exception:
            if old_config:
                self._write_file(self.CONFIG_PATH, old_config)
            else:
                self._remove_file(self.CONFIG_PATH)
            if old_state:
                self._write_file(self.STATE_PATH, old_state)
            else:
                self._remove_file(self.STATE_PATH)
            if restart and self.check_protocol_installed():
                self._restart_containers_best_effort()
            raise

    @_serialized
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
        self._ensure_private_rules(candidate)
        live = self._get_server_json()
        if live and ws.config_warp_managed(live):
            self.warp_keep_bound(candidate)
        self._write_server_json(candidate, restart=True)
        return True

    # ---------- installation and fallback site ----------

    def _container_exists(self, name):
        _, _, code = self.ssh.run_sudo_command(
            f'docker inspect {name} >/dev/null 2>&1')
        return code == 0

    def _container_running(self, name):
        out, _, code = self.ssh.run_sudo_command(
            f"docker inspect -f '{{{{.State.Running}}}}' {name}")
        return code == 0 and (out or '').strip().lower() == 'true'

    def _restore_previous_containers(self, previous):
        for name, backup, _running in reversed(previous):
            _, err, code = self.ssh.run_sudo_command(
                f'docker rename {backup} {name}')
            if code != 0:
                logger.error('Could not restore previous container %s: %s',
                             name, err)
        flags = {name: running for name, _backup, running in previous}
        for name in (self.container_name, self.caddy_container_name):
            if flags.get(name):
                self.ssh.run_sudo_command(
                    f'docker start {name} >/dev/null 2>&1 || true')

    def _start_containers(self, port, ingress_ip=None):
        nonce = secrets.token_hex(4)
        previous = []
        for name in (self.caddy_container_name, self.container_name):
            if not self._container_exists(name):
                continue
            running = self._container_running(name)
            backup = f'{name}-prev-{nonce}'
            self.ssh.run_sudo_command(
                f'docker stop {name} >/dev/null 2>&1 || true')
            _, err, code = self.ssh.run_sudo_command(
                f'docker rename {name} {backup}')
            if code != 0:
                self._restore_previous_containers(previous)
                raise RuntimeError(
                    f'Failed to prepare {name} for replacement: {err}')
            previous.append((name, backup, running))
        bind = f'{ingress_ip}:' if ingress_ip else ''
        http_mapping = shlex.quote(f'{bind}80:80/tcp')
        https_mapping = shlex.quote(f'{bind}{int(port)}:443/tcp')
        core_cmd = (
            f'docker run -d --restart always --name {self.container_name} '
            f'-p {http_mapping} -p {https_mapping} '
            f'-v {self.BASE_DIR}:/etc/sing-box:ro '
            # The WARP contour registers through docker exec at this host path.
            # Keep it identical inside the core container, as for Xray.
            f'-v {self.BASE_DIR}:{self.BASE_DIR} '
            f'{self.IMAGE_NAME} run -c /etc/sing-box/config.json')
        try:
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
                raise RuntimeError(f'Failed to start Caddy: {err}')
        except Exception:
            self.ssh.run_sudo_command(
                f'docker rm -fv {self.caddy_container_name} || true')
            self.ssh.run_sudo_command(
                f'docker rm -fv {self.container_name} || true')
            self._restore_previous_containers(previous)
            raise
        for _name, backup, _running in previous:
            self.ssh.run_sudo_command(f'docker rm -fv {backup} || true')
        self._reset_raw_baselines()

    def _build_core_image(self):
        """Build the official core with its optional V2Ray Stats API enabled."""
        dockerfile_path = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                       'protocol_naive', 'Dockerfile')
        with open(dockerfile_path, encoding='utf-8') as source:
            self._write_file(self.DOCKERFILE_PATH, source.read())
        # Legacy Docker writes build progress to stdout and compiler errors to
        # stderr. Keep one complete log and return only its useful tail;
        # showing stderr alone hides the actual go build failure on some hosts.
        # Do not pass --progress=plain: legacy Docker rejects it before build.
        log = _q(self.BUILD_LOG_PATH)
        command = (
            f'docker build --pull -t {self.IMAGE_NAME} {self.BUILD_DIR} '
            f'> {log} 2>&1; build_code=$?; '
            f'tail -n 160 {log}; exit "$build_code"')
        out, err, code = self.ssh.run_sudo_command(command, timeout=900)
        if code != 0:
            detail = '\n'.join(part for part in (out, err) if part).strip()
            message = 'Failed to build sing-box with V2Ray Stats API'
            if detail:
                message += f': {detail}'
            raise RuntimeError(
                f'{message}\nFull build log: {self.BUILD_LOG_PATH}')

    @_serialized
    def install_protocol(self, protocol_type='naive', port=None, domain=None, email=None,
                         ingress_ip=None):
        old_state = self._read_file(self.STATE_PATH)
        old_config = self._get_server_config()
        old_caddyfile = self._read_file(self.CADDYFILE_PATH)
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
            # Match Xray and AWG: load tcp_bbr and persist BBR + fq. The shared
            # routine also applies NaiveProxy's HTTP/2 wmem and slow-start
            # recommendations when the kernel supports BBR.
            AWGManager(self.ssh).setup_host_tuning()
            self._build_core_image()
            self._apply_state(previous, restart=False)
            self._start_containers(port, ingress_ip=ingress_ip)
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
                    'Host network tuning: BBR + fq and HTTP/2 TCP tuning',
                    'HTTP/3/QUIC is disabled in this MVP',
                ],
            }
        except Exception:
            # Restore the previous configuration and state; containers that
            # existed before this attempt were restored by _start_containers.
            if old_config:
                self._write_file(self.CONFIG_PATH, old_config)
            else:
                self._remove_file(self.CONFIG_PATH)
            if old_state:
                self._write_file(self.STATE_PATH, old_state)
            else:
                self._remove_file(self.STATE_PATH)
            if old_caddyfile:
                self._write_file(self.CADDYFILE_PATH, old_caddyfile)
            if old_state and self.check_protocol_installed():
                self._restart_containers_best_effort()
            raise
        finally:
            self._invalidate_snapshot()

    def _current_ingress_ip(self):
        out, _, code = self.ssh.run_sudo_command(
            f'docker port {self.container_name} 443/tcp')
        if code != 0 or not (out or '').strip():
            return None
        for line in out.splitlines():
            host = line.strip().rpartition(':')[0].strip('[]')
            if host and host not in ('0.0.0.0', '::', '*'):
                return host
        return None

    @_serialized
    def recreate_container(self, ingress_ip=None):
        """Recreate both containers with the saved configuration and port binding.

        Caddy shares the core network namespace, so it must be recreated after
        the core rather than merely restarted. If publishing on the requested
        address fails, restore both containers to their previous binding
        instead of leaving a previously working endpoint down or widening it.
        """
        state = self._read_state(required=True)
        port = validate_port(state.get('port') or self.DEFAULT_PORT)
        previous_ingress = self._current_ingress_ip()
        self._collect_stats(state)
        try:
            try:
                self._start_containers(port, ingress_ip=ingress_ip)
            except Exception as exc:
                if not ingress_ip:
                    raise
                try:
                    if previous_ingress:
                        self._start_containers(port, ingress_ip=previous_ingress)
                    else:
                        self._start_containers(port)
                except Exception as restore_exc:
                    where = (f'the previous-binding restore on {previous_ingress}'
                             if previous_ingress else 'the unbound restore')
                    raise RuntimeError(
                        f'Failed to publish NaiveProxy on {ingress_ip} ({exc}); '
                        f'{where} also failed ({restore_exc})') from exc
                where = (f'with the previous binding {previous_ingress}'
                         if previous_ingress else 'without the binding')
                raise RuntimeError(
                    f'Failed to publish NaiveProxy on {ingress_ip} ({exc}) - '
                    f'both containers were restored {where}') from exc
            return {'port': port}
        finally:
            self._invalidate_snapshot()

    @_serialized
    def remove_container(self, protocol_type='naive'):
        try:
            self.ssh.run_sudo_command(f'docker rm -fv {self.caddy_container_name} || true')
            self.ssh.run_sudo_command(f'docker rm -fv {self.container_name} || true')
            self.ssh.run_sudo_command(f'rm -rf {self.BASE_DIR}')
            return True
        finally:
            self._invalidate_snapshot()

    @_serialized
    def start_containers(self):
        _, err, code = self.ssh.run_sudo_command(f'docker start {self.container_name}')
        if code == 0:
            _, err, code = self.ssh.run_sudo_command(f'docker start {self.caddy_container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to start NaiveProxy')
        self._reset_raw_baselines()

    @_serialized
    def stop_containers(self):
        self._collect_stats(self._read_state(required=True))
        self.ssh.run_sudo_command(f'docker stop {self.caddy_container_name}')
        _, err, code = self.ssh.run_sudo_command(f'docker stop {self.container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to stop NaiveProxy')

    @_serialized
    def restart_containers(self):
        self._collect_stats(self._read_state(required=True))
        _, err, code = self.ssh.run_sudo_command(f'docker restart {self.container_name}')
        if code == 0:
            _, err, code = self.ssh.run_sudo_command(f'docker restart {self.caddy_container_name}')
        self._invalidate_snapshot()
        if code != 0:
            raise RuntimeError(err or 'Failed to restart NaiveProxy')
        self._reset_raw_baselines()

    def get_site_index(self, protocol_type='naive'):
        return self._read_file(self.INDEX_PATH)

    def save_site_index(self, protocol_type='naive', html=''):
        self._write_file(self.INDEX_PATH, html or '', mode=0o644)
        return True

    # ---------- Cloudflare WARP through the sing-box core ----------

    WARP_PROBE_CURL = 12
    WARP_PROBE_TRIES = 8
    WARP_PROBE_ATTEMPT = 6
    WARP_PROOF_LOG_LINES = 30
    WARP_PROOF_DETAIL_CHARS = 1000

    def warp_dir(self):
        return f'{self.BASE_DIR}/warp'

    def _in_container(self, script, timeout=60):
        return self.ssh.run_sudo_command(
            'docker exec %s sh -c %s' % (
                shlex.quote(self.container_name), shlex.quote(str(script))),
            timeout=timeout)

    def _identity_file(self, name, quiet=False, timeout=None):
        path = shlex.quote(f'{self.warp_dir()}/{name}')
        inside = f'docker exec {shlex.quote(self.container_name)} cat {path}'
        refused = []
        for command in (inside, f'cat {path}'):
            out, err, code = self.ssh.run_sudo_command(
                command, timeout=timeout or 60)
            if code == 0 and (out or '').strip():
                return out.strip()
            refused.append(((err or '').strip()
                            or ('empty' if code == 0 else f'exit {code}'))[:120])
            if 'No such file' in (err or ''):
                break
        if not quiet:
            logger.warning('warp identity of %s: %s cannot be read: %s',
                           self.protocol, name, '; '.join(refused))
        return ''

    def warp_identity(self, timeout=None):
        return (self._identity_file('account.toml', timeout=timeout),
                self._identity_file('warp0.conf', timeout=timeout))

    def warp_has_identity(self):
        return all(self._identity_file(name)
                   for name in ('account.toml', 'warp0.conf'))

    @_serialized
    def warp_forget_identity(self):
        target = shlex.quote(self.warp_dir())
        _, err, host = self.ssh.run_sudo_command(f'rm -rf {target}')
        _, cerr, inner = self.ssh.run_sudo_command(
            f'docker exec {shlex.quote(self.container_name)} rm -rf {target}')
        if host != 0 and inner != 0:
            raise RuntimeError('Could not remove the WARP identity: '
                               + (err or cerr or '').strip()[:200])

    def _client_id_run(self, mode):
        # The Cloudflare request and secret-handling contract is identical to
        # Xray's; only the resulting WireGuard outbound schema differs.
        from managers.xray_manager import XrayManager
        script = (XrayManager._WARP_CLIENT_ID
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
        kept = (self._identity_file('client_id', quiet=True) or '').split()
        match = re.search(
            r"(?m)^\s*device_id\s*=\s*['\"]([0-9A-Fa-f-]{36})['\"]",
            account or '')
        device = match.group(1) if match else ''
        if len(kept) != 3 or kept[2] != 'required' or not device or kept[0] != device:
            return ''
        return kept[1]

    def warp_client_id(self):
        if not self._warp_client_id_value_asked:
            self._warp_client_id_value_asked = True
            self._warp_client_id_value = self._client_id_run('ask')
        return self._warp_client_id_value

    def warp_sends(self, required):
        return bool(self._client_id_run('required' if required else 'zeros'))

    def warp_outbound(self, timeout=None):
        account, profile = self.warp_identity(timeout)
        try:
            common = ws.warp_outbound(
                profile, account, self._known_client_id(account))
            return singbox_warp.warp_outbound(common)
        except ws.SrvWarpError:
            logger.warning('warp identity of %s is unusable: account.toml %s, '
                           'warp0.conf %s', self.protocol,
                           'read' if account else 'missing',
                           'read' if profile else 'missing')
            raise

    def warp_bound(self):
        return ws.config_warp_bound(self._get_server_json() or {})

    def warp_stale(self, timeout=None):
        config = self._get_server_json(timeout)
        if config is None:
            raise RuntimeError('NaiveProxy live config is unavailable')
        live = [item for key in ('endpoints', 'outbounds')
                for item in config.get(key) or []
                if ws.is_warp_outbound(item)]
        if not live:
            return False, False
        try:
            return True, live[0] != self.warp_outbound(timeout)
        except ws.SrvWarpError:
            return True, True

    @_serialized
    def warp_bind(self):
        config = self._live_config()
        singbox_warp.apply_warp_binding(config, self.warp_outbound())
        self._write_server_json(config, restart=True)

    @_serialized
    def warp_unbind(self):
        config = self._live_config()
        if not singbox_warp.remove_warp_binding(config):
            return False
        self._write_server_json(config, restart=True)
        return True

    def warp_keep_bound(self, config):
        singbox_warp.apply_warp_binding(config, self.warp_outbound())

    def warp_probe(self, timeout=None):
        wait = int(timeout or self.WARP_PROBE_CURL)
        out, err, code = self._in_container(
            'curl -s -m %d -x http://127.0.0.1:%d %s'
            % (wait, ws.WARP_PROBE_PORT, ws.WARP_PROBE_URL),
            timeout=wait + 15)
        through, ip = ws.warp_probe_verdict(out)
        return {'ok': through, 'ip': ip,
                'detail': self._probe_detail(out, err, code)}

    @staticmethod
    def _probe_detail(text, err='', code=0):
        text = (text or err or '').strip()
        if not text:
            return f'no answer (curl exit {code})'
        return '; '.join(line for line in text.splitlines()
                         if not line.startswith('ip='))[-300:]

    def live_config(self):
        return copy.deepcopy(self._live_config())

    @_serialized
    def warp_restore(self, config):
        if self._live_config() == config:
            return False
        self._write_server_json(copy.deepcopy(config), restart=True)
        return True

    _WARP_IDENTITY_PROBE = """docker run --rm -i --network container:__CONTAINER__ --entrypoint="" __IMAGE__ sh -c '
umask 077
cat > /tmp/.warp-probe.json
/usr/local/bin/sing-box run -c /tmp/.warp-probe.json >/tmp/.warp-probe.log 2>&1 &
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
echo __WARP_CORE__
tail -n __LINES__ /tmp/.warp-probe.log 2>/dev/null
echo __WARP_END__
kill "$core" 2>/dev/null
' <<'__WARP_PROBE_CONFIG__'
__CONFIG__
__WARP_PROBE_CONFIG__
"""

    @staticmethod
    def _proof_sections(text):
        sections, name = {}, None
        for line in str(text or '').splitlines():
            if line.startswith('__WARP_') and line.endswith('__'):
                name = line[7:-2].lower()
                sections.setdefault(name, [])
            elif name:
                sections[name].append(line)
        return {key: '\n'.join(lines) for key, lines in sections.items()}

    def warp_prove_identity(self, outbound, timeout=None):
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
            logger.warning('warp identity of %s: %s; it sends %s from now on',
                           self.protocol,
                           'zeros were refused' if required
                           else 'the bytes of its registration were refused',
                           'the bytes of its registration' if required else 'zeros')
        return second

    def _other_bytes(self, endpoint):
        other = copy.deepcopy(endpoint)
        peer = other['peers'][0]
        if peer.get('reserved'):
            del peer['reserved']
            return other, False
        client_id = self.warp_client_id()
        if not client_id:
            return None, False
        try:
            peer['reserved'] = ws.warp_reserved(client_id)
        except ws.SrvWarpError:
            logger.warning('warp identity of %s: the client id it was told '
                           'is not three bytes', self.protocol)
            return None, False
        return other, True

    def _prove(self, outbound, timeout=None):
        tries = int(timeout or self.WARP_PROBE_TRIES)
        attempt = self.WARP_PROBE_ATTEMPT
        probe = {'log': {'level': 'debug', 'timestamp': True},
                 'inbounds': [], 'outbounds': [], 'endpoints': [],
                 'route': {'rules': []}}
        singbox_warp.apply_warp_binding(
            probe, outbound, probe_port=ws.WARP_PROOF_PORT)
        script = (self._WARP_IDENTITY_PROBE
                  .replace('__CONTAINER__', shlex.quote(self.container_name))
                  .replace('__IMAGE__', shlex.quote(self.IMAGE_NAME))
                  .replace('__TRIES__', str(max(1, tries)))
                  .replace('__CURL__', str(attempt))
                  .replace('__PORT__', str(ws.WARP_PROOF_PORT))
                  .replace('__URL__', shlex.quote(ws.WARP_PROBE_URL))
                  .replace('__HOST__', shlex.quote(outbound['peers'][0]['address']))
                  .replace('__LINES__', str(self.WARP_PROOF_LOG_LINES))
                  .replace('__CONFIG__\n', json.dumps(probe) + '\n'))
        out, err, code = self.ssh.run_sudo_script(
            script, timeout=tries * (attempt + 1) + 30)
        sections = self._proof_sections(out)
        if not sections:
            return {'ok': False, 'ip': '', 'ran': False,
                    'detail': self._probe_detail(out, err, code)}
        through, ip = ws.warp_probe_verdict(sections.get('trace', ''))
        facts = 'reserved=%s %s' % (
            outbound['peers'][0].get('reserved') or [0, 0, 0],
            ' '.join(sections.get('facts', '').split()))
        core = '; '.join(
            line.strip() for line in sections.get('core', '').splitlines()
            if line.strip() and not line.strip().startswith('ip=')
        )[-self.WARP_PROOF_DETAIL_CHARS:]
        detail = ' | '.join(part for part in (facts, core) if part)
        return {'ok': through, 'ip': ip, 'detail': detail, 'ran': True}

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

    def _core_started_at(self):
        out, _, code = self.ssh.run_sudo_command(
            f'docker inspect -f {_q("{{.State.StartedAt}}")} {self.container_name}',
            timeout=30)
        return (out or '').strip() if code == 0 else ''

    @_serialized
    def _reset_raw_baselines(self):
        """Forget raw core counters after a known core process restart."""
        state = self._read_state()
        if not state:
            return False
        for client in (state.get('clients') or {}).values():
            client['rawReceivedBytes'] = 0
            client['rawSentBytes'] = 0
        epoch = self._core_started_at()
        if epoch:
            state['core_started_at'] = epoch
        self._write_state(state)
        return True

    @_serialized
    def _collect_stats(self, state, stats=_STATS_UNSET, persist=True):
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
        epoch = self._core_started_at()
        epoch_changed = False
        if epoch:
            previous_epoch = state.get('core_started_at')
            if previous_epoch and previous_epoch != epoch:
                epoch_changed = True
            if previous_epoch != epoch:
                state['core_started_at'] = epoch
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
                previous_raw = 0 if epoch_changed else int(client.get(raw_key) or 0)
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
        if persist:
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
    def get_clients(self, protocol_type='naive', enforce_quota=True):
        state = self._read_state(required=True)
        stats = self._query_stats()
        stats_valid = stats is not None
        if stats_valid:
            self._collect_stats(state, stats=stats, persist=enforce_quota)
        disabled = []
        clients = []
        for client_id, client in state['clients'].items():
            quota = _nonnegative_int(client.get('quota'), 'quota')
            received = int(client.get('dataReceivedBytes') or 0)
            sent = int(client.get('dataSentBytes') or 0)
            enabled = bool(client.get('enabled', True))
            if (enforce_quota and enabled and quota is not None
                    and received + sent >= quota):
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
