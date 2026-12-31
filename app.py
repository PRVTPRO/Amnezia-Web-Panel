import os
import sys
import json
import copy as copy_module
import logging
import base64
import hashlib
import hmac
import ipaddress
import secrets
import uuid
import asyncio
import math
import platform
import re
import shutil
import shlex
import tempfile
import subprocess
import tarfile
import threading
from concurrent.futures import ThreadPoolExecutor
import time
import urllib.parse
import urllib.request
import zipfile
import signal
import socket
import struct
import zlib
import ipaddress
from datetime import datetime, timedelta, timezone
import io
from fastapi.responses import (JSONResponse, RedirectResponse, HTMLResponse, StreamingResponse,
                               FileResponse, PlainTextResponse)
from starlette.background import BackgroundTask
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi import FastAPI, Request, Query, UploadFile, File, Form
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.sessions import SessionMiddleware
from pydantic import BaseModel, Field, StrictBool, constr, conint, field_validator
from typing import Optional, List, Dict, Any
import uvicorn
import httpx
import cheburcheck
from api_token_touch import ApiTokenTouchWorker, normalize_timestamp
try:
    from multicolorcaptcha import CaptchaGenerator
except ImportError:
    CaptchaGenerator = None

import public_port_forward
from managers.ssh_manager import SSHManager, configure_jump_resolver
from managers import ssh_trust
from managers import split_tunnel
from managers import worker_client, worker_install
from managers.awg_manager import (AWGManager, ensure_start_script_executable,
                                  normalize_special_junk)
from managers.awg_batch import (
    BATCH_ACTIONS as PEER_BATCH_ACTIONS,
    BATCH_LIMIT as PEER_BATCH_LIMIT,
    batch_peer_action,
)
from managers.awg_junk import (
    DEVICE_PROFILES as AWG_I1_DEVICE_PROFILES,
    catalog as awg_i1_catalog,
    generate_i1 as awg_generate_i1,
    is_valid_domain as awg_i1_is_valid_domain,
    parse_i1 as awg_parse_i1,
    pool_for as awg_i1_pool_for,
)
from managers.awg_manager import (AWGManager, ICMP_ECHO_ALLOW_SCRIPT,
                                  ensure_start_script_executable,
                                  normalize_special_junk)
from server_stats import collect_host_stats
from diagnostics_service import (
    DEFAULT_SPEEDTEST_BIN as DIAG_SPEEDTEST_BIN,
    DEFAULT_TARGETS as DIAG_DEFAULT_TARGETS,
    LOSS_INSTALL as DIAG_LOSS_INSTALL,
    LOSS_VERIFY_COMMAND as DIAG_LOSS_VERIFY_COMMAND,
    PROBE_COMMAND as DIAG_PROBE_COMMAND,
    SPEEDTEST_EXISTING_MARKER as DIAG_SPEEDTEST_EXISTING_MARKER,
    SPEEDTEST_JOB_DIR as DIAG_SPEEDTEST_JOB_DIR,
    UNINSTALL_BACKUP_MARKER as DIAG_UNINSTALL_BACKUP_MARKER,
    UNINSTALL_DEPENDENCY_MARKER as DIAG_UNINSTALL_DEPENDENCY_MARKER,
    UNINSTALL_FOREIGN_MARKER as DIAG_UNINSTALL_FOREIGN_MARKER,
    UNINSTALL_MISSING_MARKER as DIAG_UNINSTALL_MISSING_MARKER,
    DiagnosticsStore,
    add_target as diag_add_target,
    error_tail as diag_error_tail,
    error_text as diag_error_text,
    loss_uninstall_command as diag_loss_uninstall_command,
    mtr_command as diag_mtr_command,
    new_install_temp_dir as diag_new_install_temp_dir,
    normalize_target as diag_normalize_target,
    parse_mtr as diag_parse_mtr,
    parse_ping as diag_parse_ping,
    parse_probe as diag_parse_probe,
    parse_speedtest as diag_parse_speedtest,
    parse_speedtest_progress as diag_parse_speedtest_progress,
    ping_command as diag_ping_command,
    ping_result_valid as diag_ping_valid,
    remove_target as diag_remove_target,
    speedtest_cleanup_command as diag_speedtest_cleanup_command,
    speedtest_command as diag_speedtest_command,
    speedtest_download_command as diag_speedtest_download_command,
    speedtest_existing_command as diag_speedtest_existing_command,
    speedtest_extract_command as diag_speedtest_extract_command,
    speedtest_install_command as diag_speedtest_install_command,
    speedtest_job_start as diag_speedtest_job_start,
    speedtest_prepare_command as diag_speedtest_prepare_command,
    speedtest_progress_command as diag_speedtest_progress_command,
    speedtest_stop_command as diag_speedtest_stop_command,
    speedtest_uninstall_command as diag_speedtest_uninstall_command,
    speedtest_verify_command as diag_speedtest_verify_command,
    state_view as diag_state_view,
)
from managers.awg_plugin_updater import (
    COMPONENTS as AWG_PLUGIN_COMPONENTS,
    TOTAL_STEPS as AWG_PLUGIN_TOTAL_STEPS,
    AwgPluginUpdater,
    PluginUpdateError,
    stage_step as awg_plugin_stage_step,
)
from managers.xray_manager import (
    XrayConfigRejected,
    XrayManager,
    XRAY_DEFAULT_FINGERPRINT,
    XRAY_FINGERPRINTS,
)
from managers.wireguard_manager import WireGuardManager
from managers.backup_manager import BackupManager
from managers.torrent_guard import MODES as TORRENT_MODES
from torrent_plugin_service import (
    PluginError as TorrentPluginError,
    TorrentPlugin,
)
from managers.instance_copy import (
    COPY_STEPS as INSTANCE_COPY_STEPS,
    CopyCancelled,
    InstanceCopier,
    InstanceCopyError,
    proto_base as instance_copy_base,
)
import telegram_bot as tg_bot

from exit_link_service import ExitLinkError, ExitLinkService
from smartroute_service import SmartRouteError, SmartRouteService, split_instances
from managers.sr_review import scheduler as smartroute_review
from warp_service import (
    INSTANCE_STATES,
    SKIP_SAVE,
    ST_ERROR,
    STATE_VERSION_MARKER,
    SrvWarpError,
    WarpStateStore,
    WARP_CLIENT_MTU_CAP,
    WARP_REGISTER_LIMIT,
    STALE_CONTAINER_RECREATED,
    STALE_CONTAINER_RESTART,
    migrate_legacy_client_mtu,
    aggregate_state,
    classify_instance_state,
    find_active_identity_conflict,
    mark_warp_links_stale,
    merged_registers,
    proto_record,
    quota_exhausted,
    register_timestamps,
    warp_ctx_for,
    warp_link,
)
from warp_runtime import WarpRuntime
from mail_service import (
    DEFAULT_MAIL_SETTINGS,
    MailError,
    MailOptions,
    MailService,
    merge_mail_settings,
)
from protocol_names import (
    USER_CONNECTION_PROTOCOL_ORDER,
    is_user_connection_protocol,
    protocol_display_name,
    server_protocol_names,
)
from managers.port_validation import InvalidPortError, canonical_port
import config_naming
from support_read_only_ui import gate_support_read_only_html
from pwa import build_manifest
from captcha_challenges import captcha_challenges
from credential_store import CredentialError, CredentialStore, default_key_path
from user_state import reconcile_user_state, apply_traffic_samples, traffic_server_identity
from connection_service import (
    ConnectionService,
    DEFAULT_SELF_SERVICE_SETTINGS,
    RateLimitError,
    SelfServiceError,
    sanitize_allowed_protocols,
    self_service_protocol_choices,
)
import panel_storage
import auth_throttle as auth_throttle_module
import client_ip_registry

CLIENT_IP_UNKNOWN = client_ip_registry.CLIENT_IP_UNKNOWN

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Ordered list of OpenAPI tag groups — the order here drives the section order in /docs and /redoc.
OPENAPI_TAGS = [
    {"name": "System Templates", "description": "HTML pages served to browsers. These return Jinja-rendered templates rather than a JSON contract — they are not part of the public API and are listed here only for completeness."},
    {"name": "Authentication", "description": "Login, captcha, and session lifecycle."},
    {"name": "Servers", "description": "Server inventory, lifecycle and host-level operations (add, edit, delete, ping, reorder, reboot, clear, stats, status check)."},
    {"name": "Protocols", "description": "Install, uninstall, container start/stop and raw config editing for the protocols/services on a server (AWG, Xray, WireGuard, Telemt, AmneziaDNS, AdGuard Home, SOCKS5, Exit node)."},
    {"name": "Connections", "description": "Per-protocol VPN client connections on a server (CRUD plus enable/disable and config retrieval)."},
    {"name": "Users", "description": "Panel user accounts and the connections assigned to them."},
    {"name": "Self-service", "description": "Endpoints called by a regular user for their own data (the /my surface)."},
    {"name": "Sharing", "description": "Public, token-protected configuration sharing for end users — no panel session required."},
    {"name": "Settings", "description": "Panel-wide settings, Telegram bot, Remnawave sync, JSON backup/restore."},
    {"name": "Email", "description": "SMTP delivery of configs and proxy links — to one user or to every user with an address."},
    {"name": "API Tokens", "description": "Bearer tokens for external integrations. Send the token in `Authorization: Bearer <token>`; tokens have admin-equivalent rights and are tied to the admin user that created them."},
]

app = FastAPI(
    title="Amnezia Web Panel",
    openapi_tags=OPENAPI_TAGS,
    # FastAPI's stock /redoc loads the JS bundle from `redoc@next` on jsdelivr —
    # an unstable rolling tag that breaks unpredictably. Disable the default and
    # serve our own /redoc just below, pinned to the stable v2 bundle.
    redoc_url=None,
)


@app.exception_handler(Exception)
async def api_json_error_handler(request: Request, exc: Exception):
    """Answer /api/* with JSON even when a handler blew up.

    Without this Starlette returns a plain-text "Internal Server Error", and
    every caller that does `await res.json()` fails with a parse error that
    says nothing about what went wrong ("JSON.parse: unexpected character at
    line 1 column 1"). Pages keep the plain-text response - a browser showing
    an error page is fine.
    """
    logger.exception(f"Unhandled error on {request.method} {request.url.path}")
    if request.url.path.startswith('/api/'):
        return JSONResponse({'error': 'Internal server error'}, status_code=500)
    return PlainTextResponse('Internal Server Error', status_code=500)


# IPv6 mutation endpoints document a 400 bad_request for a malformed body,
# while every other endpoint keeps FastAPI's stock 422 detail array. Only
# these paths are remapped; the body model lives in the handlers below.
_IPV6_BAD_BODY_PATH = re.compile(
    r'^/api/servers/[^/]+/(?:ipv6|docker/ipv6/apply|protocol/[^/]+/ipv6)$')

# Keys FastAPI puts the rejected value into. `input` holds it verbatim, and
# `ctx` can carry it too (e.g. the pattern that failed). A mistyped password,
# API token or private key would otherwise travel back to the caller inside
# the response body — and from there into browser devtools, HAR captures,
# reverse-proxy logs and bug reports. A per-field denylist would miss the next
# secret-bearing model, so every entry is scrubbed instead: `loc`, `msg` and
# `type` stay, which is all the panel UI and the tests need.
_LEAKY_VALIDATION_KEYS = ('input', 'ctx', 'url')


def _scrub_validation_errors(errors):
    """Strip echoed request values from a FastAPI validation detail list."""
    cleaned = []
    for error in errors or ():
        if isinstance(error, dict):
            error = {key: value for key, value in error.items()
                     if key not in _LEAKY_VALIDATION_KEYS}
        cleaned.append(error)
    return cleaned


@app.exception_handler(RequestValidationError)
async def request_validation_error_handler(request: Request,
                                           exc: RequestValidationError):
    if (re.fullmatch(r'/api/servers/[^/]+/install', request.url.path)
            and any(tuple(error.get('loc') or ())[-2:] == ('body', 'port')
                    for error in exc.errors())):
        return JSONResponse(
            {'error': 'Port must be an integer from 1 to 65535',
             'code': 'install_port_invalid', 'field': 'port'},
            status_code=400)
    if _IPV6_BAD_BODY_PATH.match(request.url.path):
        return JSONResponse({'error': 'bad_request', 'code': 'bad_request'},
                            status_code=400)
    response = await request_validation_exception_handler(request, exc)
    try:
        payload = json.loads(response.body)
    except (TypeError, ValueError):
        return response
    detail = payload.get('detail') if isinstance(payload, dict) else None
    if not isinstance(detail, list):
        return response
    payload['detail'] = _scrub_validation_errors(detail)
    return JSONResponse(payload, status_code=response.status_code)


@app.get("/redoc", include_in_schema=False)
async def custom_redoc():
    """Self-curated ReDoc page. Differs from FastAPI's default in two ways:
    pinned bundle (`redoc@2` instead of `@next`) and Google Fonts disabled
    (the Montserrat/Roboto stylesheet is blocked on a lot of networks and made
    the page hang for some users)."""
    from fastapi.openapi.docs import get_redoc_html
    return get_redoc_html(
        openapi_url=app.openapi_url or "/openapi.json",
        title=f"{app.title} — ReDoc",
        redoc_js_url="/static/vendor/redoc/redoc.standalone.js",
        with_google_fonts=False,
    )


@app.middleware("http")
async def noindex_middleware(request, call_next):
    """Keep every panel page out of search indexes.

    The panel is an admin tool, often exposed on a public domain (e.g. a
    DuckDNS name). Without this header a reachable instance can end up in
    search results, advertising its login page to scanners. noindex/nofollow
    via X-Robots-Tag covers HTML pages, API responses and error pages alike.
    """
    response = await call_next(request)
    response.headers['X-Robots-Tag'] = 'noindex, nofollow'
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    if request.url.scheme == 'https':
        response.headers.setdefault(
            'Strict-Transport-Security', 'max-age=31536000')
    return response


@app.get("/robots.txt", include_in_schema=False)
async def robots_txt():
    """Politely ask crawlers to stay away (X-Robots-Tag above is the real lock;
    robots.txt is only a hint and gets ignored by some bots)."""
    return PlainTextResponse("User-agent: *\nDisallow: /\n")

DOCS_PATHS = ('/docs', '/redoc', '/openapi.json')


@app.middleware("http")
async def docs_auth_middleware(request, call_next):
    """Serve the API schema only to authenticated admins.

    The OpenAPI document is a ready-made map of every endpoint and
    parameter of the panel; leaving it open to anonymous visitors hands
    scanners the feature list for free. Session cookie or admin Bearer
    token both count.
    """
    if request.url.path in DOCS_PATHS and not _check_admin(request):
        if request.url.path == '/openapi.json':
            return JSONResponse({'error': 'Forbidden'}, status_code=403)
        return RedirectResponse('/login')
    return await call_next(request)

@app.middleware("http")
async def api_auth_status_middleware(request, call_next):
    """Distinguish expired browser sessions from authenticated API denials.

    Public login/share flows and Bearer integrations keep their own status
    contracts. Only a denied panel API request with no valid browser user is
    normalized; successful/public responses are never gated here.
    """
    response = await call_next(request)
    path = request.url.path
    if (response.status_code == 403 and path.startswith('/api/')
            and not path.startswith(('/api/auth/', '/api/share/'))
            and not request.headers.get('authorization', '').lower().startswith('bearer ')
            and get_current_user(request) is None):
        normalized = JSONResponse({'error': 'Session expired'}, status_code=401)
        # Carry the denied response's headers over. The panel marks sensitive
        # denials 'Cache-Control: no-store'; a bare 401 drops that and lets a
        # shared cache keep the denial body. content-length/content-type are
        # skipped because the body itself is replaced.
        for key, value in response.headers.items():
            if key.lower() not in ('content-length', 'content-type'):
                normalized.headers[key] = value
        return normalized
    return response


# Support is a read-only role: it may read the panel but must not change it.
# The check lives in one middleware instead of a rule every new endpoint has
# to remember - any future mutating route is denied to support by default.
# The handful of POST routes that only read state are allowlisted explicitly.
# POST /api/servers/{id}/check is NOT one of them: it rewrites the saved
# protocol records and can drop them (save_data), so support must not run it.
SUPPORT_READ_POST = re.compile(
    r'^/api/servers/[^/]+/(?:stats|exit/peers'
    r'|nginx/site|connections/config|awg/settings'
    r'|exit-link/(?:status|check-egress))$'
    r'|^/api/awg/i1/preview$'
    r'|^/api/settings/cheburcheck/token_check$')


@app.middleware('http')
async def support_read_only_middleware(request, call_next):
    """Refuse every support write before the handler runs.

    GET/HEAD stay open, the allowlisted POSTs are read-only probes,
    everything else fails closed. Auth, public sharing and self-service keep
    their own contracts.
    """
    path = request.url.path
    if (request.method not in ('GET', 'HEAD', 'OPTIONS')
            and path.startswith('/api/')
            and not path.startswith(('/api/auth/', '/api/share/', '/api/my/'))):
        actor = _check_admin(request)
        if (actor and actor.get('role') == 'support'
                and not SUPPORT_READ_POST.match(path)):
            return JSONResponse(
                {'error': 'Forbidden', 'code': 'read_only_role',
                 'detail': 'support role is read-only'}, status_code=403,
                headers={'Cache-Control': 'no-store'})
    return await call_next(request)


# ---- Panel access control: IP allowlist + domain-only mode ----------------
# Cached copy of settings.panel_access: the middleware runs on every request,
# and re-reading data.json (hundreds of KB) per hit would be wasteful. The
# cache is rebuilt on startup and right after the settings are saved.
_PANEL_ACCESS = {
    'ip_allowlist_enabled': False, 'ip_allowlist': [],
    'domain_only': False, 'allowed_domain': '', 'fleet_ips': [],
}


def _refresh_panel_access(data=None):
    global _PANEL_ACCESS
    try:
        doc = data if data is not None else load_data()
    except Exception as exc:
        logger.warning("Panel access cache refresh failed: %s", exc)
        return
    sec = ((doc.get('settings') or {}).get('panel_access') or {})
    _PANEL_ACCESS = {
        'ip_allowlist_enabled': bool(sec.get('ip_allowlist_enabled')),
        'ip_allowlist': [str(e).strip() for e in (sec.get('ip_allowlist') or [])
                         if str(e).strip()],
        'domain_only': bool(sec.get('domain_only')),
        'allowed_domain': str(sec.get('allowed_domain') or '').strip().lower(),
        'fleet_ips': [str(s.get('host') or '').strip()
                      for s in (doc.get('servers') or [])
                      if str(s.get('host') or '').strip()],
    }


def _is_loopback_ip(value):
    try:
        return ipaddress.ip_address(str(value or '').strip()).is_loopback
    except ValueError:
        return False


def _first_forwarded_for(headers):
    """First X-Forwarded-For token from Headers, dict or raw mapping."""
    if not headers:
        return ''
    value = None
    if hasattr(headers, 'get'):
        value = headers.get('x-forwarded-for')
        if value is None:
            value = headers.get('X-Forwarded-For')
    if value is None and hasattr(headers, 'items'):
        for key, item in headers.items():
            name = key.decode('latin1') if isinstance(key, (bytes, bytearray)) else str(key)
            if name.lower() == 'x-forwarded-for':
                value = item
                break
    if isinstance(value, (bytes, bytearray)):
        value = value.decode('latin1', 'ignore')
    if not value:
        return ''
    return str(value).split(',')[0].strip()


def _resolve_scope_client_ip(scope):
    """Resolve the canonical caller IP for an ASGI scope.

    In PANEL_FRONT=1 mode an external X-Forwarded-For is never trusted: only
    an active loopback relay record from the process-local registry wins.
    Without it the request is `client_ip_unknown` (fail-closed).  Direct mode
    keeps the legacy reverse-proxy rule for a loopback peer, with validation.
    """
    client = scope.get('client')
    peer_host = peer_port = None
    if isinstance(client, (tuple, list)) and len(client) >= 2:
        peer_host, peer_port = client[0], client[1]
    elif client is not None:
        peer_host = getattr(client, 'host', None)
        peer_port = getattr(client, 'port', None)
    canonical_peer = client_ip_registry.canonical_ip(peer_host)
    loopback = (canonical_peer is not None
                and client_ip_registry.is_loopback_ip(canonical_peer))
    front_mode = os.environ.get('PANEL_FRONT') == '1'
    forwarded = ''
    for name, value in scope.get('headers') or []:
        header_name = (name.decode('latin1') if isinstance(name, (bytes, bytearray))
                       else str(name)).lower()
        if header_name == 'x-forwarded-for':
            raw = (value.decode('latin1', 'ignore')
                   if isinstance(value, (bytes, bytearray)) else str(value))
            forwarded = raw.split(',')[0].strip()
            break

    trusted_xff = None
    if front_mode:
        if loopback and peer_port is not None:
            try:
                port_number = int(peer_port)
            except (TypeError, ValueError):
                port_number = None
            recorded = (client_ip_registry.connection_registry.lookup(
                (canonical_peer, port_number)) if port_number is not None else None)
            if recorded:
                resolved = client_ip_registry.canonical_ip(recorded)
                if resolved:
                    trusted_xff = resolved
                else:
                    resolved = CLIENT_IP_UNKNOWN
            else:
                resolved = CLIENT_IP_UNKNOWN
        else:
            # A public direct peer cannot change its identity with a header.
            resolved = canonical_peer or CLIENT_IP_UNKNOWN
    elif loopback:
        valid_forwarded = client_ip_registry.canonical_ip(forwarded)
        if valid_forwarded:
            resolved = trusted_xff = valid_forwarded
        else:
            resolved = canonical_peer
    else:
        resolved = canonical_peer or str(peer_host or '')
    return resolved, trusted_xff


def _normalize_scope_client_ip(scope):
    resolved, trusted_xff = _resolve_scope_client_ip(scope)
    headers = []
    for name, value in scope.get('headers') or []:
        header_name = (name.decode('latin1') if isinstance(name, (bytes, bytearray))
                       else str(name)).lower()
        if header_name == 'x-forwarded-for':
            continue
        headers.append((name, value))
    if trusted_xff:
        headers.append((b'x-forwarded-for', trusted_xff.encode('ascii')))
    normalized = dict(scope)
    normalized['headers'] = headers
    state = dict(scope.get('state') or {})
    state['client_ip'] = resolved
    normalized['state'] = state
    return normalized


class ClientIpMiddleware:
    """Early ASGI normalization before panel-access, auth and limiter."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get('type') in ('http', 'websocket'):
            scope = _normalize_scope_client_ip(scope)
        await self.app(scope, receive, send)


def _request_client_ip(request):
    """Canonical caller address from the early middleware or its fallback."""
    state = getattr(request, 'state', None)
    if state is not None:
        state_ip = getattr(state, 'client_ip', None)
        if state_ip:
            canonical = client_ip_registry.canonical_ip(state_ip)
            if canonical:
                return canonical
            if state_ip == CLIENT_IP_UNKNOWN:
                return CLIENT_IP_UNKNOWN
            return str(state_ip)
    client = getattr(request, 'client', None)
    peer = ''
    peer_port = None
    if isinstance(client, (tuple, list)) and client:
        peer = client[0] or ''
        if len(client) > 1:
            peer_port = client[1]
    elif client is not None:
        peer = getattr(client, 'host', None) or ''
        peer_port = getattr(client, 'port', None)
    canonical_peer = client_ip_registry.canonical_ip(peer)
    front_mode = os.environ.get('PANEL_FRONT') == '1'
    if front_mode:
        if (canonical_peer is not None
                and client_ip_registry.is_loopback_ip(canonical_peer)):
            if peer_port is not None:
                try:
                    recorded = client_ip_registry.connection_registry.lookup(
                        (canonical_peer, int(peer_port)))
                except (TypeError, ValueError):
                    recorded = None
                if recorded:
                    return (client_ip_registry.canonical_ip(recorded)
                            or CLIENT_IP_UNKNOWN)
            return CLIENT_IP_UNKNOWN
        return canonical_peer or CLIENT_IP_UNKNOWN
    if (canonical_peer is not None
            and client_ip_registry.is_loopback_ip(canonical_peer)):
        valid_forwarded = client_ip_registry.canonical_ip(
            _first_forwarded_for(getattr(request, 'headers', None)))
        if valid_forwarded:
            return valid_forwarded
        return canonical_peer
    return canonical_peer or str(peer or '')


def _host_header_name(value):
    """Host header hostname without the port; IPv6 literals arrive bracketed."""
    host = str(value or '').strip()
    if host.startswith('['):
        close = host.find(']')
        return (host[1:close] if close != -1 else host[1:]).lower()
    if ':' in host:
        return host.rsplit(':', 1)[0].lower()
    return host.lower()


def _ip_allowed(client_ip, entries):
    try:
        addr = ipaddress.ip_address(str(client_ip).strip())
    except ValueError:
        return False
    for entry in entries or []:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


# This constant intentionally mirrors nginx's stock response byte-for-byte.
_PANEL_NOT_FOUND_BODY = (
    b'<html>\r\n<head><title>404 Not Found</title></head>\r\n'
    b'<body>\r\n<center><h1>404 Not Found</h1></center>\r\n'
    b'<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n')


def _panel_access_denied(kind):
    """A stock 404 of a generic web server, for denied callers.

    Nothing here may hint that a panel lives behind the address: body, status
    and headers are what an empty nginx returns. Loopback and the allowed
    hosts are the only callers that ever reach the real handlers.
    """
    response = HTMLResponse(content=_PANEL_NOT_FOUND_BODY, status_code=404)
    response.headers['Server'] = 'nginx'
    return response


def _panel_access_gate(request):
    """Denied response for panel-access settings, or None when allowed.

    Shared by panel_access_middleware and the /users snapshot pilot: the
    snapshot middleware is registered last (outermost), so without this
    check a denied caller would still trigger a full data.json read
    before reaching the gate (review MEDIUM).
    """
    access = _PANEL_ACCESS
    if not access.get('ip_allowlist_enabled') and not access.get('domain_only'):
        return None
    client_ip = _request_client_ip(request)
    loopback = _is_loopback_ip(client_ip)
    if access.get('domain_only') and not loopback:
        allowed = access.get('allowed_domain') or ''
        host = _host_header_name(request.headers.get('host', ''))
        if not allowed or (host != allowed and not host.endswith('.' + allowed)):
            return _panel_access_denied('domain')
    if access.get('ip_allowlist_enabled') and not loopback:
        entries = list(access.get('ip_allowlist') or []) + list(access.get('fleet_ips') or [])
        if not _ip_allowed(client_ip, entries):
            return _panel_access_denied('ip')
    return None


async def auth_throttle_middleware(request, call_next):
    """Soft per-IP pause before the two password auth routes.

    Registered before panel_access_middleware (so panel-access is outer and
    denies first) and inside the early IP normalization.  The delay is
    evaluated before the handler (before the password check) and awaited
    without blocking the event loop.  A failure is recorded only when the
    route itself reports a completed wrong-password 401.
    """
    scope_name = auth_throttle_module.auth_route_scope(
        request.method, request.url.path)
    if scope_name is None:
        return await call_next(request)
    client_ip = _request_client_ip(request)
    decision = auth_throttle_module.auth_throttle.check(scope_name, client_ip)
    request.state._auth_throttle_client_ip = client_ip
    request.state._auth_share_captcha_required = bool(
        decision.captcha_required) if scope_name == 'share' else False
    if decision.delay > 0:
        await auth_throttle_module.sleep(decision.delay)
    response = await call_next(request)
    if (response.status_code == 401
            and getattr(request.state, '_auth_password_failed', False)):
        auth_throttle_module.auth_throttle.record_failure(scope_name, client_ip)
    return response


app.middleware('http')(auth_throttle_middleware)


@app.middleware("http")
async def panel_access_middleware(request, call_next):
    """IP allowlist and domain-only mode from the global settings.

    Registered after the other middlewares, so it runs first: a denied caller
    never reaches auth, templates or static files. Loopback stays allowed so
    the admin can always recover through an SSH tunnel; the managed fleet
    hosts are allowed implicitly (data.json servers[].host).
    """
    denied = _panel_access_gate(request)
    if denied is not None:
        return denied
    return await call_next(request)


# Sessions must wrap every other middleware: the auth middleware above
# reads request.session, so SessionMiddleware has to sit outside it.
# The display-snapshot pilot resolves the actor from the session, so it must
# be registered BEFORE SessionMiddleware: Starlette inserts each middleware at
# the front, so the session middleware added below ends up outside of it. The
# panel access gate is re-checked by the pilot itself before any read.
async def _users_snapshot_forward(request, call_next):
    return await users_display_snapshot_middleware(request, call_next)


app.middleware("http")(_users_snapshot_forward)

app.add_middleware(SessionMiddleware, secret_key=os.environ.get('SECRET_KEY', secrets.token_hex(32)),
                   max_age=12 * 60 * 60, same_site='lax',
                   # Off by default for HTTP-only installs and the test client;
                   # a TLS deployment turns it on with PANEL_COOKIE_SECURE=1.
                   https_only=os.environ.get('PANEL_COOKIE_SECURE', '').lower()
                   in ('1', 'true', 'yes', 'on'))
# Публичный порт держит panel_front.py - это релей байтов, он ничего не
# сжимает. Без gzip страница сервера уходит по проводу как есть: HTML
# /server/N ~800 КБ (вместе со словарём локали), CodeMirror 170 КБ, CSS 90 КБ.
# GZipMiddleware сжимает текстовые ответы; гейт ниже не даёт ему трогать
# уже сжатые бинарные (PNG-капча, zip-архив бэкапа, иконки, шрифты).
COMPRESS_SKIP_PATHS = ('/api/auth/captcha', '/api/settings/backup/archive')
COMPRESS_SKIP_SUFFIXES = (
    '/backups/download',
    '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svgz',
    '.woff', '.woff2', '.ttf', '.zip', '.gz', '.tgz', '.bz2', '.xz',
    '.7z', '.pdf', '.mp4', '.webm',
)


def _compression_skipped(scope):
    """True for responses that must reach the client uncompressed."""
    path = str(scope.get('path') or '').lower()
    if path in COMPRESS_SKIP_PATHS:
        return True
    return path.endswith(COMPRESS_SKIP_SUFFIXES)


class CompressionGate:
    """Снимает Accept-Encoding с запросов к бинарным ответам.

    Порядок важен: гейт добавляется последним, поэтому он внешний по
    отношению к GZipMiddleware и видит запрос раньше него. Ответ без
    Accept-Encoding middleware отдаёт как есть - без повторного gzip.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http' and _compression_skipped(scope):
            scope = dict(scope, headers=[
                (name, value) for name, value in scope['headers']
                if name.lower() != b'accept-encoding'])
        await self.app(scope, receive, send)


class _GzipResponder:
    """Потоковый gzip через zlib (заголовок gzip без mtime)."""

    def __init__(self, app, minimum_size, compresslevel):
        self.app = app
        self.minimum_size = minimum_size
        self.compresslevel = compresslevel
        self.send = None
        self.start = None
        self.started = False
        self.skip = False
        self.passthrough = False
        self.compressor = None

    async def __call__(self, scope, receive, send):
        self.send = send
        await self.app(scope, receive, self.send_with_compression)

    async def send_with_compression(self, message):
        kind = message['type']
        if kind == 'http.response.start':
            headers = Headers(raw=message['headers'])
            # Уже сжатое, поток событий и «пустые» статусы не трогаем.
            self.skip = ('content-encoding' in headers
                         or headers.get('content-type', '').startswith('text/event-stream')
                         or message['status'] in (204, 304))
            self.start = message
            return
        if kind != 'http.response.body':
            await self.send(message)
            return
        if self.passthrough:
            await self.send(message)
            return
        if self.started:
            await self.send_body(message)
            return
        self.started = True
        body = message.get('body', b'')
        more = message.get('more_body', False)
        if self.skip or (not more and len(body) < self.minimum_size):
            self.passthrough = True
            await self.send(self.start)
            await self.send(message)
            return
        self.start_stream()
        await self.send(self.start)
        await self.send_body(message)

    def start_stream(self):
        headers = MutableHeaders(raw=self.start['headers'])
        headers.add_vary_header('Accept-Encoding')
        headers['Content-Encoding'] = 'gzip'
        if 'content-length' in headers:
            del headers['Content-Length']
        # wbits=31 — gzip-обёртка zlib: заголовок с mtime=0, без обращения
        # к системным часам (stock GZipMiddleware падает, если часы сдвинуты).
        self.compressor = zlib.compressobj(
            self.compresslevel, zlib.DEFLATED, 16 + zlib.MAX_WBITS)

    async def send_body(self, message):
        body = message.get('body', b'')
        more = message.get('more_body', False)
        out = self.compressor.compress(body) if body else b''
        if not more:
            out += self.compressor.flush()
        await self.send({'type': 'http.response.body', 'body': out,
                         'more_body': more})


class TextGZipMiddleware:
    """gzip для текстовых ответов без зависимости от системных часов.

    Starlette'овский GZipMiddleware пишет в gzip-заголовок текущее время
    (gzip.GzipFile по умолчанию), поэтому запрос при сдвинутых часах —
    например, в тестах с `mock.patch(time.time)` — падает на struct.pack.
    """

    def __init__(self, app, minimum_size=1024, compresslevel=6):
        self.app = app
        self.minimum_size = minimum_size
        self.compresslevel = compresslevel

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        if 'gzip' not in headers.get('accept-encoding', '').lower():
            await self.app(scope, receive, send)
            return
        responder = _GzipResponder(self.app, self.minimum_size, self.compresslevel)
        await responder(scope, receive, send)


app.add_middleware(TextGZipMiddleware, minimum_size=1024, compresslevel=6)
app.add_middleware(CompressionGate)

# Registered last so Starlette wraps it outermost: IP normalization runs
# before panel-access, SessionMiddleware/actor cache and the auth throttle.
app.add_middleware(ClientIpMiddleware)

class CachedStaticFiles(StaticFiles):
    """Static assets that carry ?v=<static mtime> (see static_version()) change
    their URL on every redeploy, so they can be cached for 180 days. Assets
    referenced without that query - the favicon, the icons, qrcode.min.js,
    searchable-select.js, the vendored CodeMirror and ReDoc bundles - keep the
    same URL forever, so an immutable lifetime would freeze them in the
    browser until it expires. Those get an hour and a revalidation instead."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if response.status_code == 200:
            query = urllib.parse.parse_qsl(scope.get('query_string', b'').decode('latin-1'))
            fingerprinted = any(key == 'v' for key, _value in query)
            response.headers['Cache-Control'] = (
                'public, max-age=15552000, immutable' if fingerprinted
                else 'public, max-age=3600, must-revalidate')
        return response

# Bundled resources live beside __file__, not beside the PyInstaller executable.
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", CachedStaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

if getattr(sys, 'frozen', False):
    application_path = os.path.dirname(sys.executable)
else:
    application_path = os.path.dirname(__file__)

DATA_FILE = os.path.abspath(os.path.expanduser(
    os.environ.get('DATA_FILE') or os.path.join(application_path, 'data.json')
))
ssh_trust.configure(DATA_FILE)
smartroute_review.configure(DATA_FILE)
# Client configs read the bypass list from whatever DATA_FILE is at call time.
split_tunnel.configure(lambda: DATA_FILE)
CURRENT_VERSION = "v1.9.1"

# Authoritative operational state for WARP lives outside data.json: dozens of
# panel writers save their own snapshots and would overwrite it.
WARP_STATE_PATH = DATA_FILE + '.srv_warp_state.json'
warp_state_store = WarpStateStore(WARP_STATE_PATH)

# Custom protocol instance names: the rename modal caps input at 64 chars.
CUSTOM_PROTOCOL_NAME_MAX = 64
BIN_DIR = os.environ.get('TUNNEL_BIN_DIR', os.path.join(application_path, 'bin'))
TUNNEL_STATE_FILE = os.environ.get('TUNNEL_STATE_FILE', os.path.join(application_path, 'tunnels_state.json'))


class TunnelRuntime:
    def __init__(self):
        self.process = None
        self.pid = None
        self.public_url = ''
        self.last_error = ''
        self.started_at = None
        self.output = []


TUNNEL_RUNTIMES = {
    'cloudflare': TunnelRuntime(),
    'ngrok': TunnelRuntime(),
}
TUNNEL_LOCK = threading.Lock()
TUNNEL_URL_RE = re.compile(r'https://[^\s"\']+')
WARP_CLI_COMMAND = 'warp-cli.exe' if os.name == 'nt' else 'warp-cli'



# ======================== Translations ========================
TRANSLATIONS = {}

def load_translations():
    global TRANSLATIONS
    trans_dir = os.path.join(os.path.dirname(__file__), 'translations')
    if os.path.exists(trans_dir):
        for f in os.listdir(trans_dir):
            if f.endswith('.json'):
                lang = f.split('.')[0]
                try:
                    with open(os.path.join(trans_dir, f), 'r', encoding='utf-8') as tf:
                        TRANSLATIONS[lang] = json.load(tf)
                except Exception as e:
                    logger.error(f"Error loading translation {f}: {e}")
    logger.info(f"Loaded translations: {list(TRANSLATIONS.keys())}")

def _t(text_id, lang='en'):
    lang_batch = TRANSLATIONS.get(lang, TRANSLATIONS.get('en', {}))
    return lang_batch.get(text_id, text_id)

load_translations()


# ======================== Helpers ========================

# Global lock for data.json access to prevent race conditions during async operations
from peer_lifecycle_lock import serialize_peer_lifecycle
from ipv6_operations import OperationStore, OperationStoreError
import peer_lifecycle_lock
from peer_accounting import guard_user_deletions, ownership_rows
from peer_recovery import (RecoveryStore, RecoveryError, PanelLease, STATE_FILE_LOCK,
                           GENERATION, digest as recovery_digest, orphan_scope, validate_backup,
                           migrate_recovery_snapshots, bump_display_generation,
                           display_cache_get, display_cache_put, display_generation)
from peer_recovery import verify_awg_peer_absent, check_create_journal, require_repair_target, DISASTER_HOLD
from peer_finalization import (
    FinalizationError,
    connection_scope,
    find_connection,
    read_peer_state,
    apply_final_sample,
    finalize_connection_record,
    commit_finalize,
    make_intent,
)

peer_lifecycle_lock.configure(DATA_FILE)


def _ssh_scope_for(server):
    """Identity the lifecycle fence compares against (never credentials)."""
    return {'server_uid': server.get('uid'),
            'host': server.get('host'),
            'ssh_port': server.get('ssh_port', 22),
            'username': server.get('username')}


def _lifecycle_identity_for(server_id):
    """Identity of the server an endpoint targets, by inventory index.

    Returning None makes the fence behave as global for that call: an endpoint
    that cannot name its target is never assumed to be unaffected.
    """
    try:
        data = load_data()
        if not 0 <= int(server_id) < len(data.get('servers', [])):
            return None
        return _ssh_scope_for(data['servers'][int(server_id)])
    except Exception:
        logger.warning('Cannot resolve the lifecycle target %s', server_id, exc_info=True)
        return None


def _lifecycle_dependents(server_uid):
    """Servers whose lifecycle operations touch this server (exit links).

    A fence on an exit node also covers the entries linked to it, and a fence
    on an entry covers its exit: relink/detach on either side rewrites the
    other side's configuration.
    """
    try:
        data = load_data()
    except Exception:
        return ()
    uid = str(server_uid or '')
    if not uid:
        return ()
    linked = set()
    for server in data.get('servers', []):
        own = str(server.get('uid') or '')
        for record in (server.get('protocols') or {}).values():
            exit_uid = str(((record or {}).get('exit_link') or {}).get('exit_uid') or '')
            if not exit_uid:
                continue
            if exit_uid == uid and own and own != uid:
                linked.add(own)
            if own == uid:
                linked.add(exit_uid)
    return tuple(sorted(linked))


peer_lifecycle_lock.configure_resolvers(_lifecycle_identity_for, _lifecycle_dependents)
_panel_lease = None

DATA_LOCK = asyncio.Lock()
# One in-flight access propagation task per user id (perform_toggle_user).
_USER_STATE_TASKS = {}
# Serialize overlapping traffic collection/commit cycles.
_TRAFFIC_SYNC_LOCK = asyncio.Lock()
# Inventory/identity operations may await SSH; unrelated JSON updates stay free.
SERVER_MUTATION_LOCK = asyncio.Lock()


@app.on_event('shutdown')
async def close_panel_lease():
    # Reject and drain token-usage work before releasing the panel lease, so a
    # queued telemetry write can never race a recovery/restart process.
    await stop_api_token_touch_worker()
    await tg_bot.stop_bot()
    if _panel_lease is not None:
        _panel_lease.close()


@app.exception_handler(peer_lifecycle_lock.PeerLifecycleBusy)
async def lifecycle_busy_response(request, error):
    return JSONResponse({'error': 'A lifecycle operation is still running. Retry later.',
                         'code': str(error)}, status_code=503, headers={'Retry-After': '10'})


@app.exception_handler(peer_lifecycle_lock.PeerLifecycleUncertain)
async def lifecycle_uncertain_response(request, error):
    return JSONResponse({'error': 'An SSH result is unknown. Administrator recovery is required.',
                         'code': error.code}, status_code=503)


# --- WARP: error mapping, in-memory job registry, sync state reads ----------

WARP_TOS_VERSION = 1
_WARP_JOBS = {}
_WARP_JOBS_LOCK = threading.Lock()
_WARP_TASKS = set()


@app.exception_handler(SrvWarpError)
async def warp_error_response(request, error):
    """User-facing warp failure: stable code for the UI/i18n, not a generic 500."""
    return JSONResponse({'error': error.code, 'code': error.code},
                        status_code=error.http_status)


def _warp_job_active(uid):
    with _WARP_JOBS_LOCK:
        return bool(_WARP_JOBS.get(str(uid)))


def _warp_job_begin(uid, kind):
    uid = str(uid)
    with _WARP_JOBS_LOCK:
        if _WARP_JOBS.get(uid):
            raise SrvWarpError('srv_warp_job_busy', 409)
        job_id = uuid.uuid4().hex
        _WARP_JOBS[uid] = {'id': job_id, 'kind': kind, 'started': time.time()}
    return job_id


def _warp_job_end(uid, job_id):
    uid = str(uid)
    with _WARP_JOBS_LOCK:
        record = _WARP_JOBS.get(uid)
        if record and record.get('id') == job_id:
            _WARP_JOBS.pop(uid, None)


def srv_warp_ctx(server, protocol):
    """Synchronous state read for handlers that cannot await."""
    return warp_ctx_for(warp_state_store.load(), server.get('uid'), protocol)


# ``proto_record`` is also a local variable name in some handlers, so the
# helper is aliased for module-level calls from those scopes.
warp_proto_record = proto_record


def _credential_store():
    # Resolve from the current DATA_FILE so tests and restored trees never use
    # another installation's key by accident.
    return CredentialStore(default_key_path(DATA_FILE))


def load_data():
    if os.path.exists(DATA_FILE):
        with open(DATA_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
    else:
        data = {}
    # S7: resolve settings.secrets before any defaults so a mixed legacy
    # document cannot be mistaken for a fresh one and an unreadable envelope
    # fails closed instead of yielding empty secrets.
    from credential_store import (CredentialStore, contains_plaintext_settings_secrets,
                                  default_key_path)
    settings_store = CredentialStore(default_key_path(DATA_FILE))
    had_plaintext_settings = contains_plaintext_settings_secrets(data)
    settings_store.resolve_settings_document(data)
    data.setdefault('servers', [])
    data.setdefault('users', [])
    data.setdefault('user_connections', [])
    data.setdefault('api_tokens', [])
    # Legacy users inherit the configured limit through ConnectionService.
    # A read must not migrate unrelated users or persist defaults on denial.
    settings = data.setdefault('settings', {})
    settings.setdefault('appearance', {
        'title': 'Amnezia',
        'logo': '❤️',
        'subtitle': 'Web Panel'
    })
    settings.setdefault('christmas', {'enabled': True})
    settings.setdefault('sync', {
        'remnawave_url': '',
        'remnawave_api_key': '',
        'remnawave_sync': False,
        'remnawave_sync_users': False,
        'remnawave_create_conns': False,
        'remnawave_server_id': 0,
        'remnawave_protocol': 'awg'
    })
    settings.setdefault('captcha', {'enabled': False})
    settings.setdefault('exit_nodes', {'default_exit_uid': ''})
    settings.setdefault('ssh_jump', {'jump_host_uid': ''})
    telegram_settings = settings.setdefault('telegram', {'token': '', 'enabled': False})
    if not isinstance(telegram_settings, dict):
        telegram_settings = settings['telegram'] = {'token': '', 'enabled': False}
    telegram_settings.setdefault('auto_create_users', False)
    telegram_settings.setdefault('create_users_disabled', False)
    telegram_settings.setdefault('webapp_initdata_auth', False)
    mail = settings.setdefault('mail', dict(DEFAULT_MAIL_SETTINGS))
    for key, value in DEFAULT_MAIL_SETTINGS.items():
        mail.setdefault(key, value)
    # Imported here so isolated handler/AST tests can run load_data on its own.
    from managers.split_tunnel import default_settings as split_tunnel_defaults
    bypass = settings.setdefault('split_tunnel', split_tunnel_defaults())
    for key, value in split_tunnel_defaults().items():
        bypass.setdefault(key, value)
    ssl_settings = settings.setdefault('ssl', {
        'enabled': False,
        'bind_all_interfaces': False,
        'domain': '',
        'cert_path': '',
        'key_path': '',
        'cert_text': '',
        'key_text': '',
        'panel_port': 5000
    })
    if not isinstance(ssl_settings, dict):
        ssl_settings = settings['ssl'] = {}
    ssl_settings.setdefault('bind_all_interfaces', False)
    settings.setdefault('auto_backup', {
        'enabled': False,
        'interval_hours': 24,
        'last_run_at': None,
        'last_status': None,
        'last_created_count': 0,
        'last_error': None
    })
    self_service = data['settings'].setdefault('self_service', dict(DEFAULT_SELF_SERVICE_SETTINGS))
    for key, value in DEFAULT_SELF_SERVICE_SETTINGS.items():
        self_service.setdefault(key, value)
    for server in data.get('servers', []):
        server.setdefault('self_service_enabled', False)
        # Legacy RKN toggle: the blocking contour is now a marketplace app
        # (server['rknblock']). The old flag is dropped so every server shows
        # "not installed" until the app is installed from the store.
        server.pop('rkn_block_enabled', None)
    # Transparent upgrade: legacy plaintext SSH fields are sealed atomically on
    # first read, then only the AES-GCM envelope is kept on disk.
    needs_save = False
    if any(isinstance(s, dict) and ('password' in s or 'private_key' in s)
           for s in data.get('servers', [])):
        needs_save = settings_store.seal_document(data) or needs_save
    if had_plaintext_settings:
        needs_save = True
    if needs_save:
        save_data(data)
    return data


def save_data(data):
    # Keep this writer self-contained for isolated handler/AST tests as well.
    from peer_recovery import (STATE_FILE_LOCK, GENERATION, RecoveryError, atomic_json,
                               bump_display_generation)
    with STATE_FILE_LOCK:
        if os.path.exists(DATA_FILE):
            with open(DATA_FILE, 'r', encoding='utf-8') as source:
                generation = json.load(source).get(GENERATION)
            if generation and data.get(GENERATION) != generation:
                raise RecoveryError('stale_snapshot_after_recovery')
        os.makedirs(os.path.dirname(DATA_FILE) or '.', exist_ok=True)
        # Last line of defense for every writer (including Telegram/import):
        # plaintext SSH and settings credentials must never reach the JSON
        # document. Work on a copy so caller-owned snapshots stay in the
        # application view (bot/mail/TLS read them after save).
        import copy as _copy
        from credential_store import CredentialStore, default_key_path
        persisted = _copy.deepcopy(data)
        store = CredentialStore(default_key_path(DATA_FILE))
        store.seal_settings_document(persisted)
        store.seal_document(persisted)
        atomic_json(DATA_FILE, persisted)
        # T016: invalidate display cache after the successful replace,
        # still inside STATE_FILE_LOCK (before returning to callers).
        bump_display_generation(DATA_FILE)


async def save_data_async(data):
    """Saves data to file in a thread-safe way."""
    async with DATA_LOCK:
        await asyncio.to_thread(save_data, data)


# Long-lived SSH connections, keyed by (host, port, username). Each command
# becomes a cheap channel on an existing transport instead of a full TCP+SSH
# handshake per API call — the main fix for UI timeouts on distant servers.
_SSH_POOL = {}
_SSH_POOL_LOCK = threading.Lock()


def _ssh_jump_server(data, target):
    jump_uid = str(((data.get('settings', {}).get('ssh_jump') or {})
                    .get('jump_host_uid') or '')).strip()
    if not jump_uid or jump_uid == target.get('uid'):
        return None
    return next((server for server in data.get('servers', [])
                 if server.get('uid') == jump_uid), None)


def _ssh_manager_for(server, data, *, allow_jump=True):
    jump = _ssh_jump_server(data, server) if allow_jump else None
    jump_manager = (_ssh_manager_for(jump, data, allow_jump=False) if jump else None)
    from credential_store import CredentialStore, default_key_path
    password, private_key = CredentialStore(default_key_path(DATA_FILE)).resolve(server)
    return SSHManager(
        host=server['host'], port=server.get('ssh_port', 22),
        username=server['username'], password=password,
        private_key=private_key,
        connect_cooldown_base=float(server.get('ssh_cooldown_base') or 30),
        jump_manager=jump_manager,
        server_scope=_ssh_scope_for(server),
    )


def _server_for_ssh_endpoint(data, host, port, username=''):
    matches = [server for server in data.get('servers', [])
               if server.get('host') == host
               and int(server.get('ssh_port', 22)) == int(port)
               and (not username or server.get('username') == username)]
    return matches[0] if len(matches) == 1 else None


def _resolve_ssh_jump_manager(host, port, username):
    data = load_data()
    target = _server_for_ssh_endpoint(data, host, port, username)
    if target is None:
        return None
    jump = _ssh_jump_server(data, target)
    return _ssh_manager_for(jump, data, allow_jump=False) if jump else None


def _resolve_ssh_trust_jump(server):
    data = load_data()
    target = (next((item for item in data.get('servers', [])
                    if server.get('uid') and item.get('uid') == server.get('uid')), None)
              or _server_for_ssh_endpoint(
                  data, server.get('host'), server.get('ssh_port', 22),
                  server.get('username', '')))
    if target is None:
        return None
    jump = _ssh_jump_server(data, target)
    return _ssh_manager_for(jump, data, allow_jump=False) if jump else None


configure_jump_resolver(_resolve_ssh_jump_manager)
ssh_trust.configure_jump_resolver(_resolve_ssh_trust_jump)


def get_ssh(server):
    data = load_data()
    jump = _ssh_jump_server(data, server)
    jump_identity = ((jump.get('uid'), jump['host'], int(jump.get('ssh_port', 22)),
                      jump['username']) if jump else None)
    key = (server['host'], int(server.get('ssh_port', 22)), server['username'],
           jump_identity)
    cooldown_base = float(server.get('ssh_cooldown_base') or 30)
    with _SSH_POOL_LOCK:
        ssh = _SSH_POOL.get(key)
        if ssh is None:
            ssh = _ssh_manager_for(server, data)
            _SSH_POOL[key] = ssh
        # Apply edits without dropping the pooled connection.
        ssh._connect_cooldown_base = cooldown_base
        ssh.server_scope = _ssh_scope_for(server)
        ssh.pooled = True
    ssh.ensure_connected()
    return ssh


def drop_ssh(server):
    """Remove a server's pooled connection (on edit/delete) and close it."""
    with _SSH_POOL_LOCK:
        removed = [ssh for key, ssh in list(_SSH_POOL.items())
                   if key[:3] == (server['host'], int(server.get('ssh_port', 22)),
                                  server['username'])]
        for key in [key for key in list(_SSH_POOL)
                    if key[:3] == (server['host'], int(server.get('ssh_port', 22)),
                                   server['username'])]:
            _SSH_POOL.pop(key, None)
    for ssh in removed:
        try:
            ssh.force_disconnect()
        except Exception:
            pass


def get_panel_local_url(request: Optional[Request] = None):
    data = load_data()
    ssl_conf = data.get('settings', {}).get('ssl', {})
    scheme = 'https' if ssl_conf.get('enabled') else 'http'
    host = '127.0.0.1'
    port = ssl_conf.get('panel_port', 5000) or 5000
    if request:
        scheme = request.url.scheme or scheme
        host = request.url.hostname or host
        port = request.url.port or port
    return f"{scheme}://{host}:{port}"


def get_panel_tunnel_target_url():
    data = load_data()
    ssl_conf = data.get('settings', {}).get('ssl', {})
    scheme = 'https' if ssl_conf.get('enabled') else 'http'
    port = ssl_conf.get('panel_port', 5000) or 5000
    return f"{scheme}://127.0.0.1:{port}"


def get_warp_cli_binary():
    found = shutil.which(WARP_CLI_COMMAND)
    if found:
        return found
    if os.name == 'nt':
        for base in (os.environ.get('ProgramFiles'), os.environ.get('ProgramFiles(x86)')):
            if not base:
                continue
            candidate = os.path.join(base, 'Cloudflare', 'Cloudflare WARP', 'warp-cli.exe')
            if os.path.exists(candidate):
                return candidate
    return None


def is_warp_cli_installed():
    return bool(get_warp_cli_binary())


def _warp_install_hint():
    system = platform.system().lower()
    if system == 'windows':
        return 'Install Cloudflare WARP from https://1.1.1.1/ or winget install Cloudflare.Warp, then restart this panel.'
    if system == 'darwin':
        return 'Install Cloudflare WARP from https://1.1.1.1/ or brew install --cask cloudflare-warp, then restart this panel.'
    return 'Install the official cloudflare-warp package for your Linux distribution, start warp-svc, then restart this panel.'


def run_warp_cli(*args, timeout: int = 12):
    binary = get_warp_cli_binary()
    if not binary:
        raise RuntimeError(_warp_install_hint())
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
    command = [binary]
    if '--accept-tos' not in args:
        command.append('--accept-tos')
    command.extend(args)
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
        creationflags=creationflags,
    )
    output = '\n'.join(part.strip() for part in (result.stdout, result.stderr) if part and part.strip())
    if result.returncode != 0:
        raise RuntimeError(output or f'warp-cli exited with code {result.returncode}')
    return output


def _parse_warp_status(output: str):
    lowered = (output or '').lower()
    if 'registration missing' in lowered or 'not registered' in lowered or 'not enrolled' in lowered:
        return 'not_registered'
    if 'disconnect' in lowered or 'disabled' in lowered:
        return 'disconnected'
    if 'connecting' in lowered:
        return 'connecting'
    if 'connected' in lowered:
        return 'connected'
    return 'unknown'


def get_warp_status():
    installed = is_warp_cli_installed()
    status = {
        'installed': installed,
        'running': False,
        'connected': False,
        'status': 'not_installed' if not installed else 'unknown',
        'raw': '',
        'last_error': '' if installed else _warp_install_hint(),
        'install_hint': _warp_install_hint(),
    }
    if not installed:
        return status
    try:
        output = run_warp_cli('status')
        parsed = _parse_warp_status(output)
        status.update({
            'running': parsed in ('connected', 'connecting'),
            'connected': parsed == 'connected',
            'status': parsed,
            'raw': output,
            'last_error': '',
        })
    except Exception as e:
        status['last_error'] = str(e)
        lowered = str(e).lower()
        if 'registration missing' in lowered or 'not registered' in lowered or 'not enrolled' in lowered:
            status['status'] = 'not_registered'
        elif 'service' in lowered or 'daemon' in lowered or 'warp-svc' in lowered:
            status['status'] = 'service_unavailable'
        else:
            status['status'] = 'error'
    return status


def enable_warp():
    current = get_warp_status()
    if not current.get('installed'):
        raise RuntimeError(current.get('install_hint') or _warp_install_hint())
    try:
        if current.get('status') == 'not_registered':
            run_warp_cli('registration', 'new', timeout=30)
        run_warp_cli('mode', 'warp', timeout=15)
        run_warp_cli('connect', timeout=30)
    except Exception as e:
        message = str(e)
        if 'registration' in message.lower() or 'not registered' in message.lower() or 'not enrolled' in message.lower():
            run_warp_cli('registration', 'new', timeout=30)
            run_warp_cli('mode', 'warp', timeout=15)
            run_warp_cli('connect', timeout=30)
        else:
            raise
    time.sleep(1)
    return get_warp_status()


def disable_warp():
    current = get_warp_status()
    if not current.get('installed'):
        raise RuntimeError(current.get('install_hint') or _warp_install_hint())
    run_warp_cli('disconnect', timeout=20)
    time.sleep(0.5)
    return get_warp_status()


def get_tunnel_command_name(provider: str):
    if provider == 'cloudflare':
        return 'cloudflared.exe' if os.name == 'nt' else 'cloudflared'
    if provider == 'ngrok':
        return 'ngrok.exe' if os.name == 'nt' else 'ngrok'
    raise ValueError('Unsupported tunnel provider')


def get_tunnel_binary_path(provider: str):
    return os.path.join(BIN_DIR, get_tunnel_command_name(provider))


def find_tunnel_binary(provider: str):
    bundled = get_tunnel_binary_path(provider)
    if os.path.exists(bundled):
        return bundled
    return shutil.which(get_tunnel_command_name(provider))


def is_tunnel_installed(provider: str):
    return bool(find_tunnel_binary(provider))


def load_tunnel_state():
    if not os.path.exists(TUNNEL_STATE_FILE):
        return {}
    try:
        with open(TUNNEL_STATE_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        logger.warning(f"Failed to load tunnel state: {e}")
        return {}


def save_tunnel_state(state):
    with open(TUNNEL_STATE_FILE, 'w', encoding='utf-8') as f:
        json.dump(state, f, indent=2, ensure_ascii=False)


def update_tunnel_state(provider: str, **updates):
    state = load_tunnel_state()
    provider_state = state.get(provider, {})
    provider_state.update(updates)
    state[provider] = provider_state
    save_tunnel_state(state)


def clear_tunnel_state(provider: str):
    state = load_tunnel_state()
    if provider in state:
        state.pop(provider)
        save_tunnel_state(state)


def pid_is_running(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False
    except Exception:
        return False


def kill_pid(pid):
    if not pid:
        return
    if os.name == 'nt':
        subprocess.run(['taskkill', '/PID', str(pid), '/T', '/F'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not pid_is_running(pid):
                return
            time.sleep(0.2)
    else:
        try:
            os.kill(int(pid), signal.SIGTERM)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if not pid_is_running(pid):
                    return
                time.sleep(0.2)
            if pid_is_running(pid):
                os.kill(int(pid), signal.SIGKILL)
        except ProcessLookupError:
            return


def wait_for_path_release(path, seconds: int = 5):
    if os.name != 'nt':
        return
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if not os.path.exists(path):
                return
            with open(path, 'ab'):
                return
        except PermissionError:
            time.sleep(0.25)


def find_running_tunnel_pids_in_proc(provider: str, binary_path: str = ''):
    proc_dir = '/proc'
    if os.name == 'nt' or not os.path.isdir(proc_dir):
        return []
    command_name = get_tunnel_command_name(provider).lower()
    command_base = command_name.replace('.exe', '')
    markers = ['tunnel', '--url'] if provider == 'cloudflare' else ['http']
    expected_binary = os.path.abspath(binary_path).lower() if binary_path else ''
    pids = []
    try:
        for entry in os.listdir(proc_dir):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == os.getpid():
                continue
            cmdline_path = os.path.join(proc_dir, entry, 'cmdline')
            try:
                with open(cmdline_path, 'rb') as f:
                    cmdline = f.read().replace(b'\x00', b' ').decode('utf-8', errors='replace').strip()
            except Exception:
                continue
            lowered = cmdline.lower()
            exe_path = ''
            try:
                exe_path = os.path.abspath(os.readlink(os.path.join(proc_dir, entry, 'exe'))).lower()
            except Exception:
                pass
            path_matches = bool(expected_binary and exe_path == expected_binary)
            command_matches = (command_name in lowered or command_base in lowered) and all(marker in lowered for marker in markers)
            if path_matches or command_matches:
                if pid_is_running(pid):
                    pids.append(pid)
    except Exception as e:
        logger.debug(f"Failed to scan /proc for running {provider} tunnel process: {e}")
    return pids


def find_running_tunnel_pids(provider: str, binary_path: str = ''):
    command_name = get_tunnel_command_name(provider).lower()
    process_name = command_name[:-4] if command_name.endswith('.exe') else command_name
    markers = ['tunnel', '--url'] if provider == 'cloudflare' else ['http']
    expected_binary = os.path.normcase(os.path.abspath(binary_path or get_tunnel_binary_path(provider)))
    pids = []
    try:
        if os.name == 'nt':
            ps_script = f"Get-CimInstance Win32_Process -Filter \"name='{command_name}'\" | Select-Object ProcessId,CommandLine,ExecutablePath | ConvertTo-Json -Compress"
            result = subprocess.run(['powershell', '-NoProfile', '-Command', ps_script], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=5)
            rows = []
            if result.returncode == 0 and result.stdout.strip():
                payload = json.loads(result.stdout)
                if payload:
                    rows = payload if isinstance(payload, list) else [payload]
            if not rows:
                ps_script = f"Get-Process -Name '{process_name}' -ErrorAction SilentlyContinue | Select-Object Id,Path | ConvertTo-Json -Compress"
                result = subprocess.run(['powershell', '-NoProfile', '-Command', ps_script], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=5)
                if result.returncode == 0 and result.stdout.strip():
                    payload = json.loads(result.stdout)
                    proc_rows = payload if isinstance(payload, list) else ([payload] if payload else [])
                    rows = [{'ProcessId': r.get('Id'), 'ExecutablePath': r.get('Path'), 'CommandLine': ''} for r in proc_rows]
            for row in rows:
                if not row:
                    continue
                pid = int(row.get('ProcessId') or 0)
                command_line = str(row.get('CommandLine') or '').lower()
                executable = os.path.normcase(os.path.abspath(str(row.get('ExecutablePath') or ''))) if row.get('ExecutablePath') else ''
                path_matches = bool(expected_binary and executable == expected_binary)
                command_matches = command_name in command_line and all(marker in command_line for marker in markers)
                if pid and pid != os.getpid() and (path_matches or command_matches) and pid_is_running(pid):
                    pids.append(pid)
            if not pids and os.path.exists(expected_binary):
                result = subprocess.run(['tasklist', '/FI', f'IMAGENAME eq {command_name}', '/FO', 'CSV', '/NH'], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=5)
                for line in result.stdout.splitlines():
                    match = re.match(r'"[^"]+","(\d+)"', line.strip())
                    if match:
                        pid = int(match.group(1))
                        if pid != os.getpid() and pid_is_running(pid):
                            pids.append(pid)
            return list(dict.fromkeys(pids))
        else:
            result = subprocess.run(
                ['ps', '-eo', 'pid=,args='],
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=5,
            )
            lines = result.stdout.splitlines()

        for line in lines:
            text = line.strip()
            lowered = text.lower()
            if command_name not in lowered or not all(marker in lowered for marker in markers):
                continue
            pid_match = re.match(r'\s*(\d+)\s+', text)
            if pid_match:
                pid = int(pid_match.group(1))
                if pid != os.getpid() and pid_is_running(pid):
                    pids.append(pid)
    except Exception as e:
        logger.debug(f"Failed to scan running {provider} tunnel process: {e}")
    pids.extend(find_running_tunnel_pids_in_proc(provider, expected_binary))
    return list(dict.fromkeys(pids))


def find_running_tunnel_pid(provider: str):
    pids = find_running_tunnel_pids(provider)
    return pids[0] if pids else None


def kill_tunnel_processes(provider: str, binary_path: str = '', include_all_by_name: bool = False):
    pids = find_running_tunnel_pids(provider, binary_path)
    for pid in pids:
        kill_pid(pid)
    if os.name == 'nt' and include_all_by_name:
        subprocess.run(['taskkill', '/IM', get_tunnel_command_name(provider), '/T', '/F'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    return pids


def get_tunnel_download(provider: str):
    system = platform.system().lower()
    machine = platform.machine().lower()

    if provider == 'cloudflare':
        if system == 'windows':
            arch = 'amd64' if machine in ('amd64', 'x86_64') else '386'
            return f'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-{arch}.exe', 'exe'
        if system == 'darwin':
            arch = 'arm64' if 'arm' in machine else 'amd64'
            return f'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-{arch}.tgz', 'tgz'
        arch = 'arm64' if 'aarch64' in machine or 'arm64' in machine else 'amd64'
        return f'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-{arch}', 'bin'

    if provider == 'ngrok':
        if system == 'windows':
            os_part = 'windows'
            ext = 'zip'
        elif system == 'darwin':
            os_part = 'darwin'
            ext = 'zip'
        else:
            os_part = 'linux'
            ext = 'tgz'
        arch = 'arm64' if 'aarch64' in machine or 'arm64' in machine else 'amd64'
        return f'https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-{os_part}-{arch}.{ext}', ext

    raise ValueError('Unsupported tunnel provider')


def install_tunnel_binary(provider: str):
    if is_tunnel_installed(provider):
        return find_tunnel_binary(provider)

    os.makedirs(BIN_DIR, exist_ok=True)
    url, archive_type = get_tunnel_download(provider)
    target = get_tunnel_binary_path(provider)
    tmp_path = os.path.join(BIN_DIR, f'{provider}.download')
    logger.info(f"Downloading {provider} tunnel binary from {url}")
    urllib.request.urlretrieve(url, tmp_path)

    if archive_type in ('bin', 'exe'):
        shutil.move(tmp_path, target)
    elif archive_type == 'zip':
        with zipfile.ZipFile(tmp_path) as zf:
            member = next((m for m in zf.namelist() if os.path.basename(m).lower() == get_tunnel_command_name(provider).lower()), None)
            if not member:
                raise RuntimeError(f'{provider} binary not found in downloaded archive')
            with zf.open(member) as src, open(target, 'wb') as dst:
                shutil.copyfileobj(src, dst)
        os.remove(tmp_path)
    elif archive_type == 'tgz':
        with tarfile.open(tmp_path, 'r:gz') as tf:
            member = next((m for m in tf.getmembers() if os.path.basename(m.name).lower() == get_tunnel_command_name(provider).lower()), None)
            if not member:
                raise RuntimeError(f'{provider} binary not found in downloaded archive')
            extracted = tf.extractfile(member)
            if not extracted:
                raise RuntimeError(f'Cannot extract {provider} binary')
            with extracted as src, open(target, 'wb') as dst:
                shutil.copyfileobj(src, dst)
        os.remove(tmp_path)
    else:
        raise RuntimeError(f'Unsupported download format: {archive_type}')

    if os.name != 'nt':
        os.chmod(target, 0o755)
    return target


def get_tunnel_public_urls(provider: str, runtime: TunnelRuntime):
    urls = []
    if runtime.public_url:
        urls.append(runtime.public_url)
    state_url = load_tunnel_state().get(provider, {}).get('public_url')
    if state_url:
        urls.append(state_url)
    if provider == 'ngrok' and runtime.process and runtime.process.poll() is None:
        try:
            with urllib.request.urlopen('http://127.0.0.1:4040/api/tunnels', timeout=1) as resp:
                payload = json.loads(resp.read().decode('utf-8'))
            for item in payload.get('tunnels', []):
                public_url = item.get('public_url')
                if public_url and public_url.startswith('https://'):
                    urls.append(public_url)
        except Exception:
            pass
    return list(dict.fromkeys(urls))


def watch_tunnel_output(provider: str):
    runtime = TUNNEL_RUNTIMES[provider]
    process = runtime.process
    if not process or not process.stdout:
        return
    try:
        for line in iter(process.stdout.readline, ''):
            if not line:
                break
            text = line.strip()
            with TUNNEL_LOCK:
                runtime.output.append(text)
                runtime.output = runtime.output[-60:]
                match = TUNNEL_URL_RE.search(text)
                if match:
                    runtime.public_url = match.group(0).rstrip('.,')
                    update_tunnel_state(provider, public_url=runtime.public_url)
    except Exception as e:
        with TUNNEL_LOCK:
            runtime.last_error = str(e)


def build_tunnel_command(provider: str, binary: str, local_url: str, authtoken: str = ''):
    if provider == 'cloudflare':
        return [binary, 'tunnel', '--url', local_url, '--no-autoupdate']
    if provider == 'ngrok':
        cmd = [binary, 'http', local_url, '--log=stdout']
        return cmd
    raise ValueError('Unsupported tunnel provider')


def start_tunnel(provider: str, local_url: str, authtoken: str = ''):
    binary = find_tunnel_binary(provider)
    if not binary:
        raise RuntimeError(f'{provider} is not installed')

    runtime = TUNNEL_RUNTIMES[provider]
    with TUNNEL_LOCK:
        if runtime.process and runtime.process.poll() is None:
            return runtime
        runtime.public_url = ''
        runtime.last_error = ''
        runtime.output = []
        runtime.started_at = datetime.now().isoformat()

        creationflags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
        env = os.environ.copy()
        if provider == 'ngrok' and authtoken:
            env['NGROK_AUTHTOKEN'] = authtoken

        runtime.process = subprocess.Popen(
            build_tunnel_command(provider, binary, local_url, authtoken),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding='utf-8',
            errors='replace',
            cwd=application_path,
            env=env,
            creationflags=creationflags,
        )
        runtime.pid = runtime.process.pid
        update_tunnel_state(
            provider,
            pid=runtime.pid,
            public_url='',
            started_at=runtime.started_at,
            binary=os.path.abspath(binary),
        )

    threading.Thread(target=watch_tunnel_output, args=(provider,), daemon=True).start()
    return runtime


def stop_tunnel(provider: str):
    runtime = TUNNEL_RUNTIMES[provider]
    process = runtime.process
    state = load_tunnel_state().get(provider, {})
    pids_to_stop = []
    if process and process.poll() is None:
        pids_to_stop.append(process.pid)
        try:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        except Exception as e:
            with TUNNEL_LOCK:
                runtime.last_error = str(e)
            raise
    if state.get('pid') and pid_is_running(state.get('pid')):
        pids_to_stop.append(state.get('pid'))
    pids_to_stop.extend(find_running_tunnel_pids(provider, state.get('binary') or get_tunnel_binary_path(provider)))
    for pid in dict.fromkeys(pids_to_stop):
        if pid_is_running(pid):
            kill_pid(pid)

    with TUNNEL_LOCK:
        runtime.process = None
        runtime.pid = None
        runtime.public_url = ''
        runtime.started_at = None
        runtime.last_error = ''
    clear_tunnel_state(provider)
    return runtime


def delete_tunnel_binary(provider: str):
    stop_tunnel(provider)
    bundled = get_tunnel_binary_path(provider)
    if os.path.exists(bundled):
        wait_for_path_release(bundled, seconds=8)
        try:
            os.remove(bundled)
        except PermissionError:
            killed = kill_tunnel_processes(provider, bundled, include_all_by_name=True)
            if killed:
                wait_for_path_release(bundled, seconds=8)
            try:
                os.remove(bundled)
            except PermissionError:
                raise RuntimeError('Cannot delete tunnel binary because Windows still keeps it locked. All detected cloudflared/ngrok processes were stopped; close any antivirus scan, terminal, or external process using the file and try again.')
    elif shutil.which(get_tunnel_command_name(provider)):
        raise RuntimeError('This tunnel binary is installed system-wide. Remove it from PATH manually or use the panel-managed installation.')

    tmp_path = os.path.join(BIN_DIR, f'{provider}.download')
    if os.path.exists(tmp_path):
        os.remove(tmp_path)

    runtime = TUNNEL_RUNTIMES[provider]
    with TUNNEL_LOCK:
        runtime.output = []
    clear_tunnel_state(provider)
    return runtime


def get_tunnel_status(provider: str):
    runtime = TUNNEL_RUNTIMES[provider]
    state = load_tunnel_state().get(provider, {})
    running = bool(runtime.process and runtime.process.poll() is None)
    if not running and state.get('pid'):
        running = pid_is_running(state.get('pid'))
        if running:
            runtime.pid = state.get('pid')
            runtime.started_at = runtime.started_at or state.get('started_at')
            runtime.public_url = runtime.public_url or state.get('public_url', '')
        else:
            clear_tunnel_state(provider)
            state = {}
    if not running and is_tunnel_installed(provider):
        found_pid = find_running_tunnel_pid(provider)
        if found_pid:
            running = True
            runtime.pid = found_pid
            runtime.started_at = runtime.started_at or datetime.now().isoformat()
            update_tunnel_state(
                provider,
                pid=found_pid,
                public_url=runtime.public_url,
                started_at=runtime.started_at,
                binary=os.path.abspath(find_tunnel_binary(provider) or ''),
            )
            state = load_tunnel_state().get(provider, {})
    if runtime.process and not running and not runtime.last_error and runtime.output:
        runtime.last_error = runtime.output[-1]
    urls = get_tunnel_public_urls(provider, runtime)
    return {
        'installed': is_tunnel_installed(provider),
        'running': running,
        'public_url': urls[0] if urls else '',
        'public_urls': urls,
        'last_error': runtime.last_error,
        'started_at': runtime.started_at or state.get('started_at'),
    }


async def wait_for_tunnel_url(provider: str, seconds: int = 20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        status = get_tunnel_status(provider)
        if status.get('public_url') or not status.get('running'):
            return status
        await asyncio.sleep(0.5)
    return get_tunnel_status(provider)


BASE_PROTOCOLS = ['awg', 'awg2', 'awg3', 'awg_legacy', 'xray', 'naive', 'telemt', 'dns', 'wireguard', 'socks5', 'adguard', 'nginx', 'haproxy', 'exit']
MULTI_INSTANCE_PROTOCOLS = {'awg', 'awg2', 'awg3', 'awg_legacy', 'xray', 'telemt', 'socks5'}


def backfill_server_uids(servers) -> bool:
    """Give every server record without a stable `uid` one; return True when
    something changed. Only write paths call this (startup migration,
    add-server, backup restore): minting ids inside load_data() would let two
    concurrent readers hand out different uids for the same record."""
    changed = False
    for server in servers or []:
        if not server.get('uid'):
            server['uid'] = uuid.uuid4().hex
            changed = True
    return changed


def should_link_default_exit(default_uid, server_uid, is_awg, reinstall, previous_link):
    """Whether a just-installed instance should join the default exit node:
    only a newly added AWG instance on another server, and only when nothing
    (a link of its own, or an earlier deliberate unlink) already speaks for it."""
    return bool(default_uid) and is_awg and not reinstall and not previous_link \
        and default_uid != server_uid


def find_server_by_uid(data, uid):
    """Return (index, server) for a stable server uid, or (None, None) when the
    uid is empty or unknown. Index-based server_id values shift on reorder and
    delete, so cross-server references must resolve through this instead."""
    if not uid:
        return None, None
    for idx, server in enumerate(data.get('servers', []) or []):
        if server.get('uid') == uid:
            return idx, server
    return None, None


def protocol_base(protocol: str) -> str:
    return str(protocol or 'awg').split('__', 1)[0]


def protocol_instance(protocol: str) -> int:
    parts = str(protocol or '').split('__', 1)
    if len(parts) == 2:
        try:
            return max(1, int(parts[1]))
        except ValueError:
            return 1
    return 1


def protocol_key(base: str, instance: int = 1) -> str:
    base = protocol_base(base)
    return base if int(instance or 1) <= 1 else f'{base}__{int(instance)}'


def next_protocol_key(protocols: dict, base: str) -> str:
    base = protocol_base(base)
    used = {protocol_instance(k) for k in (protocols or {}).keys() if protocol_base(k) == base}
    idx = 1
    while idx in used:
        idx += 1
    return protocol_key(base, idx)


def is_awg3_in_awg2(protocol: str, header_protection=False) -> bool:
    return protocol_base(protocol) == 'awg2' and bool(header_protection)


def protocol_container_name(protocol: str) -> Optional[str]:
    base = protocol_base(protocol)
    idx = protocol_instance(protocol)
    base_names = {
        'awg': 'amnezia-awg',
        'awg2': 'amnezia-awg2',
        'awg3': 'amnezia-awg3',
        'awg_legacy': 'amnezia-awg-legacy',
        'xray': 'amnezia-xray',
        'naive': 'amnezia-naive',
        'telemt': 'telemt',
        'dns': 'amnezia-dns',
        'wireguard': 'amnezia-wireguard',
        'socks5': 'amnezia-socks5proxy',
        'adguard': 'amnezia-adguard',
        'nginx': 'amnezia-nginx',
        'haproxy': 'amnezia-haproxy',
        'exit': 'amnezia-exit',
    }
    name = base_names.get(base)
    if not name:
        return None
    return name if idx <= 1 else f'{name}-{idx}'


def is_valid_protocol(protocol: str) -> bool:
    base = protocol_base(protocol)
    if base == 'naive':
        # NaiveProxy has a single host-level instance and fixed container names.
        return protocol == 'naive'
    return base in BASE_PROTOCOLS


def get_protocol_manager(ssh, protocol: str):
    base = protocol_base(protocol)
    if base == 'xray':
        from managers.xray_manager import XrayManager
        return XrayManager(ssh, protocol)
    elif base == 'naive':
        from managers.naive_manager import NaiveManager
        return NaiveManager(ssh, protocol)
    elif base == 'telemt':
        from managers.telemt_manager import TelemtManager
        return TelemtManager(ssh, protocol)
    elif base == 'dns':
        from managers.dns_manager import DNSManager
        return DNSManager(ssh)
    elif base == 'wireguard':
        from managers.wireguard_manager import WireGuardManager
        return WireGuardManager(ssh)
    elif base == 'socks5':
        from managers.socks5_manager import Socks5Manager
        return Socks5Manager(ssh, protocol)
    elif base == 'adguard':
        from managers.adguard_manager import AdguardManager
        return AdguardManager(ssh)
    elif base == 'nginx':
        from managers.nginx_manager import NginxManager
        return NginxManager(ssh, protocol)
    elif base == 'haproxy':
        from managers.haproxy_manager import HaproxyManager
        return HaproxyManager(ssh, protocol)
    elif base == 'exit':
        from managers.exit_manager import ExitManager
        return ExitManager(ssh, protocol)
    from managers.awg_manager import AWGManager
    return AWGManager(ssh)



def ensure_docker_installed(ssh, on_line=None):
    """Ensure Docker is installed and running before installing any protocol/service.

    When ``on_line`` is given, package-manager output and state lines are
    delivered to it as they arrive, so the install journal reports progress
    during a slow Docker installation instead of staying on the check line.
    """
    def emit(value):
        if on_line is None:
            return
        for raw in str(value).replace('\r', '\n').splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                on_line(line)
            except Exception:
                logger.warning("Docker install log callback failed", exc_info=True)

    def service_active(value):
        text = (value or '').strip().lower()
        return text == 'active' or ('running' in text and 'not running' not in text)

    out, _, code = ssh.run_command("docker --version 2>/dev/null")
    if code == 0 and out.strip():
        status, _, _ = ssh.run_command("systemctl is-active docker 2>/dev/null || service docker status 2>/dev/null")
        if service_active(status):
            return 'Docker already installed'
        emit('Docker is installed but not running; starting Docker service...')
        ssh.run_sudo_command("systemctl enable --now docker 2>/dev/null || service docker start 2>/dev/null || true", timeout=60)
        status, _, _ = ssh.run_command("systemctl is-active docker 2>/dev/null || service docker status 2>/dev/null")
        if service_active(status):
            return 'Docker service started'
        emit('Docker service did not start; installing Docker...')

    emit('Docker is not installed; installing Docker...')
    script = r"""
set -e
export LC_ALL=C
run_pm() {
  if command -v stdbuf >/dev/null 2>&1; then
    stdbuf -oL -eL "$@"
  else
    "$@"
  fi
}
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  echo "> apt-get update"
  run_pm apt-get update -y
  echo "> apt-get install docker.io"
  run_pm apt-get install -y docker.io
elif command -v dnf >/dev/null 2>&1; then
  echo "> dnf install docker"
  run_pm dnf install -y docker
elif command -v yum >/dev/null 2>&1; then
  echo "> yum install docker"
  run_pm yum install -y docker
elif command -v zypper >/dev/null 2>&1; then
  echo "> zypper refresh"
  run_pm zypper --non-interactive refresh
  echo "> zypper install docker"
  run_pm zypper --non-interactive install docker
elif command -v pacman >/dev/null 2>&1; then
  echo "> pacman install docker"
  run_pm pacman -Sy --noconfirm --noprogressbar docker
else
  echo "Packet manager not found" >&2
  exit 1
fi
echo "> systemctl enable --now docker"
(systemctl enable --now docker || service docker start || true)
sleep 3
docker --version
"""
    if on_line is None:
        out, err, code = ssh.run_sudo_script(script, timeout=300)
    else:
        out, err, code = ssh.run_sudo_script(script, timeout=300, on_line=emit)
    if code != 0:
        raise RuntimeError(f"Failed to install Docker: {err or out}")
    status, _, _ = ssh.run_command("systemctl is-active docker 2>/dev/null || service docker status 2>/dev/null")
    if not service_active(status):
        emit('Docker service is not running after installation')
        raise RuntimeError("Docker installed but service is not running")
    return 'Docker installed successfully'


def _manager_call(manager, method, protocol, *args, **kwargs):
    """Unified call: WireGuard manager methods don't take protocol_type argument."""
    fn = getattr(manager, method)
    if isinstance(manager, WireGuardManager):
        return fn(*args, **kwargs)
    return fn(protocol, *args, **kwargs)


AWG_PROTOCOLS = ('awg', 'awg2', 'awg3', 'awg_legacy')


# A public host is an IP (v4, or v6 in the brackets an endpoint needs to stay
# readable next to the port) or a DNS name. Anything else -- a scheme, a path,
# a space, a bare IPv6 -- would be copied verbatim into client configs, where
# it reads as a valid endpoint and simply never connects.
PUBLIC_HOST_MAX = 253
PUBLIC_HOST_RE = re.compile(r'^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9._-]*)$')


def normalize_public_host(value):
    """Validated public host, or '' when the field is left empty."""
    host = str(value or '').strip()
    if not host:
        return ''
    if len(host) > PUBLIC_HOST_MAX or not PUBLIC_HOST_RE.match(host):
        raise ValueError('Public host must be an IP address or a host name')
    return host


def normalize_public_port(value):
    """Validated public port as a string, or '' when the field is left empty."""
    port = str(value or '').strip()
    if not port:
        return ''
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('Public port must be a number between 1 and 65535')
    return port


def protocol_public_endpoint(server, protocol):
    """The address clients must dial for one protocol instance: (host, port).

    Both default to what the panel itself uses -- the server address it opens
    SSH to, and the instance's own listen port (the returned port is None then,
    so managers keep using it). An instance can live somewhere else: a second
    IP on the same box, a port forward, a domain name. `public_host` and
    `public_port` on the instance record carry that, and every config and link
    handed to a client follows them.
    """
    info = (server.get('protocols') or {}).get(protocol) or {}
    host = str(info.get('public_host') or '').strip() or server.get('host', '')
    public_port = str(info.get('public_port') or '').strip() or None
    return host, public_port


# ===== прокси-учётки (раздел «Прокси», ТЗ_PROXY_ACCOUNTS 4.1) =====
#
# Учётки живут в servers[i].protocols.socks5.accounts. Конфиг 3proxy целиком
# собирает managers/socks5_manager.py, а app.py отвечает за модель, валидацию
# и выдачу URL-ключей. Пароли не шифруются: панель обязана показывать их
# в ключе, защита — права 0600 на конфиг на сервере.

PROXY_ACCOUNT_TYPES = ('socks5', 'http', 'both')
# Тип листенера инстанса: только SOCKS5, только HTTP или оба контейнера.
PROXY_LISTENER_TYPES = ('socks5', 'http', 'both')
PROXY_QUOTA_PERIODS = ('H', 'D', 'W', 'M')
PROXY_PARENT_TYPES = ('socks5', 'http', 'connect')
PROXY_DEFAULT_SOCKS_PORT = 1080
PROXY_DEFAULT_HTTP_PORT = 8312
PROXY_DEFAULT_DNS = ['8.8.8.8', '1.1.1.1']
PROXY_DEFAULT_LOG_ROTATE_DAYS = 30
PROXY_DEFAULT_LOG_FORMAT = 'L%Y-%m-%d %H:%M:%S %U %I %O %N'
# Старые записи хранили в log_format голую букву типа ротации (селект D/L/E).
# Набор совпадает с `_LOG_ROTATE_ONLY` в managers/socks5_manager.py.
PROXY_LEGACY_LOG_ROTATE = {'D', 'L', 'E', 'H', 'W', 'M', 'Y', 'C'}
# Учётка «в сети», если в логе 3proxy была активность не дольше 3 минут —
# тот же порог, по которому пиры Amnezia считаются онлайн (свежий handshake).
PROXY_ONLINE_SECONDS = 180
# Порты, опубликованные Docker'ом, в `ss` выглядят как docker-proxy/dockerd —
# это публикация контейнера панели, а не чужой процесс.
PROXY_DOCKER_HOLDERS = ('docker-proxy', 'dockerd')
# Логины и пароли попадают в URL-ключ и в 3proxy.cfg, поэтому алфавит
# намеренно узкий: экранирование тогда не нужно ни там, ни там.
_PROXY_CREDENTIAL_RE = re.compile(r'^[A-Za-z0-9_.-]+$')
_PROXY_PASSWORD_ALPHABET = (
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')
PROXY_ACCOUNT_FIELDS = (
    'id', 'name', 'login', 'password', 'type', 'enabled', 'user_id',
    'acl_ips', 'max_conns', 'rate_in_mbps', 'rate_out_mbps',
    'quota_mb', 'quota_period', 'counter_in', 'counter_out', 'parent',
    'created_at',
)


def _normalize_proxy_log_format(value):
    """Пустое значение или старая буква ротации → дефолтный формат строки.

    3proxy не пишет лог с `logformat "L"`, поэтому legacy-значение из
    data.json молча мигрирует в PROXY_DEFAULT_LOG_FORMAT.
    """
    text = str(value if value is not None else '').strip()
    if not text or text in PROXY_LEGACY_LOG_ROTATE:
        return PROXY_DEFAULT_LOG_FORMAT
    return text


def _proxy_strip_brackets(value):
    """`[2001:db8::1]/64` → `2001:db8::1/64`: 3proxy не понимает скобки в ACL."""
    text = str(value if value is not None else '').strip()
    match = re.fullmatch(r'\[([^\]]+)\](?:/(\d{1,3}))?', text)
    if match:
        text = match.group(1) + (f'/{match.group(2)}' if match.group(2) else '')
    return text


def _proxy_optional_int(value, label, minimum=1, maximum=1000000):
    """Пустая строка/None → None, иначе целое в допустимых пределах."""
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    if isinstance(value, bool):
        raise ValueError(f'{label}: ожидается целое число')
    try:
        number = int(float(value)) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        raise ValueError(f'{label}: ожидается целое число')
    if number < minimum or number > maximum:
        raise ValueError(f'{label}: допустимо от {minimum} до {maximum}')
    return number


def _proxy_port(value, label='port'):
    port = _proxy_optional_int(value, label, 1, 65535)
    if port is None:
        raise ValueError(f'{label}: обязателен')
    return port


def _proxy_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in ('', '0', 'false', 'no', 'off')
    return bool(value)


def _proxy_acl_list(value):
    """ACL учётки: список IP/CIDR, IPv4 и IPv6 без квадратных скобок."""
    if value is None:
        return []
    if isinstance(value, str):
        value = [part for part in re.split(r'[\s,]+', value) if part]
    if not isinstance(value, (list, tuple)):
        raise ValueError('acl_ips: ожидается список IP или CIDR')
    result = []
    for item in value:
        text = _proxy_strip_brackets(item)
        if not text or text == '*':
            continue
        try:
            if '/' in text:
                network = ipaddress.ip_network(text, strict=False)
                result.append(f'{network.network_address}/{network.prefixlen}')
            else:
                result.append(str(ipaddress.ip_address(text)))
        except ValueError:
            raise ValueError(f'acl_ips: некорректный IP или CIDR: {item!r}')
    return result


def _proxy_dns_servers(value):
    """DNS-серверы инстанса: 1–2 адреса; IPv6 хранится без скобок."""
    if value is None:
        return list(PROXY_DEFAULT_DNS)
    if isinstance(value, str):
        value = [part for part in re.split(r'[\s,]+', value) if part]
    if not isinstance(value, (list, tuple)):
        raise ValueError('dns_servers: ожидается список адресов')
    servers = []
    for item in value:
        text = _proxy_strip_brackets(item)
        if not text:
            continue
        try:
            servers.append(str(ipaddress.ip_address(text)))
        except ValueError:
            raise ValueError(f'dns_servers: некорректный IP-адрес: {item!r}')
    if not servers:
        raise ValueError('dns_servers: укажите хотя бы один адрес')
    if len(servers) > 2:
        raise ValueError('dns_servers: не больше двух адресов')
    return servers


def _proxy_normalize_parent(value):
    """Upstream учётки: None, если хост не задан, иначе все поля валидны."""
    if not value:
        return None
    if not isinstance(value, dict):
        raise ValueError('parent: ожидается объект с type/host/port')
    host = _proxy_strip_brackets(value.get('host'))
    if not host:
        return None
    parent_type = str(value.get('type') or 'socks5').strip().lower()
    if parent_type not in PROXY_PARENT_TYPES:
        raise ValueError('parent.type: ожидается socks5, http или connect')
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', host):
            raise ValueError('parent.host: ожидается IP-адрес или имя хоста')
    port = _proxy_optional_int(value.get('port'), 'parent.port', 1, 65535)
    if port is None:
        raise ValueError('parent.port: обязателен')
    login = str(value.get('login') or '').strip()
    password = str(value.get('password') or '').strip()
    if bool(login) != bool(password):
        raise ValueError('parent: логин и пароль задаются вместе')
    for label, item in (('parent.login', login), ('parent.password', password)):
        if item and not _PROXY_CREDENTIAL_RE.fullmatch(item):
            raise ValueError(f'{label}: допустимы только A-Za-z0-9_.-')
    return {'type': parent_type, 'host': host, 'port': port,
            'login': login, 'password': password}


def proxy_next_counter(accounts, record=None):
    """Следующий свободный номер счётчика квоты.

    Массив counter-файла 3proxy выделяется парой (countin/countout), поэтому
    шаг — 2. Номер никогда не переиспользуется: иначе квота сбросится при
    перезапуске прокси (ТЗ 4.4). После удаления последней учётки с квотой её
    номера уже нет в списке, поэтому последний выданный номер хранится в
    записи инстанса (`counter_seq`).
    """
    used = []
    for account in accounts or []:
        if not isinstance(account, dict):
            continue
        for key in ('counter_in', 'counter_out'):
            value = account.get(key)
            if isinstance(value, bool):
                continue
            try:
                number = int(value)
            except (TypeError, ValueError):
                continue
            if number > 0:
                used.append(number)
    if isinstance(record, dict):
        try:
            last = int(record.get('counter_seq') or 0)
        except (TypeError, ValueError):
            last = 0
        if last > 0:
            used.append(last)
    return max(used) + 1 if used else 1


def proxy_account_keys(server, protocol, account):
    """URL-ключи учётки: socks5 для socks5/both, http для http/both (ТЗ 4.6)."""
    # Выключенная учётка исключена из users конфига — её ключ не работает.
    # У старых записей поля enabled нет: такая учётка считается включённой.
    if not _proxy_bool(account.get('enabled'), True):
        return []
    record = (server.get('protocols') or {}).get(protocol) or {}
    host, public_port = protocol_public_endpoint(server, protocol)
    kind = str(account.get('type') or 'socks5').strip().lower()
    login = str(account.get('login') or '')
    password = str(account.get('password') or '')
    # Публичный порт (DNAT) важнее локального: именно его набирает клиент.
    socks_port = public_port or str(record.get('port') or '').strip()
    http_port = str(record.get('http_port') or '').strip()
    keys = []
    # Ключ имеет смысл только у поднятого листенера: выключенный порт
    # клиенту ничего не даёт, UI такой ключ и не показывает.
    if (kind in ('socks5', 'both') and socks_port
            and _proxy_bool(record.get('socks_enabled'), True)):
        keys.append(f'socks5://{login}:{password}@{host}:{socks_port}')
    if kind in ('http', 'both') and http_port and _proxy_bool(record.get('http_enabled')):
        keys.append(f'http://{login}:{password}@{host}:{http_port}')
    return keys


def proxy_normalize_account(payload, existing=None):
    """Провалидированная учётка ровно из полей ТЗ 4.1.

    payload — пришедшие поля; existing — сохранённая учётка при правке.
    Пустая строка в числовом поле означает None, пустой пароль — новый
    сгенерированный. Любая ошибка — ValueError с текстом для UI.
    """
    payload = payload if isinstance(payload, dict) else {}
    existing = existing if isinstance(existing, dict) else {}

    def pick(key, default=None):
        return payload[key] if key in payload else default

    login_value = pick('login', None)
    if login_value is None:
        login_value = existing.get('login') or ''
    login = str(login_value or '').strip()
    if not login:
        login = 'proxy' + secrets.token_hex(3)
    if not _PROXY_CREDENTIAL_RE.fullmatch(login):
        raise ValueError('login: допустимы только латинские буквы, цифры, '
                         'точка, дефис и подчёркивание')

    raw_password = pick('password', None)
    if raw_password is None:
        password = str(existing.get('password') or '').strip()
    else:
        password = str(raw_password).strip()
    if not password:
        password = ''.join(secrets.choice(_PROXY_PASSWORD_ALPHABET)
                           for _ in range(16))
    if not _PROXY_CREDENTIAL_RE.fullmatch(password):
        raise ValueError('password: допустимы только латинские буквы, цифры, '
                         'точка, дефис и подчёркивание')

    type_value = pick('type', None)
    if type_value in (None, ''):
        type_value = existing.get('type') or 'socks5'
    account_type = str(type_value).strip().lower()
    if account_type not in PROXY_ACCOUNT_TYPES:
        raise ValueError('type: ожидается socks5, http или both')

    name_value = pick('name', None)
    if name_value is None:
        name_value = existing.get('name') or login
    name = str(name_value or login).strip()
    if len(name) > 120:
        raise ValueError('name: не длиннее 120 символов')

    enabled_value = pick('enabled', None)
    if enabled_value is None:
        enabled = _proxy_bool(existing.get('enabled'), True)
    else:
        enabled = _proxy_bool(enabled_value)

    user_id = pick('user_id', existing.get('user_id'))
    user_id = str(user_id).strip() if user_id not in (None, '') else None

    acl_value = pick('acl_ips', None)
    if acl_value is None:
        acl_value = existing.get('acl_ips') or []
    acl_ips = _proxy_acl_list(acl_value)

    max_conns = _proxy_optional_int(
        pick('max_conns', existing.get('max_conns')), 'max_conns', 1, 100000)
    rate_in_mbps = _proxy_optional_int(
        pick('rate_in_mbps', existing.get('rate_in_mbps')),
        'rate_in_mbps', 1, 1000000)
    rate_out_mbps = _proxy_optional_int(
        pick('rate_out_mbps', existing.get('rate_out_mbps')),
        'rate_out_mbps', 1, 1000000)
    quota_mb = _proxy_optional_int(
        pick('quota_mb', existing.get('quota_mb')), 'quota_mb', 1, 100000000)

    period_value = pick('quota_period', None)
    if period_value in (None, ''):
        period_value = existing.get('quota_period') or 'M'
    quota_period = str(period_value).strip().upper()
    if quota_period not in PROXY_QUOTA_PERIODS:
        raise ValueError('quota_period: ожидается H, D, W или M')

    counter_in = _proxy_optional_int(
        pick('counter_in', existing.get('counter_in')), 'counter_in', 1, 1000000)
    counter_out = _proxy_optional_int(
        pick('counter_out', existing.get('counter_out')), 'counter_out', 1, 1000000)
    if counter_in and counter_out and counter_in == counter_out:
        raise ValueError('counter_in/counter_out: номера должны различаться')
    if quota_mb is None:
        # Без квоты счётчики не нужны и не должны занимать номера.
        counter_in = counter_out = None

    parent = _proxy_normalize_parent(pick('parent', existing.get('parent')))

    created_at = str(existing.get('created_at') or '').strip() or \
        datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    return {
        'id': str(existing.get('id') or '').strip() or uuid.uuid4().hex,
        'name': name,
        'login': login,
        'password': password,
        'type': account_type,
        'enabled': enabled,
        'user_id': user_id,
        'acl_ips': acl_ips,
        'max_conns': max_conns,
        'rate_in_mbps': rate_in_mbps,
        'rate_out_mbps': rate_out_mbps,
        'quota_mb': quota_mb,
        'quota_period': quota_period,
        'counter_in': counter_in,
        'counter_out': counter_out,
        'parent': parent,
        'created_at': created_at,
    }


def proxy_account_payload(req):
    """Поля запроса учётки без служебных ключей pydantic.

    exclude_unset обязателен: иначе Pydantic подставит None в поля, которых
    форма не присылала, и правка учётки молча сбросит пароль/квоту.
    """
    if isinstance(req, dict):
        return dict(req)
    return req.model_dump(exclude_unset=True)


def proxy_assign_counters(accounts, account, record=None):
    """Выдать пару номеров счётчиков новой учётке с квотой."""
    if account.get('quota_mb') and not account.get('counter_in'):
        number = proxy_next_counter(accounts, record)
        account['counter_in'] = number
        account['counter_out'] = number + 1
        if isinstance(record, dict):
            record['counter_seq'] = number + 1
    return account


def proxy_listener_view(record):
    """Тип листенера для UI: сохранённый или выведенный из старых полей."""
    record = record if isinstance(record, dict) else {}
    stored = str(record.get('listener_type') or '').strip().lower()
    if stored in PROXY_LISTENER_TYPES:
        return stored
    socks_on = _proxy_bool(record.get('socks_enabled'), True)
    http_on = _proxy_bool(record.get('http_enabled'))
    if socks_on and http_on:
        return 'both'
    return 'http' if http_on else 'socks5'


def proxy_instance_settings(payload, existing=None):
    """Порты, DNS, maxconn и логи инстанса — провалидированные значения.

    Возвращает (settings, options): settings сохраняются в запись сервера,
    options уходят в manager.apply/build_config.
    """
    payload = payload if isinstance(payload, dict) else {}
    existing = existing if isinstance(existing, dict) else {}

    def pick(key, default=None):
        return payload[key] if key in payload else default

    port = _proxy_port(
        pick('port', existing.get('port') or PROXY_DEFAULT_SOCKS_PORT), 'port')
    # Тип листенера (ТЗ_PROXY_UI_V2 1): socks5|http|both. Старое поле
    # http_enabled продолжает работать, если listener_type не передан.
    raw_listener = pick('listener_type', None)
    listener_type = ''
    if raw_listener not in (None, ''):
        listener_type = str(raw_listener).strip().lower()
        if listener_type not in PROXY_LISTENER_TYPES:
            raise ValueError('listener_type: ожидается socks5, http или both')
    if listener_type:
        http_enabled = listener_type != 'socks5'
        socks_enabled = listener_type != 'http'
    else:
        http_enabled = _proxy_bool(
            pick('http_enabled', existing.get('http_enabled')), False)
        socks_enabled = _proxy_bool(
            pick('socks_enabled', existing.get('socks_enabled')), True)
    if not socks_enabled and not http_enabled:
        raise ValueError('listener_type: нужен хотя бы один листенер')
    http_raw = pick('http_port', existing.get('http_port'))
    # «HTTP без порта» — ошибка, а не молчаливый дефолт: иначе получится
    # listener_type=http с выключенным HTTP-контейнером.
    if listener_type == 'http' and not str(http_raw or '').strip():
        raise ValueError('http_port: требуется для listener_type=http')
    http_port = None
    if http_enabled or str(http_raw or '').strip():
        http_port = _proxy_port(http_raw or PROXY_DEFAULT_HTTP_PORT, 'http_port')
    # Совпадение опасно только когда SOCKS-листенер работает: у выключенного
    # контейнера порт свободен, HTTP на тот же номер допустим.
    if http_port is not None and http_port == port and socks_enabled:
        raise ValueError('http_port: совпадает с SOCKS5-портом')

    dns_servers = _proxy_dns_servers(pick('dns_servers', existing.get('dns_servers')))
    maxconn = _proxy_optional_int(
        pick('maxconn', existing.get('maxconn')), 'maxconn', 0, 100000)
    maxconn = maxconn or None  # 0 = значение 3proxy по умолчанию
    rotate = _proxy_optional_int(
        pick('log_rotate_days', existing.get('log_rotate_days')),
        'log_rotate_days', 1, 3650) or PROXY_DEFAULT_LOG_ROTATE_DAYS
    log_format = _normalize_proxy_log_format(
        pick('log_format', existing.get('log_format')))
    if len(log_format) > 200 or any(ch in log_format for ch in ('"', '\\', '\n', '\r')):
        raise ValueError('log_format: недопустимые символы')
    # Парсер статистики читает строку «дата время <логин> <in> <out>»: без
    # %U (логин) и %I/%O (байты) не считаются расход квоты и «онлайн».
    if log_format != PROXY_DEFAULT_LOG_FORMAT and any(
            token not in log_format for token in ('%U', '%I', '%O')):
        raise ValueError('log_format: нужны переменные %U, %I и %O для учёта трафика')

    settings = {
        'port': str(port),
        'http_port': str(http_port) if http_port is not None else '',
        'http_enabled': http_enabled,
        'socks_enabled': socks_enabled,
        'listener_type': listener_type or ('both' if http_enabled else 'socks5'),
        'dns_servers': dns_servers,
        'maxconn': maxconn,
        'log_rotate_days': rotate,
        'log_format': log_format,
    }
    options = {
        'dns_servers': dns_servers,
        'maxconn': maxconn,
        'log_rotate_days': rotate,
        'log_format': log_format,
    }
    return settings, options


def proxy_ensure_accounts(server, protocol, ssh=None):
    """Миграция старой установки: одна учётка из users/socks в конфиге.

    Новые установки пишут accounts сразу, поэтому здесь ничего не меняется.
    Старый API хранил только username/password и восстанавливал их чтением
    конфига; делаем то же самое при первом чтении статуса (ТЗ 4.0).
    """
    protocols = server.get('protocols') or {}
    record = protocols.get(protocol)
    if not isinstance(record, dict):
        return []
    accounts = record.get('accounts')
    if isinstance(accounts, list) and accounts:
        return accounts
    if not record.get('installed'):
        return accounts if isinstance(accounts, list) else []

    own_ssh = None
    try:
        if ssh is None:
            own_ssh = get_ssh(server)
            own_ssh.connect()
            ssh = own_ssh
        manager = get_protocol_manager(ssh, protocol)
        text = ''
        reader = getattr(manager, '_read_config', None)
        if callable(reader):
            text = reader() or ''
        migrated = manager.parse_accounts_from_config(text) if text else []
        normalized = []
        for item in migrated or []:
            clean = dict(item)
            clean.pop('port', None)  # порт листенера — свойство инстанса
            account = proxy_normalize_account(clean, existing=clean)
            proxy_assign_counters(normalized, account, record)
            normalized.append(account)
        if normalized:
            record['accounts'] = normalized
            # Восстановленная запись (data.json потерян) не знает последнего
            # выданного номера: фиксируем максимум из мигрированных учёток,
            # чтобы после их удаления номер не достался следующей.
            highest = 0
            for account in normalized:
                for key in ('counter_in', 'counter_out'):
                    try:
                        highest = max(highest, int(account.get(key) or 0))
                    except (TypeError, ValueError):
                        continue
            try:
                previous_high = int(record.get('counter_seq') or 0)
            except (TypeError, ValueError):
                previous_high = 0
            if highest:
                record['counter_seq'] = max(highest, previous_high)
        return normalized
    except Exception as e:
        logger.warning('proxy accounts migration failed: %s', e)
        return accounts if isinstance(accounts, list) else []
    finally:
        if own_ssh is not None:
            own_ssh.disconnect()


def proxy_account_view(server, protocol, account, usage=None, activity=None):
    """Ответ API по учётке: ровно поля модели + расход, активность и ключи."""
    usage = usage or {}
    activity = activity or {}
    view = {key: account.get(key) for key in PROXY_ACCOUNT_FIELDS}
    view['acl_ips'] = list(account.get('acl_ips') or [])
    view['enabled'] = _proxy_bool(account.get('enabled'), True)
    view['quota_period'] = str(account.get('quota_period') or 'M').upper()
    login = str(account.get('login') or '')
    spent = usage.get(login) or 0
    view['usage_mb'] = round(float(spent) / (1024 * 1024), 2)
    # Активность по логу: зелёная точка у аватара = реальная работа сейчас,
    # а не просто включённая учётка.
    age = activity.get(login)
    try:
        age = int(age) if age is not None else None
    except (TypeError, ValueError):
        age = None
    view['last_seen'] = age
    view['online'] = bool(age is not None and age <= PROXY_ONLINE_SECONDS)
    view['keys'] = proxy_account_keys(server, protocol, account)
    return view


def join_dns(dns1, dns2):
    """Join the two DNS fields into the `a, b` form used in configs."""
    parts = [str(value).strip() for value in (dns1, dns2) if value and str(value).strip()]
    return ', '.join(parts) or None


def split_dns(dns):
    """Split a stored `a, b` DNS string back into two form fields."""
    parts = [part.strip() for part in str(dns or '').split(',') if part.strip()]
    parts += [''] * (2 - len(parts))
    return parts[0], parts[1]


def awg_i1_domain_from(domain, pool=None):
    """Validate a masking domain; '' or None means "pick one at random".

    A domain from the built-in catalog brings its own address pool. A custom
    domain needs an explicit pool, otherwise the answer would pair a name with
    an address from a foreign network - exactly the mismatch this feature is
    meant to remove.
    """
    name = (domain or '').strip().lower()
    if not name:
        return None
    if not awg_i1_is_valid_domain(name):
        raise ValueError('domain must look like example.com: ASCII letters, '
                         'digits and hyphens only, no scheme, no spaces')
    pool_name = (pool or '').strip().lower()
    if pool_name and awg_i1_pool_for(pool_name) is None:
        raise ValueError(f'unknown address pool: {pool}')
    if awg_i1_pool_for(name) is not None and pool_name and pool_name != name:
        # The catalog already knows this domain's network; a different pool
        # would silently produce a packet from a foreign network.
        raise ValueError(f'{name} already has its own address pool')
    if awg_i1_pool_for(name) is None and not pool_name:
        raise ValueError('a custom domain needs an address pool')
    return name


def awg_special_junk_from(req):
    """Collect I1-I5 from a request, or None when the form sent none of them."""
    values = {key: getattr(req, f'awg_{key}', None) for key in ('i1', 'i2', 'i3', 'i4', 'i5')}
    if all(value is None for value in values.values()):
        return None
    return values


# Keys the desktop client treats as AmneziaWG-specific -- configKey::awgProtocolKeys()
# in client/core/utils/constants/configKeys.h. One of them in a config is what makes
# the client pick the awg container over the plain wireguard one.
AWG_CONFIG_KEYS = (
    'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4',
    'I1', 'I2', 'I3', 'I4', 'I5',
    'HeaderProtectionKey', 'ContentPaddingAddition', 'RekeyAfterTime', 'RekeyTimeout',
    'RejectAfterTime', 'KeepaliveTimeout', 'MaxHandshakeAttempts', 'RandomTrailers',
    'DisableCookies',
)


def protocol_short_name(protocol: str, header_protection=False, protocol_version=None) -> str:
    """Short protocol tag for the server name, e.g. `AWG3`."""
    base = protocol_base(protocol)
    idx = protocol_instance(protocol)
    if base == 'awg2' and protocol_version == '3.1':
        return 'AWG3.1' if idx <= 1 else f'AWG3.1#{idx}'
    if base == 'awg2' and (protocol_version == '3.x' or (protocol_version is None and header_protection)):
        base = 'awg3'
    names = {
        'awg': 'AWG',
        'awg2': 'AWG2',
        'awg3': 'AWG3',
        'awg_legacy': 'AWG-Legacy',
        'wireguard': 'WG',
        'xray': 'Xray',
        'telemt': 'Telemt',
        'socks5': '3proxy',
        'dns': 'DNS',
        'adguard': 'AdGuard',
        'nginx': 'NGINX',
        'haproxy': 'HAProxy',
        'exit': 'Exit',
    }
    name = names.get(base, base.upper())
    return name if idx <= 1 else f'{name}#{idx}'


def _config_names(server=None, protocol=None, client_name=''):
    """Return the client-facing name and its optional native config filename."""
    template = config_naming.resolve_config_name_template(server, protocol)
    warp_ctx = srv_warp_ctx(server, protocol) if '{exit}' in template else None
    name = config_naming.connection_display_name(
        server, protocol, client_name=client_name,
        short_name_fn=protocol_short_name, warp_ctx=warp_ctx,
    )
    filename = config_naming.sanitize_conf_filename(name) if (
        template and protocol_base(protocol) in AWG_PROTOCOLS + ('wireguard',)
    ) else ''
    return name, filename


def connection_display_name(server=None, protocol=None, client_name='') -> str:
    """Client-facing config display name (custom instance template or default)."""
    return _config_names(server, protocol, client_name)[0]


def parse_wg_config(config_text):
    """Read a WireGuard/AmneziaWG config the way the client's importer does:
    section headers ignored, every `key = value` line collected into one map."""
    values = {}
    for line in str(config_text or '').split('\n'):
        line = line.strip()
        if line.startswith('[') and line.endswith(']'):
            continue
        sep = line.find('=')
        if sep > 0:
            values[line[:sep].strip()] = line[sep + 1:].strip()
    return values


# amnezia-awg only knows one link shape from this panel, and only that shape
# can carry a name in its fragment.
NAMED_LINK_SCHEMES = ('vless://', 'naive+https://')

# serialization::inbounds::GenerateInboundEntry(): the local SOCKS listener the
# client patches with a free port and credentials when it connects.
XRAY_INBOUND = {
    'listen': '127.0.0.1',
    'port': 10808,
    'protocol': 'socks',
    'settings': {'udp': True},
}


def apply_link_name(config_text, name):
    """Put the connection's display name in a vless link's fragment.

    AmneziaVPN reads that fragment as the server name (vless::Deserialize hands
    it to extractXrayConfig as the description), so the panel's per-connection
    label used to end up as the server's name in the client.
    """
    text = str(config_text or '').strip()
    if not name or not text.startswith(NAMED_LINK_SCHEMES):
        return config_text
    return f"{text.split('#', 1)[0]}#{urllib.parse.quote(name)}"


def build_xray_client_config(link):
    """Turn a vless link into the xray client config the desktop client builds.

    A port of serialization::vless::Deserialize -- the client only reaches that
    code path for a bare `vless://` string, so anything wrapped (a `vpn://` key,
    a QR code) has to arrive already deserialised.
    """
    if not str(link or '').strip().startswith('vless://'):
        return None
    parts = urllib.parse.urlsplit(link.strip())
    host = (parts.hostname or '').strip('[]')
    uuid_value = urllib.parse.unquote(parts.netloc.rpartition('@')[0])
    try:
        port = parts.port
    except ValueError:
        return None
    if not host or not port or not uuid_value:
        return None

    query = {}
    for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        query.setdefault(key, value)

    user = {'id': uuid_value, 'encryption': query.get('encryption', 'none')}
    stream = {}

    network = query.get('type', 'tcp')
    if network == 'splithttp':
        network = 'xhttp'
    if network != 'tcp':
        stream['network'] = network
    if network == 'kcp':
        if query.get('seed'):
            stream.setdefault('kcpSettings', {})['seed'] = query['seed']
        if query.get('headerType', 'none') != 'none':
            stream.setdefault('kcpSettings', {}).setdefault('header', {})['type'] = query['headerType']
    elif network == 'http':
        if query.get('path', '/') != '/':
            stream.setdefault('httpSettings', {})['path'] = query['path']
        if 'host' in query:
            stream.setdefault('httpSettings', {})['host'] = query['host'].split(',')
    elif network == 'ws':
        if query.get('path', '/') != '/':
            stream.setdefault('wsSettings', {})['path'] = query['path']
        if 'host' in query:
            stream.setdefault('wsSettings', {}).setdefault('headers', {})['Host'] = query['host']
    elif network == 'quic':
        if 'quicSecurity' in query:
            quic = stream.setdefault('quicSettings', {})
            quic['security'] = query['quicSecurity']
            if query['quicSecurity'] != 'none':
                quic['key'] = query.get('key', '')
            if query.get('headerType', 'none') != 'none':
                quic.setdefault('header', {})['type'] = query['headerType']
    elif network == 'grpc':
        if 'serviceName' in query:
            stream.setdefault('grpcSettings', {})['serviceName'] = query['serviceName']
        if 'mode' in query:
            stream.setdefault('grpcSettings', {})['multiMode'] = query['mode'] == 'multi'
    elif network == 'xhttp':
        settings = stream.setdefault('xhttpSettings', {})
        if query.get('path', '/') != '/':
            settings['path'] = query['path']
        if 'host' in query:
            settings['host'] = query['host']
        if 'mode' in query:
            settings['mode'] = query['mode']
        if 'extra' in query:
            # extra rides on the link as compact, percent-encoded JSON
            try:
                settings['extra'] = json.loads(query['extra'])
            except ValueError:
                pass

    security = query.get('security', 'none')
    tls_key = 'xtlsSettings' if security == 'xtls' else ('tlsSettings' if security == 'tls' else 'realitySettings')
    if security != 'none':
        stream['security'] = security
    if 'sni' in query:
        stream.setdefault(tls_key, {})['serverName'] = query['sni']
    if 'alpn' in query:
        # xray does not speak h2 here, and the client drops it
        alpn = [item for item in query['alpn'].split(',') if item and item != 'h2']
        if alpn:
            stream.setdefault(tls_key, {})['alpn'] = alpn
    if security in ('xtls', 'reality', 'tls'):
        user['flow'] = query.get('flow', '')
    if security in ('xtls', 'tls') and 'fp' in query:
        stream.setdefault(tls_key, {})['fingerprint'] = query['fp']
    if security == 'reality':
        reality = stream.setdefault('realitySettings', {})
        for param, field in (('fp', 'fingerprint'), ('pbk', 'publicKey'), ('sid', 'shortId')):
            if param in query:
                reality[field] = query[param]
        # the client only reads the long spelling, the panel emits the short one
        spider = query.get('spiderX') or query.get('spx')
        if spider:
            reality['spiderX'] = spider

    outbound = {
        'protocol': 'vless',
        'settings': {'vnext': [{'address': host, 'port': port, 'users': [user]}]},
        'streamSettings': stream,
    }
    return {'inbounds': [dict(XRAY_INBOUND)], 'outbounds': [outbound]}


def build_amnezia_xray_config(config_text, description):
    """Wrap a vless link the way ImportController::extractXrayConfig would."""
    client_config = build_xray_client_config(config_text)
    if not client_config:
        return None
    serialized = json.dumps(client_config, indent=4, sort_keys=True) + '\n'
    return {
        'containers': [{
            'container': 'amnezia-xray',
            'xray': {'last_config': serialized, 'isThirdPartyConfig': True},
        }],
        'defaultContainer': 'amnezia-xray',
        'description': description,
        'hostName': client_config['outbounds'][0]['settings']['vnext'][0]['address'],
    }


def xray_stored_fingerprint(server, protocol):
    """The Reality fingerprint the panel remembers for this xray connection
    (a protocol record field in data.json), or None for the built-in default."""
    if protocol_base(protocol) != 'xray':
        return None
    record = (server.get('protocols') or {}).get(protocol) or {}
    fp = record.get('fingerprint')
    return fp if fp in XRAY_FINGERPRINTS else None


def xray_fp_kwargs(server, protocol):
    """Keyword args carrying the stored fingerprint into XrayManager link
    builders; empty for every other protocol so managers keep their signature."""
    if protocol_base(protocol) != 'xray':
        return {}
    return {'fingerprint': xray_stored_fingerprint(server, protocol)}


def protocol_link_kwargs(server, protocol):
    """Protocol-specific options needed to reproduce its public client link."""
    extra = xray_fp_kwargs(server, protocol)
    if protocol_base(protocol) == 'naive':
        record = (server.get('protocols') or {}).get(protocol) or {}
        # Without an explicit override NaiveManager uses its TLS domain, not the
        # SSH host returned by protocol_public_endpoint().
        extra['public_host'] = record.get('public_host') or None
    return extra


def build_amnezia_config(config_text, description):
    """Wrap a WireGuard/AmneziaWG config into Amnezia's own server config format.

    A plain `.conf` cannot carry a name: extractWireGuardConfig() overwrites
    description with nextAvailableServerName(), which is why every imported key
    lands as "Server 1". This JSON goes down the ConfigTypes::Amnezia branch
    instead, which keeps whatever description it is given. Field for field it is
    what the client itself builds from the same config.
    """
    if str(config_text or '').strip().startswith('vless://'):
        return build_amnezia_xray_config(config_text, description)
    if str(config_text or '').strip().startswith('naive+https://'):
        return None
    values = parse_wg_config(config_text)
    host, _, port = values.get('Endpoint', '').rpartition(':')
    host = host.strip('[]')
    if not host or not port.isdigit():
        return None
    if not (values.get('PrivateKey') and values.get('Address') and values.get('PublicKey')):
        return None

    last_config = {
        'config': str(config_text),
        'hostName': host,
        'port': int(port),
        'client_priv_key': values['PrivateKey'],
        'client_ip': values['Address'],
        'server_pub_key': values['PublicKey'],
    }
    psk = values.get('PresharedKey') or values.get('PreSharedKey')
    if psk:
        last_config['psk_key'] = psk
    if values.get('PersistentKeepalive'):
        last_config['persistent_keep_alive'] = values['PersistentKeepalive']
    last_config['allowed_ips'] = [
        part.strip() for part in values.get('AllowedIPs', '').split(',') if part.strip()
    ]

    protocol_name = 'wireguard'
    for key in AWG_CONFIG_KEYS:
        if values.get(key):
            last_config[key] = values[key]
            protocol_name = 'awg'
    # processAmneziaConfig() replaces this with the client's own default on
    # import, so a custom MTU only survives in the raw config below.
    last_config['mtu'] = values.get('MTU') or ('1376' if protocol_name == 'awg' else '1420')

    container = 'amnezia-awg' if protocol_name == 'awg' else 'amnezia-wireguard'
    config = {
        'containers': [{
            'container': container,
            protocol_name: {
                'last_config': json.dumps(last_config, indent=4) + '\n',
                'isThirdPartyConfig': True,
                'port': str(port),
                'transport_proto': 'udp',
            },
        }],
        'defaultContainer': container,
        'description': description,
        'hostName': host,
    }
    dns = [part.strip() for part in values.get('DNS', '').split(',') if part.strip()]
    if len(dns) >= 2:
        config['dns1'], config['dns2'] = dns[0], dns[1]
    return config


def amnezia_config_bytes(config_text, description):
    """qCompress(json) -- what an Amnezia `vpn://` key and QR series both carry.

    qCompress prepends the uncompressed size as a big-endian uint32 and
    qUncompress refuses anything without it. Empty when the config is not a
    WireGuard/AmneziaWG one, so callers fall back to the plain key.
    """
    if not description:
        return b''
    config = build_amnezia_config(config_text, description)
    if not config:
        return b''
    raw = json.dumps(config, indent=4).encode('utf-8')
    return struct.pack('>I', len(raw)) + zlib.compress(raw, 8)


def amnezia_vpn_key(config_text, description):
    """The payload half of an Amnezia `vpn://` key."""
    payload = amnezia_config_bytes(config_text, description)
    if not payload:
        return ''
    return base64.urlsafe_b64encode(payload).decode('utf-8').rstrip('=')


# ImportController::parseQrCodeChunk reassembles a scanned config from a series
# of framed chunks: a QDataStream carrying qint16 magic, quint8 total, quint8
# index and the payload slice as a QByteArray (quint32 length + bytes), the
# whole frame base64url'd into one QR code.
QR_MAGIC = 1984

# The Android scanner (CameraActivity.kt) builds `ImageAnalysis.Builder().build()`
# with no ResolutionSelector, so CameraX hands ML Kit 640x480 frames -- which is
# why a whole config in one code never scanned: it lands at version 19 raw or 26
# wrapped, around 2-3 px per module in such a frame. 144 bytes keeps every frame
# at version 8-9, under 55x55 modules, which survived a simulated VGA capture
# down to a QR filling only 40% of the frame height.
QR_CHUNK_SIZE = 144

# quint8 chunk counter on the reading side.
QR_MAX_CHUNKS = 255


def amnezia_qr_chunks(config_text, description):
    """Split the config into QR frames the client can reassemble."""
    payload = amnezia_config_bytes(config_text, description)
    if not payload:
        return []
    total = (len(payload) + QR_CHUNK_SIZE - 1) // QR_CHUNK_SIZE
    if total > QR_MAX_CHUNKS:
        return []
    # spread the bytes evenly rather than leaving a stub last frame
    size = (len(payload) + total - 1) // total
    chunks = []
    for index in range(total):
        part = payload[index * size:(index + 1) * size]
        frame = struct.pack('>hBBI', QR_MAGIC, total, index, len(part)) + part
        chunks.append(base64.urlsafe_b64encode(frame).decode('utf-8').rstrip('='))
    return chunks


def generate_vpn_link(config_text, server=None, protocol=None, client_name=''):
    """Encode a config as a vpn:// key.

    Amnezia decodes with QByteArray::Base64UrlEncoding|OmitTrailingEquals,
    and Qt silently *skips* characters outside that alphabet instead of
    failing. Standard base64 therefore corrupts the payload as soon as it
    emits '+' or '/' -- which a config containing '>' or '?' does, the
    default I1 packet among them.
    """
    key = amnezia_vpn_key(config_text, connection_display_name(server, protocol, client_name=client_name))
    if key:
        return f"vpn://{key}"
    return _raw_vpn_link(config_text)


def _raw_vpn_link(config_text):
    b64 = base64.urlsafe_b64encode(config_text.strip().encode('utf-8')).decode('utf-8')
    return f"vpn://{b64.rstrip('=')}"


def config_payloads(config_text, server=None, protocol=None, client_name=''):
    """What every config view needs: the config, the key, the QR frames, the name.

    The frames carry no `vpn://` prefix -- extractConfigFromQr() hands the
    scanned text straight to QByteArray::fromBase64, which drops ':' and '/'
    but keeps 'v', 'p' and 'n', shifting the whole payload by three characters.
    The list is empty when the config is not a WireGuard/AmneziaWG one; the QR
    then stays on the raw config, which is all such clients understand anyway.
    """
    name, conf_filename = _config_names(server, protocol, client_name)
    if not str(config_text or '').strip():
        payload = {'config': config_text, 'vpn_link': '', 'vpn_qr_chunks': [], 'vpn_name': name}
        if conf_filename:
            payload['conf_filename'] = conf_filename
        return payload
    config_text = apply_link_name(config_text, name)
    key = amnezia_vpn_key(config_text, name)
    payload = {
        'config': config_text,
        'vpn_link': f"vpn://{key}" if key else _raw_vpn_link(config_text),
        'vpn_qr_chunks': amnezia_qr_chunks(config_text, name),
        'vpn_name': name,
    }
    if conf_filename:
        payload['conf_filename'] = conf_filename
    return payload


from peer_create import PeerCreateService, PeerCreateError
from panel_backup import ArchiveJob, PRIVATE_HEADERS

peer_creates = PeerCreateService(
    path=lambda: DATA_FILE + '.peer-creates.json',
    load_data=lambda: load_data(), save_data=lambda data: save_data(data),
    data_lock=DATA_LOCK, get_ssh=lambda server: get_ssh(server),
    get_manager=lambda ssh, protocol: get_protocol_manager(ssh, protocol),
    public_endpoint=lambda server, protocol: protocol_public_endpoint(server, protocol),
    warp_ctx=lambda server, protocol: srv_warp_ctx(server, protocol),
)


async def _finalize_and_remove_peer(server, protocol, client_id, *, actor, kind,
                                    server_id, allow_unverified=False,
                                    owner_user_id=None):
    """Remove one peer and settle its last observable traffic counters.

    Shared by the admin removal endpoint and by self-service deletion, so both
    paths use the same finalization instead of a second implementation. Order
    matters and is the whole point of this helper:

    * SSH (connect, read the final counter, remove the peer) runs strictly
      outside ``DATA_LOCK`` — a slow remote host must not block data writes;
    * only the reload -> finalize -> commit window is taken under the lock.

    ``owner_user_id`` narrows the ownership record: a user deleting their own
    connection must never settle somebody else's counters, while an admin
    removal keeps working on the physical peer scope.

    Every refusal raises ``FinalizationError`` with a stable ``.code``; the
    callers map it to their own response body.
    """
    data = load_data()
    if server_id is None or server_id < 0 or server_id >= len(data.get('servers', [])):
        raise FinalizationError('server_not_found', 'Server not found')

    conn = find_connection(data, server_id, protocol, client_id,
                           user_id=owner_user_id)
    if conn is None:
        if owner_user_id is not None:
            # A self-service caller must never fall back to raw removal: the row
            # it owns vanished between the ownership check and this lookup (an
            # admin removal or an unlink won the race), and another user's row
            # may share the physical peer. Raw removal would drop that peer
            # without settling the other row.
            raise FinalizationError('connection_link_disappeared',
                                    'Connection link disappeared during removal')
        # An unowned peer has no baselines to settle: remove it raw. The panel
        # keeps no accounting record for it, so there is nothing to lose.
        ssh = None
        try:
            ssh = get_ssh(server)
            await asyncio.to_thread(ssh.connect)
            manager = get_protocol_manager(ssh, protocol)
            await asyncio.to_thread(_manager_call, manager, 'remove_client',
                                    protocol, client_id)
        finally:
            if ssh:
                try:
                    ssh.disconnect()
                except Exception:
                    pass
        _invalidate_ip_status(server.get('uid'))
        return {'status': 'success', 'finalized': False}

    scope = connection_scope(conn, server)
    intent = make_intent(scope, 'remove')
    operation_id = uuid.uuid4().hex

    observed_bytes = None
    quiescent = False
    ssh = None
    try:
        ssh = get_ssh(server)
        await asyncio.to_thread(ssh.connect)
        manager = get_protocol_manager(ssh, protocol)
        observed_bytes, quiescent = await asyncio.to_thread(
            read_peer_state, manager, protocol, client_id)

        if observed_bytes is None and not quiescent and not allow_unverified:
            # The only remaining fail-closed case: the last counter is unknown
            # on a peer that can still forward traffic.
            raise FinalizationError('final_counter_read_failed',
                                    'Could not read the final traffic counter.',
                                    can_force=True)

        await asyncio.to_thread(_manager_call, manager, 'remove_client',
                               protocol, client_id)
    except FinalizationError:
        raise
    except Exception as exc:
        logger.exception("Error during peer removal SSH")
        raise FinalizationError('removal_ssh_failed', str(exc)) from None
    finally:
        if ssh:
            try:
                ssh.disconnect()
            except Exception:
                pass

    async with DATA_LOCK:
        before = pathlib_read_data_bytes() if os.path.exists(DATA_FILE) else b''
        data = load_data()
        if server_id is None or server_id < 0 or server_id >= len(data.get('servers', [])):
            raise FinalizationError('server_not_found', 'Server not found')
        server_now = data['servers'][server_id]
        conn = find_connection(data, server_id, protocol, client_id,
                               user_id=owner_user_id)
        if conn is None:
            raise FinalizationError('connection_link_disappeared',
                                    'Connection link disappeared during removal')
        mode = 'delete_unverified' if observed_bytes is None else 'delete_finalized'
        accounting = finalize_connection_record(
            data, conn, server_now, observed_bytes, time.time(), mode,
            operation_id, quiescent)
        result = await asyncio.to_thread(
            commit_finalize, DATA_FILE, operation_id, actor, kind, intent,
            before, data)
        result['accounting'] = accounting
        result['finalized'] = True
        _invalidate_ip_status(server_now.get('uid'))
        return result


def _finalization_error_response(exc):
    """Admin-facing body for a refused peer removal (unchanged contract)."""
    if exc.code == 'removal_ssh_failed':
        return JSONResponse({'error': str(exc), 'code': 'removal_ssh_failed'},
                            status_code=502)
    if exc.code == 'connection_link_disappeared':
        return JSONResponse({'error': str(exc)}, status_code=409)
    return JSONResponse({'error': str(exc), 'code': exc.code,
                         'can_force': exc.can_force}, status_code=409)


async def _self_service_finalize_peer(server, protocol, client_id, *, actor, kind,
                                      server_id, allow_unverified=False,
                                      owner_user_id=None):
    """Late-bound adapter injected into ConnectionService.

    Resolved on every call so patching the panel helpers (tests, hot fixes)
    keeps working, and so self-service and admin removal cannot drift apart.
    """
    return await _finalize_and_remove_peer(
        server, protocol, client_id, actor=actor, kind=kind,
        server_id=server_id, allow_unverified=allow_unverified,
        owner_user_id=owner_user_id)


self_service_connections = ConnectionService(
    load_data=load_data,
    save_data=save_data,
    data_lock=DATA_LOCK,
    get_ssh=get_ssh,
    get_protocol_manager=get_protocol_manager,
    manager_call=_manager_call,
    generate_vpn_link=generate_vpn_link,
    protocol_public_endpoint=protocol_public_endpoint,
    finalize_peer=_self_service_finalize_peer,
    config_payloads=config_payloads,
)


mail_svc = MailService(
    load_data=load_data,
    get_ssh=get_ssh,
    get_protocol_manager=get_protocol_manager,
    manager_call=_manager_call,
    config_payloads=config_payloads,
    protocol_display_name=protocol_display_name,
    protocol_base=protocol_base,
    translate=_t,
)


def _mail_error_response(exc: MailError, lang: str):
    """MailError carries a translation key, so the browser gets the message in
    the admin's language and the machine-readable key next to it."""
    return JSONResponse({'error': _t(str(exc), lang), 'code': str(exc)},
                        status_code=exc.status_code)


def _exit_manager_factory(ssh):
    from managers.exit_manager import ExitManager
    return ExitManager(ssh)


exit_link_svc = ExitLinkService(
    load_data=load_data,
    save_data=save_data,
    data_lock=DATA_LOCK,
    get_ssh=get_ssh,
    awg_manager_factory=lambda ssh: AWGManager(ssh),
    exit_manager_factory=_exit_manager_factory,
    protocol_base=protocol_base,
    awg_protocols=AWG_PROTOCOLS,
    protocol_display_name=protocol_display_name,
    find_server_by_uid=find_server_by_uid,
)

smartroute_svc = SmartRouteService(
    load_data=load_data,
    save_data=save_data,
    data_lock=DATA_LOCK,
    get_ssh=get_ssh,
    awg_manager_factory=lambda ssh: AWGManager(ssh),
    protocol_base=protocol_base,
    awg_protocols=AWG_PROTOCOLS,
    apply_dns_via_exit=lambda sid, proto, en: exit_link_svc.set_dns_via_exit(sid, proto, en),
)

def _warp_core_manager(ssh, protocol):
    if protocol_base(protocol) == 'naive':
        from managers.naive_manager import NaiveManager
        return NaiveManager(ssh, protocol)
    return XrayManager(ssh, protocol)


warp_runtime = WarpRuntime(
    load_data=load_data,
    save_data=save_data,
    data_lock=DATA_LOCK,
    get_ssh=lambda server: get_ssh(server),
    awg_manager_factory=lambda ssh: AWGManager(ssh),
    state_store=warp_state_store,
    job_end=_warp_job_end,
    # An AmneziaWG manager serves every AmneziaWG instance; each Xray/sing-box
    # manager serves the one core instance it was made for.
    xray_manager_factory=_warp_core_manager,
)


def _self_service_error_response(exc, lang='en'):
    if isinstance(exc, RateLimitError):
        return JSONResponse({'error': str(exc)}, status_code=429)
    if isinstance(exc, SelfServiceError):
        code = getattr(exc, 'code', None)
        body = {'error': str(exc)}
        if code:
            body['code'] = code
        # The web is the untrusted side: never echo an exception whose text may
        # carry SSH output, host names or paths. Keep the stable code and
        # localize the human-readable part instead.
        if code in ('self_service_unavailable', 'removal_ssh_failed'):
            body['error'] = _t('self_service_delete_unavailable', lang)
        elif code in ('connection_not_found', 'server_not_found'):
            body['error'] = _t('self_service_delete_not_found', lang)
        return JSONResponse(body, status_code=exc.status_code)
    # A finalization refusal is a real, actionable answer, not an outage: keep
    # the machine code so the UI can explain it instead of a generic 500.
    if isinstance(exc, FinalizationError):
        body = {'error': str(exc), 'code': exc.code}
        status_code = 409
        if exc.code == 'final_counter_read_failed':
            # The only remaining fail-closed case: nothing was removed, the
            # user just needs to retry or ask an administrator.
            body['error'] = _t('self_service_delete_counter_unavailable', lang)
        elif exc.code == 'removal_ssh_failed':
            # Same status as the admin path; the remote text stays server-side.
            body['error'] = _t('self_service_delete_ssh_failed', lang)
            status_code = 502
        elif exc.code == 'connection_link_disappeared':
            # The row changed under us: nothing to settle, nothing removed.
            body['error'] = _t('self_service_delete_link_disappeared', lang)
        elif exc.code in ('server_not_found', 'connection_not_found'):
            body['error'] = _t('self_service_delete_not_found', lang)
            status_code = 404
        return JSONResponse(body, status_code=status_code)
    if isinstance(exc, peer_lifecycle_lock.PeerLifecycleBusy):
        return JSONResponse({
            'error': _t('self_service_delete_busy', lang),
            'code': 'peer_lifecycle_busy',
        }, status_code=409)
    if isinstance(exc, peer_lifecycle_lock.PeerLifecycleUncertain):
        # The SSH result is unknown: nothing was deleted, an operator must look.
        return JSONResponse({
            'error': _t('self_service_delete_restore_required', lang),
            'code': 'peer_lifecycle_uncertain',
        }, status_code=503)
    logger.exception("Unexpected self-service error")
    return JSONResponse({'error': 'Internal server error'}, status_code=500)


# ===================== API tokens =====================

API_TOKEN_PREFIX = 'awp_'  # "Amnezia Web Panel" — makes tokens visually distinct in logs / configs
API_TOKEN_TOUCH_INTERVAL = 300  # don't re-write data.json more than once per 5 min per token


def _hash_api_token(raw: str) -> str:
    """One-way hash of a raw token. We never store the original token — only the
    SHA-256 digest, plus a short prefix for the UI to identify rotations."""
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _generate_api_token() -> str:
    """Generate a fresh bearer token. ~256 bits of entropy with a recognizable
    'awp_' prefix so leaked tokens are obvious in source control / pastes."""
    return f"{API_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"


def _resolve_api_token(data: dict, raw_token: str):
    """Match a raw bearer token against stored hashes. Returns the user record
    that owns the token, or None if the token is unknown / its owner is gone /
    its owner is no longer admin-or-support."""
    # Local import: this function is also executed in isolation by AST tests.
    import secrets
    if not raw_token:
        return None
    token_hash = _hash_api_token(raw_token)
    entry = next(
        (t for t in data.get('api_tokens', [])
         if secrets.compare_digest(str(t.get('token_hash') or ''), token_hash)),
        None,
    )
    if not entry:
        return None
    user = next((u for u in data.get('users', []) if u['id'] == entry.get('user_id')), None)
    if not user:
        return None
    # Disabled or downgraded admins should not have a working token any more.
    if not user.get('enabled', True):
        return None
    if user.get('role') not in ('admin', 'support'):
        return None
    return (entry, user)


def _touch_api_token(token_entry: dict, now: Optional[datetime] = None):
    """Return the last_used_at candidate when a touch is due, else None.

    Never mutates token_entry: the request snapshot only decides whether the
    touch is due.  The coalescing worker later applies the candidate to fresh
    data under DATA_LOCK, so an old snapshot cannot overwrite saved changes.
    """
    now = now or datetime.now()
    last = token_entry.get('last_used_at')
    if last:
        previous = normalize_timestamp(last)
        current = normalize_timestamp(now)
        if previous is not None and current is not None:
            if (current - previous).total_seconds() < API_TOKEN_TOUCH_INTERVAL:
                return None
    return now.isoformat()


_API_TOKEN_SHUTDOWN_TIMEOUT = 2.0
_api_token_touch_worker = ApiTokenTouchWorker(
    load=lambda: load_data(),
    save=lambda data: save_data(data),
    lock_provider=lambda: DATA_LOCK,
    logger=logger,
    interval_getter=lambda: API_TOKEN_TOUCH_INTERVAL,
    shutdown_timeout=_API_TOKEN_SHUTDOWN_TIMEOUT,
)


def _schedule_api_token_touch(token_id, candidate):
    try:
        _api_token_touch_worker.submit(token_id, candidate)
    except Exception:
        logger.warning("Failed to schedule API token last_used_at update")


async def _drain_api_token_touches(timeout=None):
    return await _api_token_touch_worker.drain(timeout=timeout)


@app.on_event('startup')
async def start_api_token_touch_worker():
    _api_token_touch_worker.start()


async def stop_api_token_touch_worker():
    await _api_token_touch_worker.close()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
    return f"{salt}${h.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    try:
        salt, h = password_hash.split('$', 1)
        new_h = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100000)
        return secrets.compare_digest(new_h.hex(), h)
    except Exception:
        return False


def _blocking_row_public(conn):
    """Non-secret description of a leftover accounting row (admin-only API)."""
    return {'connection_id': conn.get('id'), 'user_id': conn.get('user_id'),
            'protocol': conn.get('protocol'), 'client_id': conn.get('client_id')}


def _traffic_removal_guard(data, **scope):
    from peer_accounting import TrafficFinalizationRequired, require_unowned
    try:
        require_unowned(data, **scope)
    except TrafficFinalizationRequired as error:
        payload = {'error': str(error), 'code': error.code}
        if scope.get('server_id') is not None:
            # A generic message gives an admin no way to find the leftover row
            # in the UI, so name the exact ownership records that block us.
            payload['blocking'] = [_blocking_row_public(c)
                                   for c in ownership_rows(data, **scope)]
        return JSONResponse(payload, status_code=409)
    return None


def perform_delete_user(data: dict, user_id: str):
    user = next((u for u in data['users'] if u['id'] == user_id), None)
    if not user:
        return False
    from peer_accounting import require_unowned
    require_unowned(data, user_ids={user_id})
    data['users'] = [u for u in data['users'] if u['id'] != user_id]
    return True


def _user_connection_identity(data, user_id):
    result = []
    for conn in data.get('user_connections', []):
        if conn['user_id'] != user_id:
            continue
        sid = conn['server_id']
        # bool is an int in Python: True would resolve to servers[1].
        usable = (isinstance(sid, int) and not isinstance(sid, bool)
                  and 0 <= sid < len(data['servers']))
        identity = traffic_server_identity(data['servers'][sid]) if usable else None
        result.append((conn['id'], conn['protocol'], conn['client_id'], identity))
    return sorted(result)


async def _propagate_user_state(user_id):
    # One worker per user, including when an HTTP waiter is cancelled. A newer
    # committed intent is applied after any already-running SSH command.
    for _ in range(8):
        async with DATA_LOCK:
            data = load_data()
            user = next((u for u in data['users'] if u['id'] == user_id), None)
            if user is None:
                return False
            revision = user.get('access_revision', 0)
            enabled = user.get('enabled', True)
            connections = _user_connection_identity(data, user_id)
        failed = False
        for connection_id, protocol, client_id, server_identity in connections:
            ssh = None
            try:
                async with DATA_LOCK:
                    current = load_data()
                    user = next((u for u in current['users'] if u['id'] == user_id), None)
                    if user is None:
                        return False
                    if user.get('access_revision', 0) != revision:
                        break
                    conn = next((c for c in current['user_connections'] if c['id'] == connection_id), None)
                    if conn is None or not 0 <= conn['server_id'] < len(current['servers']):
                        failed = True
                        break
                    server = current['servers'][conn['server_id']]
                    if (traffic_server_identity(server) != server_identity or conn['client_id'] != client_id
                            or conn['protocol'] != protocol or conn['user_id'] != user_id):
                        failed = True
                        break
                ssh = await asyncio.to_thread(get_ssh, server)
                await asyncio.to_thread(ssh.connect)
                # Do not execute an obsolete decision after a slow connect.
                async with DATA_LOCK:
                    latest = load_data()
                    user = next((u for u in latest['users'] if u['id'] == user_id), None)
                    if user is None:
                        return False
                    if user.get('access_revision', 0) != revision:
                        break
                    if _user_connection_identity(latest, user_id) != connections:
                        break
                manager = get_protocol_manager(ssh, protocol)
                clients = await asyncio.to_thread(_manager_call, manager, 'get_clients', protocol)
                peer = next((c for c in clients if str(c.get('clientId')) == str(client_id)), None)
                actual = peer.get('enabled', peer.get('userData', {}).get('enabled')) if peer else None
                if not isinstance(actual, bool):
                    raise RuntimeError('Peer state could not be verified')
                if actual != enabled:
                    async with DATA_LOCK:
                        latest = load_data()
                        user = next((u for u in latest['users'] if u['id'] == user_id), None)
                        if user is None:
                            return False
                        if (user.get('access_revision', 0) != revision
                                or _user_connection_identity(latest, user_id) != connections):
                            break
                    await asyncio.to_thread(_manager_call, manager, 'toggle_client', protocol, client_id, enabled)
                    clients = await asyncio.to_thread(_manager_call, manager, 'get_clients', protocol)
                    peer = next((c for c in clients if str(c.get('clientId')) == str(client_id)), None)
                    if peer is None or peer.get('enabled', peer.get('userData', {}).get('enabled')) is not enabled:
                        raise RuntimeError('Peer state was not applied')
            except Exception:
                failed = True
                logger.warning("User access SSH application pending: user=%s connection=%s", user_id, connection_id)
            finally:
                if ssh is not None:
                    try:
                        await asyncio.to_thread(ssh.disconnect)
                    except Exception:
                        failed = True
        async with DATA_LOCK:
            current = load_data()
            user = next((u for u in current['users'] if u['id'] == user_id), None)
            if user is None:
                return False
            if user.get('access_revision', 0) != revision or _user_connection_identity(current, user_id) != connections:
                continue
            if failed:
                return False
            user['access_sync_pending'] = False
            save_data(current)
            return True
    return False


async def perform_toggle_user(data: dict, user_id: str, enable: bool) -> bool:
    # The old snapshot/enable arguments are deliberately not authoritative.
    task = _USER_STATE_TASKS.get(user_id)
    if task is None or task.done():
        task = asyncio.create_task(_propagate_user_state(user_id))
        _USER_STATE_TASKS[user_id] = task
        def finished(done):
            if _USER_STATE_TASKS.get(user_id) is done:
                _USER_STATE_TASKS.pop(user_id, None)
        task.add_done_callback(finished)
    return await asyncio.shield(task)


@serialize_peer_lifecycle
@guard_user_deletions(lambda: load_data())
async def perform_mass_operations(delete_uids: List[str] = None, toggle_uids: List[tuple] = None, create_conns: List[dict] = None):
    """
    Executes multiple SSH operations efficiently.
    Reloads data inside to ensure we don't overwrite other changes.
    """
    # Validate the whole batch before toggles, deletes or SSH side effects.
    for req in create_conns or []:
        if not is_user_connection_protocol(req.get('protocol')):
            raise ValueError(
                f"Protocol '{req.get('protocol')}' does not support user connections")
    toggle_results = []
    if toggle_uids:
        async with DATA_LOCK:
            current = load_data()
            for uid, enabled in toggle_uids:
                user = next((u for u in current['users'] if u['id'] == uid), None)
                if user:
                    reconcile_user_state(user, datetime.now(), external=enabled)
            save_data(current)
        toggle_results = await asyncio.gather(*(perform_toggle_user({}, uid, enabled) for uid, enabled in toggle_uids))
    data = load_data()
    server_ops = {}

    def get_ops(sid):
        if sid not in server_ops:
            server_ops[sid] = {'delete': [], 'create': []}
        return server_ops[sid]

    if delete_uids:
        for uid in delete_uids:
            conns = [c for c in data.get('user_connections', []) if c['user_id'] == uid]
            for c in conns: get_ops(c['server_id'])['delete'].append(c)
    
    if create_conns:
        for req in create_conns: get_ops(req['server_id'])['create'].append(req)

    async def run_server_ops(srv_id, ops):
        # We re-load data inside to be absolutely sure about current state
        # but for performance we'll use the passed srv_id
        current_data = load_data()
        if not 0 <= srv_id < len(current_data['servers']): return
        srv = current_data['servers'][srv_id]
        
        try:
            ssh = await asyncio.to_thread(get_ssh, srv)
            await asyncio.to_thread(ssh.connect)
            
            # 1. Deletes
            for c in ops['delete']:
                manager = get_protocol_manager(ssh, c['protocol'])
                await asyncio.to_thread(_manager_call, manager, 'remove_client', c['protocol'], c['client_id'])
                # Incremental delete from data
                async with DATA_LOCK:
                    current_data = load_data()
                    current_data['user_connections'] = [conn for conn in current_data['user_connections'] if conn['id'] != c['id']]
                    save_data(current_data)
            
            # 3. Creates
            for c_req in ops['create']:
                proto_info = srv.get('protocols', {}).get(c_req['protocol'], {})
                port = proto_info.get('port', '55424')
                pub_host, pub_port = protocol_public_endpoint(srv, c_req['protocol'])
                manager = get_protocol_manager(ssh, c_req['protocol'])
                
                if c_req['protocol'] == 'wireguard':
                    res = await asyncio.to_thread(manager.add_client, c_req['name'], pub_host, public_port=pub_port)
                elif protocol_base(c_req['protocol']) in AWG_PROTOCOLS:
                    res = await asyncio.to_thread(
                        _manager_call, manager, 'add_client', c_req['protocol'],
                        c_req['name'], pub_host, port, public_port=pub_port,
                        warp_ctx=srv_warp_ctx(srv, c_req['protocol']))
                else:
                    res = await asyncio.to_thread(
                        _manager_call, manager, 'add_client', c_req['protocol'],
                        c_req['name'], pub_host, port, public_port=pub_port,
                        **protocol_link_kwargs(srv, c_req['protocol']))
                
                if res.get('client_id'):
                    new_conn = {
                        'id': str(uuid.uuid4()),
                        'user_id': c_req['user_id'],
                        'server_id': srv_id,
                        'protocol': c_req['protocol'],
                        'client_id': res['client_id'],
                        'name': c_req['name'],
                        'created_at': datetime.now().isoformat(),
                    }
                    async with DATA_LOCK:
                        current_data = load_data()
                        current_data['user_connections'].append(new_conn)
                        save_data(current_data)
            
            await asyncio.to_thread(ssh.disconnect)
        except Exception as e:
            logger.error(f"Mass ops failed for server {srv_id}: {e}")

    # Run all servers in parallel
    tasks = [run_server_ops(sid, ops) for sid, ops in server_ops.items()]
    if tasks:
        await asyncio.gather(*tasks)

    # 4. Final user-level cleanup (delete/toggle users metadata)
    async with DATA_LOCK:
        current_data = load_data()
        if delete_uids:
            from peer_accounting import require_unowned
            require_unowned(current_data, user_ids=set(delete_uids))
            current_data['users'] = [u for u in current_data['users'] if u['id'] not in delete_uids]
            current_data['user_connections'] = [c for c in current_data.get('user_connections', []) if c['user_id'] not in delete_uids]
        save_data(current_data)

    return all(toggle_results)


async def sync_users_with_remnawave(data: dict):
    settings = data.get('settings', {}).get('sync', {})
    if not settings.get('remnawave_sync_users'):
        return 0, "Synchronization is disabled in settings"
    
    url = settings.get('remnawave_url')
    api_key = settings.get('remnawave_api_key')
    if not url or not api_key:
        return 0, "Remnawave URL or API Key not configured"
    
    api_url = url.rstrip('/') + '/api/users'
    headers = {"Authorization": f"Bearer {api_key}"}
    
    try:
        rw_users = []
        async with httpx.AsyncClient(timeout=30.0) as client:
            page_size = 50  # Use a smaller page size that is more likely to be accepted
            current_start = 0
            while True:
                resp = await client.get(f"{api_url}?size={page_size}&start={current_start}", headers=headers)
                if resp.status_code != 200:
                    return 0, f"Remnawave API error: {resp.status_code} {resp.text}"
                
                page_data = resp.json()
                response_obj = page_data.get('response', {})
                page_users = response_obj.get('users', [])
                total_count = response_obj.get('total', 0)
                
                if not page_users:
                    break
                
                rw_users.extend(page_users)
                logger.info(f"Fetched {len(rw_users)} / {total_count} users from Remnawave...")
                
                if len(rw_users) >= total_count or len(page_users) == 0:
                    break
                    
                current_start += len(page_users)

            rw_uuids = {u['uuid'] for u in rw_users}
            
            # 1. Handle deletion (users that have remnawave_uuid but are no longer in Remnawave)
            to_delete_ids = []
            for u in data['users']:
                if u.get('remnawave_uuid') and u['remnawave_uuid'] not in rw_uuids:
                    to_delete_ids.append(u['id'])
            
            if to_delete_ids:
                logger.info(f"Removing {len(to_delete_ids)} users deleted in Remnawave")
                await perform_mass_operations(delete_uids=to_delete_ids)

            # 2. Sync / Create users
            synced_count = 0
            to_toggle = [] # list of (user_id, enabled)
            to_create_conns = [] # list of dicts
            
            for rw_u in rw_users:
                # We reload data in each loop step to handle concurrency
                data = load_data()
                local_u = next((u for u in data['users'] if u.get('remnawave_uuid') == rw_u['uuid']), None)
                if not local_u:
                    local_u = next((u for u in data['users'] if u['username'] == rw_u['username']), None)

                is_active = (rw_u.get('status') == 'ACTIVE')
                
                if local_u:
                    local_u['username'] = rw_u['username']
                    local_u['telegramId'] = rw_u.get('telegramId')
                    local_u['email'] = rw_u.get('email')
                    local_u['description'] = rw_u.get('description')
                    local_u['remnawave_uuid'] = rw_u['uuid']
                    
                    if local_u.get('enabled', True) != is_active:
                        to_toggle.append((local_u['id'], is_active))
                    
                    # Save metadata immediately
                    async with DATA_LOCK:
                        current = load_data()
                        # Update index
                        idx = next((i for i, u in enumerate(current['users']) if u['id'] == local_u['id']), -1)
                        if idx != -1:
                            current['users'][idx].update({key: local_u[key] for key in
                                ('username', 'telegramId', 'email', 'description', 'remnawave_uuid')})
                            save_data(current)
                    
                    synced_count += 1
                else:
                    new_id = str(uuid.uuid4())
                    new_user = {
                        'id': new_id,
                        'username': rw_u['username'],
                        'password_hash': '', 
                        'role': 'user',
                        'telegramId': rw_u.get('telegramId'),
                        'email': rw_u.get('email'),
                        'description': rw_u.get('description'),
                        'enabled': is_active,
                        'disable_reasons': [] if is_active else ['external'],
                        'created_at': datetime.now().isoformat(),
                        'remnawave_uuid': rw_u['uuid'],
                        'share_enabled': False,
                        'share_token': secrets.token_urlsafe(16),
                        'share_password_hash': None,
                    }
                    async with DATA_LOCK:
                        current = load_data()
                        current['users'].append(new_user)
                        save_data(current)
                    
                    if settings.get('remnawave_create_conns'):
                        sid = settings.get('remnawave_server_id')
                        if sid is not None:
                            to_create_conns.append({
                                'user_id': new_id,
                                'server_id': sid,
                                'protocol': settings.get('remnawave_protocol', 'awg'),
                                'name': f"{rw_u['username']}_vpn"
                            })
                    synced_count += 1
            
            # Execute all collected mass operations
            if to_toggle or to_create_conns:
                logger.info(f"Executing mass ops for Remnawave sync: toggle={len(to_toggle)}, create={len(to_create_conns)}")
                applied = await perform_mass_operations(toggle_uids=to_toggle, create_conns=to_create_conns)
                if not applied:
                    return synced_count, "Metadata synchronized; access SSH application pending"
            
            return synced_count, "Successfully synchronized with Remnawave"
            
    except Exception as e:
        logger.exception("Synchronization error")
        return 0, f"Error: {str(e)}"


def get_current_user(request: Request):
    user_id = request.session.get('user_id')
    if not user_id:
        return None
    data = load_data()
    for u in data.get('users', []):
        if u['id'] == user_id:
            if not u.get('enabled', True) or u.get('role') == 'none':
                return None
            return u
    return None


def static_version():
    """Cache buster for /static: the newest mtime under it.

    Browsers hold on to style.css across a redeploy -- it is served with an
    ETag but no Cache-Control, so heuristic caching keeps a stale copy and the
    page renders new markup against old rules.
    """
    newest = 0.0
    for root, _dirs, files in os.walk(STATIC_DIR):
        for name in files:
            try:
                newest = max(newest, os.path.getmtime(os.path.join(root, name)))
            except OSError:
                continue
    return str(int(newest))


def cheburcheck_enabled(data=None):
    """Master switch for the Cheburcheck feature.

    Off by default: nothing (badges, header button, popup, background checks)
    is rendered or started until an administrator turns it on.
    """
    if data is None:
        data = load_data()
    return bool((data.get('settings') or {}).get('cheburcheck', {}).get('enabled'))


def _script_json(value):
    """JSON для вставки в <script> как готовый JS-объект.

    ensure_ascii=False почти вдвое уменьшает русскую и персидскую локаль
    (escaped JSON: 290 КБ против 128 КБ). `</` экранируется, иначе перевод
    с `</script>` закрыл бы тег раньше времени; U+2028/U+2029 в JS-строках
    недопустимы, хотя в JSON валидны.
    """
    return (json.dumps(value, ensure_ascii=False)
            .replace('</', '<\\/')
            .replace('\u2028', '\\u2028')
            .replace('\u2029', '\\u2029'))


# Поля сервера и записи протокола, которые разрешено сериализовать во
# встроенный JavaScript страницы. Всё остальное (legacy password/private_key,
# конверт ssh_credentials с ciphertext/nonce/revision, has_password/
# has_private_key и прочее) остаётся на сервере: /users и /settings доступны
# роли support.
PUBLIC_SERVER_FIELDS = ('uid', 'name', 'host', 'ssh_port')
PUBLIC_PROTOCOL_FIELDS = ('installed', 'header_protection', 'protocol_version')


def public_servers(servers):
    """Белый список полей ``servers`` для ``{{ servers_public | tojson }}``.

    Порядок и длина сохраняются: JavaScript обращается к серверу по позиционному
    индексу (``serversData[serverId]``). Повреждённые записи (None, сервер или
    протокол не в виде словаря) превращаются в пустые объекты вместо исключения,
    поэтому даже частично повреждённый data.json не мешает рендеру страницы.
    """
    out = []
    for server in servers or []:
        if not isinstance(server, dict):
            out.append({})
            continue
        item = {key: server.get(key) for key in PUBLIC_SERVER_FIELDS}
        protocols = server.get('protocols')
        projected = {}
        if isinstance(protocols, dict):
            for name, record in protocols.items():
                projected[name] = ({key: record.get(key) for key in PUBLIC_PROTOCOL_FIELDS}
                                   if isinstance(record, dict) else {})
        item['protocols'] = projected
        out.append(item)
    return out


# T016 display cache is DISABLED for the /users snapshot by default:
# on the production-size data.json (891 KB) a cache hit (deepcopy,
# median 23.09 ms) measured slower than a fresh open+json.load
# (median 17.24 ms), so the numbers do not justify the risk there
# (see specs/002-code-audit-optimization/p2-t016-measurement.md).
# load_display_data_cached() remains an opt-in API; flipping this flag
# is the explicit opt-in for its single approved consumer.
DISPLAY_CACHE_ENABLED = False


def load_display_data_cached():
    """Opt-in display-only read (T016): generation+mtime cached load_data.

    ONLY for approved display consumers (currently the /users snapshot in
    users_display_snapshot_middleware). load_data() keeps its semantics
    for every other caller: auth, ownership, decision and commit paths
    must never use this cache (design §5). Read errors propagate and are
    never masked by a stale entry; a missing file returns load_data()'s
    defaults and is never cached.

    Guarantee boundary: (mtime_ns, size) equality only proves the
    OBSERVABLE metadata did not change. A same-tick, same-size external
    rewrite (e.g. with mtime restored via utime) is undetectable here;
    in-process writers are covered by the generation bump instead.
    """
    path = os.path.abspath(DATA_FILE)
    cached = display_cache_get(path)
    if cached is not None:
        return cached
    # Capture BEFORE the read: a writer landing between load and put
    # bumps the generation, and put must then refuse the stale document
    # instead of storing it under the writer's new generation.
    expected_generation = display_generation(path)
    try:
        before = os.stat(path)
    except OSError:
        return load_data()
    data = load_data()
    try:
        after = os.stat(path)
    except OSError:
        return data
    if (after.st_mtime_ns, after.st_size) != (before.st_mtime_ns, before.st_size):
        return data
    display_cache_put(path, data, after.st_mtime_ns, after.st_size,
                      expected_generation)
    return data


def _request_display_data(request):
    """T015 pilot: the one display snapshot of this request, if attached.

    Decision/auth/commit paths must NOT use this: they keep calling
    load_data() fresh under their locks. Falls back to a fresh load when
    no snapshot is attached (non-pilot routes, direct handler calls).
    """
    snapshot = getattr(getattr(request, 'state', None), 'display_data_snapshot', None)
    return snapshot if isinstance(snapshot, dict) else load_data()


def tpl(request, template, **kwargs):
    data = _request_display_data(request)
    if 'servers' in kwargs:
        # Some templates serialize this list into browser-side JavaScript.
        kwargs['servers'] = [{k: v for k, v in server.items() if k != 'worker'}
                             for server in kwargs['servers']]
    lang = request.cookies.get('lang', 'en')
    ctx = {
        'request': request,
        'static_v': static_version(),
        'current_version': CURRENT_VERSION,
        'protocol_display_name': protocol_display_name,
        'server_protocol_names': server_protocol_names,
        'server_protocol_labels': [server_protocol_names(s) for s in kwargs.get('servers', [])],
        'user_connection_protocols': list(USER_CONNECTION_PROTOCOL_ORDER),
        'default_protocol_labels': {p: protocol_display_name(p) for p in BASE_PROTOCOLS},
        'protocol_short_name': protocol_short_name,
        'site_settings': data.get('settings', {}).get('appearance', {}),
        'holiday_settings': data.get('settings', {}).get('christmas', {'enabled': True}),
        'captcha_settings': data.get('settings', {}).get('captcha', {}),
        'telegram_settings': data.get('settings', {}).get('telegram', {}),
        'bot_running': tg_bot.is_running(),
        'lang': lang,
        '_': lambda text_id: _t(text_id, lang),
        'translations_json': _script_json(TRANSLATIONS.get(lang, TRANSLATIONS.get('en', {}))),
        # The login page is the only public page; it must not dump the whole
        # UI dictionary (a feature showcase of the panel) into view-source.
        'login_translations_json': _script_json({
            k: _t(k, lang) for k in ('login', 'logging_in', 'login_error',
                                     'setup_submit', 'setup_creating', 'setup_error',
                                     'telegram_webapp_auth_invalid',
                                     'telegram_webapp_account_not_found',
                                     'telegram_webapp_auth_unavailable')
        }),
        'cheburcheck_enabled': cheburcheck_enabled(data),
        'telegram_webapp_auth_enabled': bool(
            data.get('users')
            and (data.get('settings', {}).get('telegram') or {}).get('webapp_initdata_auth')
            and (data.get('settings', {}).get('telegram') or {}).get('token')
        ),
    }
    # A caller that already resolved the actor fresh in this request may
    # hand it over via kwargs; tpl then spends no second auth read. The
    # actor is never cached across requests by this path. Only the exact
    # object the handler marked on request.state (_actor) is trusted: an
    # arbitrary current_user kwarg is discarded and resolved fresh
    # (review LOW — caller-supplied identity must never render).
    supplied_actor = kwargs.pop('current_user', None)
    state_actor = getattr(getattr(request, 'state', None), '_actor', None)
    if supplied_actor is not None and supplied_actor is state_actor:
        ctx['current_user'] = supplied_actor
    else:
        ctx['current_user'] = get_current_user(request)
    ctx.update(kwargs)
    actor = ctx.get('current_user')
    if isinstance(actor, dict):
        role = str(actor.get('role') or '')
    else:
        role = str(getattr(actor, 'role', '') or '')
    ctx['can_write'] = role == 'admin'
    ctx['can_self_service_write'] = role not in ('support', 'none') and bool(actor)
    response = templates.TemplateResponse(template, ctx)
    if role == 'support' and template not in ('login.html', 'user_share.html', 'worker.html'):
        body = gate_support_read_only_html(
            response.body.decode('utf-8'),
            lambda key: _t(key, lang),
        )
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() not in ('content-length', 'content-type')}
        return HTMLResponse(body, status_code=response.status_code,
                            headers=headers, background=response.background)
    return response


@app.get('/manifest.webmanifest')
def web_manifest(request: Request):
    """Installable PWA manifest — public, no auth (browsers fetch without credentials)."""
    data = load_data()
    lang = request.cookies.get('lang', 'en')
    appearance = data.get('settings', {}).get('appearance', {})
    return JSONResponse(
        build_manifest(appearance, lang),
        media_type='application/manifest+json',
    )


@app.get('/sw.js')
def service_worker():
    """Root-scoped service worker. Must not live under /static/ or scope is confined."""
    path = os.path.join(STATIC_DIR, 'sw.js')
    return FileResponse(
        path,
        media_type='text/javascript',
        headers={
            'Cache-Control': 'no-cache',
            'Service-Worker-Allowed': '/',
        },
    )


# ======================== Pydantic Models ========================

class TelegramWebAppAuthRequest(BaseModel):
    init_data: str = Field(..., min_length=1, max_length=16384)


class LoginRequest(BaseModel):
    username: str
    password: str
    captcha: Optional[str] = None


class InitialSetupRequest(BaseModel):
    username: str
    password: str
    password_confirm: str


class AddServerRequest(BaseModel):
    host: str = ''
    ssh_port: conint(strict=True, ge=1, le=65535) = 22
    username: str = ''
    password: str = ''
    private_key: str = ''
    name: str = ''


class EditServerRequest(BaseModel):
    name: str = ''
    host: str = ''
    ssh_port: Optional[conint(strict=True, ge=1, le=65535)] = None
    username: str = ''
    # Optional[str] = None lets the client distinguish "leave field as is"
    # (omit / null) from "explicitly clear" (empty string). Both credential
    # fields can be omitted to keep current auth unchanged.
    password: Optional[str] = None
    private_key: Optional[str] = None
    self_service_enabled: Optional[bool] = None


class ReorderServersRequest(BaseModel):
    # `order[i]` is the *old* server index now at position `i` in the new layout.
    order: List[int]
    server_uids: Optional[List[str]] = None


class InstallProtocolRequest(BaseModel):
    protocol: str = 'awg'
    port: str = '55424'
    install_another: Optional[bool] = False

    @field_validator('port', mode='before')
    @classmethod
    def _validate_port(cls, value):
        """Only 1..65535; the raw value never reaches a manager or a shell."""
        return canonical_port(value)
    tls_emulation: Optional[bool] = None
    tls_domain: Optional[str] = None
    max_connections: Optional[int] = None
    # SOCKS5
    socks5_username: Optional[str] = None
    socks5_password: Optional[str] = None
    socks5_http_port: Optional[str] = None
    socks5_http_enabled: Optional[bool] = None
    # AdGuard Home
    adguard_mode: Optional[str] = None  # 'replace' or 'sidebyside'
    adguard_web_port: Optional[int] = None
    adguard_expose_web: Optional[bool] = None
    adguard_dot_port: Optional[int] = None
    adguard_doh_port: Optional[int] = None
    adguard_expose_dns: Optional[bool] = None
    adguard_expose_dot: Optional[bool] = None
    adguard_expose_doh: Optional[bool] = None
    # NGINX
    nginx_domain: Optional[str] = None
    nginx_email: Optional[str] = None
    # NaiveProxy
    naive_domain: Optional[str] = None
    naive_email: Optional[str] = None
    # Xray
    xray_transport: Optional[str] = None  # 'tcp', 'xhttp', or 'xhttp-cdn'
    xray_domain: Optional[str] = None     # optional SNI/domain; empty keeps the default
    xray_vless_encryption: Optional[bool] = None  # default: on for new XHTTP installs
    # Exit node
    exit_subnet: Optional[str] = None       # transit subnet, default 10.9.0.0/24
    exit_obfuscation: Optional[bool] = None  # AmneziaWG obfuscation on the transit link
    exit_awg3: Optional[bool] = None         # ...and use the AWG 3.1 key set
    # AmneziaWG: values that end up in the generated client configs
    awg_mtu: Optional[str] = None
    awg_dns1: Optional[str] = None
    awg_dns2: Optional[str] = None
    awg_dns6: Optional[str] = None
    awg_i1: Optional[str] = None
    awg_i2: Optional[str] = None
    awg_i3: Optional[str] = None
    awg_i4: Optional[str] = None
    awg_i5: Optional[str] = None
    # Masking domain for the generated I1; None/'' picks one at random, so an
    # install that never opened the I1 block still gets its own packet.
    awg_i1_domain: Optional[str] = None
    awg_i1_pool: Optional[str] = None


class AwgSettingsRequest(BaseModel):
    protocol: str = 'awg2'
    mtu: Optional[str] = None
    dns1: Optional[str] = None
    dns2: Optional[str] = None
    dns6: Optional[str] = None
    i1: Optional[str] = None
    i2: Optional[str] = None
    i3: Optional[str] = None
    i4: Optional[str] = None
    i5: Optional[str] = None
    # Regenerate I1 for a domain instead of pasting a literal packet.
    i1_domain: Optional[str] = None
    i1_pool: Optional[str] = None
    regenerate_i1: Optional[bool] = None


class I1PreviewRequest(BaseModel):
    domain: Optional[str] = None
    pool: Optional[str] = None


class ExitPeerAddRequest(BaseModel):
    protocol: str = 'exit'
    peer_id: str = ''
    name: str = ''
    public_key: str = ''


class ExitPeerRemoveRequest(BaseModel):
    protocol: str = 'exit'
    public_key: str = ''
    peer_id: str = ''


class ExitLinkRequest(BaseModel):
    protocol: str = 'awg'
    exit_uid: str = ''
    force: Optional[bool] = False


class ExitDnsRequest(BaseModel):
    protocol: str = 'awg'
    enabled: bool = False


class ExitFailoverRequest(BaseModel):
    protocol: str = 'awg'
    enabled: bool = False
    backup_uids: Optional[List[str]] = None
    check_interval_seconds: Optional[int] = None
    failure_threshold: Optional[int] = None
    failback_stable_seconds: Optional[int] = None
    handshake_max_age_seconds: Optional[int] = None
    auto_failback: Optional[bool] = None
    probe_egress: Optional[bool] = None


class SrvWarpRequest(BaseModel):
    """Body shared by every /warp POST (query-equivalent server_uid)."""
    server_uid: Optional[str] = None
    protocol: Optional[str] = None
    confirm_regen: Optional[bool] = False
    accept_tos: Optional[bool] = False
    force_register: Optional[bool] = False
    primary_uid: Optional[str] = None
    backup_uids: Optional[List[str]] = None
    dns_on: Optional[bool] = None
    enable: Optional[bool] = None


class SrvWarpImportRequest(BaseModel):
    """Body of /warp/import: same identity/TOS fields plus the source."""
    server_uid: Optional[str] = None
    protocol: Optional[str] = None
    source_server_uid: Optional[str] = None
    source_protocol: Optional[str] = None
    accept_tos: Optional[bool] = False


class SrvWarpImportSourcesRequest(BaseModel):
    """Body of /warp/import/sources: which server is asking for candidates."""
    server_uid: Optional[str] = None


class SmartRouteOwnSubnetsRequest(BaseModel):
    cidrs: list = []
    # None = старый клиент меняет только direct-список, forced-exit сохраняется.
    exit_cidrs: Optional[list] = None


class SmartRouteSplitRequest(BaseModel):
    protocol: str = 'awg'
    enabled: bool = False


class SmartRouteDnsRequest(BaseModel):
    enabled: bool = False


class SmartRouteEnableRequest(BaseModel):
    enabled: bool = True


class SmartRouteDnsServersRequest(BaseModel):
    direct: str = '77.88.8.8'
    exit: str = '1.1.1.1'



class Socks5SettingsRequest(BaseModel):
    protocol: str = 'socks5'
    port: Optional[int] = None
    username: Optional[str] = None
    password: Optional[str] = None


class ProxyInstallRequest(BaseModel):
    """Первичная установка/переустановка прокси-инстанса (ТЗ 4.5)."""
    port: object = None
    http_port: object = None
    http_enabled: Optional[bool] = False
    socks_enabled: Optional[bool] = None
    listener_type: Optional[str] = None
    dns_servers: object = None
    maxconn: object = None
    log_rotate_days: object = None
    log_format: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None


class ProxySettingsRequest(BaseModel):
    """Настройки инстанса: порты, DNS, maxconn, логи."""
    port: object = None
    http_port: object = None
    http_enabled: Optional[bool] = False
    socks_enabled: Optional[bool] = None
    listener_type: Optional[str] = None
    dns_servers: object = None
    maxconn: object = None
    log_rotate_days: object = None
    log_format: Optional[str] = None


class ProxyAccountRequest(BaseModel):
    """Создание/правка учётки; числовые поля принимаем как есть и валидируем."""
    name: Optional[str] = None
    login: Optional[str] = None
    password: Optional[str] = None
    type: Optional[str] = None
    enabled: Optional[bool] = None
    user_id: Optional[str] = None
    acl_ips: object = None
    max_conns: object = None
    rate_in_mbps: object = None
    rate_out_mbps: object = None
    quota_mb: object = None
    quota_period: Optional[str] = None
    parent: object = None


class ProxyPortCheckRequest(BaseModel):
    port: object = None
    # Optional: the instance whose settings are being edited. Without it the
    # check cannot tell its own container from another own instance.
    protocol: str | None = None


class ProxyToggleRequest(BaseModel):
    enabled: bool = True


class ProtocolRequest(BaseModel):
    protocol: str = 'awg'


class Ipv6PreferenceRequest(BaseModel):
    """None = auto (legacy behaviour), True/False = explicit choice.

    `object` instead of Optional[bool]: Pydantic would coerce "yes" to True
    and answer 422 for junk. The endpoint validates the type and returns
    400 bad_request itself.
    """
    enabled: object = None


class InstanceIpv6Request(BaseModel):
    enabled: bool
    # Repair path: drop IPv6 on a broken exit link even when peers exist.
    repair: bool = False


class DockerIpv6ApplyRequest(BaseModel):
    confirm: str = ''


class ContainerToggleRequest(ProtocolRequest):
    # Stopping an exit node that entries route through needs an explicit yes
    force: Optional[bool] = False


class WgEasyPreviewRequest(BaseModel):
    web_port: int = 51821
    password: str = ''
    username: Optional[str] = 'admin'


class WgEasyImportRequest(BaseModel):
    web_port: int = 51821
    password: str = ''
    username: Optional[str] = 'admin'
    client_ids: Optional[list] = None  # None = import all
    target: str = 'auto'  # auto | wireguard | awg2
      
class RenameProtocolRequest(BaseModel):
    protocol: str = ''
    name: str = ''  # empty = reset to default


class PublicEndpointRequest(BaseModel):
    protocol: str = ''
    public_host: str = ''  # empty = the server's own address
    public_port: str = ''  # empty = the instance's listen port


class ConfigNameTemplateRequest(BaseModel):
    protocol: str = ''
    template: str = ''  # empty = restore default naming
    server_uid: Optional[str] = None
    preview: bool = False


class AddConnectionRequest(BaseModel):
    protocol: str = 'awg'
    name: str = 'Connection'
    user_id: Optional[str] = None
    telemt_quota: Optional[str] = None
    naive_quota: Optional[str] = None
    telemt_max_ips: Optional[int] = None
    telemt_expiry: Optional[str] = None
    telemt_secret: Optional[str] = None
    telemt_ad_tag: Optional[str] = None
    telemt_max_conns: Optional[int] = None


class EditConnectionRequest(BaseModel):
    protocol: str = 'telemt'
    client_id: str = ''
    telemt_quota: Optional[str] = None
    naive_quota: Optional[str] = None
    telemt_max_ips: Optional[int] = None
    telemt_expiry: Optional[str] = None
    telemt_secret: Optional[str] = None
    telemt_ad_tag: Optional[str] = None
    telemt_max_conns: Optional[int] = None


class ConnectionActionRequest(BaseModel):
    server_uid: Optional[str] = None
    protocol: str = 'awg'
    client_id: str = ''
    client_name: Optional[str] = None
    allow_unverified: bool = False


class RenameConnectionRequest(BaseModel):
    protocol: str = 'awg'
    client_id: str = ''
    new_name: str = ''
    max_speed: float = -1  # Mbit/s; -1 = don't touch, 0 = unlimited


class ConnectionSpeedRequest(BaseModel):
    protocol: str = Field(default='awg', min_length=1, max_length=64)
    client_id: str = Field(min_length=1, max_length=256)
    # Validate numeric bounds in the handler so non-standard JSON NaN/Infinity
    # also receive a JSON error without serializing the invalid number back.
    max_speed: float = Field(strict=True, description='Finite Mbit/s, 0..1000000 in steps of 0.1; 0 = unlimited')


class XrayUpdateRequest(BaseModel):
    protocol: str = 'xray'
    # None/'' updates to the latest published release.
    target: Optional[str] = None
      
      
class XrayFingerprintRequest(BaseModel):
    protocol: str = 'xray'
    # None/'' resets to the built-in default (chrome).
    fingerprint: Optional[str] = None


class SaveConnectionConfigRequest(BaseModel):
    protocol: str = 'awg'
    client_id: str = ''
    client_name: Optional[str] = None
    config: str = ''


class ToggleConnectionRequest(BaseModel):
    protocol: str = 'awg'
    client_id: str = ''
    enable: bool = True


class BatchConnectionActionRequest(BaseModel):
    protocol: str = 'awg'
    action: str = ''
    client_ids: List[str] = Field(default_factory=list)


class AddUserRequest(BaseModel):
    username: str
    # Password is optional: role 'none' (the default) is a record-only user
    # who cannot log in, so no password is needed. Any real role requires one.
    password: Optional[str] = None
    role: str = 'none'
    telegramId: Optional[str] = None
    email: Optional[str] = None
    description: Optional[str] = None
    traffic_limit: Optional[float] = 0
    traffic_reset_strategy: Optional[str] = 'never'
    server_id: Optional[int] = Field(None, ge=0, strict=True)
    protocol: Optional[str] = None
    connection_name: Optional[str] = None
    expiration_date: Optional[str] = None
    telemt_quota: Optional[str] = None
    naive_quota: Optional[str] = None
    telemt_max_ips: Optional[int] = None
    telemt_expiry: Optional[str] = None
    telemt_secret: Optional[str] = None
    telemt_ad_tag: Optional[str] = None
    telemt_max_conns: Optional[int] = None
    max_connections: int = Field(0, ge=0, le=100)



class ServerConfigSaveRequest(BaseModel):
    protocol: str
    config: str


class NginxSiteSaveRequest(BaseModel):
    protocol: str = 'nginx'
    html: str = ''


class BackupDownloadRequest(BaseModel):
    protocol: str
    filename: str


class InstanceCopyRequest(BaseModel):
    protocol: str
    target_server_id: int = Field(ge=0, strict=True)


class AppearanceSettings(BaseModel):
    title: str = 'Amnezia'
    logo: str = '🛡'
    subtitle: str = 'Web Panel'


class ChristmasSettings(BaseModel):
    enabled: bool = True


class SyncSettings(BaseModel):
    remnawave_url: str = ''
    remnawave_api_key: str = ''
    remnawave_sync: bool = False
    remnawave_sync_users: bool = False
    remnawave_create_conns: bool = False
    remnawave_server_id: int = 0
    remnawave_protocol: str = 'awg'

class CaptchaSettings(BaseModel):
    enabled: bool = False


class SSHJumpSettings(BaseModel):
    jump_host_uid: str = ''


class SSLSettings(BaseModel):
    enabled: bool = False
    bind_all_interfaces: bool = False
    domain: str = ''
    cert_path: str = ''
    key_path: str = ''
    cert_text: str = ''
    key_text: str = ''
    panel_port: int = 5000

class DuckDNSApplyRequest(BaseModel):
    enabled: bool = False
    domain: str = ''
    # Empty keeps the stored token: the settings page never echoes it back.
    token: str = ''

class TelegramToggleRequest(BaseModel):
    enabled: StrictBool


class TelegramSettings(BaseModel):
    token: str = ''
    enabled: bool = False
    auto_create_users: bool = False
    create_users_disabled: bool = False
    webapp_initdata_auth: bool = False


class MailSettings(BaseModel):
    enabled: bool = False
    host: str = ''
    port: int = Field(587, ge=1, le=65535)
    security: str = 'starttls'      # none | starttls | ssl
    username: str = ''
    # Empty keeps the stored password: the settings page never echoes it back.
    password: str = ''
    from_email: str = ''
    from_name: str = ''
    reply_to: str = ''
    timeout_seconds: int = Field(30, ge=5, le=300)


class AutoBackupSettings(BaseModel):
    enabled: bool = False
    interval_hours: int = 24


class SelfServiceSettings(BaseModel):
    enabled: bool = False
    web_enabled: bool = True
    telegram_enabled: bool = True
    max_connections_per_user: int = Field(5, ge=0, le=100)
    rate_limit_count: int = Field(3, ge=1, le=100)
    rate_limit_window_seconds: int = Field(60, ge=1, le=86400)
    allowed_protocols: List[str] = Field(default_factory=lambda: ['awg', 'awg2'])


class SelfServiceConnectionRequest(BaseModel):
    server_id: int = Field(ge=0, strict=True)
    protocol: str = 'awg'
    name: str = 'VPN Connection'




class UpdateUserRequest(BaseModel):
    max_connections: Optional[int] = Field(None, ge=0, le=100)
    username: Optional[str] = None
    telegramId: Optional[str] = None
    email: Optional[str] = None
    description: Optional[str] = None
    traffic_limit: Optional[float] = None
    traffic_reset_strategy: Optional[str] = None
    expiration_date: Optional[str] = None
    password: Optional[str] = None



class ExitNodesSettings(BaseModel):
    default_exit_uid: str = ''


class PanelAccessSettings(BaseModel):
    ip_allowlist_enabled: bool = False
    ip_allowlist: str = ''
    domain_only: bool = False
    allowed_domain: str = ''


class SaveSettingsRequest(BaseModel):
    appearance: AppearanceSettings
    christmas: ChristmasSettings = Field(default_factory=ChristmasSettings)
    sync: SyncSettings
    captcha: CaptchaSettings
    ssh_jump: SSHJumpSettings = SSHJumpSettings()
    telegram: TelegramSettings
    ssl: SSLSettings
    auto_backup: AutoBackupSettings = AutoBackupSettings()
    self_service: SelfServiceSettings = SelfServiceSettings()
    exit_nodes: ExitNodesSettings = ExitNodesSettings()
    mail: MailSettings = MailSettings()
    panel_access: PanelAccessSettings = PanelAccessSettings()


class ToggleUserRequest(BaseModel):
    enabled: bool


class BulkUserRequest(BaseModel):
    user_ids: List[str]
    operation: str = 'update'
    changes: Dict[str, Any] = Field(default_factory=dict)


def _normalize_telegram_id(value):
    if value is None:
        return None
    normalized = str(value).strip()
    if not normalized:
        return None
    if not normalized.isdigit():
        raise ValueError('Telegram ID must be numeric')
    return normalized


class AddUserConnectionRequest(BaseModel):
    server_uid: Optional[str] = None
    server_id: int = Field(ge=0, strict=True)
    protocol: str = 'awg'
    name: str = 'VPN Connection'
    client_id: Optional[str] = None
    operation_id: Optional[str] = None
    telemt_quota: Optional[str] = None
    naive_quota: Optional[str] = None
    telemt_max_ips: Optional[int] = None
    telemt_expiry: Optional[str] = None
    telemt_secret: Optional[str] = None
    telemt_ad_tag: Optional[str] = None
    telemt_max_conns: Optional[int] = None


class MailSendRequest(BaseModel):
    include_configs: bool = True
    include_links: bool = True
    subject: str = ''
    message: str = ''
    # Overrides the address on the user record for this one send.
    recipient: Optional[str] = None


class MailBulkRequest(BaseModel):
    include_configs: bool = True
    include_links: bool = True
    subject: str = ''
    message: str = ''
    # None means "every user that has an address".
    user_ids: Optional[List[str]] = None
    only_enabled: bool = True
    skip_without_connections: bool = True


class MailTestRequest(BaseModel):
    recipient: str = ''


class CreateApiTokenRequest(BaseModel):
    name: str


class ShareSetupRequest(BaseModel):
    enabled: bool
    password: Optional[str] = None


class ShareAuthRequest(BaseModel):
    password: str
    captcha: Optional[str] = None


class TunnelStartRequest(BaseModel):
    authtoken: Optional[str] = None


# ======================== Startup ========================

# Interval (seconds) between background connection-flood collection rounds.
# Each round is one cheap SSH roundtrip per AWG instance (a compact per-IP
# conntrack summary), so detection works 24/7 without anyone watching the UI
# and the 6s UI refresh only reads the small snapshot files.
CONN_MONITOR_INTERVAL = 600
SUBSCRIPTION_MONITOR_INTERVAL = 600
SUBSCRIPTION_FULL_RECONCILE_INTERVAL = 3600
_subscription_monitor_started = False
_subscription_monitor_users = {}
_subscription_monitor_settings = ''
_subscription_last_full = 0.0



# ===== Плагин «Защита от торрентов» =====
# Фича живёт вне ядра: стор, настройки, статус и операции — в
# torrent_plugin_service.py. Пока плагин не установлен на сервере, ядро не
# рендерит его разметку, не отдаёт его роуты и не ходит на сервер по SSH.
torrent_plugin = TorrentPlugin(lambda: DATA_FILE)


def _torrent_prune_marks():
    """Снимает просроченные метки; TTL и состав — по установленным серверам."""
    try:
        data = load_data()
    except Exception as exc:                            # noqa: BLE001
        logger.warning('torrent journal prune: %s', exc)
        return 0
    return torrent_plugin.prune(data.get('servers', []))


def _conn_monitor_once(data):
    """Один проход по всем инстансам: flood-статистика + торрент-фильтр.

    Инстансы обходятся параллельно (4 потока): раньше зависшая нода съедала
    до 300 с на протокол и остальные ноды всё это время не восстанавливали
    правила после перезагрузки.

    Flood-детект — ядровая функция и работает всегда. Торрент-ветка плагина
    выполняется только для серверов, где плагин установлен: иначе панель
    «без торрентов» всё равно ходила бы по SSH ради правил.
    """
    tasks = []
    for server in data.get('servers', []):
        installed = torrent_plugin.installed(server)
        protocols = server.get('protocols') or {}
        for proto in torrent_plugin.capable(server, True):
            entry = protocols.get(proto)
            if not isinstance(entry, dict) or entry.get('installed') is False:
                continue
            tasks.append((server, proto, installed))

    def work(item):
        server, proto, guard_on = item
        try:
            manager = get_protocol_manager(get_ssh(server), proto)
            # Flood-мониторинг остаётся там же, где был: только AWG.
            if proto.split('__', 1)[0] in ('awg', 'awg2', 'awg3'):
                try:
                    manager.collect_conn_stats(proto)
                except Exception as e:                  # noqa: BLE001
                    logger.warning(
                        f"conn monitor: {server.get('host')} {proto}: {e}")
            if not guard_on:
                return
            guard_factory = getattr(manager, 'torrent_guard', None)
            if not callable(guard_factory):
                return
            result = torrent_plugin.collect(server, proto,
                                            guard_factory(proto))
            if result.get('error'):
                logger.warning(
                    f"torrent guard: {server.get('host')} {proto}: "
                    f"{result['error']}")
            elif result.get('events'):
                torrent_plugin.record_events(
                    server, proto, result['events'],
                    lambda: _manager_call(manager, 'get_clients', proto))
        except Exception as e:                          # noqa: BLE001
            if guard_on:
                torrent_plugin.set_health(server, proto, {'error': str(e)})
            logger.warning(
                f"conn monitor: {server.get('host')} {proto}: {e}")

    if tasks:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(work, tasks))


def _subscription_monitor_snapshot(data):
    """Local-only fingerprints: changed users can be rebuilt without reading
    every remote instance. External server edits are covered by hourly sync."""
    def digest(value):
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False,
                         separators=(',', ':'), default=str).encode('utf-8')
        return hashlib.sha256(raw).hexdigest()

    settings_hash = digest(subscription_settings(data))
    users = {}
    for user in data.get('users', []):
        targets = _subscription_user_targets(data, user)
        payload = {
            'user': user,
            'targets': [({'uid': server.get('uid'), 'host': server.get('host'),
                          'name': server.get('name'), 'protocols': server.get('protocols')},
                         connections) for server, connections in targets],
        }
        users[user.get('id')] = digest(payload)
    return settings_hash, users


def _subscription_monitor_pass(now=None):
    # Fingerprint and publish the same post-lock snapshot, including any
    # tokens just issued or reset by the previous build.
    if not _SUBSCRIPTION_BUILD_LOCK.acquire(blocking=False):
        return {'status': 'busy'}
    try:
        return _subscription_monitor_pass_locked(now)
    finally:
        _SUBSCRIPTION_BUILD_LOCK.release()


def _subscription_monitor_pass_locked(now):
    global _subscription_monitor_users, _subscription_monitor_settings
    global _subscription_last_full
    data = load_data()
    if not subscription_settings(data)['enabled']:
        _subscription_monitor_users = {}
        _subscription_monitor_settings = ''
        _subscription_last_full = 0.0
        return {'status': 'disabled'}
    now = time.monotonic() if now is None else now
    settings_hash, users = _subscription_monitor_snapshot(data)
    full_due = (now - _subscription_last_full >=
                SUBSCRIPTION_FULL_RECONCILE_INTERVAL)
    if full_due or settings_hash != _subscription_monitor_settings:
        outcome = _auto_push_subscriptions_locked(data, None)
        if outcome.get('status') == 'success':
            _subscription_last_full = now
            # Tokens and cached URLs are minted by the push itself: fingerprint
            # the resulting state, not the pre-build snapshot.
            (_subscription_monitor_settings,
             _subscription_monitor_users) = _subscription_monitor_snapshot(data)
        return outcome
    changed = [uid for uid in set(users) | set(_subscription_monitor_users)
               if users.get(uid) != _subscription_monitor_users.get(uid)]
    if changed:
        outcome = _auto_push_subscriptions_locked(data, changed)
        if outcome.get('status') == 'success' and not outcome.get('failed_users'):
            (_subscription_monitor_settings,
             _subscription_monitor_users) = _subscription_monitor_snapshot(data)
        return outcome
    # Quota/expiry headers still get a cheap NGINX-only refresh between full
    # rebuilds.
    settings = subscription_settings(data)
    server = subscription_nginx_server(data, settings)
    nginx_key = _subscription_nginx_key(server) if server is not None else None
    if nginx_key:
        _apply_subscription_config(
            server, nginx_key, settings,
            entries=_subscription_config_entries(data))
    return {'status': 'headers_refreshed'}


def _subscriptions_monitor_loop():
    while True:
        time.sleep(SUBSCRIPTION_MONITOR_INTERVAL)
        try:
            _subscription_monitor_pass()
        except Exception as e:
            logger.warning(f"subscription monitor loop: {e}")


def _start_subscriptions_monitor():
    global _subscription_monitor_started
    if _subscription_monitor_started:
        return
    _subscription_monitor_started = True
    threading.Thread(target=_subscriptions_monitor_loop, daemon=True,
                     name='subscriptions-monitor').start()
    logger.info(f"Subscription monitor started (every {SUBSCRIPTION_MONITOR_INTERVAL}s)")


def _conn_monitor_loop():
    while True:
        try:
            _conn_monitor_once(load_data())
        except Exception as e:
            logger.warning(f"conn monitor loop: {e}")
        try:
            _torrent_prune_marks()
        except Exception as e:
            logger.warning(f"torrent journal prune: {e}")
        time.sleep(CONN_MONITOR_INTERVAL)


_conn_monitor_started = False


def _start_conn_monitor():
    global _conn_monitor_started
    if _conn_monitor_started:
        return
    _conn_monitor_started = True
    threading.Thread(target=_conn_monitor_loop, daemon=True,
                     name='conn-monitor').start()
    logger.info(f"Connection-flood monitor started (every {CONN_MONITOR_INTERVAL}s)")


def _launch_telegram_bot(token):
    return tg_bot.launch_bot(
        token, load_data, generate_vpn_link, save_data, self_service_svc=self_service_connections,
        credential_resolver=lambda server: _credential_store().resolve(server),
        config_payloads=config_payloads,
    )


@app.on_event("startup")
async def startup():
    global _panel_lease
    _panel_lease = PanelLease(DATA_FILE, runtime=True)
    _panel_lease.acquire()
    data = load_data()
    _refresh_panel_access(data)
    # One-time WARP MTU rewrite: records saved with the old 1220 cap must be
    # updated in the store, not on every read (a real 1220 budget is legal).
    # A store written by a newer panel is read-only here: saving it would raise
    # and the whole panel would fail to start.
    warp_state = warp_state_store.load()
    if isinstance(warp_state, dict) and STATE_VERSION_MARKER in warp_state:
        logger.warning("WARP state was written by a newer panel (version %r); "
                       "skipping the MTU migration",
                       warp_state.get(STATE_VERSION_MARKER))
    elif migrate_legacy_client_mtu(warp_state):
        warp_state_store.save(warp_state)
    if data.get(DISASTER_HOLD):
        raise RuntimeError('Disaster recovery requires independent node reconciliation before startup')
    _start_conn_monitor()
    _start_duckdns_monitor()
    _start_subscriptions_monitor()
    changed = False
    # No fixed credentials are created. A fresh installation stays at the
    # first-run setup form until an administrator is explicitly registered.

    # Migration for sharing fields and traffic reset strategy
    for u in data['users']:
        migrated = False
        if 'share_enabled' not in u:
            u['share_enabled'] = False
            migrated = True
        if not u.get('share_token'):
            u['share_token'] = secrets.token_urlsafe(16)
            migrated = True
        if 'share_password_hash' not in u:
            u['share_password_hash'] = None
            migrated = True
        
        # Traffic reset strategy and total traffic
        if 'traffic_reset_strategy' not in u:
            u['traffic_reset_strategy'] = 'never'
            migrated = True
        if 'traffic_total' not in u:
            u['traffic_total'] = u.get('traffic_used', 0)
            migrated = True
        if 'last_reset_at' not in u:
            u['last_reset_at'] = datetime.now().isoformat()
            migrated = True
        if 'expiration_date' not in u:
            u['expiration_date'] = None
            migrated = True
            
        if migrated:
            changed = True
            logger.info(f"Migrated user {u.get('username', u.get('id', '?'))} to new traffic/sharing fields")
    
    # API tokens collection — initialise lazily on first run.
    if 'api_tokens' not in data:
        data['api_tokens'] = []
        changed = True
        logger.info("Initialised empty api_tokens collection")

    # Stable server identity: list indices shift on reorder/delete, uids don't.
    if backfill_server_uids(data.get('servers')):
        changed = True
        logger.info("Assigned uids to servers that had none")

    # Auto backup settings migration
    auto_backup = data.setdefault('settings', {}).setdefault('auto_backup', {})
    if 'enabled' not in auto_backup:
        auto_backup['enabled'] = False
        changed = True
    if 'interval_hours' not in auto_backup:
        auto_backup['interval_hours'] = 24
        changed = True
    if 'last_run_at' not in auto_backup:
        auto_backup['last_run_at'] = None
        changed = True
    if 'last_status' not in auto_backup:
        auto_backup['last_status'] = None
        changed = True
    if 'last_created_count' not in auto_backup:
        auto_backup['last_created_count'] = 0
        changed = True
    if 'last_error' not in auto_backup:
        auto_backup['last_error'] = None
        changed = True

    if changed:
        save_data(data)
    # Cheburcheck (block checks from Russia) settings.
    # Only a real, name-keyed block is migrated here; missing keys are defaulted
    # on read instead of written at startup, so a fresh install stays untouched
    # until an administrator actually saves the settings.
    if _cheburcheck_migrate_settings(data):
        changed = True
        logger.info('Cheburcheck: per-server flags moved from names to uids')

    if migrate_recovery_snapshots(DATA_FILE):
        logger.info('Encrypted legacy recovery snapshots')

    # A Docker restart or a rebuild that was running when the panel died
    # cannot be finished or verified: report it as interrupted.
    try:
        _op_store().mark_interrupted()
    except Exception:
        logger.warning("Could not mark stale IPv6 operations", exc_info=True)

    # Start periodic background tasks
    try:
        _cheburcheck_startup_cache(data)
    except Exception:
        logger.warning('Cheburcheck: cache load/migration failed', exc_info=True)
    asyncio.create_task(periodic_background_tasks())
    asyncio.create_task(exit_failover_background_loop())
    asyncio.create_task(cheburcheck_background_loop())

    # Re-apply public-port forwards on the fleet: hand-made iptables rules do
    # not survive reboots on their own, and only some hosts persist them.
    asyncio.create_task(restore_public_port_forwards())
    # ... and keep re-applying: a VPS can reboot while the panel keeps running.
    asyncio.create_task(restore_public_port_forwards_loop())
    # Smart Route lives in the container network namespace and is wiped by any
    # container restart; the panel re-applies it instead of trusting the host
    # timer to catch up "within an hour" (or never, if that timer is stuck).
    asyncio.create_task(smartroute_reconcile_loop())
    asyncio.create_task(smartroute_review.loop(smartroute_svc))
    # One-shot: the timer unit of every existing installation carries the old
    # monotonic schedule; rewrite it so the hourly re-apply stays armed.
    asyncio.create_task(smartroute_timer_migration())
    # One-shot: old RKN installs have no [Install] in the unit and lose their
    # rules at reboot. Runs in the background, never blocks startup.
    asyncio.create_task(rkn_boot_restore_migration())
    # One-shot: older panels dropped ICMP echo-request on INPUT, which made
    # hosts unpingable and hid tunnel ICMP. New installs are fixed; this
    # clears the rule on hosts provisioned before the fix.
    asyncio.create_task(icmp_echo_unblock_migration())

    # Start Telegram bot if enabled
    tg_cfg = data.get('settings', {}).get('telegram', {})
    if tg_cfg.get('enabled') and tg_cfg.get('token'):
        logger.info("Starting Telegram bot from saved settings...")
        _launch_telegram_bot(tg_cfg['token'])


def _auto_backup_due(auto_backup: dict, now: Optional[datetime] = None) -> bool:
    if not auto_backup.get('enabled'):
        return False
    try:
        interval_hours = max(1, min(24, int(auto_backup.get('interval_hours') or 24)))
    except (TypeError, ValueError):
        interval_hours = 24
    last_run_at = auto_backup.get('last_run_at')
    if not last_run_at:
        return True
    try:
        last_run = datetime.fromisoformat(str(last_run_at))
    except ValueError:
        return True
    now = now or datetime.now()
    return now - last_run >= timedelta(hours=interval_hours)


def _create_auto_backups_once(data: dict) -> dict:
    started_at = datetime.now()
    created = []
    errors = []

    for server_id, server in enumerate(data.get('servers', [])):
        protocols = server.get('protocols', {}) or {}
        installed_protocols = [
            proto for proto, info in protocols.items()
            if isinstance(info, dict) and info.get('installed') and is_valid_protocol(proto) and protocol_container_name(proto)
        ]
        if not installed_protocols:
            continue

        ssh = None
        try:
            ssh = get_ssh(server)
            ssh.connect()
            backup_manager = BackupManager(ssh)
            for proto in installed_protocols:
                try:
                    result = backup_manager.create_backup(proto, protocol_container_name(proto))
                    if result.get('status') == 'success':
                        created.append({
                            'server_id': server_id,
                            'protocol': proto,
                            'name': result.get('backup', {}).get('name')
                        })
                    else:
                        errors.append({
                            'server_id': server_id,
                            'protocol': proto,
                            'error': result.get('message', 'Failed to create backup')
                        })
                except Exception as e:
                    errors.append({'server_id': server_id, 'protocol': proto, 'error': str(e)})
        except Exception as e:
            for proto in installed_protocols:
                errors.append({'server_id': server_id, 'protocol': proto, 'error': str(e)})
        finally:
            if ssh:
                try:
                    ssh.disconnect()
                except Exception:
                    pass

    status = 'success' if not errors else ('partial' if created else 'error')
    return {
        'status': status,
        'started_at': started_at.isoformat(),
        'finished_at': datetime.now().isoformat(),
        'created_count': len(created),
        'created': created,
        'errors': errors,
        'error': '; '.join(f"server {e['server_id']} {e['protocol']}: {e['error']}" for e in errors[:5]) if errors else None
    }


async def run_auto_backups_if_due():
    data = load_data()
    auto_backup = data.get('settings', {}).get('auto_backup', {})
    if not _auto_backup_due(auto_backup):
        return None

    logger.info("Starting scheduled auto backups...")
    result = await asyncio.to_thread(_create_auto_backups_once, data)

    async with DATA_LOCK:
        curr_data = load_data()
        curr_auto = curr_data.setdefault('settings', {}).setdefault('auto_backup', {})
        curr_auto['enabled'] = bool(curr_auto.get('enabled', auto_backup.get('enabled', False)))
        try:
            curr_auto['interval_hours'] = max(1, min(24, int(curr_auto.get('interval_hours') or auto_backup.get('interval_hours') or 24)))
        except (TypeError, ValueError):
            curr_auto['interval_hours'] = 24
        curr_auto['last_run_at'] = result['finished_at']
        curr_auto['last_status'] = result['status']
        curr_auto['last_created_count'] = result['created_count']
        curr_auto['last_error'] = result.get('error')
        save_data(curr_data)

    logger.info(
        "Auto backups finished: status=%s created=%s errors=%s",
        result['status'], result['created_count'], len(result.get('errors', []))
    )
    return result


def _scrape_server_traffic(server, sid, my_conns):
    from collections import Counter
    from managers.traffic_counters import counter
    from peer_accounting import _protocol_scope

    server_updates = []
    ssh = None
    try:
        ssh = get_ssh(server)
        ssh.connect()
        # The manager resolves first-instance aliases to the same container.
        # Query each physical scope once, retaining each link's full protocol.
        scopes = {}
        for proto, record in server.get('protocols', {}).items():
            if (str(proto).split('__', 1)[0] in ('awg', 'awg2', 'awg3', 'awg_legacy', 'xray', 'naive', 'telemt', 'wireguard')
                    and isinstance(record, dict) and record.get('installed', True)):
                scopes.setdefault(_protocol_scope(proto), proto)
        owners = Counter((_protocol_scope(c['protocol']), c['client_id']) for c in my_conns)
        for scope, proto in scopes.items():
            try:
                manager = get_protocol_manager(ssh, proto)
                observed_at = time.time()
                epoch = None
                if scope[0] in ('awg', 'awg2', 'awg3', 'awg_legacy', 'wireguard'):
                    snapshot = _manager_call(manager, 'get_traffic_snapshot', proto)
                    epoch, peer_counters = snapshot['epoch'], snapshot['peers']
                    if not isinstance(epoch, str) or not epoch:
                        raise ValueError('Counter epoch missing')
                else:
                    # Other protocols keep their adapters, but missing, bool,
                    # malformed or cached counters must not become zero either.
                    peer_counters = {}
                    for client in _manager_call(manager, 'get_clients', proto):
                        ud = client.get('userData', {})
                        if ud.get('traffic_valid', True):
                            peer_counters[client.get('clientId')] = {
                                'rx_bytes': ud.get('dataReceivedBytes'),
                                'tx_bytes': ud.get('dataSentBytes'),
                            }
                for uc in my_conns:
                    if _protocol_scope(uc['protocol']) != scope:
                        continue
                    if owners[(scope, uc['client_id'])] != 1:
                        logger.warning('Traffic ownership ambiguous on server %s; sample skipped', sid)
                        continue
                    values = peer_counters.get(uc['client_id'], {})
                    rx, tx = values.get('rx_bytes'), values.get('tx_bytes')
                    if not counter(rx) or not counter(tx):
                        continue
                    sample = {
                        'id': uc['id'], 'user_id': uc['user_id'],
                        'protocol': uc['protocol'], 'client_id': uc['client_id'],
                        'server_identity': traffic_server_identity(server),
                        'bytes': rx + tx, 'observed_at': observed_at,
                    }
                    if epoch is not None:
                        sample.update(rx_bytes=rx, tx_bytes=tx, counter_epoch=epoch)
                    server_updates.append(sample)
            except Exception:
                # One unavailable instance must not starve the other instances.
                # Never include arbitrary remote stderr or configurations.
                logger.warning('Traffic snapshot unavailable on server %s protocol %s; baselines retained', sid, proto)
    except Exception:
        logger.warning('Traffic SSH unavailable on server %s; baselines retained', sid)
    finally:
        if ssh is not None:
            try:
                ssh.disconnect()
            except Exception:
                logger.warning('Traffic SSH disconnect failed on server %s', sid)
    return server_updates


async def sync_user_traffic_and_state():
    # Serialize collection AND commit across overlapping cycles, not DATA_LOCK
    # across SSH. Normal admin writes continue while counters are collected.
    async with _TRAFFIC_SYNC_LOCK:
        async with DATA_LOCK:
            data = load_data()
        updates = []
        for sid, server in enumerate(data.get('servers', [])):
            conns = [c for c in data.get('user_connections', []) if c['server_id'] == sid]
            has_naive = any(
                protocol_base(proto) == 'naive'
                and isinstance(record, dict)
                and record.get('installed', True)
                for proto, record in (server.get('protocols') or {}).items())
            if conns or has_naive:
                # NaiveProxy keeps its own client list and quotas in the manager
                # state, so quotas must be polled even without linked panel conns.
                updates.extend(await asyncio.to_thread(_scrape_server_traffic, server, sid, conns))
        async with DATA_LOCK:
            current = load_data()
            apply_traffic_samples(current, updates, datetime.now())
            pending = [u['id'] for u in current['users'] if u.get('access_sync_pending')]
            save_data(current)
        if pending:
            await asyncio.gather(*(perform_toggle_user({}, uid, False) for uid in pending))


CHEBURCHECK_CACHE = {}                  # uid -> {target: record}
CHEBURCHECK_CACHE_LOCK = asyncio.Lock()
_CHEBURCHECK_TASK = None
# server uid -> asyncio.Task for one-shot runs started from the UI
_CHEBURCHECK_RUNNING = {}
_CHEBURCHECK_SPACING = 13               # seconds between any two checks
# Прогресс пакетного прогона для интерфейса настроек: сколько серверов уже
# проверено из запущенных. Пишется только в _cheburcheck_run_batch.
_CHEBURCHECK_PROGRESS = {'running': False, 'done': 0, 'total': 0, 'current': ''}

# Client-facing protocols whose public endpoints are worth checking. Infrastructure
# protocols (nginx/adguard/dns/exit, ...) never enter the automatic resolution.
CHEBURCHECK_CLIENT_PROTOCOLS = ('awg', 'awg2', 'awg3', 'awg_legacy', 'xray', 'naive',
                                'wireguard', 'telemt', 'socks5')


def _cheburcheck_cache_path():
    # Resolved at call time: tests and operators repoint DATA_FILE.
    return DATA_FILE + '.cheburcheck_cache.json'


def _cheburcheck_legacy_path():
    return os.path.join(os.path.dirname(DATA_FILE), 'state', 'cheburcheck.json')


def _cheburcheck_normalize_targets(values):
    """Validated, deduplicated, sorted target list. Raises ValueError."""
    out = set()
    for value in values:
        host = normalize_public_host(value)
        if not host:
            raise ValueError('empty target')
        out.add(host)
    return sorted(out)


def _cheburcheck_override(cfg, uid):
    if uid is None:
        return None
    override = (cfg.get('targets') or {}).get(uid)
    return list(override) if override else None


def cheburcheck_targets(server, cfg=None):
    """Addresses to check for one server.

    Always includes the server's own (SSH) address and the public endpoint of
    every installed client protocol instance. A per-server extra list adds
    domains on top of that set; it does not replace it.
    """
    if cfg is None:
        cfg = (load_data().get('settings') or {}).get('cheburcheck') or {}
    out = set()
    host = str(server.get('host') or '').strip()
    if host:
        out.add(host)
    protocols = server.get('protocols')
    if isinstance(protocols, dict):
        for proto, record in protocols.items():
            if not isinstance(record, dict):
                continue
            if not record.get('installed', True):
                continue
            if protocol_base(str(proto)) not in CHEBURCHECK_CLIENT_PROTOCOLS:
                continue
            target, _port = protocol_public_endpoint(server, proto)
            target = str(target or '').strip()
            if target:
                out.add(target)
    override = _cheburcheck_override(cfg, server.get('uid'))
    if override:
        try:
            out.update(_cheburcheck_normalize_targets(override))
        except ValueError as exc:
            # A hand-edited data.json must not break the whole page/API.
            logger.warning("Cheburcheck: ignoring invalid extra addresses for %s: %s",
                           server.get('uid'), exc)
    return sorted(out)


def _cheburcheck_enabled_servers(cfg=None, require_master=True):
    """Server dicts whose cheburcheck checkbox is on.

    Keyed by server uid: renaming a server must not lose its setting.
    """
    data = load_data()
    if cfg is None:
        cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    if require_master and not cfg.get('enabled'):
        return []
    flags = cfg.get('servers') or {}
    out = []
    for srv in data.get('servers', []):
        uid = srv.get('uid')
        if uid is not None and flags.get(uid):
            out.append(srv)
    return out


def _cheburcheck_reserve(uid):
    """Atomically claim a server. Must run synchronously before create_task."""
    if uid is None:
        return True
    if uid in _CHEBURCHECK_RUNNING:
        return False
    _CHEBURCHECK_RUNNING[uid] = None
    return True


def _cheburcheck_release(uid):
    if uid is not None:
        _CHEBURCHECK_RUNNING.pop(uid, None)


async def _cheburcheck_wait_out_quiet_hours():
    """Sleep while the quiet window is open.

    Returns True when the loop should restart (settings changed or the window
    is still open after one sleep chunk) and False when checks may run.
    """
    for _ in range(6):                      # 6 x 5 min = one chunk
        cfg = (load_data().get('settings') or {}).get('cheburcheck') or {}
        if not cfg.get('enabled'):
            return True
        if not cheburcheck.in_quiet_hours(cfg):
            return False
        await asyncio.sleep(300)
    return True


async def cheburcheck_background_loop():
    """Periodically check servers enabled in settings.cheburcheck from Russia."""
    await asyncio.sleep(120)
    while True:
        try:
            data = load_data()
            cfg = (data.get('settings') or {}).get('cheburcheck') or {}
            if not cfg.get('enabled'):
                await asyncio.sleep(300)
                continue
            interval = max(1, int(cfg.get('interval_hours') or 1)) * 3600
            if await _cheburcheck_wait_out_quiet_hours():
                continue        # the window just changed; re-read settings
            for srv in _cheburcheck_enabled_servers(cfg):
                targets = cheburcheck_targets(srv, cfg)
                if not targets:
                    continue
                if not _cheburcheck_reserve(srv.get('uid')):
                    continue
                await _cheburcheck_run_server(srv, targets)
                await asyncio.sleep(_CHEBURCHECK_SPACING)
            await asyncio.sleep(interval)
        except Exception as e:
            logger.error(f"cheburcheck_background_loop error: {e}")
            await asyncio.sleep(300)


async def _cheburcheck_run_batch(prepared):
    """Проверить зарезервированные серверы по очереди, ведя прогресс для UI.

    ``prepared`` — список пар (srv, targets); uid уже зарезервирован
    вызывающим кодом. Прогресс читается из /api/servers/cheburcheck_flags.
    """
    total = len(prepared)
    _CHEBURCHECK_PROGRESS.update({'running': True, 'done': 0, 'total': total,
                                  'current': ''})
    try:
        for index, (srv, targets) in enumerate(prepared):
            _CHEBURCHECK_PROGRESS['current'] = srv.get('name') or ''
            try:
                await _cheburcheck_run_server(srv, targets)
            except Exception as e:
                # Один сбойный сервер не должен обрывать пакетный прогон.
                logger.error(f"Cheburcheck batch failed for {srv.get('name')}: {e}")
            finally:
                # Счётчик растёт даже при ошибке: иначе прогресс застрянет.
                _CHEBURCHECK_PROGRESS['done'] = index + 1
            if index < total - 1:
                await asyncio.sleep(_CHEBURCHECK_SPACING)
    finally:
        _CHEBURCHECK_PROGRESS.update({'running': False, 'current': ''})


async def _cheburcheck_run_server(srv, targets):
    """Check every target of one server sequentially.

    The caller reserved the uid synchronously before starting this coroutine;
    it only releases the reservation, so two tasks can never race for a server.
    """
    uid = srv.get('uid')
    try:
        for index, target in enumerate(targets):
            try:
                await _run_cheburcheck_one(srv, target, targets)
            except Exception as e:
                logger.error(f"Cheburcheck run failed for {srv.get('name')} "
                             f"({target}): {e}")
            if index < len(targets) - 1:
                await asyncio.sleep(_CHEBURCHECK_SPACING)
    finally:
        _cheburcheck_release(uid)


async def _run_cheburcheck_one(srv, target, targets=None):
    """Check one target and always store a record, even when the check fails.

    Without this a transient 429 leaves yesterday's verdict on screen and the
    UI cannot tell "clean" from "check broken". `targets` is the server's full
    resolved list as of the run start; it is passed to the persister so a
    settings change mid-run cannot prune targets that are still being checked.
    """
    uid = srv.get('uid')
    target = str(target or '').strip()
    if not target:
        # Runners never pass an empty target; readers synthesise the "" record
        # (C2). The cache itself must not keep the service key (A4).
        logger.warning("Cheburcheck: empty target for %s skipped", srv.get('name'))
        return
    logger.info(f"cheburcheck: {target} for {srv.get('name')} started")
    error = None
    static = None
    try:
        static = await cheburcheck.fetch_check(target)
    except Exception as e:
        error = f"check failed: {e}"
    probe = None
    if static and static.get('id'):
        try:
            # Сканеры cheburcheck требуют API-токен: берём его из настроек
            # (в памяти процесса, не в логах) и передаём в модуль.
            cfg = (load_data().get('settings') or {}).get('cheburcheck') or {}
            cheburcheck.set_api_token(cfg.get('api_token'))
            probe = await cheburcheck.fetch_probe(static['id'])
        except cheburcheck.CheburcheckApiError as e:
            # Человекочитаемый текст вместо «probe failed: HTTP 403».
            error = e.user_message
        except Exception as e:
            error = f"probe failed: {e}"
    # Режим проверки: без проб (нет токена, 429, сеть) доступны только списки.
    online = (probe or {}).get('online_probes')
    answered = int((probe or {}).get('response_count') or 0)
    if static is None:
        scan_mode = 'failed'
    elif probe is None:
        scan_mode = 'static_only'
    elif online and answered < int(online):
        scan_mode = 'partial'
    else:
        scan_mode = 'full'
    summary = cheburcheck.build_summary(target, static, probe, error=error)
    summary['scan_mode'] = scan_mode
    async with CHEBURCHECK_CACHE_LOCK:
        CHEBURCHECK_CACHE.setdefault(uid, {})[target] = summary
    logger.info(f"cheburcheck: {target} for {srv.get('name')} finished "
                f"({summary.get('status')})")
    try:
        _cheburcheck_persist(uid, targets)
    except Exception as e:
        logger.warning(f"Cheburcheck persist failed: {e}")


def _cheburcheck_migrate_settings(data):
    """Move settings.cheburcheck.servers from server names to uids."""
    cfg = (data.get('settings') or {}).get('cheburcheck')
    if not cfg:
        return False
    flags = cfg.get('servers') or {}
    if not flags:
        return False
    by_name = {s.get('name'): s for s in data.get('servers', [])}
    if all(k in [s.get('uid') for s in data.get('servers', [])] for k in flags):
        return False            # already uid-keyed
    changed = False
    new_flags = {}
    for key, value in flags.items():
        srv = by_name.get(key)
        if srv is not None:
            new_flags[srv.get('uid')] = bool(value)
            changed = True
        # unknown names are dropped: the server is gone
    cfg['servers'] = new_flags
    return changed


def _cheburcheck_startup_cache(data):
    """Load the persisted cache at startup and migrate the legacy layout.

    Records whose target changed stay until the next real check for that uid,
    so the reader can still tell "target changed" from "not checked yet". A
    consumed legacy file is always written back to the sibling path, otherwise
    a restart before the next check would lose the cache.
    """
    had_legacy = os.path.exists(_cheburcheck_legacy_path())
    # API-токен для сканеров: кладём в память модуля при старте, чтобы
    # фоновый цикл и ручной запуск работали без открытия настроек.
    cheburcheck.set_api_token(
        ((data.get('settings') or {}).get('cheburcheck') or {}).get('api_token'))
    loaded = _cheburcheck_load_cache()
    uids = {s.get('uid') for s in data.get('servers', []) if s.get('uid')}
    clean = {uid: records for uid, records in loaded.items()
             if uid in uids and isinstance(records, dict)}
    if len(clean) != len(loaded):
        logger.info('Cheburcheck: dropped %d orphaned cache records' %
                    (len(loaded) - len(clean)))
    CHEBURCHECK_CACHE.update(clean)
    if clean != loaded or had_legacy:
        _cheburcheck_persist()


def _cheburcheck_synthetic(target, error):
    """Unsaved placeholder for a target that has no record yet (C2)."""
    return {
        'target': target,
        'status': 'unknown',
        'checked_at': None,
        'error': error,
        'static': {'blocked': False, 'blocked_subnets': [], 'cdn_providers': [],
                   'geo': {}, 'whitelist': None, 'complaints_14d': 0,
                   'reverse_lookup': []},
        'probe': {'online_probes': None, 'response_count': 0,
                  'verdict_counts': {}, 'blocking_regions': 0,
                  'restricted_regions': 0, 'static_hit': False,
                  'clear_regions': 0},
        'partial': False,
        # Записи ещё нет: режим проверки неизвестен (UI не показывает бейдж).
        'scan_mode': None,
    }


def _cheburcheck_persist(uid=None, targets=None):
    """Persist the cache atomically; prune targets outside `targets` for `uid`.

    Pruning happens only when both the uid and its resolved targets are given,
    so the startup write (no arguments) never drops records that C2 still
    needs to tell "target changed" from "not checked yet".
    """
    if uid is not None and targets is not None:
        entries = CHEBURCHECK_CACHE.get(uid)
        if isinstance(entries, dict):
            keep = set(targets)
            for stale in [t for t in entries if t not in keep]:
                entries.pop(stale, None)
    tmp = _cheburcheck_cache_path() + '.tmp'
    os.makedirs(os.path.dirname(_cheburcheck_cache_path()), exist_ok=True)
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(CHEBURCHECK_CACHE, f, ensure_ascii=False, indent=2)
        os.replace(tmp, _cheburcheck_cache_path())
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _cheburcheck_load_cache():
    """Read the cache from the sibling file, migrating legacy layouts.

    New file wins over `<data dir>/state/cheburcheck.json`. Both the legacy
    flat ``{uid: record}`` shape and the nested one are accepted; a record
    without a target is dropped (it cannot be matched to a resolved target).
    """
    source = None
    cache_path = _cheburcheck_cache_path()
    legacy_path = _cheburcheck_legacy_path()
    raw = None
    if os.path.exists(cache_path):
        try:
            with open(cache_path, encoding='utf-8') as f:
                raw = json.load(f)
        except Exception:
            logger.warning('Cheburcheck: sibling cache is corrupt, trying legacy',
                           exc_info=True)
            raw = None
        if raw is not None:
            source = cache_path
    if raw is None and os.path.exists(legacy_path):
        try:
            with open(legacy_path, encoding='utf-8') as f:
                raw = json.load(f)
            source = legacy_path
        except Exception:
            logger.warning('Cheburcheck: legacy cache is corrupt, starting empty',
                           exc_info=True)
            return {}
    if raw is None or not isinstance(raw, dict):
        return {}
    nested = {}
    for uid, value in raw.items():
        if not isinstance(value, dict):
            continue
        if 'target' in value and 'status' in value:
            target = str(value.get('target') or '')
            if target:
                nested.setdefault(uid, {})[target] = value
            else:
                logger.info('Cheburcheck: dropped a cache record without target')
            continue
        nested[uid] = {}
        dropped = 0
        for target, rec in value.items():
            if not isinstance(rec, dict) or not rec.get('target'):
                dropped += 1
                continue
            nested[uid][str(target)] = rec
        if dropped:
            logger.info('Cheburcheck: dropped %d nested cache records without target',
                        dropped)
    if source == legacy_path:
        try:
            os.remove(legacy_path)
        except OSError:
            pass
    elif os.path.exists(legacy_path):
        # Sibling file is the source of truth; drop the migrated legacy copy.
        try:
            os.remove(legacy_path)
        except OSError:
            pass
    return nested


def _cheburcheck_records_for(server, cfg, cache):
    """Per-target records for one server, with synthetic entries (C2)."""
    uid = server.get('uid')
    resolved = cheburcheck_targets(server, cfg)
    stored = cache.get(uid) or {}
    if not isinstance(stored, dict):
        stored = {}
    if not resolved:
        return {'': _cheburcheck_synthetic('', 'no target configured')}
    records = {}
    for target in resolved:
        record = stored.get(target)
        if isinstance(record, dict):
            records[target] = record
        else:
            error = ('target changed, re-check required' if stored
                     else 'not checked yet')
            records[target] = _cheburcheck_synthetic(target, error)
    return records


def _cheburcheck_aggregate(records):
    """One summary for a server: worst verdict wins, probe counters sum up."""
    if not records:
        records = {'': _cheburcheck_synthetic('', 'no target configured')}
    rank = {'banned': 3, 'unknown': 2, 'clean': 1}
    statuses = [record.get('status') or 'unknown' for record in records.values()]
    if 'banned' in statuses:
        status = 'banned'
    elif 'unknown' in statuses:
        status = 'unknown'
    else:
        status = 'clean'
    worst = sorted(records.items(),
                   key=lambda item: (-rank.get(item[1].get('status'), 0), item[0]))[0]
    blocking = sum(int((record.get('probe') or {}).get('blocking_regions') or 0)
                   for record in records.values())
    restricted = sum(int((record.get('probe') or {}).get('restricted_regions') or 0)
                     for record in records.values())
    clear = sum(int((record.get('probe') or {}).get('clear_regions') or 0)
                for record in records.values())
    response = sum(int((record.get('probe') or {}).get('response_count') or 0)
                   for record in records.values())
    errors = []
    for record in records.values():
        error = record.get('error')
        if error and str(error) not in errors:
            errors.append(str(error))
    checked = [record.get('checked_at') for record in records.values()
               if record.get('checked_at')]
    static_hit = any(
        bool((record.get('static') or {}).get('blocked'))
        or bool((record.get('static') or {}).get('cdn_providers'))
        for record in records.values())
    # Режим агрегата: полный отчёт только если пробы отработали у всех целей.
    modes = [record.get('scan_mode') or 'failed' for record in records.values()]
    if all(mode == 'full' for mode in modes):
        scan_mode = 'full'
    elif all(mode == 'static_only' for mode in modes):
        scan_mode = 'static_only'
    elif all(mode == 'failed' for mode in modes):
        scan_mode = 'failed'
    else:
        scan_mode = 'partial'
    return {
        'checked_at': max(checked) if checked else None,
        'status': status,
        'target': worst[0],
        'static_hit': static_hit,
        'scan_mode': scan_mode,
        # A static list hit counts as one more remark beside the probe
        # restrictions, so the card can show "замечания (N)".
        'remarks': restricted + (1 if static_hit else 0),
        'probe': {'response_count': response,
                  'blocking_regions': blocking,
                  'restricted_regions': restricted,
                  'clear_regions': clear},
        'error': '; '.join(errors) if errors else None,
    }


async def periodic_background_tasks():
    """Background task to sync traffic limits and Remnawave every 10 minutes"""
    while True:
        try:
            peer_creates.schedule_recovery()
            # We wait before the first sync to let the app settle
            await asyncio.sleep(60) 
            
            # --- 1. TRAFFIC SYNC & LIMITS ---
            logger.info("Starting background traffic sync...")
            await sync_user_traffic_and_state()

            # --- 2. AUTO BACKUP ---
            await run_auto_backups_if_due()

            # --- 3. REMNAWAVE SYNC ---
            logger.info("Starting background Remnawave sync...")
            data = load_data()
            if data.get('settings', {}).get('sync', {}).get('remnawave_sync_users'):
                count, msg = await sync_users_with_remnawave(data)
                logger.info(f"Background Remnawave sync finished: {count} users updated. {msg}")
            else:
                logger.info("Background Remnawave sync skipped (disabled in settings)")
                
        except Exception as e:
            logger.error(f"Error in periodic_background_tasks: {e}")
            
        # Wait 10 minutes before next sync
        await asyncio.sleep(600)


FAILOVER_SCHEDULER_SECONDS = 15
_exit_failover_loop_enabled = True


async def exit_failover_background_loop():
    """Health-check opt-in exit-link failovers. Per-instance interval lives on
    the protocol record (default ~45s); this loop only wakes the scheduler."""
    if not _exit_failover_loop_enabled:
        return
    await asyncio.sleep(20)
    while True:
        if not _exit_failover_loop_enabled:
            return
        try:
            await exit_link_svc.run_failover_pass()
        except Exception as e:
            logger.error(f"Error in exit_failover_background_loop: {e}")
        await asyncio.sleep(FAILOVER_SCHEDULER_SECONDS)


# ======================== PAGE ROUTES ========================

@app.get('/login', response_class=HTMLResponse, tags=["System Templates"])
def login_page(request: Request):
    if get_current_user(request):
        return RedirectResponse(url='/', status_code=302)
    return tpl(request, 'login.html', setup_required=not load_data().get('users'))


@app.get("/set_lang/{lang}", tags=["System Templates"])
def set_lang(lang: str, request: Request):
    if lang not in TRANSLATIONS:
        return JSONResponse({'error': 'Unsupported language'}, status_code=400)
    # Referer is untrusted: keep only a same-origin path, never an external URL.
    ref = request.headers.get("referer", "/")
    target = '/'
    try:
        parsed = urllib.parse.urlsplit(ref)
        origin = urllib.parse.urlsplit(str(request.base_url))
        same_origin = (parsed.scheme, parsed.netloc) == (origin.scheme, origin.netloc)
        relative = not parsed.scheme and not parsed.netloc
        if (same_origin or relative) and not any(c in ref for c in (chr(92), chr(13), chr(10))):
            path = parsed.path or '/'
            if path.startswith('/') and not path.startswith('//'):
                target = urllib.parse.urlunsplit(('', '', path, parsed.query, ''))
    except ValueError:
        pass
    response = RedirectResponse(url=target)
    response.set_cookie(key="lang", value=lang, max_age=31536000,
                        httponly=True, secure=request.url.scheme == 'https', samesite='lax')
    return response


@app.get('/logout', tags=["System Templates"])
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url='/login', status_code=302)


@app.get('/', response_class=HTMLResponse, tags=["System Templates"])
def overview_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    data = load_data()
    privileged = user.get('role') in ('admin', 'support')
    connections = [
        connection for connection in data.get('user_connections', [])
        if privileged or connection.get('user_id') == user.get('id')
    ]
    servers = data.get('servers', [])
    overview_servers = []
    if privileged:
        for server_index, server in enumerate(servers):
            installed_protocols = [
                protocol for protocol, record in (server.get('protocols') or {}).items()
                if isinstance(record, dict) and record.get('installed')
            ]
            overview_servers.append({
                'index': server_index,
                'name': server.get('name') or server.get('host') or _t(
                    'nav_servers', request.cookies.get('lang', 'en')),
                'host': server.get('host', ''),
                'protocols_count': len(installed_protocols),
                'configured': bool(installed_protocols),
            })
    visible_server_ids = {
        connection.get('server_id') for connection in connections
        if connection.get('server_id') is not None
    }
    return tpl(request, 'overview.html',
               overview_server_count=len(servers) if privileged else len(visible_server_ids),
               overview_connections_count=len(connections),
               overview_protocols_count=sum(
                   1 for server in servers
                   for record in (server.get('protocols') or {}).values()
                   if isinstance(record, dict) and record.get('installed')
               ) if privileged else 0,
               overview_users_count=len(data.get('users', [])) if privileged else 0,
               overview_servers=overview_servers,
               overview_is_privileged=privileged)


@app.get('/servers', response_class=HTMLResponse, tags=["System Templates"])
def index(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user['role'] not in ('admin', 'support'):
        return RedirectResponse(url='/my', status_code=302)
    data = load_data()
    servers = data['servers']
    server_load_servers = []
    for index, server in enumerate(servers):
        protocols = []
        for key, record in (server.get('protocols') or {}).items():
            if not isinstance(record, dict) or not record.get('installed'):
                continue
            protocols.append({
                'name': protocol_short_name(
                    key, record.get('header_protection'), record.get('protocol_version')),
                'version': record.get('protocol_version'),
            })
        server_load_servers.append({
            'idx': index,
            'uid': server.get('uid', ''),
            'name': server.get('name', ''),
            'host': server.get('host', ''),
            'ssh_port': server.get('ssh_port', 22),
            'protocols': protocols,
        })
    # Плагин «Защита от торрентов»: плитки и опрос флагов рендерятся только
    # для серверов, где он установлен. Нет ни одного — на странице нет ни
    # разметки плиток, ни JS опроса.
    return tpl(request, 'index.html', servers=servers,
               server_load_servers=server_load_servers,
               torrent_plugin_any=torrent_plugin.installed_any(servers),
               torrent_plugin_servers=[torrent_plugin.installed(server)
                                       for server in servers])


@app.get('/monitor', response_class=HTMLResponse, tags=["System Templates"])
def server_load_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user['role'] not in ('admin', 'support'):
        return RedirectResponse(url='/my', status_code=302)
    data = load_data()
    monitor_servers = [
        {
            'idx': index,
            'uid': server.get('uid', ''),
            'name': server.get('name', ''),
            'host': server.get('host', ''),
            'ssh_port': server.get('ssh_port', 22),
        }
        for index, server in enumerate(data.get('servers', []))
    ]
    return tpl(request, 'server_load.html', servers=monitor_servers)


@app.get('/servers/new', response_class=HTMLResponse, tags=["System Templates"])
def server_new_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user.get('role') != 'admin':
        # Support operators can manage servers but cannot enroll new SSH hosts.
        return HTMLResponse('<h1>403 Forbidden</h1>', status_code=403)
    return tpl(request, 'server_new.html')


@app.get('/server/{server_id}', response_class=HTMLResponse, tags=["System Templates"])
async def server_detail(request: Request, server_id: int):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user['role'] not in ('admin', 'support'):
        return RedirectResponse(url='/my', status_code=302)
    async with DATA_LOCK:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return RedirectResponse(url='/servers')
        # Startup normally migrates these. Also cover legacy state restored
        # while running, before stamping an actionable UID into the page.
        if backfill_server_uids(data['servers']):
            save_data(data)
    server = data['servers'][server_id]
    users_list = data.get('users', [])
    return tpl(request, 'server.html', server=server, server_id=server_id,
               users=users_list,
               copy_targets=_instance_copy_targets(data, server_id),
               warp_import_sources=_warp_import_sources(data, server_id),
               torrent_plugin=torrent_plugin.status(server),
               worker_configured=bool(server.get('worker')),
               diag_installed=_diag_any_installed(server, server_id))


@app.get('/server/{server_id}/worker', response_class=HTMLResponse, tags=["Worker"])
async def worker_page(request: Request, server_id: int):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user['role'] != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = servers[server_id]
    return tpl(request, 'worker.html', server={'host': server['host'], 'name': server.get('name') or server['host']},
               server_id=server_id, worker_configured=bool(server.get('worker')),
               worker_port=(server.get('worker') or {}).get('port', worker_client.DEFAULT_PORT))


async def users_display_snapshot_middleware(request, call_next):
    """T015 pilot: attach ONE display snapshot for GET /users only.

    The snapshot lives on request.state, is never shared across requests,
    and is destroyed when the response finishes. Auth, ownership and
    commit paths ignore it and keep reading fresh state (design §2/§6).
    """
    scope = getattr(request, 'scope', None) or {}
    raw_path = scope.get('path') or getattr(
        getattr(request, 'url', None), 'path', '') or ''
    root_path = scope.get('root_path', '') or ''
    path = (raw_path[len(root_path):]
            if root_path and raw_path.startswith(root_path + '/')
            else raw_path)
    if request.method != 'GET' or path != '/users':
        return await call_next(request)
    denied = _panel_access_gate(request)
    if denied is not None:
        return denied
    # Authorize BEFORE reading: a display snapshot must not cost file work
    # for a caller that is not allowed in. The actor resolved here is the
    # request's single auth read and is handed to the page, so anonymous or
    # non-privileged requests never touch data.json.
    actor = await asyncio.to_thread(get_current_user, request)
    state = getattr(request, 'state', None)
    if state is not None:
        try:
            state._users_page_actor = actor
            state._users_page_actor_resolved = True
        except Exception:
            pass
    if actor is None or actor.get('role') not in ('admin', 'support'):
        return await call_next(request)
    try:
        # The single approved T016 consumer: display-only /users snapshot.
        # Sync file I/O + JSON parse must not block the event loop. Cache
        # is disabled by default (DISPLAY_CACHE_ENABLED): prod-size
        # measurement showed hits slower than a fresh parse.
        reader = load_display_data_cached if DISPLAY_CACHE_ENABLED else load_data
        request.state.display_data_snapshot = await asyncio.to_thread(reader)
    except Exception:
        # Fall back to the pre-pilot behaviour: handler/auth loads surface
        # the same error they would have raised without the snapshot.
        return await call_next(request)
    try:
        return await call_next(request)
    finally:
        state = getattr(request, 'state', None)
        if state is not None:
            try:
                del state.display_data_snapshot
            except Exception:
                backing = getattr(state, '_state', None)
                if isinstance(backing, dict):
                    backing.pop('display_data_snapshot', None)


@app.get('/users', response_class=HTMLResponse, tags=["System Templates"])
def users_page(request: Request):
    # The middleware resolved the actor freshly before reading the display
    # snapshot; reuse that exact object instead of a second auth read. A
    # direct handler call (tests, other routers) still resolves it here.
    state = getattr(request, 'state', None)
    if state is not None and getattr(state, '_users_page_actor_resolved', False):
        user = getattr(state, '_users_page_actor', None)
    else:
        user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    if user['role'] not in ('admin', 'support'):
        return RedirectResponse(url='/my', status_code=302)
    # Mark the fresh actor for tpl(): identity check there trusts only
    # this exact object, never an arbitrary current_user kwarg.
    state = getattr(request, 'state', None)
    if state is not None:
        try:
            state._actor = user
            state._actor_resolved = True
        except Exception:
            pass
    data = _request_display_data(request)
    # Enrich copies only: this snapshot may be shared with tpl() below.
    users_list = [dict(u) for u in data.get('users', [])]
    # Count connections per user
    conns = data.get('user_connections', [])
    for u in users_list:
        u['connections_count'] = sum(1 for c in conns if c['user_id'] == u['id'])
    servers = data['servers']
    # Полный `servers` нужен циклам Jinja и хелперу подписей протоколов;
    # во встроенный JavaScript разрешён только `servers_public`.
    # current_user is the actor resolved fresh just above: handing it to
    # tpl saves its second auth read without caching auth anywhere.
    return tpl(request, 'users.html', users=users_list, servers=servers,
               servers_public=public_servers(servers), current_user=user)


@app.get('/my', response_class=HTMLResponse, tags=["System Templates"])
def my_connections_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url='/login', status_code=302)
    data = load_data()
    conns = [c for c in data.get('user_connections', []) if c['user_id'] == user['id']]
    # Enrich with server names
    for c in conns:
        server, _ = _server_or_404(data, c.get('server_id', 0))
        if server is None:
            c['server_name'] = 'Unknown'
        else:
            c['server_name'] = server.get('name', server.get('host', ''))
    return tpl(request, 'my_connections.html', connections=conns)


# ======================== AUTH API ========================

def _same_origin_request(request):
    headers = getattr(request, 'headers', {}) or {}
    origin = headers.get('origin')
    fetch_site = headers.get('sec-fetch-site')
    base_url = str(getattr(request, 'base_url', '') or '')
    if origin and fetch_site != 'same-origin' and \
            origin.rstrip('/') != base_url.rstrip('/'):
        return False
    return fetch_site not in ('cross-site', 'same-site')


@app.post('/api/auth/setup', tags=["Authentication"])
async def api_initial_setup(request: Request, req: InitialSetupRequest):
    """One-time creation of the first administrator; never a public signup."""
    if not _same_origin_request(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    lang = request.cookies.get('lang', 'en')
    username = req.username.strip()
    if not username or len(username) > 64:
        return JSONResponse({'error': _t('setup_username_invalid', lang)}, status_code=400)
    if len(req.password) < 12 or len(req.password) > 256:
        return JSONResponse({'error': _t('setup_password_short', lang)}, status_code=400)
    if req.password != req.password_confirm:
        return JSONResponse({'error': _t('setup_password_mismatch', lang)}, status_code=400)

    password_hash = await asyncio.to_thread(hash_password, req.password)
    async with DATA_LOCK:
        data = load_data()
        # Any existing record (including disabled/external/none) closes setup.
        if data.get('users'):
            return JSONResponse({'error': _t('setup_already_completed', lang)},
                                status_code=409)
        now = datetime.now().isoformat()
        user = {
            'id': str(uuid.uuid4()),
            'username': username,
            'password_hash': password_hash,
            'role': 'admin',
            'telegramId': None,
            'email': None,
            'description': '',
            'traffic_limit': 0,
            'traffic_reset_strategy': 'never',
            'traffic_used': 0,
            'traffic_total': 0,
            'last_reset_at': now,
            'expiration_date': None,
            'enabled': True,
            'created_at': now,
            'remnawave_uuid': None,
            'share_enabled': False,
            'share_token': secrets.token_urlsafe(16),
            'share_password_hash': None,
        }
        data['users'].append(user)
        save_data(data)

    request.session.clear()
    request.session['user_id'] = user['id']
    return JSONResponse({'status': 'success', 'role': 'admin'}, status_code=201)


@app.get('/api/auth/captcha', tags=["Authentication"])
def api_captcha(request: Request):
    if not CaptchaGenerator:
        return JSONResponse({"error": "multicolorcaptcha is not installed"}, status_code=500)
    
    # 2 is a multiplier for the image resolution size
    generator = CaptchaGenerator(2)
    captcha = generator.gen_captcha_image(difficult_level=2)
    request.session.pop('captcha_answer', None)  # Remove legacy disclosed answers.
    captcha_challenges.discard(request.session.pop('captcha_challenge_id', None))
    request.session['captcha_challenge_id'] = captcha_challenges.issue(captcha.characters)
    
    img_bytes = io.BytesIO()
    captcha.image.save(img_bytes, format='PNG')
    img_bytes.seek(0)
    
    return StreamingResponse(img_bytes, media_type="image/png")


def _verify_telegram_webapp_init_data(init_data: str, bot_token: str, now: Optional[int] = None) -> dict:
    """Validate Telegram Mini App initData and return its authenticated user."""
    if not isinstance(init_data, str) or not init_data or len(init_data) > 16384:
        raise ValueError('invalid_init_data')
    try:
        pairs = urllib.parse.parse_qsl(init_data, keep_blank_values=True, strict_parsing=True)
    except (ValueError, UnicodeError):
        raise ValueError('invalid_init_data')
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError('invalid_init_data')
        values[key] = value
    received_hash = values.pop('hash', '')
    if not re.fullmatch(r'[0-9a-fA-F]{64}', received_hash):
        raise ValueError('invalid_init_data')
    auth_date_raw = values.get('auth_date', '')
    try:
        auth_date = int(auth_date_raw)
    except (TypeError, ValueError):
        raise ValueError('invalid_init_data')
    current_time = int(time.time()) if now is None else int(now)
    if auth_date > current_time + 60 or current_time - auth_date > 86400:
        raise ValueError('expired_init_data')
    user_raw = values.get('user', '')
    try:
        telegram_user = json.loads(user_raw)
    except (TypeError, ValueError):
        raise ValueError('invalid_init_data')
    if not isinstance(telegram_user, dict) or not str(telegram_user.get('id') or '').isdigit():
        raise ValueError('invalid_init_data')
    data_check_string = '\n'.join(f'{key}={values[key]}' for key in sorted(values))
    secret_key = hmac.new(b'WebAppData', bot_token.encode('utf-8'), hashlib.sha256).digest()
    calculated_hash = hmac.new(secret_key, data_check_string.encode('utf-8'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated_hash, received_hash.lower()):
        raise ValueError('invalid_init_data')
    return telegram_user


@app.post('/api/auth/telegram-webapp', tags=["Authentication"])
async def api_telegram_webapp_auth(request: Request, req: TelegramWebAppAuthRequest):
    lang = request.cookies.get('lang', 'en')
    data = load_data()
    telegram_settings = (data.get('settings') or {}).get('telegram') or {}
    bot_token = str(telegram_settings.get('token') or '').strip()
    if telegram_settings.get('webapp_initdata_auth') is not True or not bot_token:
        return JSONResponse({'error': _t('telegram_webapp_auth_unavailable', lang)}, status_code=403)
    try:
        telegram_user = _verify_telegram_webapp_init_data(req.init_data, bot_token)
    except ValueError as exc:
        key = 'telegram_webapp_auth_invalid'
        if str(exc) == 'expired_init_data':
            key = 'telegram_webapp_auth_invalid'
        return JSONResponse({'error': _t(key, lang)}, status_code=401)

    telegram_id = str(telegram_user['id'])
    async with DATA_LOCK:
        data = load_data()
        users = data.get('users', [])
        user = next((item for item in users
                     if str(item.get('telegramId') or '').strip() == telegram_id), None)
        if user is None and (data.get('settings', {}).get('telegram') or {}).get('auto_create_users') is True:
            created = tg_bot._auto_create_telegram_user(data, telegram_user, save_data)
            if created:
                user = created[0]
        if user is None:
            return JSONResponse({'error': _t('telegram_webapp_account_not_found', lang)}, status_code=403)
        if user.get('role') == 'none':
            return JSONResponse({'error': _t('telegram_webapp_account_not_found', lang)}, status_code=403)
        if not user.get('enabled', True):
            return JSONResponse({'error': _t('account_disabled', lang)}, status_code=403)
        request.session.clear()
        request.session['user_id'] = user['id']
    return {'status': 'success', 'role': user.get('role', 'user')}


@app.post('/api/auth/login', tags=["Authentication"])
def api_login(request: Request, req: LoginRequest):
    data = load_data()
    captcha_settings = data.get('settings', {}).get('captcha', {})
    request.session.pop('captcha_answer', None)  # Never accept legacy cookie answers.
    if captcha_settings.get('enabled') is True:
        challenge_id = request.session.pop('captcha_challenge_id', None)
        lang = request.cookies.get('lang', 'ru')
        if not captcha_challenges.consume(challenge_id, req.captcha):
            return JSONResponse({'error': _t('invalid_captcha', lang)}, status_code=400)

    for u in data.get('users', []):
        # Users without a password (role 'none', record-only) can never log in.
        if u.get('username') == req.username and u.get('password_hash') and verify_password(req.password, u['password_hash']):
            lang = request.cookies.get('lang', 'ru')
            if u.get('role') == 'none':
                # Record-only account: even a password set later does not
                # grant access until a real role is assigned.
                return JSONResponse({'error': _t('invalid_login', lang)}, status_code=401)
            if not u.get('enabled', True):
                return JSONResponse({'error': _t('account_disabled', lang)}, status_code=403)
            # A fresh session on every login: a cookie planted before the
            # login must not survive it (session fixation).
            request.session.clear()
            request.session['user_id'] = u['id']
            return {'status': 'success', 'role': u['role']}
    lang = request.cookies.get('lang', 'ru')
    try:
        request.state._auth_password_failed = True
    except Exception:
        pass
    return JSONResponse({'error': _t('invalid_login', lang)}, status_code=401)


# ======================== SERVER API (admin/support) ========================

def _check_admin(request):
    """Authorize an admin/support action via session cookie OR Bearer token.

    Tokens are admin-equivalent and inherit the role of the user who created
    them — if that user is later disabled or demoted, the token stops working.
    Support is read-only: writes are refused by the middleware. The result is
    cached on request.state so the middleware and the handler resolve it once.
    Best-effort last-used tracking only schedules a coalesced touch; it never
    waits for disk and never persists the request's old data snapshot.
    """
    state = getattr(request, 'state', None)
    if state is not None and getattr(state, '_actor_resolved', False):
        return state._actor

    actor = None
    user = get_current_user(request)
    if user and user['role'] in ('admin', 'support'):
        actor = user
    else:
        auth_header = request.headers.get('Authorization', '')
        if auth_header.lower().startswith('bearer '):
            raw_token = auth_header[7:].strip()
            data = load_data()
            resolved = _resolve_api_token(data, raw_token)
            if resolved:
                entry, token_user = resolved
                # Best-effort last-used tracking is queued O(1); the worker
                # re-reads fresh data and saves it under DATA_LOCK, so a
                # flaky disk never blocks or fails this API call.
                try:
                    candidate = _touch_api_token(entry)
                    token_id = str(entry.get('id') or '')
                    if candidate and token_id:
                        # globals() keeps isolated AST auth tests runnable.
                        scheduler = globals().get('_schedule_api_token_touch')
                        if scheduler is not None:
                            scheduler(token_id, candidate)
                except Exception:
                    logger.warning("Failed to schedule API token last_used_at update")
                actor = token_user

    if state is not None:
        state._actor_resolved = True
        state._actor = actor
    return actor


def _panel_host_allowlist(request):
    """Return a set of hostnames that are allowed for this panel.

    Includes the panel's base URL host, the client IP, PANEL_HOST env var,
    and loopback names. Hostnames are lowercased, ports are ignored.
    """
    allowed = set()
    # Host from the panel's own base URL
    try:
        base_host = urllib.parse.urlparse(str(request.base_url)).hostname
        if base_host:
            allowed.add(base_host.lower())
    except Exception:
        pass
    # Client IP as a hostname (for direct IP access); behind the front this
    # is the normalized real client address, not the loopback relay.
    if request.client and request.client.host:
        allowed.add(request.client.host.lower())
    client_ip = _request_client_ip(request)
    if client_ip and client_ip != CLIENT_IP_UNKNOWN:
        allowed.add(client_ip.lower())
    # PANEL_HOST env var (comma-separated, whitespace stripped)
    panel_host_env = os.environ.get('PANEL_HOST', '')
    for h in panel_host_env.split(','):
        h = h.strip().lower()
        if h:
            allowed.add(h)
    # Loopback names are always safe
    allowed.update({'localhost', '127.0.0.1', '::1', '0.0.0.0'})
    return allowed


def _require_admin_strict(request):
    """Admin only, same-origin only. Support may read but may not write.

    Mirrors _ssh_trust_admin: session/Bearer authorization stays, but a
    cross-origin browser write is refused.
    Host header must match the panel allowlist (DNS rebinding protection).
    PANEL_STRICT_HOST=0 disables the Host allowlist check only.
    """
    # Host header check (DNS rebinding protection)
    strict_host = os.environ.get('PANEL_STRICT_HOST', '1') not in ('0', 'false', 'no', 'off', '')
    if strict_host:
        host_header = request.headers.get('host')
        if not host_header:
            return None
        # Extract hostname, ignore port. An IPv6 literal arrives bracketed,
        # e.g. [2001:db8::1]:5000, so a plain split(':')[0] would read '['.
        if host_header.startswith('['):
            close = host_header.find(']')
            host_hostname = (host_header[1:close] if close != -1
                             else host_header[1:]).lower()
        else:
            host_hostname = host_header.split(':')[0].lower()
        allowlist = _panel_host_allowlist(request)
        if host_hostname not in allowlist:
            return None

    origin = request.headers.get('origin')
    fetch_site = request.headers.get('sec-fetch-site')
    if origin and fetch_site != 'same-origin' and \
            origin.rstrip('/') != str(request.base_url).rstrip('/'):
        return None
    if fetch_site in ('cross-site', 'same-site'):
        return None
    user = _check_admin(request)
    if user and user['role'] == 'admin':
        return user
    return None


def _request_user(request):
    """Resolve the caller for handlers that apply their own role checks.

    Admin/support sessions and Bearer tokens resolve exactly as in
    _check_admin; otherwise the plain session user is returned so owner-only
    access keeps working. A token carries its owner's role, so admin-only
    handlers still reject support tokens.
    """
    actor = _check_admin(request)
    if isinstance(actor, dict):
        return actor
    return get_current_user(request)


def _actor_id(request, actor):
    """Audit id for a caller authorized by _check_admin.

    Bearer requests have no session: the token owner is the actor.
    """
    if isinstance(actor, dict) and actor.get('id'):
        return str(actor['id'])
    user = get_current_user(request)
    return str(user['id']) if user and user.get('id') else 'admin'


class SSHTrustConfirmation(BaseModel):
    token: constr(min_length=1, max_length=4096)
    confirmed: StrictBool


class SSHOnboardingEndpoint(BaseModel):
    host: constr(min_length=1, max_length=253)
    ssh_port: conint(strict=True, ge=1, le=65535) = 22
    server_uid: Optional[constr(min_length=1, max_length=128)] = None

    class Config:
        # Inspect/confirm must never receive SSH authentication material.
        extra = 'forbid'


class SSHOnboardingConfirmation(SSHOnboardingEndpoint, SSHTrustConfirmation):
    pass


def _ssh_onboarding_endpoint(req):
    endpoint = {'host': req.host, 'ssh_port': req.ssh_port,
                'uid': req.server_uid, 'enrollment_context': 'new-server'}
    ssh_trust.identity(endpoint)
    if req.server_uid:
        current = next((s for s in load_data()['servers'] if s.get('uid') == req.server_uid), None)
        if current is None:
            raise ValueError('Server no longer exists; refresh inventory')
        endpoint['enrollment_context'] = ssh_trust.inventory_binding(current)
    return endpoint


_TRUST_ERROR_CODES = (
    (ssh_trust.SystemTrustConflict, 'system_trust_conflict', 'system_conflict'),
    (ssh_trust.TrustFileReadOnly, 'trust_file_readonly', 'trust_readonly'),
    (ssh_trust.TrustChanged, 'trust_changed', ''),
)


def _trust_error_response(exc, server=None, status_code=409):
    """409 body for a trust write the panel refuses to do on its own.

    ``remediation`` carries copy-ready console commands, built from this
    installation's real paths, so the same hint works for any host and port.
    ``server`` is None when the request failed before the endpoint was
    resolved; then only the error code is reported.
    """
    error_code = 'trust_error'
    remediation = None
    for kind, code, reason in _TRUST_ERROR_CODES:
        if isinstance(exc, kind):
            error_code = code
            if reason and server is not None:
                remediation = ssh_trust.remediation(server, reason)
            break
    payload = {'error': str(exc), 'error_code': error_code}
    if remediation:
        payload['remediation'] = remediation
    return JSONResponse(payload, status_code=status_code)


@app.post('/api/ssh-trust/onboarding/inspect', tags=["Servers"])
async def api_ssh_onboarding_inspect(request: Request, req: SSHOnboardingEndpoint):
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            endpoint = _ssh_onboarding_endpoint(req)
        result = await asyncio.to_thread(ssh_trust.inspect, endpoint)
        async with DATA_LOCK:
            if endpoint != _ssh_onboarding_endpoint(req):
                raise ValueError('Server endpoint changed; inspect again')
        return result
    except Exception as exc:
        return JSONResponse({'error': str(exc)}, status_code=409)


@app.post('/api/ssh-trust/onboarding/confirm', tags=["Servers"])
async def api_ssh_onboarding_confirm(request: Request, req: SSHOnboardingConfirmation):
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not req.confirmed:
        return JSONResponse({'error': 'Explicit confirmation required'}, status_code=400)
    endpoint = None
    try:
        async with DATA_LOCK:
            endpoint = _ssh_onboarding_endpoint(req)
            reset_server = next((dict(s) for s in load_data()['servers']
                                 if s.get('uid') == req.server_uid), None) if req.server_uid else None
        key = await asyncio.to_thread(ssh_trust.prepare_enrollment, endpoint, req.token)
        result = await _save_ssh_confirmation(endpoint, req.token, key,
            lambda: endpoint == _ssh_onboarding_endpoint(req), reset_server)
        return dict(result, ssh_authenticated=False)
    except Exception as exc:
        return _trust_error_response(exc, endpoint)


class WorkerSettings(BaseModel):
    port: int = Field(default=worker_client.DEFAULT_PORT, ge=1, le=65535)
    certificate: str = Field(min_length=1, max_length=8192)
    token: str = Field(min_length=32, max_length=128)


class WorkerInstallRequest(BaseModel):
    port: int = Field(default=worker_client.DEFAULT_PORT, ge=1024, le=65535)
    bind_ip: str = Field(max_length=15)


WORKER_INSTALLING = set()


@app.post('/api/servers/{server_id}/worker/install', tags=["Worker"])
async def api_worker_install(request: Request, server_id: int):
    lang = request.cookies.get('lang', 'en')
    user = _check_admin(request)
    if not user or user['role'] != 'admin' or not worker_client.allowed_origin(
        request.headers.get('origin'), request.headers.get('host')
    ):
        return JSONResponse({'error': _t('worker_forbidden', lang)}, status_code=403)
    try:
        raw = bytearray()
        async for part in request.stream():
            if len(raw) + len(part) > 1024:
                return JSONResponse({'error': _t('worker_install_request_large', lang)}, status_code=413)
            raw.extend(part)
        params = WorkerInstallRequest.model_validate_json(raw)
        bind_ip = worker_install.private_bind_ip(params.bind_ip)
    except ValueError:
        return JSONResponse({'error': _t('worker_install_invalid_address', lang)}, status_code=422)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': _t('server_not_found', lang)}, status_code=404)
    server = servers[server_id]
    if server.get('worker'):
        return JSONResponse({'error': _t('worker_install_configured', lang)}, status_code=409)
    key = server['host']
    if key in WORKER_INSTALLING:
        return JSONResponse({'error': _t('worker_install_running', lang)}, status_code=409)
    WORKER_INSTALLING.add(key)
    try:
        settings = await asyncio.to_thread(worker_install.install_worker, server, params.port, bind_ip,
                                                                                        ssh_factory=lambda: get_ssh(server))
        async with DATA_LOCK:
            data = load_data()
            if not 0 <= server_id < len(data['servers']) or data['servers'][server_id] != server:
                return JSONResponse({'error': _t('worker_install_server_changed', lang)}, status_code=409)
            data['servers'][server_id]['worker'] = settings
            save_data(data)
    except worker_install.InstallError as exc:
        reason = exc.args[0] if exc.args else None
        if isinstance(reason, worker_install.InstallFailure):
            message = _t(reason.value, lang)
        else:
            message = _t('worker_install_failed', lang)
        return JSONResponse({'error': message}, status_code=502)
    except ValueError:
        return JSONResponse({'error': _t('worker_install_invalid', lang)}, status_code=422)
    finally:
        WORKER_INSTALLING.discard(key)
    return {'status': 'ok'}


@app.post('/api/servers/{server_id}/worker/settings', tags=["Worker"])
async def api_worker_settings(request: Request, server_id: int):
    lang = request.cookies.get('lang', 'en')
    user = _check_admin(request)
    if not user or user['role'] != 'admin' or not worker_client.allowed_origin(
        request.headers.get('origin'), request.headers.get('host')
    ):
        return JSONResponse({'error': _t('worker_forbidden', lang)}, status_code=403)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': _t('server_not_found', lang)}, status_code=404)
    server = servers[server_id]
    try:
        raw = bytearray()
        async for part in request.stream():
            if len(raw) + len(part) > 16384:
                return JSONResponse({'error': _t('worker_settings_request_large', lang)}, status_code=413)
            raw.extend(part)
        settings = WorkerSettings.model_validate_json(raw).model_dump()
    except ValueError:
        return JSONResponse({'error': _t('worker_settings_invalid', lang)}, status_code=422)
    try:
        worker = worker_client.WorkerClient(server['host'], settings)
        await asyncio.to_thread(worker.get, 'health')
    except (httpx.HTTPError, OSError, ValueError):
        return JSONResponse({'error': _t('worker_settings_health_failed', lang)},
                            status_code=502)
    async with DATA_LOCK:
        data = load_data()
        if not 0 <= server_id < len(data['servers']) or data['servers'][server_id] != server:
            return JSONResponse({'error': _t('worker_settings_server_changed', lang)}, status_code=409)
        data['servers'][server_id]['worker'] = settings
        save_data(data)
    return {'status': 'ok'}


@app.get('/api/servers/{server_id}/worker/{section}', tags=["Worker"])
async def api_worker_section(request: Request, server_id: int, section: str):
    lang = request.cookies.get('lang', 'en')
    user = _check_admin(request)
    if not user or user['role'] != 'admin':
        return JSONResponse({'error': _t('worker_forbidden', lang)}, status_code=403)
    servers = load_data()['servers']
    if section not in worker_client.SECTIONS or not 0 <= server_id < len(servers):
        return JSONResponse({'error': _t('worker_not_found', lang)}, status_code=404)
    server = servers[server_id]
    if not server.get('worker'):
        return JSONResponse({'error': _t('worker_not_configured', lang)}, status_code=404)
    try:
        settings = server['worker']
        address = settings.get('address')
        worker = worker_client.WorkerClient(worker_install.private_bind_ip(address) if address else server['host'], settings)
        return JSONResponse(await asyncio.to_thread(worker.get, section), headers={'Cache-Control': 'no-store'})
    except (httpx.HTTPError, OSError, ValueError):
        return JSONResponse({'error': _t('worker_inventory_unavailable', lang)}, status_code=502)


def _ssh_trust_admin(request):
    # Keep session/Bearer authorization; reject cross-origin browser writes.
    origin = request.headers.get('origin')
    fetch_site = request.headers.get('sec-fetch-site')
    # Modern browsers supply unforgeable-by-JS same-origin metadata even
    # behind TLS-terminating proxies. Do not trust arbitrary Forwarded headers.
    if origin and fetch_site != 'same-origin' and origin.rstrip('/') != str(request.base_url).rstrip('/'):
        return False
    if fetch_site in ('cross-site', 'same-site'):
        return False
    user = _check_admin(request)
    return bool(user and user['role'] == 'admin')


@app.post('/api/servers/{server_id}/ssh-trust/inspect', tags=["Servers"])
def api_ssh_trust_inspect(request: Request, server_id: int, server_uid: Optional[str] = None):
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    if server_uid is not None and servers[server_id].get('uid') != server_uid:
        return JSONResponse({'error': 'Inventory changed; refresh and retry'}, status_code=409)
    try:
        return ssh_trust.inspect(servers[server_id])
    except Exception as exc:
        return JSONResponse({'error': str(exc)}, status_code=409)


@app.get('/api/servers/{server_id}/ssh-trust/status', tags=["Servers"])
def api_ssh_trust_status(request: Request, server_id: int, server_uid: Optional[str] = None):
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    if server_uid is not None and servers[server_id].get('uid') != server_uid:
        return JSONResponse({'error': 'Inventory changed; refresh and retry'}, status_code=409)
    try:
        return {'status': ssh_trust.saved_status(servers[server_id])}
    except Exception as exc:
        return JSONResponse({'error': str(exc)}, status_code=409)


async def _finish_locked_worker(function):
    """Do not release a caller's lock while its worker can still mutate state."""
    worker = asyncio.create_task(asyncio.to_thread(function))
    cancelled = False
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        # Retrieve any worker exception, but preserve the request cancellation.
        if not worker.cancelled():
            worker.exception()
        raise asyncio.CancelledError
    return worker.result()


async def _save_ssh_confirmation(endpoint, token, key, unchanged, reset_server):
    committed = []
    def commit():
        result = ssh_trust.commit_enrollment(endpoint, token, key, validate_endpoint=unchanged)
        committed.append(True)
        return result
    try:
        async with DATA_LOCK:
            return await _finish_locked_worker(commit)
    finally:
        # A pooled transport can be busy with a handshake/command. Wait outside
        # DATA_LOCK, including if the HTTP request was cancelled during commit.
        if committed and reset_server is not None:
            await _finish_locked_worker(lambda: drop_ssh(reset_server))


@app.post('/api/servers/{server_id}/ssh-trust/confirm', tags=["Servers"])
async def api_ssh_trust_confirm(request: Request, server_id: int, req: SSHTrustConfirmation,
                                server_uid: Optional[str] = None):
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not req.confirmed:
        return JSONResponse({'error': 'Explicit confirmation required'}, status_code=400)
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = servers[server_id]
    if server_uid is not None and server.get('uid') != server_uid:
        return JSONResponse({'error': 'Inventory changed; refresh and retry'}, status_code=409)
    try:
        key = await asyncio.to_thread(ssh_trust.prepare_enrollment, server, req.token)
        def unchanged():
            current = load_data()['servers']
            return any(all(s.get(k) == server.get(k) for k in ('uid', 'host', 'ssh_port'))
                       for s in current)
        return await _save_ssh_confirmation(server, req.token, key, unchanged, server)
    except Exception as exc:
        return _trust_error_response(exc, server)


def _server_identity(server_id, server_uid=None):
    servers = load_data()['servers']
    if not 0 <= server_id < len(servers):
        return None, JSONResponse({'error': 'Server not found'}, status_code=404)
    server = servers[server_id]
    if not server.get('uid') or (server_uid is not None and server_uid != server['uid']):
        return None, JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
    return server, None


def _server_or_404(data, server_id):
    """Разрешить индекс сервера из запроса или сохранённых данных.

    Python считает `-1` допустимым индексом списка, а `True`/`False` — 1/0,
    поэтому прямое `servers[server_id]` молча выбирает последний или второй узел.
    Для существующего индекса возвращается `(server, None)`, иначе —
    `(None, ответ 404)`.
    """
    if isinstance(server_id, bool) or not isinstance(server_id, int):
        return None, JSONResponse({'error': 'Server not found'}, status_code=404)
    servers = data.get('servers') or []
    if not 0 <= server_id < len(servers):
        return None, JSONResponse({'error': 'Server not found'}, status_code=404)
    return servers[server_id], None


async def _finish_server_operation(operation):
    """A disconnected HTTP caller must not abandon in-flight SSH mutations.

    The worker owns SERVER_MUTATION_LOCK until cleanup and persistence finish;
    cancellation is then propagated to the caller, including repeated cancels.
    """
    worker = asyncio.create_task(operation)
    cancelled = False
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        if not worker.cancelled():
            worker.exception()
        raise asyncio.CancelledError
    return worker.result()


def _classify_ssh_error(exc):
    """Map SSH/save failures to a stable machine-readable code.

    The typed checks come first; the message fallback only distinguishes
    the two host-key states Paramiko reports as generic SSHException.
    """
    import paramiko as _paramiko
    # Imported here, not at module level, so this function stays usable when it
    # is extracted on its own (tests exec it with a reduced globals namespace).
    from managers import ssh_trust as _ssh_trust

    if isinstance(exc, _paramiko.AuthenticationException):
        return 'authentication_failed'
    if isinstance(exc, _paramiko.BadHostKeyException):
        return 'host_key_changed'
    # Trust write refusals carry their own codes. They subclass
    # ValueError/PermissionError, so they must be checked before the generic
    # OSError branch turns a read-only trust file into "network_error".
    if isinstance(exc, _ssh_trust.SystemTrustConflict):
        return 'system_trust_conflict'
    if isinstance(exc, _ssh_trust.TrustFileReadOnly):
        return 'trust_file_readonly'
    if isinstance(exc, _ssh_trust.TrustChanged):
        return 'trust_changed'
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return 'network_error'
    if isinstance(exc, _paramiko.SSHException):
        message = str(exc).lower()
        if 'not found in known_hosts' in message:
            return 'host_key_unknown'
        if 'host key' in message and any(
                marker in message for marker in ('does not match', 'mismatch', 'changed')):
            return 'host_key_changed'
        if any(marker in message for marker in (
                'authentication', 'auth failed', 'private key', 'password')):
            return 'authentication_failed'
        # Remaining Paramiko handshake/transport failures are reachability
        # problems: banner errors, refused/invalid connections, closed peers.
        return 'network_error'
    return 'internal_error'


def _exception_text(exc):
    try:
        return str(exc)
    except Exception:
        return type(exc).__name__


def _enrollment_payload(req):
    """Validate an add/test request and return the normalized fields."""
    host = req.host.strip()
    username = req.username.strip()
    if not host or not username:
        raise ValueError('Host and username are required')
    if not req.password and not req.private_key:
        raise ValueError('Password or SSH key is required')
    return host, username


@app.post('/api/servers/test', tags=["Servers"])
async def api_test_server(request: Request, req: AddServerRequest):
    """Test host-key trust, authentication and connectivity without saving.

    First enrollment is trust-on-first-use: an unknown key is pinned after a
    key-only probe, then credentials are tested. A changed key is never
    overridden here; the UI must confirm it through the onboarding endpoint.
    """
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden', 'error_code': 'forbidden'}, status_code=403)
    try:
        host, username = _enrollment_payload(req)
    except ValueError as exc:
        return JSONResponse({'error': str(exc), 'error_code': 'validation_error'},
                            status_code=400)

    endpoint = {'host': host, 'ssh_port': req.ssh_port, 'uid': None,
                'enrollment_context': 'new-server'}
    try:
        inspection = await asyncio.to_thread(ssh_trust.inspect, endpoint)
    except Exception as exc:
        error_code = _classify_ssh_error(exc)
        logger.warning("Server test host-key inspection failed: %s (%s)",
                       error_code, type(exc).__name__)
        return JSONResponse({'error': f'Host key check failed: {_exception_text(exc)}',
                             'error_code': error_code}, status_code=400)

    if inspection.get('status') == 'changed':
        # Do not authenticate and do not overwrite the pin. The client must
        # show the old/new fingerprints and explicitly confirm the new key.
        return JSONResponse({
            'error': 'Host key changed; verify and accept the new key',
            'error_code': 'host_key_changed',
            'host_key': inspection,
        }, status_code=409)

    try:
        if inspection.get('status') == 'unknown':
            await asyncio.to_thread(ssh_trust.enroll, endpoint, inspection['token'])
    except Exception as exc:
        error_code = _classify_ssh_error(exc)
        logger.warning("Server test host-key pin failed: %s (%s)",
                       error_code, type(exc).__name__)
        return JSONResponse({'error': f'Host key pin failed: {_exception_text(exc)}',
                             'error_code': error_code}, status_code=400)

    def verify():
        ssh = SSHManager(host, req.ssh_port, username, req.password, req.private_key)
        try:
            ssh.connect()
            return ssh.test_connection()
        finally:
            ssh.disconnect()

    try:
        server_info = await asyncio.to_thread(verify)
    except Exception as exc:
        error_code = _classify_ssh_error(exc)
        # Never log credentials or raw connection detail.
        logger.warning("Server test authentication failed: %s (%s)",
                       error_code, type(exc).__name__)
        return JSONResponse({'error': f'Connection failed: {_exception_text(exc)}',
                             'error_code': error_code}, status_code=400)

    return {
        'status': 'success',
        'server_info': server_info,
        'host_key': {
            'host': host, 'port': req.ssh_port,
            'algorithm': inspection['algorithm'],
            'fingerprint': inspection['fingerprint'],
            'status': 'pinned' if inspection.get('status') == 'unknown' else 'trusted',
        },
    }


@app.post('/api/servers/add', tags=["Servers"])
@serialize_peer_lifecycle
async def api_add_server(request: Request, req: AddServerRequest):
    actor = _check_admin(request)
    # Enrolling a new SSH host is an administrator-only action. Keep the
    # isinstance guard because some callers/tests inject a truthy sentinel.
    if not actor or (isinstance(actor, dict) and actor.get('role') != 'admin'):
        return JSONResponse({'error': 'Forbidden', 'error_code': 'forbidden'}, status_code=403)
    try:
        host = req.host.strip()
        username = req.username.strip()
        name = req.name.strip() or host
        if not host or not username:
            return JSONResponse({'error': 'Host and username are required',
                                 'error_code': 'validation_error'}, status_code=400)
        if not req.password and not req.private_key:
            return JSONResponse({'error': 'Password or SSH key is required',
                                 'error_code': 'validation_error'}, status_code=400)

        def verify():
            ssh = SSHManager(host, req.ssh_port, username, req.password, req.private_key)
            try:
                ssh.connect()
                return ssh.test_connection()
            finally:
                ssh.disconnect()
        try:
            server_info = await asyncio.to_thread(verify)
        except Exception as e:
            error_code = _classify_ssh_error(e)
            # Log only the classification and exception type; credentials and
            # raw Paramiko/OS detail must never reach the panel log here.
            logger.warning("Server add verification failed: %s (%s)",
                           error_code, type(e).__name__)
            return JSONResponse({'error': f'Connection failed: {_exception_text(e)}',
                                 'error_code': error_code}, status_code=400)

        server = {
            'uid': uuid.uuid4().hex,
            'name': name, 'host': host, 'ssh_port': req.ssh_port,
            'username': username, 'password': req.password,
            'private_key': req.private_key, 'server_info': server_info,
            'protocols': {},
        }
        async with SERVER_MUTATION_LOCK:
            async with DATA_LOCK:
                data = load_data()
                data['servers'].append(server)
                save_data(data)
                server_id = len(data['servers']) - 1
        return {'status': 'success', 'server_id': server_id, 'server_info': server_info}
    except Exception as e:
        logger.exception("Error adding server")
        return JSONResponse({'error': _exception_text(e), 'error_code': 'internal_error'}, status_code=500)


@app.post('/api/servers/{server_id}/edit', tags=["Servers"])
@serialize_peer_lifecycle
async def api_edit_server(request: Request, server_id: int, req: EditServerRequest,
                          server_uid: Optional[str] = None):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    selected, error = _server_identity(server_id, server_uid)
    if error is not None:
        return error
    uid = selected['uid']
    from credential_store import CredentialStore, default_key_path
    store = CredentialStore(default_key_path(DATA_FILE))

    async def edit():
        async with SERVER_MUTATION_LOCK:
            try:
                async with DATA_LOCK:
                    _, server = find_server_by_uid(load_data(), uid)
                    if server is None:
                        return JSONResponse({'error': 'Server not found'}, status_code=404)
                    server = dict(server)
                new_host = (req.host or '').strip() or server['host']
                new_user = (req.username or '').strip() or server['username']
                new_port = int(req.ssh_port or server.get('ssh_port', 22))
                new_name = (req.name or '').strip() or server.get('name') or new_host
                if req.private_key:
                    new_pass, new_key = '', req.private_key
                elif req.password:
                    new_pass, new_key = req.password, ''
                else:
                    new_pass, new_key = store.resolve(server)
                if not new_pass and not new_key:
                    return JSONResponse({'error': 'Password or SSH key is required'}, status_code=400)

                def verify():
                    ssh = SSHManager(new_host, new_port, new_user, new_pass, new_key)
                    try:
                        ssh.connect()
                        return ssh.test_connection()
                    finally:
                        ssh.disconnect()
                try:
                    server_info = await asyncio.to_thread(verify)
                except Exception as e:
                    return JSONResponse({'error': f'Connection failed: {e}'}, status_code=400)

                async with DATA_LOCK:
                    data = load_data()
                    _, current = find_server_by_uid(data, uid)
                    if current is None or any(current.get(k) != server.get(k) for k in
                                              ('host', 'ssh_port', 'username', 'password', 'private_key', 'ssh_credentials')):
                        return JSONResponse({'error': 'Server changed during verification'}, status_code=409)
                    if current['host'] != new_host:
                        current.pop('worker', None)
                    current.update(name=new_name, host=new_host, ssh_port=new_port,
                                   username=new_user, server_info=server_info)
                    current.pop('password', None)
                    current.pop('private_key', None)
                    # Re-seal under the new endpoint AAD after successful SSH
                    # verification; ciphertext cannot be replayed to another host.
                    current['ssh_credentials'] = store.seal(
                        current, new_pass, new_key)
                    if req.self_service_enabled is not None:
                        current['self_service_enabled'] = bool(req.self_service_enabled)
                    save_data(data)
                # Invalidate the OLD endpoint, not the just-written new address.
                await _finish_locked_worker(lambda: drop_ssh(server))
                return {'status': 'success', 'server_info': server_info}
            except Exception as e:
                logger.exception("Error editing server")
                return JSONResponse({'error': str(e)}, status_code=500)
    return await _finish_server_operation(edit())


@app.get('/api/servers/{server_id}/ping', tags=["Servers"])
async def api_server_ping(request: Request, server_id: int):
    """Cheap reachability check: opens a TCP connection to the SSH port,
    measures RTT, immediately closes. Runs on the asyncio loop so the page
    can issue many pings in parallel without blocking each other.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    host = server['host']
    port = int(server.get('ssh_port', 22))

    import time as _time
    t0 = _time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=2.0
        )
        ms = round((_time.perf_counter() - t0) * 1000)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        try:
            # A live key-only probe (no credentials) detects a changed host key
            # before the admin opens the server page. Cached saved status alone
            # cannot distinguish "trusted" from "changed".
            inspection = await asyncio.wait_for(
                asyncio.to_thread(ssh_trust.inspect, server), timeout=5.0)
            return {'alive': True, 'ms': ms,
                    'ssh_trust': inspection.get('status', 'error'),
                    'ssh_trust_detail': inspection,
                    'ssh_verified': inspection.get('status') == 'trusted'}
        except Exception:
            return {'alive': True, 'ms': ms, 'ssh_trust': 'error'}
    except asyncio.TimeoutError:
        return {'alive': False, 'error': 'timeout', 'ms': None}
    except Exception as e:
        return {'alive': False, 'error': str(e), 'ms': None}


@app.post('/api/servers/reorder', tags=["Servers"])
@serialize_peer_lifecycle
async def api_reorder_servers(request: Request, req: ReorderServersRequest):
    """Remap the latest connections by stable UID, rejecting stale inventories."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    servers = load_data()['servers']
    n = len(servers)
    order = req.order or []
    if len(order) != n or sorted(order) != list(range(n)):
        return JSONResponse({'error': f'Order must be a permutation of indices 0..{n - 1}'}, status_code=400)
    requested = [servers[i].get('uid') for i in order]
    if (any(not uid for uid in requested) or len(set(requested)) != n or
            (req.server_uids is not None and req.server_uids != requested)):
        return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
    async with SERVER_MUTATION_LOCK:
        async with DATA_LOCK:
            data = load_data()
            current = data['servers']
            if len(current) != n or {s.get('uid') for s in current} != set(requested):
                return JSONResponse({'error': 'Server inventory changed; refresh before reordering'}, status_code=409)
            by_uid = {s['uid']: s for s in current}
            new_index = {uid: i for i, uid in enumerate(requested)}
            remap = {i: new_index[s['uid']] for i, s in enumerate(current)}
            for c in data.get('user_connections', []):
                old_id = c.get('server_id')
                if isinstance(old_id, int) and old_id in remap:
                    c['server_id'] = remap[old_id]
            sync_cfg = data.get('settings', {}).get('sync', {})
            rsid = sync_cfg.get('remnawave_server_id')
            if isinstance(rsid, int) and rsid in remap:
                sync_cfg['remnawave_server_id'] = remap[rsid]
            data['servers'] = [by_uid[uid] for uid in requested]
            save_data(data)
    return {'status': 'success'}


@app.post('/api/servers/{server_id}/delete', tags=["Servers"])
@serialize_peer_lifecycle
async def api_delete_server(request: Request, server_id: int, server_uid: Optional[str] = None,
                            archive_blocking: bool = False, panel_only: bool = False):
    """Remove a server from the panel inventory.

    ``panel_only`` removes only local panel state and never contacts the remote
    server. Leftover connection rows are archived with unverified final counters.

    A leftover ``user_connections`` row is accounting ownership and normally
    blocks deletion (possibly forever, when its peer no longer exists). With
    ``archive_blocking=true`` an admin may archive those rows as unverified
    tombstones, but only after each peer is verified stopped or absent on the
    live server. Rows are never dropped without that explicit evidence.
    """
    authorized = _require_admin_strict(request)
    if not authorized:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    selected, error = _server_identity(server_id, server_uid)
    if error is not None:
        return error
    uid = selected['uid']
    data = load_data()
    guard = _traffic_removal_guard(data, server_id=server_id)
    if guard is not None and not archive_blocking and not panel_only:
        return guard

    async def delete():
        async with SERVER_MUTATION_LOCK:
            cleanup_completed = False
            deletion_committed = False
            try:
                async with DATA_LOCK:
                    index, server = find_server_by_uid(load_data(), uid)
                    if server is None:
                        _drop_warp_server_state(uid)
                        return {'status': 'success', 'already_deleted': True}
                if panel_only:
                    async with DATA_LOCK:
                        before = pathlib_read_data_bytes() if os.path.exists(DATA_FILE) else b''
                        data = load_data()
                        index, current = find_server_by_uid(data, uid)
                        if current is None:
                            _drop_warp_server_state(uid)
                            return {'status': 'success', 'already_deleted': True}
                        blocked = ownership_rows(data, server_id=index)
                        operation_id = uuid.uuid4().hex
                        actor = _actor_id(request, authorized)
                        for conn in list(blocked):
                            finalize_connection_record(
                                data, conn, current, None, time.time(),
                                'server_panel_remove_unverified', operation_id, False)

                        # Links on other inventory entries cannot be cleaned on
                        # the removed exit node. Retain their metadata as stale
                        # so the panel can show and repair the orphaned route.
                        for other in data.get('servers', []):
                            if other.get('uid') == uid:
                                continue
                            for record in (other.get('protocols') or {}).values():
                                link = record.get('exit_link') or {}
                                if link.get('exit_uid') == uid:
                                    link['stale'] = 'exit_server_removed_from_panel'

                        data['servers'].pop(index)
                        for conn in data.get('user_connections', []):
                            if isinstance(conn.get('server_id'), int) and conn['server_id'] > index:
                                conn['server_id'] -= 1

                        settings = data.setdefault('settings', {})
                        exit_settings = settings.setdefault('exit_nodes', {})
                        if exit_settings.get('default_exit_uid') == uid:
                            exit_settings['default_exit_uid'] = ''
                        sync = settings.setdefault('sync', {})
                        sync_server_id = sync.get('remnawave_server_id')
                        if sync_server_id == index:
                            sync['remnawave_server_id'] = 0
                            sync['remnawave_create_conns'] = False
                        elif isinstance(sync_server_id, int) and sync_server_id > index:
                            sync['remnawave_server_id'] = sync_server_id - 1

                        result = await asyncio.to_thread(
                            commit_finalize, DATA_FILE, operation_id, actor,
                            'server_panel_remove',
                            recovery_digest({'server_uid': uid, 'mode': 'panel_only'}),
                            before, data)
                    deletion_committed = True
                    _drop_warp_server_state(uid)
                    await _finish_locked_worker(lambda: drop_ssh(server))
                    return {
                        'status': 'success', 'panel_only': True,
                        'archived': len(blocked),
                    }
                results = []
                if (server.get('protocols') or {}).get('exit'):
                    results.extend(await exit_link_svc.detach_entries_for_exit(uid, 'exit_server_deleted'))
                results.extend(await exit_link_svc.forget_entry_peers(server))
                if any(item.get('status') != 'success' for item in results):
                    return JSONResponse({'error': 'Exit-link cleanup incomplete; server retained',
                                         'cleanup_results': results, 'deletion_committed': False}, status_code=409)
                cleanup_completed = True

                blocked = []
                archive_states = {}
                if archive_blocking:
                    async with DATA_LOCK:
                        blocked = ownership_rows(load_data(), server_id=index)
                    for conn in blocked:
                        observed, quiescent = await asyncio.to_thread(
                            _probe_blocking_peer, server, conn)
                        if not quiescent:
                            return JSONResponse({
                                'error': 'A peer linked to this server is still active; '
                                         'stop or remove it before archiving its accounting.',
                                'code': 'blocked_peer_still_active',
                                'blocking': [_blocking_row_public(conn)],
                            }, status_code=409)
                        archive_states[conn.get('id')] = observed

                async with DATA_LOCK:
                    data = load_data()
                    index, current = find_server_by_uid(data, uid)
                    if current is None:
                        _drop_warp_server_state(uid)
                        return {'status': 'success', 'already_deleted': True}
                    current_blocked = ownership_rows(data, server_id=index)
                    if current_blocked and not archive_blocking:
                        # A connection row appeared after the outer guard; never
                        # drop accounting ownership without the archive opt-in.
                        return JSONResponse({
                            'error': 'Connection accounting changed; refresh the server page and retry.',
                            'code': 'traffic_finalization_required',
                            'blocking': [_blocking_row_public(c) for c in current_blocked],
                        }, status_code=409)
                    if archive_blocking and [c.get('id') for c in current_blocked] != [c.get('id') for c in blocked]:
                        return JSONResponse({
                            'error': 'Connection accounting changed; refresh the server page and retry.',
                            'code': 'traffic_finalization_required',
                            'blocking': [_blocking_row_public(c) for c in current_blocked],
                        }, status_code=409)
                    if current_blocked:
                        before = pathlib_read_data_bytes()
                        operation_id = uuid.uuid4().hex
                        # Bearer callers have no session; _actor_id resolves the
                        # token owner and falls back to 'admin'.
                        actor = _actor_id(request, authorized)
                        for conn in current_blocked:
                            finalize_connection_record(
                                data, conn, current, archive_states.get(conn.get('id')),
                                time.time(), 'archive_blocking_absent', operation_id, True)
                        data['servers'].pop(index)
                        data['user_connections'] = [c for c in data.get('user_connections', [])
                                                    if c.get('server_id') != index]
                        for c in data['user_connections']:
                            if c.get('server_id', 0) > index:
                                c['server_id'] -= 1
                        commit_finalize(DATA_FILE, operation_id, actor, 'server_archive_delete',
                                        recovery_digest({'server_uid': uid,
                                                         'mode': 'archive_blocking_absent'}),
                                        before, data)
                    else:
                        data['servers'].pop(index)
                        data['user_connections'] = [c for c in data.get('user_connections', [])
                                                    if c.get('server_id') != index]
                        for c in data['user_connections']:
                            if c.get('server_id', 0) > index:
                                c['server_id'] -= 1
                        save_data(data)
                    deletion_committed = True
                _drop_warp_server_state(uid)
                await _finish_locked_worker(lambda: drop_ssh(server))
                response = {'status': 'success'}
                if blocked:
                    response['archived'] = len(blocked)
                return response
            except Exception as e:
                # Remote cleanup is not transactional. Keep the server on a failed
                # local commit, report the partial result, and allow a safe retry.
                logger.exception("Error deleting server uid=%s; cleanup_completed=%s deletion_committed=%s",
                                 uid, cleanup_completed, deletion_committed)
                return JSONResponse({'error': str(e), 'cleanup_completed': cleanup_completed,
                                     'deletion_committed': deletion_committed}, status_code=500)
    return await _finish_server_operation(delete())


@app.post('/api/servers/{server_id}/reboot', tags=["Servers"])
def api_reboot_server(request: Request, server_id: int):
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        try:
            ssh.run_sudo_command("nohup reboot > /dev/null 2>&1 &")
        except Exception:
            pass            
        try:
            ssh.disconnect()
        except:
            pass
        return {'status': 'success'}
    except Exception as e:
        logger.exception("Error rebooting server")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/clear', tags=["Servers"])
@serialize_peer_lifecycle
async def api_clear_server(request: Request, server_id: int, server_uid: Optional[str] = None):
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    guard = _traffic_removal_guard(data, server_id=server_id)
    if guard is not None:
        return guard
    selected = data['servers'][server_id]
    uid = selected.get('uid')
    if not uid or (server_uid is not None and server_uid != uid):
        return JSONResponse({'error': 'Server identity changed; refresh before clearing'}, status_code=409)

    def unchanged(current):
        return current is not None and all(current.get(k) == selected.get(k)
                                          for k in ('host', 'ssh_port', 'username', 'protocols'))

    async def clear():
        remote_completed = False
        local_committed = False
        try:
            async with DATA_LOCK:
                _, server = find_server_by_uid(load_data(), uid)
                if not unchanged(server):
                    return JSONResponse({'error': 'Server changed before cleanup'}, status_code=409)
            results = []
            if (server.get('protocols') or {}).get('exit'):
                results.extend(await exit_link_svc.detach_entries_for_exit(uid, 'exit_cleared'))
            results.extend(await exit_link_svc.forget_entry_peers(server))
            if any(item.get('status') != 'success' for item in results):
                return JSONResponse({'error': 'Exit-link cleanup incomplete; clear aborted',
                                     'cleanup_results': results}, status_code=409)
            async with DATA_LOCK:
                _, server = find_server_by_uid(load_data(), uid)
                if not unchanged(server):
                    return JSONResponse({'error': 'Server changed during exit cleanup'}, status_code=409)

            def run_remote():
                ssh = get_ssh(server)
                try:
                    ssh.connect()
                    cleanup_script = r"""
for c in $(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -E '^(amnezia-|telemt$)'); do
    docker stop "$c" >/dev/null 2>&1 || true
    docker rm -fv "$c" >/dev/null 2>&1 || true
done

# Drop locally-built and pulled Amnezia images so reinstall starts from a clean slate
for img in $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '^(amnezia-|amneziavpn/|telemt:)'); do
    docker rmi -f "$img" >/dev/null 2>&1 || true
done

docker network rm amnezia-dns-net >/dev/null 2>&1 || true
rm -rf /opt/amnezia
"""
                    return ssh.run_sudo_script(cleanup_script, timeout=120)
                finally:
                    ssh.disconnect()
            result = await asyncio.to_thread(run_remote)
            if not isinstance(result, (tuple, list)) or len(result) != 3 or result[2] != 0:
                return JSONResponse({'error': 'Remote cleanup failed; protocol metadata retained',
                                     'remote_cleanup_completed': False, 'local_commit_completed': False}, status_code=502)
            remote_completed = True
            async with DATA_LOCK:
                data = load_data()
                _, current = find_server_by_uid(data, uid)
                if not unchanged(current):
                    return JSONResponse({'error': 'Server changed after remote cleanup; refresh and reconcile',
                                         'remote_cleanup_completed': True, 'local_commit_completed': False}, status_code=409)
                current['protocols'] = {}
                save_data(data)
                local_committed = True
            return {'status': 'success'}
        except Exception as e:
            logger.exception("Error clearing server uid=%s; remote_completed=%s local_committed=%s",
                             uid, remote_completed, local_committed)
            return JSONResponse({'error': str(e), 'remote_cleanup_completed': remote_completed,
                                 'local_commit_completed': local_committed}, status_code=500)

    # Do not abandon a destructive worker on HTTP disconnect. Finish its local
    # reconciliation before propagating cancellation; DATA_LOCK is free during SSH.
    worker = asyncio.create_task(clear())
    cancelled = False
    while not worker.done():
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            cancelled = True
        except Exception:
            break
    if cancelled:
        if not worker.cancelled():
            worker.exception()
        raise asyncio.CancelledError
    return worker.result()


@app.post('/api/servers/{server_id}/stats', tags=["Servers"])
def api_server_stats(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        stats = collect_host_stats(ssh)
        ssh.disconnect()
        return stats
    except Exception as e:
        logger.exception("Error getting server stats")
        return JSONResponse({'error': str(e)}, status_code=500)


# The panel never fetches the script from GitHub: every operation ships the
# files bundled with this checkout. A mutable `main` could silently change a
# firewall on a host, so install/repair/upgrade/uninstall are self-contained.
RKN_INSTALL_CMD = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               'scripts', 'rknblock', 'install-rkn-extra.sh')

RKN_BLOCK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             'scripts', 'rknblock')

# (source name in scripts/rknblock, destination on the host, mode)
RKN_PAYLOAD_FILES = (
    ('rkn-extra-block.sh', '/usr/local/sbin/rkn-extra-block', '0755'),
    ('rkn-extra-block.service', '/etc/systemd/system/rkn-extra-block.service', '0644'),
    ('rkn-extra-block.timer', '/etc/systemd/system/rkn-extra-block.timer', '0644'),
    ('rkn-extra-block-ensure.service', '/etc/systemd/system/rkn-extra-block-ensure.service', '0644'),
    ('rkn-extra-block-ensure.timer', '/etc/systemd/system/rkn-extra-block-ensure.timer', '0644'),
    ('rkn-agent.sh', '/usr/local/sbin/rkn-agent-collect', '0755'),
    ('rkn-agent.service', '/etc/systemd/system/rkn-agent.service', '0644'),
    ('rkn-agent.timer', '/etc/systemd/system/rkn-agent.timer', '0644'),
)

# Backwards-compatible name used by repair tests/tools.
RKN_REPAIR_FILES = RKN_PAYLOAD_FILES

# Raw probe after `uninstall`: the panel only drops the record when every
# frontend, set, path and active unit is gone. `.old-*` archives are allowed.
RKN_UNINSTALL_PROBE = r'''left=0
for b in iptables iptables-legacy ip6tables ip6tables-legacy; do
    command -v "$b" >/dev/null 2>&1 || continue
    "$b" -S 2>/dev/null | grep -Eq -- '-j RKN_EXTRA_(IN|OUT|DOCKER)' && { echo "LEFTOVER_JUMP:$b"; left=1; }
    "$b" -S 2>/dev/null | grep -Eq -- '^-N RKN_EXTRA_' && { echo "LEFTOVER_CHAIN:$b"; left=1; }
done
ipset list -n 2>/dev/null | grep -Eq '^rkn_extra_' && { echo LEFTOVER_IPSET; left=1; }
for p in /etc/rkn-extra-block /var/lib/rkn-extra-block \
         /usr/local/sbin/rkn-extra-block /usr/local/sbin/rkn-agent-collect \
         /etc/systemd/system/rkn-extra-block.service \
         /etc/systemd/system/rkn-extra-block.timer \
         /etc/systemd/system/rkn-extra-block-ensure.service \
         /etc/systemd/system/rkn-extra-block-ensure.timer \
         /etc/systemd/system/rkn-agent.service \
         /etc/systemd/system/rkn-agent.timer; do
    [ -e "$p" ] && { echo "LEFTOVER_PATH:$p"; left=1; }
done
for u in rkn-extra-block.service rkn-extra-block.timer \
         rkn-extra-block-ensure.service rkn-extra-block-ensure.timer \
         rkn-agent.service rkn-agent.timer; do
    systemctl is-active --quiet "$u" 2>/dev/null && { echo "LEFTOVER_ACTIVE:$u"; left=1; }
done
exit "$left"
'''


def _rkn_read_lf(path):
    with open(path, 'rb') as fh:
        return fh.read().replace(b'\r\n', b'\n')


def _rkn_bundle_members():
    """Files for the tar payload, all LF-normalized.

    Layout: repo/<payload file> (installer phase_download/files), the installer
    itself and SHA256SUMS. One archive serves install, repair and run fallback.
    """
    members = {}
    for name, _dest, _mode in RKN_PAYLOAD_FILES:
        members['repo/' + name] = _rkn_read_lf(os.path.join(RKN_BLOCK_DIR, name))
    members['install-rkn-extra.sh'] = _rkn_read_lf(RKN_INSTALL_CMD)
    sums = []
    for name in sorted(members):
        sums.append('%s  %s\n' % (hashlib.sha256(members[name]).hexdigest(), name))
    members['SHA256SUMS'] = ''.join(sums).encode('utf-8')
    return members


def _rkn_bundle_archive():
    """tar.gz + base64 of the bundled payload (compact SSH command)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz', compresslevel=9) as tar:
        for name, data in sorted(_rkn_bundle_members().items()):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))
    return base64.b64encode(buf.getvalue()).decode('ascii')


def _rkn_bundle_extract_snippet():
    """Remote: decode archive, verify SHA256, bash -n shell files."""
    archive = _rkn_bundle_archive()
    return (
        'tmp_dir=$(mktemp -d /tmp/amnezia-rkn.XXXXXXXXXX) || exit $?; '
        'trap \'rm -rf -- "$tmp_dir"\' EXIT; '
        f'printf \'%s\' \'{archive}\' | base64 -d | tar xzf - -C "$tmp_dir" || exit $?; '
        'cd "$tmp_dir" || exit $?; '
        'sha256sum -c SHA256SUMS >/dev/null || { echo RKN_PAYLOAD_CHECKSUM >&2; exit 1; }; '
        'for f in repo/*.sh install-rkn-extra.sh; do '
        'bash -n "$f" || { echo "RKN_PAYLOAD_SYNTAX:$f" >&2; exit 1; }; done'
    )


def _rkn_bundle_specs():
    return '\n'.join('%s|%s|%s' % ('repo/' + name, dest, mode)
                     for name, dest, mode in RKN_PAYLOAD_FILES)


def _rkn_bundle_install_snippet(backup_prefix='/root/backups-rkn-repair-'):
    """Remote: backup existing files, install all payload files temp+mv.

    SHA256 and bash -n run before any destination is touched. Every file is
    staged as <dest>.amnezia-tmp first; only then are the destinations replaced,
    so a checksum/syntax failure leaves the old copy in place. The EXIT trap
    removes only .amnezia-tmp files for the destinations in this payload (no
    wildcards, no working copies, no backups).
    """
    extract = _rkn_bundle_extract_snippet()
    specs = _rkn_bundle_specs()
    return extract + f'''
ts=$(date -u +%Y%m%d-%H%M%S)
bak="{backup_prefix}$ts"
mkdir -p "$bak"
cat > "$tmp_dir/specs" <<'RKN_SPECS'
{specs}
RKN_SPECS
cleanup_payload() {{
    if [ -f "$tmp_dir/specs" ]; then
        while IFS='|' read -r _src dest _mode; do
            [ -n "$dest" ] && rm -f "$dest.amnezia-tmp"
        done < "$tmp_dir/specs"
    fi
    rm -rf -- "$tmp_dir"
}}
trap cleanup_payload EXIT
while IFS='|' read -r src dest mode; do
    [ -n "$src" ] || continue
    [ -f "$src" ] || {{ echo "RKN_PAYLOAD_MISSING:$src" >&2; exit 1; }}
    if [ -f "$dest" ]; then cp -a "$dest" "$bak"/ || exit 1; fi
    install -m "$mode" "$src" "$dest.amnezia-tmp" || exit 1
done < "$tmp_dir/specs"
while IFS='|' read -r src dest mode; do
    [ -n "$src" ] || continue
    mv -f "$dest.amnezia-tmp" "$dest" || exit 1
done < "$tmp_dir/specs"
'''


def _rkn_repair_script():
    """Remote script: bundled backup/verify/install, then the repair command."""
    return _rkn_bundle_install_snippet() + """
systemctl daemon-reload
systemctl enable rkn-extra-block.timer
systemctl enable --now rkn-extra-block.timer
systemctl enable rkn-extra-block.service
/usr/local/sbin/rkn-extra-block repair
"""


def _rkn_install_script(phase='all'):
    """Run one installer phase from the bundled panel checkout.

    The archive is LF-normalized and shipped as tar.gz+base64, so the SSH
    command stays well below ARG_MAX and never touches GitHub.
    """
    extract = _rkn_bundle_extract_snippet()
    if phase in ('files', 'all'):
        # Install the whole payload safely (checksum/bash -n/backup/temp+mv)
        # before phase_files runs; it then re-installs the same verified bytes.
        extract = _rkn_bundle_install_snippet()
    return (extract + '\nRKN_STAGE_DIR="$tmp_dir" bash "$tmp_dir/install-rkn-extra.sh" '
            + phase)


def _rkn_run_cmd(subcommand):
    """Run a subcommand on the installed copy only: no network, no payload.

    The caller retries with _rkn_bundled_run_cmd when the installed copy is
    missing or prints its usage (a host from before `set`/`clearscans`).
    """
    return ('rkn_cmd=/usr/local/sbin/rkn-extra-block; '
            'if [ -x "$rkn_cmd" ]; then "$rkn_cmd" ' + subcommand + '; '
            'else echo RKN_SCRIPT_MISSING >&2; exit 127; fi')


def _rkn_bundled_run_cmd(subcommand):
    """Bundled upgrade of every payload file, then run the subcommand."""
    return (_rkn_bundle_install_snippet() +
            '\n/usr/local/sbin/rkn-extra-block ' + subcommand + '\n')


def _rkn_needs_upgrade(response):
    """True when the installed copy is missing or does not know the command."""
    try:
        detail = json.loads(response.body).get('error', '')
    except Exception:
        return False
    markers = ('RKN_SCRIPT_MISSING', 'Использование:', 'Usage:',
               'unrecognized', 'unknown command')
    return any(marker in detail for marker in markers)


async def _rkn_run_with_upgrade(server, subcommand, timeout):
    err = await _rkn_ssh_run(server, _rkn_run_cmd(subcommand), timeout)
    if err is None:
        return None
    if not _rkn_needs_upgrade(err):
        return err
    return await _rkn_ssh_run(server, _rkn_bundled_run_cmd(subcommand), timeout)


def _rkn_record(server):
    return server.get('rknblock') or {}


def _rkn_server_index(data, server_id, server_uid, expected=None):
    """Resolve a server after a long SSH call: uid survives reorder/delete,
    legacy index-only callers still need one persisted, unambiguous UID."""
    servers = data.get('servers', [])
    if (server_uid is None and isinstance(server_id, int)
            and not isinstance(server_id, bool) and 0 <= server_id < len(servers)):
        server_uid = servers[server_id].get('uid')
    matches = [idx for idx, srv in enumerate(servers) if server_uid and srv.get('uid') == server_uid]
    if len(matches) != 1:
        return None
    idx = matches[0]
    if expected is not None and any(servers[idx].get(k) != expected.get(k)
                                   for k in ('uid', 'host', 'ssh_port', 'username', 'password', 'private_key', 'ssh_credentials')):
        return None
    return idx


async def _rkn_store_record(server_id, server_uid, mutate, expected=None):
    """Reload under DATA_LOCK after SSH and persist only the RKN record.

    RKN install/enable/options take seconds and the old code saved a whole
    data.json snapshot loaded before the SSH call. A background traffic save
    or another admin action could then overwrite the new record with a stale
    snapshot, leaving the card at "not installed" right after a successful
    install.
    """
    async with DATA_LOCK:
        data = load_data()
        idx = _rkn_server_index(data, server_id, server_uid, expected)
        if idx is None:
            return None
        rec = dict(data['servers'][idx].get('rknblock') or {})
        mutate(rec)
        data['servers'][idx]['rknblock'] = rec
        save_data(data)
        return rec


async def _rkn_drop_record(server_id, server_uid, expected=None):
    async with DATA_LOCK:
        data = load_data()
        idx = _rkn_server_index(data, server_id, server_uid, expected)
        if idx is None:
            return False
        data['servers'][idx].pop('rknblock', None)
        save_data(data)
        return True


async def _rkn_ssh_run(server, cmd, timeout):
    ssh = await asyncio.to_thread(get_ssh, server)
    try:
        await asyncio.to_thread(ssh.connect)
        if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        out, err, code = await asyncio.to_thread(ssh.run_sudo_script, cmd, timeout)
    finally:
        try:
            ssh.disconnect()
        except Exception:
            pass
    if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
        return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
    if code != 0:
        detail = (err or out or '').strip()
        hint = ''
        if ('dpkg is in an inconsistent state' in detail
                or 'dpkg returned an error code' in detail):
            hint = " Run 'sudo dpkg --configure -a' on the server, then retry."
        return JSONResponse({'error': f'command failed: {detail[-1500:]}{hint}'},
                            status_code=500)
    return None


async def _rkn_ssh_capture(server, cmd, timeout):
    """Like _rkn_ssh_run but returns (out, err, code) without hiding rc != 0.

    Used by the post-uninstall raw probe: a non-empty residue must be visible to
    the panel instead of being converted into a generic command failure.
    """
    ssh = await asyncio.to_thread(get_ssh, server)
    try:
        await asyncio.to_thread(ssh.connect)
        if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
            raise ValueError('Server identity changed; refresh the inventory')
        out, err, code = await asyncio.to_thread(ssh.run_sudo_script, cmd, timeout)
    finally:
        try:
            ssh.disconnect()
        except Exception:
            pass
    if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
        raise ValueError('Server identity changed; refresh the inventory')
    return out, err, code


async def _rkn_mark_uninstall_error(server_id, server_uid, server, detail):
    """Keep the installed record and persist why uninstall was not accepted."""
    def mark(rec):
        rec['installed'] = True
        rec['last_error'] = str(detail)[:500]
    await _rkn_store_record(server_id, server_uid, mark, server)


@app.post('/api/servers/{server_id}/rknblock/install', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_install(request: Request, server_id: int, server_uid: str | None = None):
    """Install the RKN/VK network blocking app (rkn-extra-block contour).

    The installer runs phase by phase over one SSH session in the background;
    the page polls ``/rknblock/install/{operation_id}`` for staged progress.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    if _rkn_record(server).get('installed'):
        return JSONResponse({'error': 'App is already installed; refresh its status'}, status_code=409)
    server_uid = server.get('uid')
    op, _claim_error = _claim_install_operation(
        server_id, 'rknblock', RKNBLOCK_INSTALL_TOTAL)
    if op is None:
        return JSONResponse(
            {'error': 'RKN Block installation is already running',
             'code': 'install_in_progress'},
            status_code=409)
    asyncio.create_task(_run_rknblock_install(op['id'], server_id, server_uid))
    return {'operation_id': op['id']}


async def _rkn_install_phases(server, phases, timeout, on_phase=None, on_start=None):
    """Run installer phases one by one over a single SSH session.

    Auth/sudo behaviour is exactly what the other RKN endpoints use (the same
    get_ssh + run_sudo_script pair). Returns None on success or a JSONResponse
    describing the failure, like _rkn_ssh_run.
    """
    ssh = await asyncio.to_thread(get_ssh, server)
    try:
        await asyncio.to_thread(ssh.connect)
        if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
            return JSONResponse({'error': 'Server identity changed; refresh the inventory',
                                 'code': 'server_changed'},
                                status_code=409)
        for phase in phases:
            if on_start is not None:
                on_start(phase)
            out, err, code = await asyncio.to_thread(
                ssh.run_sudo_script, _rkn_install_script(phase), timeout)
            if on_phase is not None:
                on_phase(phase, out, err, code)
            if code != 0:
                detail = (err or out or '').strip()
                hint = ''
                if ('dpkg is in an inconsistent state' in detail
                        or 'dpkg returned an error code' in detail):
                    hint = " Run 'sudo dpkg --configure -a' on the server, then retry."
                return JSONResponse(
                    {'error': f'command failed: {detail[-1500:]}{hint}'},
                    status_code=500)
    finally:
        try:
            ssh.disconnect()
        except Exception:
            pass
    if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
        return JSONResponse({'error': 'Server identity changed; refresh the inventory',
                             'code': 'server_changed'},
                            status_code=409)
    return None


async def _run_rknblock_install(op_id, server_id, server_uid):
    """Background worker: phases -> staged lines -> record only on success."""
    op = _INSTALL_OPS.get(op_id)
    if not op:
        return
    data = load_data()
    idx = _rkn_server_index(data, server_id, server_uid)
    if idx is None:
        op_finish(op, 'failed', error={'code': 'server_changed',
                                       'message': 'Server not found; refresh the inventory'})
        return
    server = dict(data['servers'][idx])
    server_id = idx

    def report(phase, out, err, code):
        for line in (out or '').splitlines():
            if line.strip():
                op_log(op, phase, line)
        if code != 0:
            for line in (err or '').splitlines():
                if line.strip():
                    op_log(op, phase, line)

    try:
        op_log(op, 'start', 'RKN Block installation started')
        failure = await _rkn_install_phases(
            server, RKN_INSTALL_PHASES, 420, report,
            on_start=lambda phase: op_log(op, phase, f'phase start: {phase}'))
        if failure is not None:
            try:
                body = json.loads(failure.body)
            except Exception:
                body = {}
            detail = body.get('error') or 'install failed'
            code = body.get('code') or 'install_failed'
            op_log(op, 'error', f"installation stopped: {detail}")
            op_finish(op, 'failed',
                      error={'code': code, 'message': detail[:1500]})
            return

        def mark(rec):
            rec['installed'] = True
            rec['enabled'] = True
            rec['last_error'] = None

        rec = await _rkn_store_record(server_id, server_uid, mark, server)
        if rec is None:
            op_finish(op, 'failed', error={'code': 'server_changed',
                                           'message': 'Server not found; refresh the inventory'})
            return
        RKN_FLAG_CACHE.clear()
        op_log(op, 'done', 'RKN Block installed and enabled')
        op_finish(op, 'success',
                  result={'status': 'success', 'installed': True, 'enabled': True})
    except Exception as e:
        logger.exception("RKN Block install failed")
        op_finish(op, 'failed', error={'code': 'internal_error', 'message': str(e)})


@app.get('/api/servers/{server_id}/rknblock/install/{op_id}', tags=["Servers"])
def api_rknblock_install_status(request: Request, server_id: int, op_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _install_ops_load()
    op = _install_op_of_server(op_id, server_id)
    if not op:
        return JSONResponse({'error': 'Operation not found', 'code': 'not_found'},
                            status_code=404)
    try:
        offset = max(0, int(request.query_params.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    return _install_op_payload(op, offset)


@app.post('/api/servers/{server_id}/rknblock/uninstall', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_uninstall(request: Request, server_id: int, server_uid: str | None = None):
    """Fully remove the blocking contour: rules, sets, units, scripts, logs."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    server_uid = server.get('uid')
    err = await _rkn_ssh_run(server, _rkn_bundled_run_cmd('uninstall'), 240)
    if err is not None:
        return err
    try:
        out, perr, pcode = await _rkn_ssh_capture(server, RKN_UNINSTALL_PROBE, 60)
    except Exception as e:
        detail = f'post-uninstall probe failed: {e}'
        await _rkn_mark_uninstall_error(server_id, server_uid, server, detail)
        return JSONResponse({'error': detail}, status_code=500)
    if pcode != 0 or (out or '').strip():
        detail = (out or perr or 'RKN residue after uninstall').strip()
        await _rkn_mark_uninstall_error(server_id, server_uid, server, detail)
        return JSONResponse({'error': f'uninstall residue: {detail[-1500:]}'},
                            status_code=500)
    if not await _rkn_drop_record(server_id, server_uid, server):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    RKN_FLAG_CACHE.clear()
    return {'status': 'success', 'installed': False}


class RknBlockEnableRequest(BaseModel):
    enabled: bool = True


@app.post('/api/servers/{server_id}/rknblock/enable', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_enable(request: Request, server_id: int, req: RknBlockEnableRequest, server_uid: str | None = None):
    """Start or stop the blocking contour (rules jump in/out; lists stay)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    if not _rkn_record(server).get('installed'):
        return JSONResponse({'error': 'App is not installed'}, status_code=409)
    server_uid = server.get('uid')
    err = await _rkn_run_with_upgrade(server, 'on' if req.enabled else 'off', 180)
    if err is not None:
        return err

    def mark(rec):
        rec['installed'] = True
        rec['enabled'] = bool(req.enabled)
        rec['last_error'] = None

    rec = await _rkn_store_record(server_id, server_uid, mark, server)
    if rec is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    RKN_FLAG_CACHE.clear()
    return {'status': 'success', 'enabled': bool(req.enabled)}


@app.post('/api/servers/{server_id}/rknblock/update', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_update(request: Request, server_id: int, server_uid: str | None = None):
    """Re-download the C24Be lists and atomically reload the ipset sets."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    if not _rkn_record(server).get('installed'):
        return JSONResponse({'error': 'App is not installed'}, status_code=409)
    err = await _rkn_run_with_upgrade(server, 'update', 300)
    if err is not None:
        return err
    RKN_FLAG_CACHE.pop(server_id, None)
    return {'status': 'success', 'updated': True}


def _rkn_status_after_repair(out, installed=True):
    """Parse a post-repair probe and derive the boot fields the UI needs."""
    parsed = _parse_rkn_scan_output(out, installed)
    parsed['boot_enabled'] = parsed.get('boot_restore') == 'enabled'
    parsed['repair_available'] = bool(
        installed and (not parsed['boot_enabled'] or parsed.get('unit') == 'legacy'))
    return parsed


@app.post('/api/servers/{server_id}/rknblock/repair', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_repair(request: Request, server_id: int, server_uid: str | None = None):
    """Restore boot restore on a host: bundled units/script, enable, rules.

    Idempotent. Only touches rkn-extra-block files and systemd state; VPN
    containers, docker and data.json secrets are left alone.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    if not _rkn_record(server).get('installed'):
        return JSONResponse({'error': 'App is not installed'}, status_code=409)
    server_uid = server.get('uid')

    try:
        script = _rkn_repair_script()
    except OSError as e:
        logger.error(f"RKN repair payload unavailable: {e}")
        return JSONResponse({'error': f'repair payload unavailable: {e}'},
                            status_code=500)
    err = await _rkn_ssh_run(server, script, 300)
    now = datetime.now(timezone.utc).isoformat()
    if err is not None:
        detail = ''
        try:
            detail = json.loads(err.body).get('error', '')[:500]
        except Exception:
            pass

        def mark_fail(rec):
            rec['last_repair_at'] = now
            rec['last_repair_error'] = detail or 'repair failed'

        await _rkn_store_record(server_id, server_uid, mark_fail, server)
        RKN_FLAG_CACHE.pop(server_id, None)
        return err

    out = ''
    try:
        out = await _fetch_rkn_scan_output(server)
    except Exception as e:
        logger.warning(f"RKN repair status probe failed on {server.get('host')}: {e}")
    parsed = _rkn_status_after_repair(out, True)

    def mark(rec):
        rec['boot_restore'] = parsed.get('boot_restore') or 'unknown'
        rec['last_repair_at'] = now
        rec['last_repair_error'] = None

    rec = await _rkn_store_record(server_id, server_uid, mark, server)
    if rec is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    RKN_FLAG_CACHE.pop(server_id, None)
    parsed['status'] = 'success'
    parsed['last_repair_at'] = now
    parsed['last_repair_error'] = None
    return parsed


RKN_OPTION_FLAGS = ('block_in', 'block_out', 'log_in', 'log_out')


class RknBlockOptionsRequest(BaseModel):
    block_in: bool = True
    block_out: bool = True
    log_in: bool = True
    log_out: bool = True


@app.post('/api/servers/{server_id}/rknblock/options', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rknblock_options(request: Request, server_id: int, req: RknBlockOptionsRequest, server_uid: str | None = None):
    """Set per-direction block/log flags on the host contour (chains rebuilt only)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    if not _rkn_record(server).get('installed'):
        return JSONResponse({'error': 'App is not installed'}, status_code=409)
    values = req.model_dump()
    pairs = ' '.join(f'{k}={"on" if values[k] else "off"}' for k in RKN_OPTION_FLAGS)
    server_uid = server.get('uid')
    err = await _rkn_run_with_upgrade(server, f'set {pairs}', 120)
    if err is not None:
        return err

    def mark(rec):
        rec['installed'] = True
        rec['flags'] = values
        rec['last_error'] = None

    rec = await _rkn_store_record(server_id, server_uid, mark, server)
    if rec is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    RKN_FLAG_CACHE.clear()
    return {'status': 'success', 'flags': values}


RKN_SCAN_SSH_CMD = ("rkn-extra-block status 2>/dev/null | head -60; "
                      "echo '===LOG==='; tail -n 5000 /var/log/rkn-scans.json 2>/dev/null")
# The tail is the retained rkn-scans.json window (rkn-agent caps it at 5000
# lines), not the full history; the UI labels it as retained events.


def _rkn_status_value(status_part, name, pattern=r'\w+', lower=True):
    """Anchored `^name: value` lookup.

    Anchoring is mandatory: `firewall_health: failed` must not be parsed as
    `health: failed`, and old scripts without the line must yield None.
    """
    m = re.search(r'^\s*' + re.escape(name) + r':\s*(' + pattern + r')\s*$',
                  status_part, re.M)
    if not m:
        return None
    return m.group(1).lower() if lower else m.group(1)


def _rkn_health_is_ok(parsed):
    """New health fields must never be reported as ok when idle/failed."""
    health = parsed.get('health')
    if health is not None and health != 'ok':
        return False
    fw = parsed.get('firewall_health')
    if fw is not None and fw != 'ok':
        return False
    if parsed.get('lists_health') == 'missing':
        return False
    return True


def _parse_rkn_scan_output(out, flag_enabled):
    """Parse `rkn-extra-block status` + retained rkn-scans.json tail."""
    agent_state = 'unknown'
    log_part = ''
    status_part = ''
    if '===LOG===' in (out or ''):
        status_part, log_part = out.split('===LOG===', 1)
        first_line = status_part.strip().splitlines()[0] if status_part.strip() else ''
        if ':' in first_line:
            agent_state = first_line.split(':', 1)[1].strip()
    # Наполненность наборов из cmd_status: "входящие...: v4=N сетей v6=M сетей"
    sets = {'in4': 0, 'in6': 0, 'out4': 0, 'out6': 0}
    m_in = re.search(r'^\s*входящие[^\n]*v4=(\d+)[^\n]*v6=(\d+)', status_part, re.M)
    m_out = re.search(r'^\s*исходящие[^\n]*v4=(\d+)[^\n]*v6=(\d+)', status_part, re.M)
    if m_in and m_out:
        sets = {'in4': int(m_in.group(1)), 'in6': int(m_in.group(2)),
                'out4': int(m_out.group(1)), 'out6': int(m_out.group(2))}
    else:  # старый/локализованный статус: прежний порядок четырёх v4=/v6=
        counts = re.findall(r'v[46]=(\d+)', status_part)
        if len(counts) >= 4:
            sets = dict(zip(('in4', 'in6', 'out4', 'out6'),
                            (int(c) for c in counts[:4])))
    # Флаги направлений из строки "flags: block_in=on ..."
    flags = {}
    m = re.search(r'^\s*flags:\s*([^\n]+)', status_part, re.M)
    if m:
        for kv in m.group(1).split():
            if '=' in kv:
                k, v = kv.split('=', 1)
                flags[k.strip()] = v.strip()
    last_update = _rkn_status_value(status_part, 'last_update', r'\S+', lower=False)
    if last_update == '—':
        last_update = None
    # health: ok|failed|idle. Anchored: never the `*_health` components.
    health = _rkn_status_value(status_part, 'health')
    firewall_health = _rkn_status_value(status_part, 'firewall_health')
    lists_health = _rkn_status_value(status_part, 'lists_health')
    telemetry_health = _rkn_status_value(status_part, 'telemetry_health')
    docker_layer = _rkn_status_value(status_part, 'docker_layer')
    docker_enforcement = _rkn_status_value(status_part, 'docker_enforcement')
    mode = _rkn_status_value(status_part, 'mode')
    update_status = _rkn_status_value(status_part, 'update_status')
    telemetry_epoch = _rkn_status_value(status_part, 'telemetry_epoch', r'v\d+')
    boot_restore = _rkn_status_value(status_part, 'boot_restore')
    unit = _rkn_status_value(status_part, 'unit')
    events = []
    for line in (log_part or '').splitlines():
        line = line.strip()
        if not line.startswith('{'):
            continue
        try:
            ev = json.loads(line)
            if isinstance(ev, dict) and 't' in ev:
                events.append(ev)
        except ValueError:
            continue

    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)
    by_org, by_dpt, by_dir = {}, {}, {}
    last_24h = 0
    last_ts = None
    for ev in events:
        org = str(ev.get('org') or '?')
        by_org[org] = by_org.get(org, 0) + 1
        dpt = ev.get('dpt', 0)
        by_dpt[dpt] = by_dpt.get(dpt, 0) + 1
        direction = ev.get('dir', '?')
        by_dir[direction] = by_dir.get(direction, 0) + 1
        try:
            ts = datetime.fromisoformat(str(ev['t']).replace('Z', '+00:00'))
            if ts >= day_ago:
                last_24h += 1
            if last_ts is None or ts > last_ts:
                last_ts = ts
        except ValueError:
            pass

    sets_ok = sets.get('in4', 0) > 0 and sets.get('out4', 0) > 0
    problems = []
    if agent_state != 'on':
        problems.append('not_running')
    if not sets_ok:
        problems.append('lists_empty')
    if health == 'failed':
        problems.append('health_failed')
    elif health == 'idle':
        problems.append('health_idle')
    if firewall_health == 'failed':
        problems.append('firewall_failed')
    if lists_health == 'missing':
        problems.append('lists_missing')

    return {
        'flag_enabled': bool(flag_enabled),
        'agent_state': agent_state,
        'health': health,
        'firewall_health': firewall_health,
        'lists_health': lists_health,
        'telemetry_health': telemetry_health,
        'docker_layer': docker_layer,
        'docker_enforcement': docker_enforcement,
        'mode': mode,
        'update_status': update_status,
        'telemetry_epoch': telemetry_epoch,
        'boot_restore': boot_restore,
        'unit': unit,
        'sets_ok': sets_ok,
        'problems': problems,
        'sets': sets,
        'flags': flags,
        'last_update': last_update,
        'total_events': len(events),
        'last_24h': last_24h,
        'last_event': last_ts.isoformat() if last_ts else None,
        'by_org': sorted(by_org.items(), key=lambda kv: -kv[1])[:10],
        'by_dpt': sorted(by_dpt.items(), key=lambda kv: -kv[1])[:10],
        'by_dir': by_dir,
        'recent': events[-5:][::-1],
    }


async def _fetch_rkn_scan_output(server):
    """SSH to a server and fetch the rkn-extra-block status line + scan log tail."""
    ssh = await asyncio.to_thread(get_ssh, server)
    try:
        await asyncio.to_thread(ssh.connect)
        if _rkn_server_index(load_data(), None, server.get('uid'), server) is None:
            raise ValueError('Server identity changed')
        out, _, _ = await asyncio.to_thread(ssh.run_sudo_command, RKN_SCAN_SSH_CMD, 60)
    finally:
        try:
            ssh.disconnect()
        except Exception:
            pass
    return out


@app.get('/api/servers/{server_id}/rkn_scans', tags=["Servers"])
async def api_rkn_scans(request: Request, server_id: int, server_uid: str | None = None):
    """Compact scan statistics collected hourly by rkn-agent on the server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    identity = [server.get(k) for k in ('uid', 'host', 'ssh_port', 'username')]
    previous_record = dict(server.get('rknblock') or {})
    available = True
    try:
        out = await _fetch_rkn_scan_output(server)
        available = '===LOG===' in (out or '')
    except Exception:
        out, available = '', False
    current = load_data()
    idx = _rkn_server_index(current, server_id, identity[0])
    if idx is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = current['servers'][idx]
    if [server.get(k) for k in ('uid', 'host', 'ssh_port', 'username')] != identity:
        return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
    if (server.get('rknblock') or {}) != previous_record:
        out, available = '', False  # A mutation committed while the probe was running.
    record = server.get('rknblock') or {}
    installed = bool(record.get('installed'))
    parsed = _parse_rkn_scan_output(out, installed)
    installed = installed or parsed.get('agent_state') in ('on', 'off')
    live_on = available and parsed.get('agent_state') == 'on'
    parsed['installed'] = installed
    parsed['available'] = available and (not installed or parsed.get('agent_state') != 'unknown')
    parsed['server_uid'] = server.get('uid')
    parsed['enabled'] = bool(record.get('enabled', True)) if installed else False
    parsed['running'] = bool(installed and live_on)
    parsed['healthy'] = bool(installed and live_on
                             and parsed.get('sets_ok')
                             and _rkn_health_is_ok(parsed))
    parsed['last_error'] = record.get('last_error')
    # Older scripts do not print boot_restore/unit at all: absence of the lines
    # is itself a signal to offer the repair (the host predates the fix).
    boot_enabled = parsed.get('boot_restore') == 'enabled'
    parsed['boot_enabled'] = bool(installed and boot_enabled)
    parsed['repair_available'] = bool(
        installed and available and parsed.get('agent_state') in ('on', 'off')
        and (not boot_enabled or parsed.get('unit') == 'legacy'))
    return parsed


@app.post('/api/servers/{server_id}/rkn_scans/clear', tags=["Servers"])
@serialize_peer_lifecycle
async def api_rkn_scans_clear(request: Request, server_id: int, server_uid: str | None = None):
    """Truncate the remote rkn-scans.json so the admin can acknowledge sightings."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server_id = _rkn_server_index(data, server_id, server_uid)
    if server_id is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = dict(data['servers'][server_id])
    error = await _rkn_run_with_upgrade(server, 'clearscans', 60)
    if error is not None:
        return error
    RKN_FLAG_CACHE.pop(server_id, None)
    return {'status': 'cleared'}


# ===== WARP: server app + per-instance egress (issue #277, S3a MVP) =====
#
# HTTP contract only: identity/XOR/ToS guards run synchronously, the SSH work
# is queued as one in-memory job per server uid. State lives in the dedicated
# .srv_warp_state.json store, never in a data.json snapshot.

# Everything the WARP contour may link: AmneziaWG instances run warp0 in
# their container; Xray and NaiveProxy carry the tunnel as a core outbound.
WARP_CONSUMER_BASES = ('awg', 'awg2', 'awg3', 'xray', 'naive')


def _warp_consumer_protocols(server):
    """Instances of this server that may be linked to WARP: AmneziaWG ones,
    whose container runs warp0, and Xray ones, whose core carries the tunnel
    as an outbound."""
    return [proto for proto in (server.get('protocols') or {})
            if protocol_base(proto) in WARP_CONSUMER_BASES]


def _warp_linked_instances(server, state):
    """Protocols of this server whose WARP link is up or still coming up.

    A link record exists from the moment ``warp/link`` starts, so this also
    covers the ``connecting`` phase. Used to refuse deleting the WARP plugin
    while any instance of the server still egresses through it.
    """
    uid = server.get('uid') or ''
    linked = []
    protocols = set(_warp_consumer_protocols(server))
    protocols.update(((state.get('servers') or {}).get(str(uid), {})
                      .get('protocols') or {}).keys())
    for proto in protocols:
        if protocol_base(proto) not in WARP_CONSUMER_BASES:
            continue
        if warp_link(proto_record(state, uid, proto)):
            linked.append(proto)
    return linked


def _warp_named_protocol(req, server=None, required=False):
    protocol = (req.protocol or '').strip()
    if not protocol and server is not None:
        candidates = _warp_consumer_protocols(server)
        protocol = candidates[0] if candidates else ''
    if not protocol:
        if required:
            protocol = 'awg'
        else:
            return None
    if protocol_base(protocol) not in WARP_CONSUMER_BASES:
        raise SrvWarpError('srv_warp_protocol_unsupported', 409)
    return protocol


def _warp_registers(server, state, uid):
    """Legacy data.json entries and the store, merged for the quota window."""
    return merged_registers(server, state, uid)


def _warp_status_payload(server, state):
    uid = server.get('uid') or ''
    protocols = list(_warp_consumer_protocols(server))
    server_state = (state.get('servers') or {}).get(str(uid)) or {}
    for proto in (server_state.get('protocols') or {}):
        if proto not in protocols and protocol_base(proto) in WARP_CONSUMER_BASES:
            protocols.append(proto)

    registers = _warp_registers(server, state, uid)
    rate_limited = quota_exhausted(registers)
    instances = []
    budgets = []
    for proto in protocols:
        record = proto_record(state, uid, proto)
        warp_record = record.get('warp') or {}
        link = warp_link(record)
        # No live SSH probes in the status endpoint: the projection is the
        # authoritative signal until the supervisor supplies handshake data.
        installed = bool(warp_record.get('registered'))
        # Подтверждённый датаплейн — это уже установленное соединение; без
        # подтверждения линк остаётся «подключаемым» (см. PR #403).
        handshake_age = (0 if link and link.get('dataplane_ok')
                         and not link.get('stale') else None)
        instance_state = classify_instance_state(
            installed=installed, link_active=bool(link),
            rate_limited=rate_limited, handshake_age=handshake_age)
        # An Xray instance whose configuration egresses through the tunnel
        # with no working identity behind it: cut off, and nothing else
        # in this projection says so.
        needs_rebind = bool(warp_record.get('needs_rebind'))
        if needs_rebind:
            instance_state = ST_ERROR
        client_mtu = warp_ctx_for(state, uid, proto)['client_mtu']
        if client_mtu:
            budgets.append(int(client_mtu))
        instances.append({
            'protocol': proto,
            'state': instance_state,
            'installed': installed,
            'registered': bool(warp_record.get('registered')),
            'link_active': bool(link),
            'client_mtu': client_mtu,
            'dns_via_warp': bool((link or {}).get('dns_via_warp')),
            'dataplane_ok': bool((link or {}).get('dataplane_ok')),
            'quarantine': bool(warp_record.get('quarantine')),
            'state_stale': bool((link or {}).get('stale')),
            'needs_rebind': needs_rebind,
            # The address Cloudflare saw the tunnel come from, as of the
            # last proof; '' when the link was never probed.
            'egress_ip': (link or {}).get('egress_ip') or '',
            # Repair runs as a background task, so its outcome is only
            # observable here: without this field a failed repair left no
            # trace anywhere the panel could show.
            'repair_state': warp_record.get('repair_state') or None,
            'last_error': (warp_record.get('repair_state') or {}).get('last_error') or '',
        })

    active_job = _WARP_JOBS.get(str(uid))
    return {
        'aggregate': aggregate_state([item['state'] for item in instances]),
        'instances': instances,
        'budget': min(budgets) if budgets else WARP_CLIENT_MTU_CAP,
        'orphans': [],
        'quota': {
            'used': len(register_timestamps(registers, now=time.time())),
            'limit': WARP_REGISTER_LIMIT,
        },
        'jobs': [dict(active_job)] if active_job else [],
    }


async def _warp_store_tos(uid):
    async with DATA_LOCK:
        data = load_data()
        idx = _rkn_server_index(data, None, uid)
        if idx is None:
            return
        warp = data['servers'][idx].setdefault('warp', {})
        warp['tos_ack'] = {'version': WARP_TOS_VERSION, 'ts': int(time.time())}
        save_data(data)


async def _warp_require_tos(server, accept):
    ack = (server.get('warp') or {}).get('tos_ack') or {}
    if isinstance(ack, dict) and ack.get('version') == WARP_TOS_VERSION:
        return
    if not accept:
        raise SrvWarpError('srv_warp_tos_required', 409)
    await _warp_store_tos(server.get('uid'))


def _warp_install_guard(server, uid, protocol):
    state = warp_state_store.load()
    protocols = [protocol] if protocol else _warp_consumer_protocols(server)
    if not protocol:
        # Status also lists instances that live in the warp store but are gone
        # from data.json (a registered instance could be deleted as a protocol
        # while unlinked). A host-level install covers them as well, but a
        # stored *registration* is no reason to refuse: the cascade reuses it.
        stored = ((state.get('servers') or {}).get(str(uid)) or {}).get('protocols') or {}
        for proto in stored:
            if protocol_base(proto) in WARP_CONSUMER_BASES and proto not in protocols:
                protocols.append(proto)
    if protocol:
        # An explicit target that is already linked cannot be reinstalled:
        # one instance cannot carry the same tunnel twice.
        if warp_link(proto_record(state, uid, protocol)):
            raise SrvWarpError('srv_warp_registered_unlink_first', 409)
        return
    # A host-level install skips linked targets in the runtime; only a host
    # where every instance is already linked has nothing to install into.
    # A store-only record is not skipped: the runtime cannot see it as a
    # target, so a live tunnel there must block the host install explicitly.
    known = set(server.get('protocols') or {})
    for proto in protocols:
        if proto in known:
            continue
        if warp_link(proto_record(state, uid, proto)):
            raise SrvWarpError('srv_warp_registered_unlink_first', 409)
    linked = [proto for proto in protocols
              if warp_link(proto_record(state, uid, proto))]
    if protocols and len(linked) == len(protocols):
        raise SrvWarpError('srv_warp_registered_unlink_first', 409)


def _forget_core_identity(ssh, protocol):
    """Best-effort removal of a core instance's WARP identity."""
    try:
        if protocol_base(protocol) == 'naive':
            from managers.naive_manager import NaiveManager
            manager = NaiveManager(ssh, protocol)
        else:
            from managers.xray_manager import XrayManager
            manager = XrayManager(ssh, protocol)
        manager.warp_forget_identity()
    except Exception:
        logger.exception("Failed to remove the WARP identity of %s", protocol)


def _warp_note_restored(server, protocol, bound):
    """Record what a restore left a core instance egressing through.

    The archive owns the whole configuration directory and never carries the
    identity, so the link and the registration the panel remembered went
    with the directory: a restored tunnel cuts the instance off until it is
    bound again, and without one the instance is merely unlinked, whatever
    the card said of it before. Never fails the restore."""
    try:
        def note(state):
            record = proto_record(state, server.get('uid'), protocol)
            warp = record['warp']
            if not (bound or warp_link(record) or warp.get('registered')
                    or warp.get('needs_rebind') or warp.get('repair_state')):
                # Nothing remembered is nothing to invalidate. A reason a
                # failed link left is remembered: it names a tunnel too.
                return SKIP_SAVE
            warp['registered'] = False
            warp['conf_hash'] = None
            warp['needs_rebind'] = bool(bound)
            # An earlier reason was about a tunnel that is gone with the rest
            warp['repair_state'] = (
                {'state': 'error', 'last_error': 'srv_warp_needs_rebind',
                 'queue_reason': None} if bound else None)
            record['warp_link'] = None
            record['client_mtu_warp'] = None
            record['warp_egress_regen'] = {}

        warp_state_store.mutate(note)
    except Exception:
        logger.exception("Failed to note what a restore left %s on", protocol)


def _drop_warp_instance_state(uid, protocol, ssh=None):
    """Forget the warp record of an instance that was just deleted, and the
    identity an Xray instance kept beside its configuration.

    A leftover record made the WARP card show a phantom "installed" instance
    forever: the status projection merges store-only protocols, while
    ``_targets()`` and uninstall only walk ``server['protocols']``.
    """
    if not uid or protocol_base(protocol) not in WARP_CONSUMER_BASES:
        return
    uid = str(uid)
    if protocol_base(protocol) in ('xray', 'naive') and ssh is not None:
        _forget_core_identity(ssh, protocol)

    def drop(state):
        record = (state.get('servers') or {}).get(uid) or {}
        protocols = record.get('protocols') or {}
        if protocol not in protocols:
            # Nothing to forget must not create the state file either.
            return SKIP_SAVE
        protocols.pop(protocol, None)

    try:
        warp_state_store.mutate(drop)
    except Exception:
        logger.exception("Failed to drop warp state for %s/%s", uid, protocol)


def _drop_warp_server_state(uid):
    """Forget every warp record of a server removed from the inventory.

    Idempotent and best-effort: a failure here must never turn a committed
    deletion into a 500. When there is no record, nothing is written at all —
    an unconditional save would create the state file on hosts that have none.
    """
    uid = str(uid or '')
    if not uid:
        return False

    def drop(state):
        servers = state.get('servers') or {}
        if uid not in servers:
            return SKIP_SAVE
        servers.pop(uid, None)
        return True

    try:
        result = warp_state_store.mutate(drop)
        return False if result is SKIP_SAVE else bool(result)
    except Exception:
        logger.exception("Failed to drop warp state for server %s", uid)
        return False


def _warp_link_preflight(data, server_id, server, uid, protocol):
    record = (server.get('protocols') or {}).get(protocol) or {}
    if record.get('exit_link'):
        raise SrvWarpError('srv_warp_xor_conflict', 409)
    if split_instances(data, server_id):
        raise SrvWarpError('srv_warp_xor_conflict', 409)
    state = warp_state_store.load()
    if warp_link(proto_record(state, uid, protocol)):
        raise SrvWarpError('srv_warp_xor_conflict', 409)
    digest = (proto_record(state, uid, protocol).get('warp') or {}).get(
        'conf_hash') or ''
    if find_active_identity_conflict(state, digest, uid):
        # The same device cannot serve two live tunnels; the runtime repeats
        # this atomically, this early answer is for a clear 409 in the UI.
        raise SrvWarpError('srv_warp_identity_in_use', 409)


async def _warp_post(actor, request, server_id, req, kind, runner, *, tos=False,
                     install_guard=False, link_preflight=False,
                     uninstall_guard=False):
    """Shared POST pre-flight: auth -> identity -> registry -> ToS -> XOR -> 202."""
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        idx = _rkn_server_index(data, server_id, req.server_uid)
        if idx is None:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        server = data['servers'][idx]
        uid = server.get('uid') or ''
        if not uid:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        if _warp_job_active(uid):
            raise SrvWarpError('srv_warp_job_busy', 409)

        if kind in ('install', 'uninstall', 'repair'):
            # Host-level operations without an explicit protocol cover every
            # registered AWG instance: the card's Install/Delete act on the
            # whole host.  _warp_named_protocol() used to collapse "no
            # protocol" to the first candidate, so on a multi-instance server
            # only the first instance was touched -- the others stayed
            # registered and the card got stuck.
            protocol = (_warp_named_protocol(req, server=server, required=False)
                        if (req.protocol or '').strip() else None)
        elif kind == 'exit-egress':
            protocol = None
        else:
            protocol = _warp_named_protocol(req, server=server, required=True)

        if tos:
            await _warp_require_tos(server, bool(req.accept_tos))
        if install_guard:
            _warp_install_guard(server, uid, protocol)
        if link_preflight:
            _warp_link_preflight(data, idx, server, uid, protocol)
        if (uninstall_guard and kind == 'uninstall'
                and _warp_linked_instances(server, warp_state_store.load())):
            raise SrvWarpError('srv_warp_in_use', 409)

        job_id = _warp_job_begin(uid, kind)
        task = asyncio.create_task(runner(server_id, uid, protocol, job_id))
        _WARP_TASKS.add(task)
        task.add_done_callback(_WARP_TASKS.discard)
        return JSONResponse({'job_id': job_id, 'status': 'queued'},
                            status_code=202)
    except SrvWarpError as exc:
        return JSONResponse({'error': exc.code, 'code': exc.code},
                            status_code=exc.http_status)


@app.get('/api/servers/{server_id}/warp/status', tags=["Servers"])
async def api_srv_warp_status(request: Request, server_id: int,
                              server_uid: str | None = None):
    """Aggregate + per-instance warp state, quota and active jobs."""
    actor = _request_user(request)
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    idx = _rkn_server_index(data, server_id, server_uid)
    if idx is None:
        return JSONResponse(
            {'error': 'Server not found', 'code': 'srv_warp_identity_mismatch'},
            status_code=404)
    return _warp_status_payload(data['servers'][idx], warp_state_store.load())


@app.post('/api/servers/{server_id}/warp/install', tags=["Servers"])
async def api_srv_warp_install(request: Request, server_id: int, req: SrvWarpRequest):
    """Queue a WARP install as a store operation with staged progress."""
    actor = _request_user(request)
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        idx = _rkn_server_index(data, server_id, req.server_uid)
        if idx is None:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        server = data['servers'][idx]
        uid = server.get('uid') or ''
        if not uid:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        if _warp_job_active(uid):
            raise SrvWarpError('srv_warp_job_busy', 409)
        # No protocol in the request means every registered AWG instance:
        # the marketplace installs the app for the whole host (see the
        # matching comment in server.html).  _warp_named_protocol() would
        # otherwise collapse "no protocol" to the first candidate, so a
        # stopped first instance made a host with a running instance look
        # like it had no target.
        protocol = (_warp_named_protocol(req, server=server, required=False)
                    if (req.protocol or '').strip() else None)
        await _warp_require_tos(server, bool(req.accept_tos))
        _warp_install_guard(server, uid, protocol)
        op, _claim_error = _claim_install_operation(idx, 'warp', WARP_INSTALL_TOTAL)
        if op is None:
            return JSONResponse(
                {'error': 'Cloudflare WARP installation is already running',
                 'code': 'install_in_progress'},
                status_code=409)
        asyncio.create_task(_run_warp_install(op['id'], idx, uid, protocol))
        return {'operation_id': op['id']}
    except SrvWarpError as exc:
        return JSONResponse({'error': exc.code, 'code': exc.code},
                            status_code=exc.http_status)


async def _run_warp_install(op_id, server_id, uid, protocol):
    """Background worker: one WARP install with store-style staged lines."""
    op = _INSTALL_OPS.get(op_id)
    if not op:
        return
    try:
        job_id = _warp_job_begin(uid, 'install')
        op_log(op, 'start', 'Cloudflare WARP installation started')
        summary = await warp_runtime.install(
            server_id, uid, protocol=protocol, job_id=job_id,
            progress=lambda stage, msg: op_log(op, stage, msg))
        op_log(op, 'done', 'Cloudflare WARP installed')
        result = {'status': 'success', 'installed': True}
        if isinstance(summary, dict):
            result.update({key: summary.get(key) or []
                           for key in ('succeeded', 'skipped', 'failed')})
        op_finish(op, 'success', result=result)
    except SrvWarpError as exc:
        op_finish(op, 'error',
                  error={'code': exc.code,
                         'message': str(exc) or exc.code})
    except Exception as exc:
        logger.exception("Cloudflare WARP install failed")
        op_finish(op, 'error',
                  error={'code': 'install_failed',
                         'message': str(exc)[:500]})


@app.post('/api/servers/{server_id}/warp/import', tags=["Servers"])
async def api_srv_warp_import(request: Request, server_id: int,
                              req: SrvWarpImportRequest):
    """Queue a WARP import (a profile registered on another panel server).

    Some hosts cannot reach ``api.cloudflareclient.com``: the provider filters
    TLS by SNI, so ``wgcf register`` fails while the WARP dataplane works. The
    account is then registered on a host that can reach the API and imported
    here, with a live handshake check before the state is recorded.
    """
    actor = _request_user(request)
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        idx = _rkn_server_index(data, server_id, req.server_uid)
        if idx is None:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        server = data['servers'][idx]
        uid = server.get('uid') or ''
        if not uid:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        if _warp_job_active(uid):
            raise SrvWarpError('srv_warp_job_busy', 409)
        source_uid = (req.source_server_uid or '').strip()
        if not source_uid:
            raise SrvWarpError('srv_warp_source_required', 409)
        if source_uid == uid:
            raise SrvWarpError('srv_warp_source_is_self', 409)
        src_idx = _rkn_server_index(data, None, source_uid)
        if src_idx is None:
            raise SrvWarpError('srv_warp_source_not_found', 409)
        protocol = _warp_named_protocol(req, server=server, required=False)
        source_protocol = (req.source_protocol or '').strip() or None
        if source_protocol and protocol_base(source_protocol) not in WARP_CONSUMER_BASES:
            raise SrvWarpError('srv_warp_protocol_unsupported', 409)
        await _warp_require_tos(server, bool(req.accept_tos))
        _warp_install_guard(server, uid, protocol)
        op, _claim_error = _claim_install_operation(
            idx, 'warp_import', WARP_IMPORT_TOTAL)
        if op is None:
            return JSONResponse(
                {'error': 'Cloudflare WARP installation is already running',
                 'code': 'install_in_progress'},
                status_code=409)
        asyncio.create_task(_run_warp_import(
            op['id'], idx, uid, source_uid, protocol, source_protocol))
        return {'operation_id': op['id']}
    except SrvWarpError as exc:
        return JSONResponse({'error': exc.code, 'code': exc.code},
                            status_code=exc.http_status)


@app.post('/api/servers/{server_id}/warp/import/sources', tags=["Servers"])
async def api_srv_warp_import_sources(request: Request, server_id: int,
                                      req: SrvWarpImportSourcesRequest):
    """Probe which panel servers can actually donate a WARP profile.

    Registration is impossible from an SNI-filtered host, so the user needs to
    know which *other* server can either hand over a stored profile or still
    register one. That check is an SSH round trip per candidate and runs only
    when asked (the UI's "check servers" button).
    """
    actor = _request_user(request)
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        idx = _rkn_server_index(data, server_id, req.server_uid)
        if idx is None:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        uid = data['servers'][idx].get('uid') or ''
        if not uid:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        return {'sources': await warp_runtime.probe_sources(idx, uid)}
    except SrvWarpError as exc:
        return JSONResponse({'error': exc.code, 'code': exc.code},
                            status_code=exc.http_status)


async def _run_warp_import(op_id, server_id, uid, source_uid, protocol,
                           source_protocol):
    """Background worker: one WARP profile import with staged progress."""
    op = _INSTALL_OPS.get(op_id)
    if not op:
        return
    try:
        job_id = _warp_job_begin(uid, 'import')
        op_log(op, 'start', 'Cloudflare WARP profile import started')
        await warp_runtime.import_profile(
            server_id, uid, source_uid, protocol=protocol,
            source_protocol=source_protocol, job_id=job_id,
            progress=lambda stage, msg: op_log(op, stage, msg))
        op_log(op, 'done', 'Cloudflare WARP profile imported')
        op_finish(op, 'success',
                  result={'status': 'success', 'installed': True})
    except SrvWarpError as exc:
        op_finish(op, 'error',
                  error={'code': exc.code,
                         'message': str(exc) or exc.code})
    except Exception as exc:
        logger.exception("Cloudflare WARP profile import failed")
        op_finish(op, 'error',
                  error={'code': 'install_failed',
                         'message': str(exc)[:500]})


@app.post('/api/servers/{server_id}/warp/uninstall', tags=["Servers"])
async def api_srv_warp_uninstall(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'uninstall',
        lambda sid, uid, protocol, job_id: warp_runtime.uninstall(
            sid, uid, protocol=protocol, job_id=job_id),
        uninstall_guard=True)


@app.post('/api/servers/{server_id}/warp/repair', tags=["Servers"])
async def api_srv_warp_repair(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'repair',
        lambda sid, uid, protocol, job_id: warp_runtime.repair(
            sid, uid, protocol=protocol, job_id=job_id))


@app.post('/api/servers/{server_id}/warp/link', tags=["Servers"])
async def api_srv_warp_link(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'link',
        lambda sid, uid, protocol, job_id: warp_runtime.link(
            sid, uid, protocol, dns_via_warp=bool(req.dns_on), job_id=job_id),
        tos=True, link_preflight=True)


@app.post('/api/servers/{server_id}/warp/unlink', tags=["Servers"])
async def api_srv_warp_unlink(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'unlink',
        lambda sid, uid, protocol, job_id: warp_runtime.unlink(
            sid, uid, protocol, job_id=job_id))


@app.post('/api/servers/{server_id}/warp/force-unlink', tags=["Servers"])
async def api_srv_warp_force_unlink(request: Request, server_id: int,
                                    req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'force-unlink',
        lambda sid, uid, protocol, job_id: warp_runtime.force_unlink(
            sid, uid, protocol, job_id=job_id))


@app.post('/api/servers/{server_id}/warp/switch', tags=["Servers"])
async def api_srv_warp_switch(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'switch',
        lambda sid, uid, protocol, job_id: warp_runtime.switch_egress(
            sid, uid, protocol, job_id=job_id))


@app.post('/api/servers/{server_id}/warp/dns', tags=["Servers"])
async def api_srv_warp_dns(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'dns',
        lambda sid, uid, protocol, job_id: warp_runtime.set_dns(
            sid, uid, protocol, dns_on=bool(req.dns_on), job_id=job_id))


@app.post('/api/servers/{server_id}/warp/reissue', tags=["Servers"])
async def api_srv_warp_reissue(request: Request, server_id: int, req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'reissue',
        lambda sid, uid, protocol, job_id: warp_runtime.reissue(
            sid, uid, protocol, job_id=job_id))


@app.post('/api/servers/{server_id}/warp/exit-egress', tags=["Servers"])
async def api_srv_warp_exit_egress(request: Request, server_id: int,
                                   req: SrvWarpRequest):
    return await _warp_post(
        _request_user(request), request, server_id, req, 'exit-egress',
        lambda sid, uid, protocol, job_id: warp_runtime.exit_egress(
            sid, uid, enable=bool(req.enable), job_id=job_id),
        tos=True)


@app.post('/api/servers/{server_id}/warp/failover', tags=["Servers"])
async def api_srv_warp_failover(request: Request, server_id: int,
                                req: SrvWarpRequest):
    """Failover policy is configuration, not SSH: applied synchronously."""
    actor = _request_user(request)
    if not actor or actor.get('role') not in ('admin', 'support'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        idx = _rkn_server_index(data, server_id, req.server_uid)
        if idx is None:
            raise SrvWarpError('srv_warp_identity_mismatch', 409)
        uid = data['servers'][idx].get('uid') or ''
        if _warp_job_active(uid):
            raise SrvWarpError('srv_warp_job_busy', 409)
        policy = {
            'primary_uid': (req.primary_uid or '').strip(),
            'backup_uids': [str(item) for item in (req.backup_uids or [])],
        }
        async with DATA_LOCK:
            data = load_data()
            idx = _rkn_server_index(data, server_id, uid)
            if idx is None:
                raise SrvWarpError('srv_warp_identity_mismatch', 409)
            warp = data['servers'][idx].setdefault('warp', {})
            warp['failover'] = policy
            save_data(data)
        return {'status': 'success', 'failover': policy}
    except SrvWarpError as exc:
        return JSONResponse({'error': exc.code, 'code': exc.code},
                            status_code=exc.http_status)


RKN_FLAG_CACHE = {}
RKN_FLAG_CACHE_TTL = 900  # seconds; scan flags on the overview page


@app.get('/api/servers/rkn_scan_flags', tags=["Servers"])
async def api_rkn_scan_flags(request: Request):
    """Lightweight per-server scan flags for the servers overview page.

    Returns {server_id: {agent_state, events24, last, flag}} for servers whose
    rkn-agent responded. Results are cached for RKN_FLAG_CACHE_TTL seconds so
    the overview page doesn't SSH into every server on each load.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    now = time.time()

    async def collect(idx, srv):
        cached = RKN_FLAG_CACHE.get(idx)
        if cached and now - cached['ts'] < RKN_FLAG_CACHE_TTL:
            return idx, cached['data']
        try:
            out = await _fetch_rkn_scan_output(srv)
            installed = bool((srv.get('rknblock') or {}).get('installed'))
            parsed = _parse_rkn_scan_output(out, installed)
            live_on = parsed.get('agent_state') == 'on'
            summary = {'agent_state': parsed['agent_state'],
                       'running': bool(installed and live_on),
                       'healthy': bool(installed and live_on
                                       and parsed.get('sets_ok')
                                       and _rkn_health_is_ok(parsed)),
                       'problems': parsed.get('problems', []),
                       'events24': parsed['last_24h'],
                       'last': parsed['last_event'],
                       'flag': bool(installed),
                       'installed': bool(installed),
                       'sets': parsed['sets']}
        except Exception:
            summary = None
        RKN_FLAG_CACHE[idx] = {'ts': now, 'data': summary}
        return idx, summary

    results = await asyncio.gather(
        *[collect(i, s) for i, s in enumerate(data['servers'])])
    return {str(i): s for i, s in results if s}


# --- Cheburcheck (block check from Russia) ----------------------------------

def _cheburcheck_server_index(server_id, data):
    servers = data.get('servers', [])
    if isinstance(server_id, int) and not isinstance(server_id, bool) and 0 <= server_id < len(servers):
        return server_id
    for i, s in enumerate(servers):
        if str(s.get('uid')) == str(server_id):
            return i
    return None


def _cheburcheck_targets_context(data):
    """uid -> resolved targets for every server (settings page, A6)."""
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    return {srv.get('uid'): cheburcheck_targets(srv, cfg)
            for srv in data.get('servers', [])}


def _cheburcheck_flagged(server, cfg):
    return bool((cfg.get('servers') or {}).get(server.get('uid')))


def _cheburcheck_summary_for(server, cfg, cache):
    """Aggregate + per-target records for one server (C2 synthetic included)."""
    records = _cheburcheck_records_for(server, cfg, cache)
    return _cheburcheck_aggregate(records), records


@app.post('/api/servers/cheburcheck/run_all', tags=["Servers"])
async def api_cheburcheck_run_all(request: Request):
    global _CHEBURCHECK_TASK
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    if not cfg.get('enabled'):
        return {'ok': True, 'started': 0, 'reason': 'disabled'}
    if _CHEBURCHECK_TASK is not None and not _CHEBURCHECK_TASK.done():
        return {'ok': True, 'already_running': True}
    flagged = [srv for srv in data.get('servers', [])
               if _cheburcheck_flagged(srv, cfg)]
    if not flagged:
        return {'ok': True, 'started': 0, 'reason': 'no_servers'}
    prepared = []
    for srv in flagged:
        targets = cheburcheck_targets(srv, cfg)
        if targets:
            prepared.append((srv, targets))
    if not prepared:
        return {'ok': True, 'started': 0, 'reason': 'no_targets'}
    reserved = []
    for srv, targets in prepared:
        if _cheburcheck_reserve(srv.get('uid')):
            reserved.append((srv, targets))
    if not reserved:
        return {'ok': True, 'started': 0, 'reason': 'nothing_started'}

    async def runner():
        await _cheburcheck_run_batch(reserved)

    _CHEBURCHECK_TASK = asyncio.create_task(runner())
    return {'ok': True, 'started': len(reserved)}


@app.get('/api/servers/cheburcheck_flags', tags=["Servers"])
async def api_cheburcheck_flags(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    enabled = bool(cfg.get('enabled'))
    async with CHEBURCHECK_CACHE_LOCK:
        cache = {uid: dict(records) for uid, records in CHEBURCHECK_CACHE.items()
                 if isinstance(records, dict)}
    out = {}
    for i, srv in enumerate(data.get('servers', [])):
        if not _cheburcheck_flagged(srv, cfg):
            continue          # synthetic entries are for enabled servers only
        summary, _records = _cheburcheck_summary_for(srv, cfg, cache)
        out[str(i)] = {'status': summary['status'],
                       'probe': summary['probe'],
                       'remarks': summary['remarks'],
                       'static_hit': summary['static_hit'],
                       'scan_mode': summary['scan_mode'],
                       'enabled': True}
    return {'enabled': enabled,
            'running': bool(_CHEBURCHECK_TASK is not None and not _CHEBURCHECK_TASK.done()),
            'progress': dict(_CHEBURCHECK_PROGRESS),
            'flags': out}


@app.get('/api/servers/{server_id}/cheburcheck', tags=["Servers"])
async def api_cheburcheck_get(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    idx = _cheburcheck_server_index(server_id, data)
    if idx is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    srv = data['servers'][idx]
    uid = srv.get('uid')
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    async with CHEBURCHECK_CACHE_LOCK:
        cache = {key: dict(records) for key, records in CHEBURCHECK_CACHE.items()
                 if isinstance(records, dict)}
    summary, records = _cheburcheck_summary_for(srv, cfg, cache)
    return {
        'enabled_for_server': _cheburcheck_flagged(srv, cfg),
        'global_enabled': bool(cfg.get('enabled')),
        'interval_hours': cfg.get('interval_hours', 1),
        'running': uid in _CHEBURCHECK_RUNNING,
        'checked_at': summary['checked_at'],
        'status': summary['status'],
        'target': summary['target'],
        'probe': summary['probe'],
        'remarks': summary['remarks'],
        'static_hit': summary['static_hit'],
        'scan_mode': summary['scan_mode'],
        'error': summary['error'],
        'targets': records,
    }


@app.post('/api/servers/{server_id}/cheburcheck/run', tags=["Servers"])
async def api_cheburcheck_run(request: Request, server_id: int):
    """Start a one-shot check of every target of the server in the background.

    A full check takes 15-60s (static + 40 probes). Holding the HTTP request
    for that long lets a proxy or the browser abort it, which looks like
    "nothing happened". The caller polls the GET endpoint instead.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    idx = _cheburcheck_server_index(server_id, data)
    if idx is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    srv = data['servers'][idx]
    uid = srv.get('uid')
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    if not cfg.get('enabled'):
        return {'ok': True, 'started': 0, 'reason': 'disabled'}
    if uid in _CHEBURCHECK_RUNNING:
        return {'ok': True, 'already_running': True}
    targets = cheburcheck_targets(srv, cfg)
    if not targets:
        return {'ok': True, 'started': 0, 'reason': 'no_targets'}
    if not _cheburcheck_reserve(uid):
        return {'ok': True, 'already_running': True}
    _CHEBURCHECK_RUNNING[uid] = asyncio.create_task(
        _cheburcheck_run_server(srv, targets))
    return {'ok': True, 'started': 1}


@app.get('/api/settings/cheburcheck', tags=["Settings"])
async def api_cheburcheck_settings_get(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    cfg = (data.get('settings') or {}).get('cheburcheck') or {}
    srv_map = dict(cfg.get('servers') or {})
    known = set()
    resolved = {}
    for s in data.get('servers', []):
        uid = s.get('uid')
        if uid is None:
            continue
        known.add(uid)
        srv_map.setdefault(uid, False)
        resolved[uid] = cheburcheck_targets(s, cfg)
    targets = {uid: list(values)
               for uid, values in (cfg.get('targets') or {}).items()
               if uid in known and values}
    token = str(cfg.get('api_token') or '')
    return {
        'enabled': bool(cfg.get('enabled')),
        'interval_hours': int(cfg.get('interval_hours') or 1),
        'quiet_enabled': bool(cfg.get('quiet_enabled')),
        'quiet_start': cfg.get('quiet_start', 0),
        'quiet_end': cfg.get('quiet_end', 0),
        'servers': srv_map,
        'targets': targets,
        'targets_resolved': resolved,
        # Только признак и хвост токена: сам токен не отдаём ни в каком виде.
        'api_token_set': bool(token),
        'api_token_hint': ('••••' + token[-4:]) if token else '',
    }


class CheburcheckSettingsRequest(BaseModel):
    enabled: Optional[bool] = None
    interval_hours: Optional[int] = None
    quiet_enabled: Optional[bool] = None
    quiet_start: Optional[int] = None
    quiet_end: Optional[int] = None
    servers: Optional[dict] = None
    targets: Optional[object] = None
    # None / отсутствие поля — «не менять»; "" — удалить; иначе — сохранить.
    api_token: Optional[str] = None


class CheburcheckTokenCheckRequest(BaseModel):
    api_token: Optional[str] = None


@app.post('/api/settings/cheburcheck', tags=["Settings"])
async def api_cheburcheck_settings_set(request: Request, req: CheburcheckSettingsRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    cfg = data.setdefault('settings', {}).setdefault('cheburcheck', {})
    known = {s.get('uid') for s in data.get('servers', []) if s.get('uid')}
    # Validate the override map before touching anything: a bad payload must
    # leave data.json unchanged (the typed Optional[Dict[str, List[str]]] model
    # gives 422 and accepts null, so this field is validated by hand).
    targets_supplied = 'targets' in getattr(req, 'model_fields_set', set())
    normalized_targets = None
    if targets_supplied:
        raw_targets = req.targets
        if raw_targets is None or not isinstance(raw_targets, dict):
            return JSONResponse({'error': 'targets must be an object'},
                                status_code=400)
        normalized_targets = {}
        try:
            for key, values in raw_targets.items():
                if key not in known:
                    continue
                if not isinstance(values, list):
                    raise ValueError('each value must be a list')
                addresses = _cheburcheck_normalize_targets(values)
                if addresses:
                    normalized_targets[key] = addresses
        except (TypeError, ValueError) as exc:
            return JSONResponse({'error': f'invalid targets: {exc}'},
                                status_code=400)
    # API-токен: None/отсутствие поля — «не менять», "" — «удалить»,
    # непустая строка — сохранить. Длина проверяется до любых изменений.
    token_supplied = ('api_token' in getattr(req, 'model_fields_set', set())
                      and req.api_token is not None)
    new_token = None
    if token_supplied:
        candidate = str(req.api_token).strip()
        if candidate and not (8 <= len(candidate) <= 512):
            return JSONResponse({'error': 'api_token must be 8..512 characters'},
                                status_code=400)
        new_token = candidate or None
    if req.enabled is not None:
        cfg['enabled'] = bool(req.enabled)
    if req.interval_hours is not None:
        cfg['interval_hours'] = max(1, min(24, int(req.interval_hours)))
    if req.quiet_enabled is not None:
        cfg['quiet_enabled'] = bool(req.quiet_enabled)
    if req.quiet_start is not None:
        cfg['quiet_start'] = max(0, min(23, int(req.quiet_start)))
    if req.quiet_end is not None:
        cfg['quiet_end'] = max(0, min(23, int(req.quiet_end)))
    # An empty window (start == end) is not "always quiet"; drop the flag
    # instead of blocking every check.
    if cfg.get('quiet_enabled') and cfg.get('quiet_start') == cfg.get('quiet_end'):
        cfg['quiet_enabled'] = False
    cfg.setdefault('servers', {})
    if req.servers is not None:
        cur = cfg['servers']
        for k, v in req.servers.items():
            # Accept only uids of servers that exist: a stale name from an old
            # tab must not resurrect a flag for a server that was renamed.
            if k in known:
                cur[k] = bool(v)
    # keep the list in sync with the current fleet (new servers unchecked)
    for uid in known:
        cfg['servers'].setdefault(uid, False)
    if targets_supplied:
        merged = {key: value
                  for key, value in (cfg.get('targets') or {}).items()
                  if key in known and value}
        for key, values in normalized_targets.items():
            merged[key] = values
        for key, values in raw_targets.items():
            if key in known and isinstance(values, list) and not values:
                merged.pop(key, None)       # explicit [] removes the override
        cfg['targets'] = merged
    if token_supplied:
        if new_token:
            cfg['api_token'] = new_token
        else:
            cfg.pop('api_token', None)
    save_data(data)
    # Применяем сразу, без рестарта: следующий прогон уже видит новый токен.
    cheburcheck.set_api_token(cfg.get('api_token'))
    return {'ok': True}


@app.post('/api/settings/cheburcheck/token_check', tags=["Settings"])
async def api_cheburcheck_token_check(request: Request,
                                      req: Optional[CheburcheckTokenCheckRequest] = None):
    """Проверить API-токен через GET /api/v1/credits (только админ).

    Токен из тела запроса не сохраняется и в ответ не попадает: наружу уходит
    только остаток кредитов либо текст ошибки сервиса.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    cfg = (load_data().get('settings') or {}).get('cheburcheck') or {}
    token = None
    if req is not None and req.api_token is not None:
        token = str(req.api_token).strip() or None
    if not token:
        token = str(cfg.get('api_token') or '').strip() or None
    if not token:
        return {'ok': False, 'error': cheburcheck.NO_TOKEN_MESSAGE}
    try:
        credits = await cheburcheck.fetch_credits(token)
    except cheburcheck.CheburcheckApiError as exc:
        return {'ok': False, 'error': exc.user_message}
    except Exception as exc:
        # Сетевой сбой или неожиданный ответ: панель не роняем.
        logger.warning('cheburcheck token_check failed: %s', exc)
        return {'ok': False,
                'error': 'не удалось проверить токен: {}'.format(exc)[:300]}
    return {'ok': True, 'credits': credits}


# --- one-shot boot-restore migration ----------------------------------------
# Hosts installed before the unit gained [Install] report is-enabled=static and
# never run `boot`, so their iptables rules vanish at reboot. New installs are
# already correct; this runs once after a panel upgrade and repairs the old
# ones without apt, VPN reinstall or manual steps.
RKN_AUTO_REPAIR = os.environ.get('RKN_AUTO_REPAIR', '1').lower() not in (
    '0', 'false', 'no', 'off')
RKN_AUTO_REPAIR_DELAY = 15  # let the panel start serving first; tests patch to 0
RKN_AUTO_REPAIR_TIMEOUT = 300
# Legacy boot-restore only; never a v5 rollout or Docker backend switch.
RKN_MIGRATION_KEY = 'rkn_boot_restore_v1'


def _rkn_migration_record(data):
    return (data.setdefault('panel_migrations', {})
            .setdefault(RKN_MIGRATION_KEY, {}))


async def _rkn_note_boot_state(uid, boot_restore, error=None):
    """Persist only boot/repair fields of one server's rknblock record."""
    async with DATA_LOCK:
        data = load_data()
        idx = _rkn_server_index(data, None, uid)
        if idx is None:
            return False
        rec = dict(data['servers'][idx].get('rknblock') or {})
        if boot_restore is not None:
            rec['boot_restore'] = boot_restore
        if error is not None:
            rec['last_repair_error'] = error
        elif error is None and boot_restore == 'enabled':
            rec['last_repair_error'] = None
        data['servers'][idx]['rknblock'] = rec
        save_data(data)
        return True


async def rkn_boot_restore_migration():
    """Repair legacy boot-restore installs once, after the panel has started.

    Scope is deliberately limited to the legacy [Install] bug. This is NOT a
    v5 rollout: it does not switch the Docker firewall backend, does not apply
    the new topology and does not upgrade healthy hosts. A failed host leaves
    the migration incomplete, so the next panel restart retries it; fixed hosts
    are skipped by the status probe.
    """
    if not RKN_AUTO_REPAIR:
        logger.info("RKN boot-restore migration disabled by RKN_AUTO_REPAIR")
        return
    await asyncio.sleep(RKN_AUTO_REPAIR_DELAY)
    try:
        data = load_data()
    except Exception as e:
        logger.warning(f"RKN boot-restore migration: cannot read data: {e}")
        return
    if _rkn_migration_record(data).get('done_at'):
        return
    targets = [srv for srv in data.get('servers', [])
               if (srv.get('rknblock') or {}).get('installed')]
    if not targets:
        await _rkn_migration_finish(0)
        return

    pending = 0
    for srv in targets:
        uid = srv.get('uid')
        label = srv.get('name') or srv.get('host') or uid
        try:
            out = await _fetch_rkn_scan_output(srv)
            parsed = _parse_rkn_scan_output(out, True)
            boot = parsed.get('boot_restore')
            unit = parsed.get('unit')
            if boot is None or unit is None:
                # Old script (no status fields) or an empty probe: repair is
                # still safe and installs the current script first.
                if not out.strip():
                    raise RuntimeError('empty status probe')
            if boot == 'enabled' and unit == 'ok':
                await _rkn_note_boot_state(uid, 'enabled')
                continue

            err = await _rkn_ssh_run(srv, _rkn_repair_script(), RKN_AUTO_REPAIR_TIMEOUT)
            if err is not None:
                detail = 'repair failed'
                try:
                    detail = json.loads(err.body).get('error', detail)[:500]
                except Exception:
                    pass
                await _rkn_note_boot_state(uid, boot or 'unknown', detail)
                logger.warning(f"RKN boot-restore repair failed on {label}: {detail}")
                pending += 1
                continue

            out = await _fetch_rkn_scan_output(srv)
            parsed = _parse_rkn_scan_output(out, True)
            boot = parsed.get('boot_restore') or 'unknown'
            await _rkn_note_boot_state(uid, boot)
            if boot != 'enabled':
                pending += 1
                logger.warning(f"RKN boot-restore still not enabled on {label}")
            else:
                logger.info(f"RKN boot-restore repaired on {label}")
        except Exception as e:
            pending += 1
            try:
                await _rkn_note_boot_state(uid, None, str(e)[:500])
            except Exception:
                pass
            logger.warning(f"RKN boot-restore migration failed on {label}: {e}")

    await _rkn_migration_finish(pending)


async def _rkn_migration_finish(pending):
    async with DATA_LOCK:
        data = load_data()
        rec = _rkn_migration_record(data)
        rec['last_attempt_at'] = datetime.now(timezone.utc).isoformat()
        rec['pending'] = pending
        if pending == 0:
            rec['done_at'] = rec['last_attempt_at']
        save_data(data)


# Последний ответ /check - чтобы первая отрисовка не ждала SSH. Страница
# просит его с ?boot=1 и получает снимок сразу, а свежую проверку запускает
# фоном. Мутации кэш не сбрасывают: снимок живёт только до ответа фоновой
# проверки, а ручная проверка кнопкой идёт без boot и всегда свежая.
_CHECK_CACHE = {}
_CHECK_CACHE_LOCK = threading.Lock()
_CHECK_CACHE_MAX_AGE = 900.0


def _check_cache_get(server_uid):
    with _CHECK_CACHE_LOCK:
        entry = _CHECK_CACHE.get(server_uid)
    if not entry:
        return None
    stamp, payload = entry
    if time.time() - stamp > _CHECK_CACHE_MAX_AGE:
        return None
    return stamp, payload


def _check_cache_put(server_uid, payload):
    if not server_uid:
        return
    with _CHECK_CACHE_LOCK:
        _CHECK_CACHE[server_uid] = (time.time(), payload)

# --- one-shot ICMP echo-unblock migration -----------------------------------
# Older panels added `-p icmp --icmp-type echo-request -j DROP` to INPUT in
# setup_firewall(). The host itself stopped answering ping, and ICMP that
# arrived through a tunnel died after decryption, so diagnostics lied. New
# installs remove the rule instead; this clears it on hosts provisioned by an
# older panel after a panel upgrade.
AWP_ICMP_ECHO_MIGRATION = os.environ.get(
    'AWP_ICMP_ECHO_MIGRATION', '1').lower() not in ('0', 'false', 'no', 'off')
AWP_ICMP_ECHO_DELAY = 15  # let the panel start serving first; tests patch to 0
AWP_ICMP_ECHO_TIMEOUT = 120
AWP_ICMP_ECHO_KEY = 'icmp_echo_unblock_v1'


def _icmp_echo_migration_record(data):
    return (data.setdefault('panel_migrations', {})
            .setdefault(AWP_ICMP_ECHO_KEY, {}))


async def icmp_echo_unblock_migration():
    """Remove the legacy ICMP echo DROP rule on every host, once.

    Never raises: one unreachable host must not affect the others or the
    panel. A failed host leaves the migration incomplete, so the next panel
    restart retries it; the script itself is idempotent, so hosts that are
    already clean are a no-op.
    """
    if not AWP_ICMP_ECHO_MIGRATION:
        logger.info("ICMP echo migration disabled by AWP_ICMP_ECHO_MIGRATION")
        return
    await asyncio.sleep(AWP_ICMP_ECHO_DELAY)
    try:
        data = load_data()
    except Exception as e:
        logger.warning(f"ICMP echo migration: cannot read data: {e}")
        return
    if _icmp_echo_migration_record(data).get('done_at'):
        return
    servers = list(data.get('servers') or [])
    if not servers:
        await _icmp_echo_migration_finish(0)
        return

    pending = 0
    for srv in servers:
        label = srv.get('name') or srv.get('host') or srv.get('uid')
        try:
            err = await _rkn_ssh_run(srv, ICMP_ECHO_ALLOW_SCRIPT,
                                     AWP_ICMP_ECHO_TIMEOUT)
            if err is not None:
                detail = 'unblock failed'
                try:
                    detail = json.loads(err.body).get('error', detail)[:500]
                except Exception:
                    pass
                pending += 1
                logger.warning(f"ICMP echo migration failed on {label}: {detail}")
                continue
            logger.info(f"ICMP echo rule cleared on {label}")
        except Exception as e:
            pending += 1
            logger.warning(f"ICMP echo migration failed on {label}: {e}")

    await _icmp_echo_migration_finish(pending)


async def _icmp_echo_migration_finish(pending):
    async with DATA_LOCK:
        data = load_data()
        rec = _icmp_echo_migration_record(data)
        rec['last_attempt_at'] = datetime.now(timezone.utc).isoformat()
        rec['pending'] = pending
        if pending == 0:
            rec['done_at'] = rec['last_attempt_at']
        save_data(data)


@app.post('/api/servers/{server_id}/check', tags=["Servers"])
def api_check_server(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        server_uid = server.get('uid') or f'#{server_id}'
        boot = str(request.query_params.get('boot') or '').lower() in ('1', 'true', 'yes')
        if boot:
            cached = _check_cache_get(server_uid)
            if cached is not None:
                stamp, payload = cached
                snapshot = dict(payload)
                snapshot['cached'] = True
                snapshot['cached_age'] = round(time.time() - stamp, 1)
                return snapshot
        ssh = get_ssh(server)
        ssh.connect()
        # Just use awg's docker checker since it uses the same command
        manager = get_protocol_manager(ssh, 'awg')
        status = {'connection': 'ok', 'docker_installed': manager.check_docker_installed(), 'protocols': {}}
        
        changed = False
        if 'protocols' not in server:
            server['protocols'] = {}

        def merge_saved_protocol_status(proto, result=None, error=None):
            """Merge live status with saved protocol metadata.

            Multi-instance protocols are source-of-truth in data.json because
            they cannot be discovered from BASE_PROTOCOLS alone. A transient
            check failure must not delete awg2__2/awg2__3 from the panel.
            """
            db_proto = server.get('protocols', {}).get(proto, {}) or {}
            merged = dict(result or {})
            merged.setdefault('protocol', proto)
            if error:
                merged['error'] = error
            if not merged.get('port') and db_proto.get('port'):
                merged['port'] = db_proto['port']
            if db_proto.get('awg_params') and not merged.get('awg_params'):
                merged['awg_params'] = db_proto.get('awg_params')
            merged['base_protocol'] = db_proto.get('base_protocol') or protocol_base(proto)
            merged['instance'] = db_proto.get('instance') or protocol_instance(proto)
            if 'protocol_version' not in merged:
                # An explicit legacy result clears 3.x; a partial modern
                # response retains the last detected minor version.
                merged['protocol_version'] = ('2.0' if merged.get('header_protection') is False
                                              else db_proto.get('protocol_version'))
            merged['display_name'] = protocol_display_name(
                proto, merged.get('header_protection', db_proto.get('header_protection')),
                merged.get('protocol_version'))
            merged['container_name'] = db_proto.get('container_name') or protocol_container_name(proto)
            if protocol_base(proto) == 'adguard':
                for key in ('web_port', 'mode', 'internal_ip', 'expose_web'):
                    if db_proto.get(key) not in (None, ''):
                        if key == 'web_port' and merged.get('web_exposed'):
                            continue
                        merged[key] = db_proto[key]
                if 'expose_web' in db_proto and 'web_exposed' not in merged:
                    merged['web_exposed'] = bool(db_proto.get('expose_web'))
            if protocol_base(proto) == 'nginx':
                for key in ('domain', 'email', 'site_url'):
                    if db_proto.get(key) not in (None, ''):
                        merged[key] = db_proto[key]
            if protocol_base(proto) == 'xray' and db_proto.get('fingerprint'):
                merged['fingerprint'] = db_proto['fingerprint']
            if protocol_base(proto) == 'exit':
                for key in ('subnet', 'public_key', 'obfuscation'):
                    if db_proto.get(key) not in (None, ''):
                        merged.setdefault(key, db_proto[key])
            if protocol_base(proto) == 'socks5':
                # Карточка рисуется из /check ещё до /proxy/status: отдаём
                # счётчик учёток и DNS, иначе первый кадр показывает 0 и «—».
                # Пароли и логины в /check не попадают — только количество.
                merged['dns_servers'] = db_proto.get('dns_servers') or list(PROXY_DEFAULT_DNS)
                if db_proto.get('http_port'):
                    merged.setdefault('http_port', db_proto['http_port'])
                for key in ('http_enabled', 'socks_enabled'):
                    if key in db_proto:
                        merged.setdefault(key, db_proto[key])
                if isinstance(db_proto.get('accounts'), list):
                    merged['accounts_count'] = len(db_proto['accounts'])
            if protocol_base(proto) in AWG_PROTOCOLS and db_proto.get('exit_link'):
                merged['exit_link'] = db_proto['exit_link']
            if protocol_base(proto) in AWG_PROTOCOLS and db_proto.get('exit_failover'):
                merged['exit_failover'] = exit_link_svc.failover_view(
                    data, db_proto, server.get('uid'))
            return merged

        def should_preserve_saved_protocol(proto, result=None, err=None):
            """Return True when check must not remove a saved protocol record."""
            db_proto = server.get('protocols', {}).get(proto)
            if not db_proto:
                return False
            # An instance routed through an exit node keeps its record: the
            # exit still holds its peer and the admin needs Unlink/Repair.
            if db_proto.get('exit_link'):
                return True
            # Additional AWG-family instances are only known by their saved
            # dynamic keys (awg__2/awg2__2/awg_legacy__2). Keep them unless
            # the user explicitly uninstalls them.
            if protocol_base(proto) in MULTI_INSTANCE_PROTOCOLS and protocol_instance(proto) > 1:
                return True
            # Do not delete any saved protocol on command/check errors; only a
            # clean live result with container_exists=False may prune base apps.
            if err or (result and result.get('error')):
                return True
            return False

        def check_proto(proto):
            try:
                p_manager = get_protocol_manager(ssh, proto)
                result = _manager_call(p_manager, 'get_server_status', proto)
                db_proto = server.get('protocols', {}).get(proto, {}) or {}
                if db_proto.get('exit_link') and result.get('container_running'):
                    try:
                        result['exit_link_status'] = AWGManager(ssh).exit_link_status(proto)
                    except Exception as e:
                        result['exit_link_status'] = {'up': False, 'error': str(e)}
                return proto, merge_saved_protocol_status(proto, result), None
            except Exception as e:
                return proto, merge_saved_protocol_status(proto, {}, str(e)), str(e)

        protocols_to_check = list(dict.fromkeys(BASE_PROTOCOLS + list(server.get('protocols', {}).keys())))
        # Снимок docker ps -a: если контейнера протокола нет ни в снимке, ни в
        # data.json, отдельная SSH-команда всё равно вернёт "не установлен".
        # Раньше на каждый такой протокол уходил круг SSH, и /check держал
        # первую отрисовку несколько секунд. Команду берём только когда есть
        # что пропускать: на полностью укомплектованном сервере она лишняя.
        docker_snapshot = None
        if any(p not in server.get('protocols', {}) for p in protocols_to_check):
            try:
                docker_snapshot = ssh.docker_ps_snapshot()
            except Exception:
                docker_snapshot = None
            if not isinstance(docker_snapshot, dict):
                docker_snapshot = None
        # One batched round trip for all AWG containers (ps snapshot + configs
        # + clientsTables) instead of 3-5 SSH commands per instance - this is
        # what made /check take seconds on high-latency servers.
        try:
            awg_protos = [p for p in protocols_to_check if protocol_base(p) in AWG_PROTOCOLS]
            if awg_protos:
                # Only instances that actually have a link need the extra
                # `wg show exit0` block: it is three commands per container.
                exit_protos = [
                    p for p in awg_protos
                    if ((server.get('protocols') or {}).get(p) or {}).get('exit_link')
                ]
                AWGManager(ssh).prefetch_awg_state(awg_protos, exit_protocols=exit_protos)
        except Exception as e:
            logger.warning(f"AWG status prefetch failed, falling back to per-instance checks: {e}")
        # Run checks sequentially. Several managers use the same SSH connection;
        # checking them in parallel through one SSH object can produce false
        # negatives and previously caused dynamic AWG instances to be removed.
        for proto in protocols_to_check:
            container_name = protocol_container_name(proto)
            if (docker_snapshot is not None
                    and container_name
                    and container_name not in docker_snapshot
                    and proto not in server.get('protocols', {})):
                status['protocols'][proto] = merge_saved_protocol_status(
                    proto, {'container_exists': False, 'container_running': False})
                continue
            proto, result, err = check_proto(proto)
            status['protocols'][proto] = result
            if err:
                continue
            if result.get('container_exists'):
                if proto not in server['protocols']:
                    server['protocols'][proto] = {
                        'installed': True,
                        'port': result.get('port', '55424'),
                        'awg_params': result.get('awg_params', {}),
                        'base_protocol': protocol_base(proto),
                        'instance': protocol_instance(proto),
                        'display_name': protocol_display_name(proto, result.get('header_protection'), result.get('protocol_version')),
                        'container_name': protocol_container_name(proto),
                    }
                    if protocol_base(proto) == 'socks5':
                        # Запись восстановлена из живого статуса (data.json
                        # потерян): сохраняем порты, DNS и тип листенера,
                        # иначе карточка и ключи живут догадками.
                        server['protocols'][proto].update({
                            'port': str(result.get('port') or ''),
                            'http_port': str(result.get('http_port') or ''),
                            'http_enabled': bool(result.get('http_enabled')),
                            'socks_enabled': bool(result.get('socks_enabled', True)),
                            'dns_servers': list(PROXY_DEFAULT_DNS),
                        })
                    if protocol_base(proto) == 'adguard':
                        server['protocols'][proto].update({
                            'mode': result.get('mode'),
                            'internal_ip': result.get('internal_ip'),
                            'web_port': result.get('web_port'),
                            'expose_web': result.get('web_exposed'),
                        })
                    if protocol_base(proto) in ('nginx', 'naive'):
                        server['protocols'][proto].update({
                            'domain': result.get('domain'),
                            'email': result.get('email'),
                            'site_url': result.get('site_url'),
                        })
                    if protocol_base(proto) == 'exit':
                        server['protocols'][proto].update({
                            'subnet': result.get('subnet'),
                            'public_key': result.get('public_key'),
                            'obfuscation': result.get('obfuscation'),
                        })
                    changed = True
                record = server['protocols'][proto]
                if protocol_base(proto) == 'awg2' and 'header_protection' in result:
                    header_protection = bool(result['header_protection'])
                    name = protocol_display_name(proto, header_protection, result.get('protocol_version'))
                    if (bool(record.get('header_protection')) != header_protection
                            or record.get('display_name') != name
                            or ('protocol_version' in result and record.get('protocol_version') != result['protocol_version'])):
                        record['header_protection'] = header_protection
                        record['display_name'] = name
                        if 'protocol_version' in result:
                            record['protocol_version'] = result['protocol_version']
                        changed = True
            else:
                if proto in server['protocols']:
                    if should_preserve_saved_protocol(proto, result, err):
                        # Keep saved dynamic instances visible as installed but stopped/unchecked.
                        status['protocols'][proto]['container_exists'] = True
                        status['protocols'][proto].setdefault('container_running', False)
                        status['protocols'][proto]['status_preserved'] = True
                        link = (server['protocols'][proto] or {}).get('exit_link')
                        if link and not err and not link.get('stale') and result and not result.get('container_exists'):
                            # Container gone but the exit still has our peer
                            link['stale'] = 'entry_container_missing'
                            changed = True
                    else:
                        del server['protocols'][proto]
                        changed = True
                
        if changed:
            save_data(data)

        _check_cache_put(server_uid, status)
        ssh.disconnect()
        return status
    except (peer_lifecycle_lock.PeerLifecycleBusy,
            peer_lifecycle_lock.PeerLifecycleUncertain):
        # Штатные обработчики этих двух состояний отдают 503 с машинным кодом.
        # Перехватывать их общим except нельзя: пользователь увидит «сервер
        # недоступен» вместо «требуется восстановление администратором».
        raise
    except Exception as e:
        logger.exception("Error checking server")
        return JSONResponse({'error': str(e), 'connection': 'failed'}, status_code=500)


def get_used_ports(ssh):
    """Return {'udp': {port: proc}, 'tcp': {port: proc}} for listening sockets.

    Used to suggest a free port before protocol installation and to validate
    the chosen port, instead of letting 'docker run' fail with a half-created
    container on 'port is already allocated'.
    """
    out, _, code = ssh.run_sudo_command("ss -H -l -n -p -u; echo ---TCP---; ss -H -l -n -p -t")
    used = {'udp': {}, 'tcp': {}}
    if code != 0 or not out:
        return used
    section = 'udp'
    for line in out.split('\n'):
        line = line.strip()
        if line == '---TCP---':
            section = 'tcp'
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        port = local.rsplit(':', 1)[-1]
        if not port.isdigit():
            continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        used[section][port] = m.group(1) if m else '?'
    return used


# Protocols whose install port must be validated against used ports,
# mapped to their transport. dns/adguard are skipped (internal bindings).
INSTALL_PORT_TRANSPORT = {
    'awg': 'udp', 'awg2': 'udp', 'awg3': 'udp', 'awg_legacy': 'udp',
    'wireguard': 'udp', 'exit': 'udp',
    'xray': 'tcp', 'naive': 'tcp', 'telemt': 'tcp', 'socks5': 'tcp', 'nginx': 'tcp',
    'haproxy': 'tcp',
}


@app.get('/api/servers/{server_id}/used-ports', tags=["Servers"])
def api_used_ports(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        return get_used_ports(ssh)
    except Exception as e:
        logger.exception("Error getting used ports")
        return JSONResponse({'error': str(e)}, status_code=500)


# ===== Xray self-steal: mask under the local NGINX site =====

class XraySelfstealRequest(BaseModel):
    protocol: str = 'xray'
    nginx_protocol: str = 'nginx'


def _docker_networks(ssh, container):
    out, _, code = ssh.run_sudo_command(
        f"docker inspect {shlex.quote(str(container))} "
        f"--format '{{{{json .NetworkSettings.Networks}}}}' 2>/dev/null")
    if code != 0:
        return {}
    try:
        networks = json.loads(out.strip() or '{}')
    except ValueError:
        return {}
    return networks if isinstance(networks, dict) else {}


SELFSTEAL_NET = 'amnezia-selfsteal-net'


def _ensure_selfsteal_network(ssh, containers):
    """Attach the containers to a dedicated user-defined network: docker's
    embedded DNS then resolves the NGINX name, which survives container
    re-creation (default-bridge IPs do not). Idempotent and live - no
    container restart needed."""
    out, _, code = ssh.run_sudo_command("docker network ls --format '{{.Name}}'")
    existing = set((out or '').split())
    if SELFSTEAL_NET not in existing:
        ssh.run_sudo_command(f"docker network create {SELFSTEAL_NET}")
    for container in containers:
        if container and SELFSTEAL_NET not in _docker_networks(ssh, container):
            ssh.run_sudo_command(
                f"docker network connect {SELFSTEAL_NET} {shlex.quote(str(container))}")


def _selfsteal_dest(xray_networks, nginx_networks, nginx_container):
    """Container-to-container Reality target. On a shared user-defined
    docker network the NGINX name resolves via embedded DNS and survives
    container re-creation. The default bridge has no embedded DNS —
    there the current IP is the only working target, so fall back to it."""
    resolvable = (set(xray_networks) & set(nginx_networks)) - {'bridge'}
    if resolvable:
        return f"{nginx_container}:443"
    for networks in (nginx_networks, xray_networks):
        for info in networks.values():
            ip = (info or {}).get('IPAddress')
            if ip:
                return f"{ip}:443"
    return None


@app.get('/api/servers/{server_id}/xray/selfsteal/plan', tags=["Protocols"])
def api_xray_selfsteal_plan(request: Request, server_id: int, protocol: str = 'xray'):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocols = server.get('protocols') or {}
        if protocol_base(protocol) != 'xray' or protocol not in protocols:
            return JSONResponse({'error': 'Xray instance not found'}, status_code=404)
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, protocol)
        xray_running = manager.check_container_running()
        state = manager.get_reality_state() if xray_running else None

        xray_container = (protocols.get(protocol) or {}).get('container_name') \
            or manager.container_name
        nginx_statuses = []
        for key in protocols:
            if protocol_base(key) != 'nginx':
                continue
            nginx = get_protocol_manager(ssh, key)
            status = nginx.get_server_status(key)
            if not status.get('domain') or not status.get('container_running'):
                continue
            nginx_statuses.append((key, status))
        # The apply provisions a shared user-defined network before it
        # writes anything; preview the dests it will produce.
        if nginx_statuses and xray_running:
            _ensure_selfsteal_network(
                ssh, [xray_container] + [status['container_name']
                                         for _, status in nginx_statuses])
        xray_networks = _docker_networks(ssh, xray_container) if xray_running else {}
        options = []
        for key, status in nginx_statuses:
            dest = _selfsteal_dest(
                xray_networks,
                _docker_networks(ssh, status['container_name']),
                status['container_name'])
            options.append({
                'protocol': key,
                'domain': status['domain'],
                'container_name': status['container_name'],
                'port': int(status.get('port') or 443),
                'dest': dest,
            })
        return {
            'xray_running': xray_running,
            'network': (state or {}).get('network'),
            'current_dest': (state or {}).get('dest'),
            'current_sni': (state or {}).get('sni'),
            'options': options,
        }
    except Exception as e:
        logger.exception("Error building the xray selfsteal plan")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/xray/selfsteal', tags=["Protocols"])
def api_xray_selfsteal_apply(request: Request, server_id: int, req: XraySelfstealRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocols = server.get('protocols') or {}
        if protocol_base(req.protocol) != 'xray' or req.protocol not in protocols:
            return JSONResponse({'error': 'Xray instance not found'}, status_code=404)
        if protocol_base(req.nginx_protocol) != 'nginx' or req.nginx_protocol not in protocols:
            return JSONResponse({'error': 'NGINX instance not found'}, status_code=404)
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, req.protocol)
        if not manager.check_container_running():
            return JSONResponse({'error': 'The Xray container is not running'},
                                status_code=409)
        nginx = get_protocol_manager(ssh, req.nginx_protocol)
        status = nginx.get_server_status(req.nginx_protocol)
        domain = status.get('domain')
        if not domain or not status.get('container_running'):
            return JSONResponse({'error': 'The NGINX site is not ready'},
                                status_code=409)
        xray_container = (protocols.get(req.protocol) or {}).get('container_name') \
            or manager.container_name
        dest = _selfsteal_dest(
            _docker_networks(ssh, xray_container),
            _docker_networks(ssh, status['container_name']),
            status['container_name'])
        if not dest:
            return JSONResponse({'error': 'No route from the Xray container to NGINX'},
                                status_code=409)
        result = manager.apply_selfsteal(domain, dest)
        result['protocol'] = req.protocol
        return result
    except Exception as e:
        logger.exception("Error applying the xray selfsteal")
        return JSONResponse({'error': str(e)}, status_code=500)


# ===== server IPv4 policy: egress SNAT + ingress binding =====
# Egress: one SNAT rule per docker bridge subnet on the host sends all
# container traffic out through a second public IP (entry != exit per
# the Reality setup guidance). Each rule mirrors docker's own masquerade
# shape (-s <subnet> ! -o <that bridge>) and covers every subnet the
# traffic can originate from - with docker 28+ the default gateway may
# end up on any attached network, e.g. the self-steal one. sendThrough
# cannot do this from a bridge container - the public IP is not visible
# in its network namespace.
# The rules are written to every installed iptables backend (nft and
# legacy) - a plain `iptables` lookup may resolve differently for the
# panel's non-login SSH shell than for a root shell.
# The apply is verified end-to-end: a curl from inside the VPN container
# must report the egress address, otherwise the rules are rolled back.
# Ingress: pins the published ports to one host address at container
# (re)creation, so the egress address stops exposing the VPN listener.

def _ipv4_assigned(ssh, ip):
    """Is the IPv4 address assigned to an interface of this server?"""
    out, _, code = ssh.run_sudo_command("ip -4 addr show")
    return code == 0 and f"{ip}/" in (out or '')


def _egress_verify(ssh, ip):
    """Does the address actually egress? A curl bound to it must report
    it back - this catches providers that accept the assignment but
    filter foreign sources, and revoked/undelivered addresses."""
    out, _, code = ssh.run_command(
        f"curl -4 -s --interface {shlex.quote(ip)} --max-time 8 "
        f"https://api.ipify.org")
    return code == 0 and (out or '').strip() == ip


def _docker_subnets(ssh):
    """(subnet, bridge iface) for every bridge network on the host. The
    SNAT must cover each subnet container traffic can originate from -
    with docker 28+ the default gateway (and so the source address) may
    end up on any attached network, e.g. the self-steal one."""
    out, _, code = ssh.run_sudo_command(
        "docker network ls --format '{{.Name}} {{.Driver}}'")
    if code != 0:
        return []
    names = [parts[0] for parts in
             (p.split() for p in (out or '').split('\n'))
             if len(parts) == 2 and parts[1] == 'bridge']
    subnets = []
    for name in names:
        out, _, code = ssh.run_sudo_command(
            "docker network inspect " + shlex.quote(name)
            + " --format '{{(index .IPAM.Config 0).Subnet}}|"
            "{{index .Options \"com.docker.network.bridge.name\"}}|{{.Id}}'")
        if code != 0 or '|' not in (out or ''):
            continue
        subnet, opt, net_id = out.strip().split('|', 2)
        if opt in ('<no value>', 'nil'):
            opt = ''
        try:
            net = ipaddress.ip_network(subnet, strict=False)
        except ValueError:
            continue
        if net.version != 4:
            continue
        iface = opt or ('docker0' if name == 'bridge'
                        else 'br-' + net_id[:12])
        subnets.append((subnet, iface))
    return subnets


def _egress_probe_containers(server):
    """VPN containers whose traffic the egress IP must serve."""
    vpn_bases = ('xray', 'naive', 'awg', 'awg2', 'awg3', 'awg_legacy', 'wireguard')
    names = []
    for key, info in (server.get('protocols') or {}).items():
        if protocol_base(key) in vpn_bases \
                and isinstance(info, dict) and info.get('container_name'):
            names.append(info['container_name'])
    return names


def _egress_container_probe(ssh, containers):
    """The only honest egress check: plain curl from inside a VPN
    container. With the SNAT rule in place it reports the egress
    address; without it, the main one. Images without curl are probed
    via nsenter (the host's curl inside the container's network
    namespace). Returns the observed IP or None when no container
    answers (probe impossible)."""
    for container in containers:
        out, _, code = ssh.run_sudo_command(
            f"docker exec {shlex.quote(str(container))} "
            f"curl -4 -s --max-time 8 https://api.ipify.org")
        observed = (out or '').strip()
        if code == 0 and observed:
            return observed
        pid_out, _, pid_code = ssh.run_sudo_command(
            f"docker inspect -f '{{{{.State.Pid}}}}' "
            f"{shlex.quote(str(container))} 2>/dev/null")
        pid = (pid_out or '').strip()
        if pid_code != 0 or not pid.isdigit():
            continue
        out, _, code = ssh.run_sudo_command(
            f"nsenter -n -t {pid} curl -4 -s --max-time 8 "
            f"https://api.ipify.org")
        observed = (out or '').strip()
        if code == 0 and observed:
            return observed
    return None


def _iptables_bins(ssh):
    """Explicit iptables backend binaries. A plain `iptables` lookup can
    resolve to a different backend for the panel's non-login SSH shell
    than for an interactive root shell; naming the backends removes the
    guesswork. Both are written when present - the kernel consults both
    and the first NAT decision wins, so the rule works either way."""
    out, _, code = ssh.run_command(
        'command -v iptables-nft || true; command -v iptables-legacy || true')
    bins = [line.strip() for line in (out or '').split('\n') if line.strip()]
    return bins or ['iptables']


def _snat_rules_for(ssh, subnets):
    """Managed POSTROUTING SNAT rules: those sourced from inside any
    docker subnet, across every installed iptables backend. The panel
    owns the egress policy for container traffic, so a stale manual rule
    like -s 172.17.0.0/24 inside docker0's /16 is picked up too. Rules
    without -s (host-wide) are never touched. Live spec strings, usable
    for -D deletion."""
    pools = [ipaddress.ip_network(s) for s, _ in subnets]
    specs = set()
    for bin_name in _iptables_bins(ssh):
        out, _, code = ssh.run_sudo_command(
            f'{bin_name} -t nat -S POSTROUTING')
        if code != 0:
            continue
        for line in (out or '').split('\n'):
            line = line.strip()
            if not line.startswith('-A POSTROUTING') \
                    or '-j SNAT' not in line:
                continue
            match = re.search(r'-s (\S+) ', line)
            if not match:
                continue
            try:
                src = ipaddress.ip_network(match.group(1), strict=False)
            except ValueError:
                continue
            if any(src.subnet_of(pool) for pool in pools):
                specs.add(line[len('-A POSTROUTING '):].strip())
    return sorted(specs)


def _persist_egress(ssh, subnets, ip):
    """Boot-persistent re-application via a script + systemd oneshot unit
    on the server (netfilter-persistent may only save one iptables
    backend; the script is deterministic)."""
    rules = []
    for bin_name in _iptables_bins(ssh):
        for subnet, iface in subnets:
            rules.append(
                f'{bin_name} -t nat -C POSTROUTING -s {subnet} ! -o {iface} '
                f'-j SNAT --to-source {ip} 2>/dev/null || '
                f'{bin_name} -t nat -I POSTROUTING -s {subnet} ! -o {iface} '
                f'-j SNAT --to-source {ip}')
    script = ('#!/bin/sh' + chr(10)
              + '# Managed by Amnezia Web Panel: re-applies the egress SNAT'
              + chr(10) + (chr(10).join(rules) or 'true') + chr(10))
    unit = ('[Unit]' + chr(10)
            + 'Description=Amnezia Web Panel egress SNAT' + chr(10)
            + 'After=network-online.target' + chr(10)
            + 'Wants=network-online.target' + chr(10)
            + chr(10) + '[Service]' + chr(10)
            + 'Type=oneshot' + chr(10)
            + 'ExecStart=/opt/amnezia/egress-snat.sh' + chr(10)
            + chr(10) + '[Install]' + chr(10)
            + 'WantedBy=multi-user.target' + chr(10))
    ssh.run_sudo_command(
        'systemctl disable --now amnezia-egress-snat 2>/dev/null || true')
    ssh.upload_file_sudo(script, '/opt/amnezia/egress-snat.sh', mode=0o700)
    ssh.run_sudo_command('chmod +x /opt/amnezia/egress-snat.sh')
    ssh.upload_file_sudo(unit, '/etc/systemd/system/amnezia-egress-snat.service', mode=0o644)
    ssh.run_sudo_command('systemctl daemon-reload')
    ssh.run_sudo_command('systemctl enable amnezia-egress-snat')


def _clear_egress(ssh, subnets):
    """Remove the managed SNAT rules and the boot persistence."""
    bins = _iptables_bins(ssh)
    for spec in _snat_rules_for(ssh, subnets):
        for bin_name in bins:
            ssh.run_sudo_command(
                f'{bin_name} -t nat -D POSTROUTING ' + spec)
    ssh.run_sudo_command(
        'systemctl disable --now amnezia-egress-snat 2>/dev/null || true')
    ssh.run_sudo_command('rm -f /opt/amnezia/egress-snat.sh '
                         '/etc/systemd/system/amnezia-egress-snat.service')
    ssh.run_sudo_command('systemctl daemon-reload 2>/dev/null || true')


class Ipv4EgressRequest(BaseModel):
    ip: str = ''


class Ipv4IngressRequest(BaseModel):
    ip: str = ''


@app.get('/api/servers/{server_id}/ipv4/status', tags=["Servers"])
def api_ipv4_status(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        try:
            subnets = _docker_subnets(ssh)
            egress_ip = server.get('egress_ip') or ''
            probe_ip = _egress_container_probe(
                ssh, _egress_probe_containers(server))
            state = {
                'ingress_ip': server.get('ingress_ip') or '',
                'egress_ip': egress_ip,
                'subnets': [s for s, _ in subnets],
                'snat_rules': _snat_rules_for(ssh, subnets),
                'assigned': bool(egress_ip) and _ipv4_assigned(ssh, egress_ip),
                'egress_verified': bool(egress_ip) and _egress_verify(ssh, egress_ip),
                'container_egress_ip': probe_ip,
                'container_ok': bool(egress_ip) and probe_ip == egress_ip,
            }
        finally:
            ssh.disconnect()
        return state
    except Exception as e:
        logger.exception("Error reading the server IPv4 policy")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/ipv4/egress', tags=["Servers"])
async def api_ipv4_egress(request: Request, server_id: int,
                          req: Ipv4EgressRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    egress_token = None
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        egress_token = _aux_reserve(server_id, 'ipv4_egress')
        if not egress_token:
            return JSONResponse(
                {'error': 'Another operation is running on this server',
                 'code': 'operation_in_progress'}, status_code=409)
        server = data['servers'][server_id]
        ip = (req.ip or '').strip()
        ssh = get_ssh(server)
        ssh.connect()
        try:
            subnets = _docker_subnets(ssh)
            if not subnets:
                return JSONResponse(
                    {'error': 'no docker bridge networks found on this '
                              'server'}, status_code=409)
            if ip:
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    return JSONResponse({'error': 'Invalid IPv4 address'},
                                        status_code=400)
                if not _ipv4_assigned(ssh, ip):
                    return JSONResponse(
                        {'error': f'{ip} is not assigned to any interface '
                                  'of this server - the provider must '
                                  'deliver it first'}, status_code=409)
                if not _egress_verify(ssh, ip):
                    return JSONResponse(
                        {'error': f'{ip} does not egress: a curl bound to it '
                                  'did not report it back. Check with the '
                                  'provider that the address is routed'},
                        status_code=409)
            bins = _iptables_bins(ssh)
            for spec in _snat_rules_for(ssh, subnets):
                for bin_name in bins:
                    ssh.run_sudo_command(
                        f'{bin_name} -t nat -D POSTROUTING ' + spec)
            if ip:
                errors = []
                for bin_name in bins:
                    for subnet, iface in subnets:
                        _, err, code = ssh.run_sudo_command(
                            f'{bin_name} -t nat -I POSTROUTING -s {subnet} '
                            f'! -o {iface} -j SNAT --to-source {ip}')
                        if code != 0:
                            errors.append(
                                f'{bin_name} {subnet}: '
                                f'{(err or "").strip() or "iptables failed"}')
                landed = _snat_rules_for(ssh, subnets)
                if errors or not landed:
                    # A silently skipped rule would leave the exit policy
                    # half-applied - undo whatever landed and say so.
                    for spec in landed:
                        for bin_name in bins:
                            ssh.run_sudo_command(
                                f'{bin_name} -t nat -D POSTROUTING ' + spec)
                    return JSONResponse(
                        {'error': 'Failed to insert the SNAT rules: '
                                  + '; '.join(errors
                                              or ['rules did not persist'])},
                        status_code=409)
                observed = _egress_container_probe(
                    ssh, _egress_probe_containers(server))
                if observed is not None and observed != ip:
                    # The rules exist but the container path does not go
                    # through them - leave the server as it was.
                    for spec in _snat_rules_for(ssh, subnets):
                        for bin_name in bins:
                            ssh.run_sudo_command(
                                f'{bin_name} -t nat -D POSTROUTING ' + spec)
                    return JSONResponse(
                        {'error': f'The SNAT rules were inserted, but the '
                                  f'container still egresses as '
                                  f'{observed} instead of {ip} - rolled '
                                  'back. Check the host routing and '
                                  'docker networks'},
                        status_code=409)
                _persist_egress(ssh, subnets, ip)
            else:
                _clear_egress(ssh, subnets)
        finally:
            ssh.disconnect()
        server['egress_ip'] = ip or None
        save_data(data)
        return {'status': 'success', 'egress_ip': ip or None}
    except Exception as e:
        logger.exception("Error applying the egress IP")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        _aux_release(server_id, egress_token)


@app.post('/api/servers/{server_id}/ipv4/ingress', tags=["Servers"])
async def api_ipv4_ingress(request: Request, server_id: int,
                           req: Ipv4IngressRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ip = (req.ip or '').strip()
        if ip:
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                return JSONResponse({'error': 'Invalid IPv4 address'},
                                    status_code=400)
            ssh = get_ssh(server)
            ssh.connect()
            try:
                if not _ipv4_assigned(ssh, ip):
                    return JSONResponse(
                        {'error': f'{ip} is not assigned to any interface '
                                  'of this server - the provider must '
                                  'deliver it first'}, status_code=409)
            finally:
                ssh.disconnect()
        server['ingress_ip'] = ip or None
        save_data(data)
        return {'status': 'success', 'ingress_ip': ip or None,
                'applied': False}
    except Exception as e:
        logger.exception("Error saving the ingress IP")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/ipv4/ingress/recreate', tags=["Servers"])
async def api_ipv4_ingress_recreate(request: Request, server_id: int):
    """Recreate the supported VPN containers now, publishing their ports on
    the saved ingress address. Brief downtime."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    recreate_token = None
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        recreate_token = _aux_reserve(server_id, 'ingress_recreate')
        if not recreate_token:
            return JSONResponse(
                {'error': 'Another operation is running on this server',
                 'code': 'operation_in_progress'}, status_code=409)
        server = data['servers'][server_id]
        ingress_ip = (server.get('ingress_ip') or '').strip() or None
        ssh = get_ssh(server)
        ssh.connect()
        if ingress_ip and not _ipv4_assigned(ssh, ingress_ip):
            ssh.disconnect()
            return JSONResponse(
                {'error': f'{ingress_ip} is not assigned to any interface '
                          'of this server - the provider must deliver it '
                          'first'}, status_code=409)
        recreated = []
        try:
            awg_bases = ('awg', 'awg2', 'awg3', 'awg_legacy')
            for key in (server.get('protocols') or {}):
                base = protocol_base(key)
                if base in ('xray', 'naive'):
                    manager = get_protocol_manager(ssh, key)
                    await asyncio.to_thread(manager.recreate_container,
                                            ingress_ip=ingress_ip)
                    recreated.append(key)
                elif base in awg_bases:
                    manager = get_protocol_manager(ssh, key)
                    await asyncio.to_thread(manager.recreate_container,
                                            protocol_type=key,
                                            ingress_ip=ingress_ip)
                    recreated.append(key)
            if recreated:
                # A fresh xray container loses the panel-managed network
                # attachments - restore them (self-steal dest depends on
                # the shared network). AWG has no self-steal attachment.
                xray_containers = []
                for key in recreated:
                    if protocol_base(key) != 'xray':
                        continue
                    record = (server.get('protocols') or {}).get(key, {})
                    xray_containers.append(record.get('container_name')
                                           or get_protocol_manager(
                                               ssh, key).container_name)
                if xray_containers:
                    _ensure_selfsteal_network(ssh, xray_containers)
        finally:
            ssh.disconnect()
        return {'status': 'success', 'recreated': recreated,
                'ingress_ip': ingress_ip}
    except Exception as e:
        logger.exception("Error recreating containers for the ingress IP")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        _aux_release(server_id, recreate_token)


# ===== staged install operations (marketplace apps and protocols) =====
#
# Every long install (protocol, Smart Route, RKN Block) runs as a background
# task and reports the same staged progress the AWG plugin updater reports.
# There is deliberately no cancel: an interrupted install leaves the server in
# an unknown state, so it always runs to the end.
#
# Explicit step numbers per flow: the UI shows "step N of TOTAL" and the bar
# only moves when a stage boundary is crossed, never backwards.

PROTOCOL_INSTALL_STAGES = {'start': 1, 'docker': 2, 'host': 3, 'build': 4,
                           'run': 6, 'config': 8, 'firewall': 9, 'done': 10}
PROTOCOL_INSTALL_TOTAL = 10

SMARTROUTE_INSTALL_STAGES = {'start': 1, 'prepare': 2, 'script': 3,
                             'units': 4, 'activate': 5, 'download': 6,
                             'verify': 7, 'done': 8}
SMARTROUTE_INSTALL_TOTAL = 8

# The bundled installer runs these phases one by one over the same SSH session.
RKN_INSTALL_PHASES = ('preflight', 'packages', 'download', 'files',
                      'services', 'blocking', 'verify')
RKNBLOCK_INSTALL_STAGES = {'start': 1, 'preflight': 2, 'packages': 3,
                           'download': 4, 'files': 5, 'services': 6,
                           'blocking': 7, 'verify': 8, 'done': 9}
RKNBLOCK_INSTALL_TOTAL = 9

WARP_INSTALL_STAGES = {'start': 1, 'reuse': 2, 'sibling': 3, 'remote': 4,
                       'arch': 5, 'download': 6, 'register': 7,
                       'gateway': 8, 'profile': 9, 'handshake': 10,
                       'startsh': 11, 'done': 12}
WARP_INSTALL_TOTAL = 12

# A profile borrowed from another panel server: no download/register (and no
# arch probe), so it gets its own increasing sequence instead of being wedged
# into the install map.
WARP_IMPORT_STAGES = {'start': 1, 'source': 2, 'profile': 3, 'handshake': 4,
                      'startsh': 5, 'done': 6}
WARP_IMPORT_TOTAL = 6

XRAY_UPDATE_STAGES = {'start': 1, 'host': 2, 'version': 3, 'arch': 4,
                      'build': 5, 'verify': 6, 'swap': 7, 'check': 8, 'done': 9}
XRAY_UPDATE_TOTAL = 9

DIAG_SPEEDTEST_INSTALL_STAGES = {'start': 1, 'prepare': 2, 'download': 3,
                                 'extract': 4, 'install': 5, 'verify': 6,
                                 'done': 7}
DIAG_SPEEDTEST_INSTALL_TOTAL = 7
DIAG_LOSS_INSTALL_STAGES = {'start': 1, 'install': 2, 'verify': 3, 'done': 4}
DIAG_LOSS_INSTALL_TOTAL = 4
DIAG_INSTALL_FLOWS = {'speedtest': 'diag_speedtest', 'loss': 'diag_loss'}
DIAG_INSTALL_FLOW_SET = set(DIAG_INSTALL_FLOWS.values())

FLOW_STAGES = {
    'protocol': PROTOCOL_INSTALL_STAGES,
    'smartroute': SMARTROUTE_INSTALL_STAGES,
    'rknblock': RKNBLOCK_INSTALL_STAGES,
    'warp': WARP_INSTALL_STAGES,
    'warp_import': WARP_IMPORT_STAGES,
    'xray_update': XRAY_UPDATE_STAGES,
    'diag_speedtest': DIAG_SPEEDTEST_INSTALL_STAGES,
    'diag_loss': DIAG_LOSS_INSTALL_STAGES,
}
FLOW_TOTALS = {
    'protocol': PROTOCOL_INSTALL_TOTAL,
    'smartroute': SMARTROUTE_INSTALL_TOTAL,
    'rknblock': RKNBLOCK_INSTALL_TOTAL,
    'warp': WARP_INSTALL_TOTAL,
    'warp_import': WARP_IMPORT_TOTAL,
    'xray_update': XRAY_UPDATE_TOTAL,
    'diag_speedtest': DIAG_SPEEDTEST_INSTALL_TOTAL,
    'diag_loss': DIAG_LOSS_INSTALL_TOTAL,
}

INSTALL_OP_TTL = 60 * 60
INSTALL_OP_KEEP = 20
INSTALL_OP_LINE_LIMIT = 500
_INSTALL_OPS = {}
_INSTALL_ACTIVE = {}
_INSTALL_OPS_LOADED = {'done': False}
_INSTALL_OPS_IO_LOCK = threading.Lock()
_INSTALL_CLAIM_LOCK = threading.Lock()


def _install_stage_step(flow, stage):
    """(step, total) for a stage of this flow, or None for unknown stages."""
    steps = FLOW_STAGES.get(flow) or {}
    step = steps.get(stage)
    if step is None:
        return None
    return step, FLOW_TOTALS.get(flow) or max(steps.values())


def _install_ops_store_path():
    """Journal next to data.json; an install outlives a panel restart."""
    return os.path.join(os.path.dirname(DATA_FILE), 'install_ops.json')


def _install_ops_save():
    path = _install_ops_store_path()
    tmp = path + '.tmp'
    try:
        with _INSTALL_OPS_IO_LOCK:
            with open(tmp, 'w', encoding='utf-8') as handle:
                json.dump(list(_INSTALL_OPS.values()), handle, ensure_ascii=False)
            os.replace(tmp, path)
    except Exception:
        # Persistence is a convenience: never fail an install because the
        # journal file cannot be written.
        logger.warning("Cannot persist install operations", exc_info=True)


def _install_append_line(op, stage, text):
    """Append one operation line; diagnostics flows keep a bounded ring."""
    entry = {
        'ts': datetime.now().isoformat(timespec='seconds'),
        'stage': stage,
        'text': text,
    }
    if op.get('flow') not in DIAG_INSTALL_FLOW_SET:
        op.setdefault('lines', []).append(entry)
        return entry
    lines = op.setdefault('lines', [])
    try:
        total = int(op.get('lines_total')) if op.get('lines_total') is not None \
            else len(lines)
    except (TypeError, ValueError, OverflowError):
        total = len(lines)
    lines.append(entry)
    total += 1
    op['lines_total'] = total
    limit = INSTALL_OP_LINE_LIMIT - 1
    if len(lines) > limit:
        del lines[:len(lines) - limit]
    return entry


def _install_ops_load():
    """Load the journal once, after the process that owned the SSH is gone.

    A stored 'running' operation is reported as failed/interrupted: the panel
    never claims an install finished when it did not.
    """
    if _INSTALL_OPS_LOADED['done']:
        return
    _INSTALL_OPS_LOADED['done'] = True
    path = _install_ops_store_path()
    try:
        with open(path, encoding='utf-8') as handle:
            stored = json.load(handle)
    except Exception:
        return
    if not isinstance(stored, list):
        return
    changed = False
    for op in stored:
        if not isinstance(op, dict) or not op.get('id'):
            continue
        if op.get('flow') in DIAG_INSTALL_FLOW_SET and op.get('lines_total') is None:
            op['lines_total'] = len(op.get('lines') or [])
        if op.get('state') == 'running':
            changed = True
            op['state'] = 'failed'
            op['error'] = {
                'code': 'interrupted',
                'message': 'the panel restarted during the installation; '
                           'check the server state',
            }
            _install_append_line(
                op, 'error',
                'panel restarted before the installation finished')
            op['stage'] = 'error'
            op['finished_at'] = datetime.now().isoformat(timespec='seconds')
            op['finished_ts'] = datetime.now().timestamp()
        _INSTALL_OPS[op['id']] = op
    _install_ops_prune()
    if changed:
        _install_ops_save()


def _install_ops_prune():
    now = datetime.now().timestamp()
    for op_id, op in list(_INSTALL_OPS.items()):
        if op.get('finished_ts') and now - op['finished_ts'] > INSTALL_OP_TTL:
            _INSTALL_OPS.pop(op_id, None)
    if len(_INSTALL_OPS) > INSTALL_OP_KEEP:
        finished = sorted(
            (op for op in _INSTALL_OPS.values() if op.get('finished_ts')),
            key=lambda op: op['finished_ts'],
        )
        for op in finished[:max(0, len(_INSTALL_OPS) - INSTALL_OP_KEEP)]:
            _INSTALL_OPS.pop(op['id'], None)


def op_create(server_id, flow, total=None, **extra):
    """Register a running install and persist it before any work starts."""
    _install_ops_load()
    _install_ops_prune()
    op = {
        'id': uuid.uuid4().hex,
        'server_id': server_id,
        'flow': flow,
        'state': 'running',
        'stage': 'start',
        'lines': [],
        'result': None,
        'error': None,
        'step': 0,
        'total': total or FLOW_TOTALS.get(flow) or 10,
        'percent': 0,
        'started_at': datetime.now().isoformat(timespec='seconds'),
    }
    if extra:
        op.update(extra)
    if flow in DIAG_INSTALL_FLOW_SET:
        op.setdefault('started_ts', int(time.time()))
        op.setdefault('lines_total', 0)
    _INSTALL_OPS[op['id']] = op
    _INSTALL_ACTIVE[(server_id, flow)] = op['id']
    _install_ops_save()
    return op


def op_log(op, stage, message):
    """Append a detail line, advance the stage and mirror it to the panel log."""
    text = str(message)[-2000:]
    if op.get('flow') in DIAG_INSTALL_FLOW_SET:
        _install_append_line(op, stage, text)
    else:
        op.setdefault('lines', []).append({
            'ts': datetime.now().isoformat(timespec='seconds'),
            'stage': stage,
            'text': text,
        })
    mapped = _install_stage_step(op.get('flow'), stage)
    if mapped:
        step, total = mapped
        op['stage'] = stage
        if step > op.get('step', 0):
            op['step'] = step
            op['total'] = total
            op['percent'] = int(round(step * 100.0 / total))
            if op.get('state') == 'running':
                # 100% is terminal-only (op_finish): the last stage can
                # already map to step == total while still running.
                op['percent'] = min(op['percent'], 99)
    logger.info("install %s server %s stage %s: %s",
                op.get('flow'), op.get('server_id'), stage, text[:300])
    _install_ops_save()


def op_finish(op, state, result=None, error=None):
    op['state'] = state
    op['result'] = result
    op['error'] = error
    op['finished_at'] = datetime.now().isoformat(timespec='seconds')
    op['finished_ts'] = datetime.now().timestamp()
    if state == 'success':
        op['percent'] = 100
        op['step'] = op.get('total', 0)
        op['stage'] = 'done'
    else:
        op['stage'] = 'error'
    active_key = (op.get('server_id'), op.get('flow'))
    if _INSTALL_ACTIVE.get(active_key) == op.get('id'):
        _INSTALL_ACTIVE.pop(active_key, None)
    _install_ops_save()


def _install_op_for_protocol(server_id, protocol):
    """Newest operation of a protocol on one server.

    A concrete instance key ("awg3__2") matches only itself. A base request
    ("awg3") also matches instances derived from it: a new instance is
    polled by the base name, because the panel only learns its key
    ("awg3__6") from the install response, not from the request.
    """
    allow_base = '__' not in str(protocol or '')
    base = protocol_base(protocol)
    for op in reversed(list(_INSTALL_OPS.values())):
        if op.get('server_id') != server_id:
            continue
        op_protocol = op.get('protocol')
        if not op_protocol:
            continue
        if op_protocol == protocol:
            return op
        if allow_base and protocol_base(op_protocol) == base:
            return op
    return None


def _install_op_payload(op, offset=0):
    """Poll payload shared by every install flow."""
    lines = op.get('lines') or []
    offset = max(0, offset)
    percent = op.get('percent', 0)
    if op.get('state') == 'running':
        # Operations restored from disk may carry a pre-fix 100%.
        percent = min(percent, 99)
    return {
        'operation_id': op['id'],
        'flow': op.get('flow'),
        'state': op.get('state'),
        'step': op.get('step', 0),
        'total': op.get('total', 0),
        'percent': percent,
        'result': op.get('result'),
        'error': op.get('error'),
        'started_at': op.get('started_at'),
        'finished_at': op.get('finished_at'),
        'lines': lines[offset:],
        'next_offset': len(lines),
    }


def _install_op_of_server(op_id, server_id):
    """Operation by id, only when it belongs to this server and uid."""
    op = _INSTALL_OPS.get(op_id)
    if not op or op.get('server_id') != server_id:
        return None
    if op.get('server_uid') is not None:
        try:
            servers = load_data().get('servers') or []
            if not (isinstance(server_id, int) and 0 <= server_id < len(servers)):
                return None
            server = servers[server_id]
            current_uid = str(server.get('uid') or server.get('host') or server_id)
            if str(op.get('server_uid')) != current_uid:
                return None
        except Exception:
            return None
    return op


def _install_running(server_id):
    """True while an install or an AWG plugin update holds this server.

    Registries are process-local: this guard stops the common case, not a
    host whose install was started by another panel process.
    """
    _install_ops_load()
    if server_id in _AUX_OPS:
        return True
    for op in list(_INSTALL_OPS.values()):
        if (op.get('server_id') == server_id
                and op.get('state') in ('running', 'starting')):
            return True
    for (active_server, _flow) in list(_INSTALL_ACTIVE):
        if active_server == server_id:
            return True
    for key in list(_awg_plugin_active):
        if key[0] == server_id:
            return True
    return False


def _claim_install_operation(server_id, flow, total, protocol=None):
    """Атомарно занять install-операцию и сохранить её журнал."""
    with _INSTALL_CLAIM_LOCK:
        if _install_running(server_id):
            return None, 'operation_in_progress'
        op = op_create(server_id, flow, total)
        if protocol is not None:
            op['protocol'] = protocol
            _install_ops_save()
        return op, None


def _claim_awg_plugin_operation(server_id, component, total):
    """Атомарно занять обновление AWG-плагина в его собственном реестре."""
    with _INSTALL_CLAIM_LOCK:
        _awg_plugin_load()
        _awg_plugin_prune()
        if _install_running(server_id):
            return None, 'operation_in_progress'
        op_id = uuid.uuid4().hex
        op = {
            'id': op_id,
            'server_id': server_id,
            'component': component,
            'target': None,
            'state': 'running',
            'lines': [],
            'result': None,
            'error': None,
            'cancel_requested': False,
            'step': 0,
            'total': total,
            'percent': 0,
            'started_at': datetime.now().isoformat(timespec='seconds'),
        }
        _awg_plugin_ops[op_id] = op
        _awg_plugin_active[(server_id, component)] = op_id
        _awg_plugin_save()
        return op, None


# Short operations (IPv4 egress, ingress recreate, Docker restart) check
# _install_running but used to register nothing themselves: an install could
# start right after their check. They now reserve the server under the same
# claim lock for as long as they hold their own resource, so every claim sees
# them and they see every claim.
_AUX_OPS = {}


def _aux_reserve(server_id, kind):
    """Atomically reserve a server for a short operation.

    Returns an owner token, or None when the server is busy. Only the token
    can release the reservation, so a request that failed to reserve can never
    drop the reservation held by another request of the same kind.
    """
    with _INSTALL_CLAIM_LOCK:
        if _install_running(server_id):
            return None
        token = uuid.uuid4().hex
        _AUX_OPS[server_id] = {'kind': kind, 'token': token}
        return token


def _aux_release(server_id, token):
    if not token:
        return
    with _INSTALL_CLAIM_LOCK:
        entry = _AUX_OPS.get(server_id)
        if entry and entry.get('token') == token:
            _AUX_OPS.pop(server_id, None)


@app.get('/api/servers/{server_id}/install/progress', tags=["Protocols"])
def api_install_progress(request: Request, server_id: int,
                         protocol: str | None = None,
                         operation_id: str | None = None, offset: int = 0):
    """Poll one install operation by id, or the last one of a protocol."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _install_ops_load()
    if operation_id:
        op = _install_op_of_server(operation_id, server_id)
        if not op:
            return JSONResponse({'error': 'Installation not found',
                                 'code': 'install_not_found'},
                                status_code=404)
        payload = _install_op_payload(op, offset)
        payload['stage'] = op.get('stage')
        if op.get('protocol'):
            payload['protocol'] = op.get('protocol')
        return payload
    if not protocol:
        return JSONResponse({'error': 'protocol or operation_id is required'},
                            status_code=400)
    op = _install_op_for_protocol(server_id, protocol)
    if not op:
        return JSONResponse({'error': 'Installation not found', 'code': 'install_not_found'},
                            status_code=404)
    payload = _install_op_payload(op, offset)
    payload['protocol'] = protocol
    payload['stage'] = op.get('stage')
    return payload


@app.post('/api/servers/{server_id}/install', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_install_protocol(request: Request, server_id: int, req: InstallProtocolRequest):
    # Second line of defence: the role middleware already refuses support
    # writes, and the strict check also pins Host/Origin on this dangerous route.
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    op = None
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        if not is_valid_protocol(req.protocol):
            return JSONResponse({'error': 'Invalid protocol type'}, status_code=400)
        op, claim_error = _claim_install_operation(
            server_id, 'protocol', PROTOCOL_INSTALL_TOTAL, protocol=req.protocol)
        if claim_error:
            return JSONResponse(
                {'error': 'A protocol installation is already running on this server',
                 'code': 'install_in_progress'},
                status_code=409)

        server = data['servers'][server_id]
        if 'protocols' not in server:
            server['protocols'] = {}
        base_protocol = protocol_base(req.protocol)
        if req.install_another:
            if base_protocol not in MULTI_INSTANCE_PROTOCOLS:
                message = 'Multiple instances are not supported for this protocol yet'
                op_log(op, 'error', message)
                op_finish(op, 'failed', error={'code': 'install_failed',
                                               'message': message})
                return JSONResponse({'error': message}, status_code=400)
            install_protocol = next_protocol_key(server.get('protocols', {}), base_protocol)
        else:
            install_protocol = req.protocol
        op['protocol'] = install_protocol
        _install_ops_save()
        install_base = protocol_base(install_protocol)
        warp_record = warp_proto_record(warp_state_store.load(), server.get('uid'),
                                        install_protocol)
        if (warp_record.get('warp') or {}).get('registered') \
                or warp_link(warp_record):
            # A registered/linked instance must be unlinked before reinstall:
            # a fresh container would silently lose its WARP state.
            raise SrvWarpError('srv_warp_registered_unlink_first', 409)
        # A reinstalled entry keeps its exit link and is re-linked below
        previous_link = None
        # Preserve the instance's public endpoint and naming on reinstall.
        previous_record = (server.get('protocols') or {}).get(install_protocol) or {}
        previous_instance_options = {
            key: previous_record[key]
            for key in ('public_host', 'public_port', 'custom_name', 'config_name_template')
            if previous_record.get(key)
        }
        # Reinstalling an instance is not the same as adding one: an instance a
        # user deliberately left unlinked must not be linked behind their back.
        reinstall = install_protocol in (server.get('protocols') or {})

        # SOCKS5: HTTP-листенер и его порт. Новый UI присылает поля явно;
        # старый клиент их не знает — тогда сохраняем прежнее состояние,
        # чтобы переустановка не выключила HTTP молча.
        socks_http_enabled = False
        socks_http_port = None
        if install_base == 'socks5':
            if req.socks5_http_enabled is None:
                socks_http_enabled = _proxy_bool(previous_record.get('http_enabled'))
            else:
                socks_http_enabled = _proxy_bool(req.socks5_http_enabled)
            socks_http_port = str(req.socks5_http_port or '').strip() \
                or str(previous_record.get('http_port') or '').strip() or None
            if socks_http_enabled and not socks_http_port:
                socks_http_port = str(PROXY_DEFAULT_HTTP_PORT)
        if install_base in AWG_PROTOCOLS:
            previous_link = ((server.get('protocols') or {}).get(install_protocol) or {}).get('exit_link')

        awg_special_junk = awg_special_junk_from(req) if install_base in AWG_PROTOCOLS else None
        if awg_special_junk is not None:
            # Reject a malformed packet before touching the server.
            try:
                normalize_special_junk(awg_special_junk)
            except ValueError as e:
                op_log(op, 'error', str(e))
                op_finish(op, 'failed', error={'code': 'install_failed',
                                               'message': str(e)})
                return JSONResponse({'error': str(e)}, status_code=400)
        # Masking domain of the generated I1. Empty means "pick at random":
        # the manager still generates a per-instance packet, so an install
        # that never opened the I1 block cannot inherit the shared default.
        i1_domain = None
        if install_base in AWG_PROTOCOLS:
            try:
                i1_domain = awg_i1_domain_from(req.awg_i1_domain, req.awg_i1_pool)
            except ValueError as e:
                op_log(op, 'error', str(e))
                op_finish(op, 'failed', error={'code': 'bad_i1_domain',
                                               'message': str(e)})
                return JSONResponse({'error': str(e), 'code': 'bad_i1_domain'},
                                    status_code=400)

        ssh = await asyncio.to_thread(get_ssh, server)
        await asyncio.to_thread(ssh.connect)

        # Validate the requested ports before touching Docker: a busy port
        # otherwise fails mid-install with a half-created broken container.
        # SOCKS5 проверяет оба листенера: SOCKS5 и, если включён, HTTP.
        transport = INSTALL_PORT_TRANSPORT.get(install_base)
        ports_to_check = []
        if transport and req.port:
            ports_to_check.append((str(req.port), transport))
        if install_base == 'socks5' and socks_http_enabled and socks_http_port:
            ports_to_check.append((str(socks_http_port), 'tcp'))
        if install_base == 'naive':
            ports_to_check.append(('80', 'tcp'))
        if install_base == 'socks5':
            # Переустановка поверх своего же порта: его держит наш контейнер,
            # и get_used_ports покажет docker-proxy. Это не конфликт.
            own_ports = {
                str(previous_record.get('port') or ''),
                str(previous_record.get('http_port') or ''),
            }
            ports_to_check = [(port, transport_name)
                              for port, transport_name in ports_to_check
                              if port not in own_ports]
        if install_base == 'naive' and reinstall:
            own_ports = {str(previous_record.get('port') or ''), '80'}
            ports_to_check = [(port, transport_name)
                              for port, transport_name in ports_to_check
                              if port not in own_ports]
        if ports_to_check:
            used = await asyncio.to_thread(get_used_ports, ssh)
            for port, proto in ports_to_check:
                owner = used.get(proto, {}).get(port)
                if owner:
                    message = (f'Port {port}/{proto} is already used by {owner}. '
                               f'Choose another port.')
                    op_log(op, 'error', message)
                    op_finish(op, 'failed', error={'code': 'install_failed',
                                                   'message': message})
                    return JSONResponse({'error': message}, status_code=400)

        op_log(op, 'start', f"installing {protocol_display_name(install_protocol)} "
                            f"on {server.get('name') or server.get('host') or server_id}")
        op_log(op, 'docker', 'checking Docker on the server')
        docker_install_log = await asyncio.to_thread(
            ensure_docker_installed, ssh,
            on_line=lambda line: op_log(op, 'docker', line))
        if docker_install_log:
            for line in str(docker_install_log).splitlines():
                op_log(op, 'docker', line)
        else:
            op_log(op, 'docker', 'Docker is already installed')
        manager = get_protocol_manager(ssh, install_protocol)

        # IPv6 for the new instance: AWG_IPV6 overrides the server preference,
        # otherwise the preference and auto-detection keep the legacy
        # behaviour. An instance that is about to be linked to the default
        # exit node must stay IPv4-only.
        default_uid = ((data.get('settings', {}).get('exit_nodes') or {}).get('default_exit_uid') or '').strip()
        will_link_default = install_base in AWG_PROTOCOLS and should_link_default_exit(
            default_uid, server.get('uid'), True, reinstall, previous_link)
        ipv6_pref = server.get('ipv6_new_instances')
        env_pref = (os.environ.get('AWG_IPV6') or 'auto').strip().lower()
        if env_pref == 'off':
            ipv6_pref = False
        elif env_pref == 'on':
            ipv6_pref = True
        # An exit link cannot carry IPv6: exit0.conf allows only 0.0.0.0/0 and
        # its kill-switch blackholes ::/0. A reinstall that inherits a link
        # must therefore inherit IPv4-only too, even with AWG_IPV6=on.
        carries_exit_link = bool(previous_link) and install_base in AWG_PROTOCOLS
        forced_ipv6_off = False
        if (will_link_default or carries_exit_link) and ipv6_pref is not False:
            ipv6_pref = False
            forced_ipv6_off = True
        # IPv6 is an AWG-only instance property: the preference never reaches
        # the install call of any other protocol, and only AWGManager knows how
        # to probe Docker for it. Probing unconditionally crashed installs of
        # telemt / socks5 / xray / exit nodes with
        # "'<Manager>' object has no attribute '_docker_ipv6_info'" whenever the
        # server preference was "on" or AWG_IPV6=on.
        if ipv6_pref is True and env_pref != 'off' and install_base in AWG_PROTOCOLS:
            docker_info = await asyncio.to_thread(manager._docker_ipv6_info)
            if not docker_info.get('ipv6_enabled'):
                ssh.disconnect()
                message = ('Docker IPv6 is not enabled on this host. '
                           'Apply the Docker IPv6 settings first.')
                op_log(op, 'docker', message)
                op_finish(op, 'failed', error={'code': 'docker_pending',
                                               'message': message})
                return JSONResponse({'error': message, 'code': 'docker_pending'},
                                    status_code=409)

        # Pass parameters to installer
        install_kwargs = None
        if install_base == 'telemt':
            install_args = ()
            install_kwargs = dict(
                protocol_type=install_protocol,
                port=req.port,
                tls_emulation=req.tls_emulation if req.tls_emulation is not None else True,
                tls_domain=req.tls_domain,
                max_connections=req.max_connections if req.max_connections is not None else 0,
                public_host=previous_instance_options.get('public_host'),
                public_port=previous_instance_options.get('public_port'),
            )
        elif install_base == 'xray':
            install_args = ()
            install_kwargs = dict(
                port=req.port,
                transport=req.xray_transport or 'tcp',
                site_name=(req.xray_domain or '').strip() or 'yahoo.com',
                ingress_ip=(server.get('ingress_ip') or None),
                vless_encryption=req.xray_vless_encryption,
            )
        elif install_base == 'wireguard':
            install_args = ()
            install_kwargs = dict(port=req.port)
        elif install_base == 'socks5':
            install_args = ()
            # Переустановка не теряет учётки: они уже лежат в записи сервера.
            socks_accounts = [a for a in (previous_record.get('accounts') or [])
                              if isinstance(a, dict)]
            if not socks_accounts:
                try:
                    socks_account = proxy_normalize_account({
                        'name': str(req.socks5_username or '').strip() or 'Proxy',
                        'login': req.socks5_username,
                        'password': req.socks5_password,
                        'type': 'both' if socks_http_enabled else 'socks5',
                        'enabled': True,
                    })
                except ValueError as e:
                    ssh.disconnect()
                    op_log(op, 'error', str(e))
                    op_finish(op, 'failed', error={'code': 'install_failed',
                                                   'message': str(e)})
                    return JSONResponse({'error': str(e)}, status_code=400)
                socks_accounts = [proxy_assign_counters([], socks_account)]
            # Переустановка HTTP-only инстанса не должна поднимать SOCKS:
            # тип листенера переживает переустановку, как и учётки.
            socks_listener_enabled = _proxy_bool(
                previous_record.get('socks_enabled'), True)
            install_kwargs = dict(
                protocol_type=install_protocol,
                port=req.port,
                username=req.socks5_username,
                password=req.socks5_password,
                http_port=socks_http_port if socks_http_enabled else None,
                http_enabled=socks_http_enabled,
                accounts=socks_accounts,
                socks_enabled=socks_listener_enabled,
            )
        elif install_base == 'adguard':
            install_args = ()
            install_kwargs = dict(
                protocol_type='adguard',
                mode=req.adguard_mode or 'sidebyside',
                web_port=req.adguard_web_port,
                expose_web=bool(req.adguard_expose_web),
                dns_port=req.port,
                dot_port=req.adguard_dot_port,
                doh_port=req.adguard_doh_port,
                expose_dns=bool(req.adguard_expose_dns),
                expose_dot=bool(req.adguard_expose_dot),
                expose_doh=bool(req.adguard_expose_doh),
            )
        elif install_base == 'naive':
            install_args = ()
            install_kwargs = dict(
                protocol_type='naive',
                port=req.port,
                domain=req.naive_domain,
                email=req.naive_email,
                ingress_ip=(server.get('ingress_ip') or None),
            )
        elif install_base == 'nginx':
            install_args = ()
            install_kwargs = dict(
                protocol_type='nginx',
                port=req.port,
                domain=req.nginx_domain,
                email=req.nginx_email,
            )
        elif install_base == 'exit':
            install_args = ()
            install_kwargs = dict(
                protocol_type='exit',
                port=req.port,
                subnet=req.exit_subnet,
                obfuscation=bool(req.exit_obfuscation),
                # None = auto: 3.1 when the kernel module supports it.
                awg3=req.exit_awg3,
            )
        elif install_base in AWG_PROTOCOLS:
            install_args = (install_protocol,)
            install_kwargs = dict(
                port=req.port,
                mtu=req.awg_mtu,
                dns=join_dns(req.awg_dns1, req.awg_dns2),
                special_junk=awg_special_junk,
                dns6=req.awg_dns6,
                ipv6_preference=ipv6_pref,
                i1_domain=i1_domain,
                i1_pool=(req.awg_i1_pool or '').strip().lower() or None,
            )
        else:
            install_args = (install_protocol,)
            install_kwargs = dict(port=req.port)
        op_log(op, 'host', 'preparing the host and building the container')
        if install_base in AWG_PROTOCOLS:
            install_kwargs['progress'] = (
                lambda stage, message, percent=None: op_log(op, stage, message))
        result = await asyncio.to_thread(manager.install_protocol, *install_args, **install_kwargs)

        if not isinstance(result, dict):
            result = {'status': 'success', 'message': str(result)}
        if forced_ipv6_off and server.get('ipv6_new_instances') is not False:
            result.setdefault('log', []).append(
                "! IPv6 is off for this instance: it will be linked to the default exit node.")
        if docker_install_log:
            result.setdefault('log', [])
            result['log'].insert(0, docker_install_log)
        if result.get('status') == 'error' or result.get('error'):
            ssh.disconnect()
            message = result.get('message') or result.get('error') or 'Installation failed'
            op_log(op, 'build', f"installation failed: {message}")
            op_finish(op, 'failed', error={'code': 'install_failed', 'message': message})
            return JSONResponse({'error': message}, status_code=400)

        op_log(op, 'run', 'the container is running')
        proto_record = {
            'installed': True,
            'port': req.port,
            'awg_params': result.get('awg_params', {}),
        }
        if result.get('mtu'):
            proto_record['mtu'] = result['mtu']
        if result.get('dns'):
            proto_record['dns'] = result['dns']
        if install_base == 'adguard':
            proto_record['mode'] = result.get('mode')
            proto_record['internal_ip'] = result.get('internal_ip')
            proto_record['web_port'] = result.get('web_port')
            proto_record['expose_web'] = result.get('expose_web')
        if install_base == 'socks5':
            # Настройки инстанса переживают переустановку: порты берём из
            # запроса, остальное — из прежней записи.
            proto_record['port'] = str(req.port)
            proto_record['http_port'] = str(socks_http_port or '')
            proto_record['http_enabled'] = socks_http_enabled
            proto_record['dns_servers'] = previous_record.get('dns_servers') \
                or list(PROXY_DEFAULT_DNS)
            proto_record['maxconn'] = previous_record.get('maxconn')
            proto_record['log_rotate_days'] = previous_record.get('log_rotate_days') \
                or PROXY_DEFAULT_LOG_ROTATE_DAYS
            proto_record['log_format'] = previous_record.get('log_format') \
                or PROXY_DEFAULT_LOG_FORMAT
            proto_record['accounts'] = socks_accounts
            proto_record['socks_enabled'] = socks_listener_enabled
            # Счётчики квоты живут в state/ и переживают пересоздание
            # контейнера: без counter_seq удалённые номера выдались бы снова.
            if previous_record.get('counter_seq') is not None:
                proto_record['counter_seq'] = previous_record['counter_seq']
        if install_base in ('nginx', 'naive'):
            proto_record['domain'] = result.get('domain')
            proto_record['email'] = result.get('email')
            proto_record['site_url'] = result.get('site_url')
        if install_base == 'exit':
            # req.port is canonical here: the request model rejects anything
            # that is not an integer in 1..65535, so the manager's own default
            # is only reachable by a direct manager call, not through the API.
            proto_record['port'] = result.get('port') or req.port
            proto_record['subnet'] = result.get('subnet')
            proto_record['public_key'] = result.get('public_key')
            proto_record['obfuscation'] = result.get('obfuscation')
            proto_record['protocol_version'] = result.get('protocol_version')
        proto_record['base_protocol'] = install_base
        proto_record['instance'] = protocol_instance(install_protocol)
        proto_record['display_name'] = protocol_display_name(install_protocol)
        proto_record['container_name'] = protocol_container_name(install_protocol)
        if previous_link:
            proto_record['exit_link'] = previous_link
        proto_record.update(previous_instance_options)
        server['protocols'][install_protocol] = proto_record
        result['protocol'] = install_protocol
        result['base_protocol'] = install_base
        result['display_name'] = proto_record['display_name']
        result['container_name'] = proto_record['container_name']
        op_log(op, 'config', 'saving the panel record')
        save_data(data)
        _invalidate_ip_status(server.get('uid'))
        ssh.disconnect()
        if install_base not in AWG_PROTOCOLS:
            # Other installers do not stream; publish their collected log now.
            for line in (result.get('log') or []):
                if docker_install_log and line == docker_install_log:
                    continue
                op_log(op, 'config', line)
        op_log(op, 'firewall', 'finalizing exit-node links')
        link_log_len = len(result.get('log') or [])

        # A new AWG instance joins the default exit node, when one is set.
        if will_link_default:
            try:
                linked = await exit_link_svc.link(server_id, install_protocol, default_uid)
                result.setdefault('log', []).append(
                    f"Linked to the default exit node {linked['exit_link']['exit_name']}")
            except Exception as e:
                # the instance is installed either way; the link is an extra
                logger.warning(f"default exit link after install failed: {e}")
                result.setdefault('log', []).append(f"! Could not link to the default exit node: {e}")

        # Exit-node links survive reinstalls: bring them back now.
        if install_base == 'exit':
            for item in await exit_link_svc.relink_entries_for_exit(server.get('uid')):
                result.setdefault('log', []).append(
                    f"Re-linked {item['name']}/{item['protocol']}" if item['status'] == 'success'
                    else f"! Failed to re-link {item['name']}/{item['protocol']}: {item['error']}")
        elif previous_link:
            try:
                await exit_link_svc.relink_entry(server_id, install_protocol)
                result.setdefault('log', []).append(f"Re-linked to exit node {previous_link.get('exit_name')}")
            except Exception as e:
                logger.warning(f"re-link after reinstall failed: {e}")
                fresh = load_data()
                rec = (fresh['servers'][server_id].get('protocols') or {}).get(install_protocol) if 0 <= server_id < len(fresh['servers']) else None
                if rec and rec.get('exit_link'):
                    rec['exit_link']['stale'] = 'relink_failed'
                    save_data(fresh)
                result.setdefault('log', []).append(
                    f"! Could not re-link to exit node {previous_link.get('exit_name')}: {e}")
        for line in (result.get('log') or [])[link_log_len:]:
            op_log(op, 'firewall', line)
        op_log(op, 'done', 'installation complete')
        op_finish(op, 'success', {'protocol': install_protocol,
                                  'display_name': proto_record['display_name']})
        return result
    except InvalidPortError as e:
        logger.warning("Invalid install port: %s", e)
        if op is not None:
            op_log(op, 'error', f'invalid port: {e}')
            op_finish(op, 'failed', error={'code': 'install_port_invalid',
                                           'message': str(e)})
        return JSONResponse(
            {'error': str(e), 'code': 'install_port_invalid', 'field': 'port'},
            status_code=400)
    except XrayConfigRejected as e:
        # The core refused the configuration this install produced, so the
        # instance was never started: that is not an internal fault.
        logger.warning("Xray rejected the configuration while installing %s on server %s: %s",
                       install_protocol, server_id, e)
        if op is not None:
            op_log(op, 'build', f"installation failed: {e}")
            op_finish(op, 'failed', error={'code': 'install_failed', 'message': str(e)})
        return JSONResponse({'error': str(e)}, status_code=400)
    except SrvWarpError as e:
        if op is not None:
            op_log(op, 'error', str(e))
            op_finish(op, 'failed', error={'code': e.code, 'message': str(e)})
        raise
    except Exception as e:
        logger.exception("Error installing protocol")
        if op is not None:
            op_log(op, 'error', f"internal error: {e}")
            op_finish(op, 'failed', error={'code': 'internal_error', 'message': str(e)})
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/servers/{server_id}/socks5/credentials', tags=["Protocols"])
def api_socks5_get_credentials(request: Request, server_id: int, protocol: str = 'socks5'):
    """Return the current SOCKS5 port/username/password for the panel UI."""
    actor = _check_admin(request)
    if not actor or (isinstance(actor, dict) and actor.get('role') != 'admin'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocol = protocol if is_valid_protocol(protocol) and protocol_base(protocol) == 'socks5' else 'socks5'
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, protocol)
        creds = manager.get_credentials()
        ssh.disconnect()
        return {'status': 'success', **creds}
    except Exception as e:
        logger.exception("Error reading SOCKS5 credentials")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/socks5/credentials', tags=["Protocols"])
def api_socks5_update_credentials(request: Request, server_id: int, req: Socks5SettingsRequest):
    """Apply new SOCKS5 connection settings — regenerates the 3proxy config and
    reconciles the container (recreating it if the listening port changed)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocol = req.protocol if is_valid_protocol(req.protocol) and protocol_base(req.protocol) == 'socks5' else 'socks5'
        # Легаси-путь перегенерирует конфиг из прочитанных users, теряя ACL,
        # лимиты и квоты. Экземпляр с учётками в data.json правится только
        # через /proxy/accounts.
        record = (server.get('protocols') or {}).get(protocol) or {}
        if isinstance(record.get('accounts'), list) and record['accounts']:
            return JSONResponse(
                {'error': 'This instance is managed by the proxy accounts API; '
                          'edit accounts via /api/servers/%d/proxy/accounts.' % server_id},
                status_code=409)
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, protocol)
        result = manager.update_credentials(
            port=req.port, username=req.username, password=req.password
        )
        ssh.disconnect()
        # Persist the new port in the saved server record so the dashboard
        # shows the right value on next check without an SSH round-trip.
        if result.get('status') == 'success' and result.get('port'):
            srv_proto = server.setdefault('protocols', {}).setdefault(protocol, {})
            srv_proto['port'] = str(result['port'])
            srv_proto['installed'] = True
            srv_proto['base_protocol'] = protocol_base(protocol)
            srv_proto['instance'] = protocol_instance(protocol)
            srv_proto['display_name'] = protocol_display_name(protocol)
            srv_proto['container_name'] = protocol_container_name(protocol)
            save_data(data)
        return result
    except Exception as e:
        logger.exception("Error updating SOCKS5 credentials")
        return JSONResponse({'error': str(e)}, status_code=500)


# ===== API раздела «Прокси» (ТЗ_PROXY_ACCOUNTS 4.5) =====

class ProxyApplyError(Exception):
    """manager.apply вернул status=error: данные сервера не сохраняются."""


def _proxy_published_ports(ssh, containers=None):
    """Порты, которые публикуют контейнеры прокси этой панели.

    containers: точный набор имён контейнеров одного инстанса. Без него
    учитываются все прокси-контейнеры (обратная совместимость).
    """
    try:
        out, _, code = ssh.run_sudo_command(
            "docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null")
    except Exception:  # noqa: BLE001 — проверка порта не должна ронять запрос
        return set()
    if code != 0 or not isinstance(out, str) or not out:
        return set()
    ports = set()
    for line in out.splitlines():
        name, _, mapping = line.partition(' ')
        if containers is not None:
            if name not in containers:
                continue
        elif not name.startswith(('amnezia-socks5proxy', 'amnezia-httpproxy')):
            continue
        for part in mapping.split(','):
            match = re.search(r':(\d+)->', part)
            if match:
                ports.add(match.group(1))
    return ports


def _proxy_owned_containers(protocol):
    """Exactly the containers of one proxy instance, not the whole fleet.

    A port published by ANOTHER own instance is still a conflict: only the
    instance being edited may be exempt from its own busy-port check.
    """
    protocol = protocol or 'socks5'
    if protocol_base(protocol) != 'socks5':
        # Only proxy instances own proxy containers; anything else keeps the
        # conservative fleet-wide behaviour instead of matching a foreign set.
        protocol = 'socks5'
    index = protocol_instance(protocol)
    return {protocol_container_name(protocol),
            'amnezia-httpproxy' if index <= 1 else f'amnezia-httpproxy-{index}'}


def _proxy_busy_ports(ssh, ports, protocol=None):
    """Занятые tcp-порты, кроме публикаций редактируемого инстанса прокси."""
    used = (get_used_ports(ssh) or {}).get('tcp') or {}
    own_ports = _proxy_published_ports(
        ssh, _proxy_owned_containers(protocol) if protocol else None)
    busy = []
    for port in ports:
        if port in (None, ''):
            continue
        owner = used.get(str(port))
        if not owner:
            continue
        # docker-proxy/dockerd — это опубликованный порт контейнера. Свой
        # контейнер прокси не конфликт, чужой контейнер — конфликт.
        if owner in PROXY_DOCKER_HOLDERS and str(port) in own_ports:
            continue
        busy.append((str(port), owner))
    return busy


def _proxy_apply_accounts(server, record, accounts):
    """Применить учётки к работающему инстансу. Ошибка → ProxyApplyError."""
    settings, options = proxy_instance_settings({}, record)
    ssh = get_ssh(server)
    ssh.connect()
    try:
        manager = get_protocol_manager(ssh, 'socks5')
        result = manager.apply(
            accounts,
            int(settings['port']),
            http_port=int(settings['http_port']) if settings['http_port'] else None,
            http_enabled=bool(settings['http_enabled']),
            options=options,
            socks_enabled=bool(settings['socks_enabled']),
        )
    finally:
        ssh.disconnect()
    if not isinstance(result, dict) or result.get('status') != 'success':
        message = (result or {}).get('message') or 'Failed to apply proxy settings'
        raise ProxyApplyError(message)
    # Legacy-формат мигрирует в data.json только после успешного apply:
    # вызывающий эндпоинт сохранит запись, а при ошибке состояние не меняется.
    if record.get('log_format') != settings['log_format']:
        record['log_format'] = settings['log_format']
    return result


def _proxy_find_account(accounts, account_id):
    target = str(account_id or '').strip()
    for index, account in enumerate(accounts or []):
        if isinstance(account, dict) and str(account.get('id') or '') == target:
            return index
    return -1


def _proxy_require_record(server):
    """Запись socks5 установленного инстанса или None."""
    record = (server.get('protocols') or {}).get('socks5')
    if not isinstance(record, dict) or not record.get('installed'):
        return None
    return record


@app.get('/api/servers/{server_id}/proxy/status', tags=["Protocols"])
def api_proxy_status(request: Request, server_id: int, protocol: str = 'socks5'):
    """Инстанс прокси + список учёток с расходом и ключами.

    Для сервера без установленного прокси отвечает installed=false без SSH:
    новый сервер не должен падать и не должен ждать недоступный хост.
    """
    actor = _check_admin(request)
    # The answer carries account passwords and ready URL keys: admin only.
    if not actor or (isinstance(actor, dict) and actor.get('role') != 'admin'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocol = protocol if is_valid_protocol(protocol) \
            and protocol_base(protocol) == 'socks5' else 'socks5'
        record = (server.get('protocols') or {}).get(protocol)
        if not isinstance(record, dict):
            record = {}
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]

        if not record.get('installed'):
            return {
                'status': 'success',
                'installed': False,
                'container': {'running': False, 'image': '', 'version': ''},
                'socks_port': record.get('port'),
                'http_port': record.get('http_port'),
                'http_enabled': _proxy_bool(record.get('http_enabled')),
                'socks_enabled': _proxy_bool(record.get('socks_enabled'), True),
                'listener_type': proxy_listener_view(record),
                'dns_servers': record.get('dns_servers') or list(PROXY_DEFAULT_DNS),
                'maxconn': record.get('maxconn'),
                'log_rotate_days': record.get('log_rotate_days')
                or PROXY_DEFAULT_LOG_ROTATE_DAYS,
                'log_format': _normalize_proxy_log_format(
                    record.get('log_format')),
                'accounts': [proxy_account_view(server, protocol, account)
                             for account in accounts],
            }

        # Миграция старой одноучётной установки — при первом чтении статуса,
        # не в горячем пути /check (ТЗ 4.0).
        before = json.dumps(record.get('accounts') or [], sort_keys=True)
        ssh = get_ssh(server)
        ssh.connect()
        try:
            manager = get_protocol_manager(ssh, protocol)
            state = manager.get_server_status(protocol) or {}
            accounts = proxy_ensure_accounts(server, protocol, ssh=ssh)
            usage, activity = (manager.read_stats(accounts)
                               if accounts else ({}, {}))
        finally:
            ssh.disconnect()
        if json.dumps(record.get('accounts') or [], sort_keys=True) != before:
            save_data(data)

        return {
            'status': 'success',
            'installed': True,
            'container': {
                'running': bool(state.get('container_running')),
                'image': state.get('image') or '',
                'version': state.get('version') or '',
            },
            'socks_port': record.get('port') or state.get('port'),
            'http_port': record.get('http_port') or state.get('http_port'),
            'http_enabled': _proxy_bool(record.get('http_enabled')),
            'socks_enabled': _proxy_bool(record.get('socks_enabled'), True),
            'listener_type': proxy_listener_view(record),
            'dns_servers': record.get('dns_servers') or list(PROXY_DEFAULT_DNS),
            'maxconn': record.get('maxconn'),
            'log_rotate_days': record.get('log_rotate_days')
            or PROXY_DEFAULT_LOG_ROTATE_DAYS,
            'log_format': _normalize_proxy_log_format(
                record.get('log_format')),
            'accounts': [proxy_account_view(server, protocol, account, usage, activity)
                         for account in accounts],
        }
    except Exception as e:
        logger.exception("Error reading proxy status")
        return JSONResponse({'error': str(e)}, status_code=502)


@app.post('/api/servers/{server_id}/proxy/install', tags=["Protocols"])
def api_proxy_install(request: Request, server_id: int, req: ProxyInstallRequest):
    """Поставить/переустановить прокси-инстанс.

    Переустановка сохраняет учётки из записи сервера (ТЗ 4.0); первая
    установка создаёт одну учётку типа both (если HTTP включён) или socks5.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocols = server.setdefault('protocols', {})
        record = protocols.get('socks5')
        if not isinstance(record, dict):
            record = {}
        try:
            settings, _options = proxy_instance_settings(req.model_dump(exclude_unset=True), record)
        except ValueError as e:
            return JSONResponse({'error': str(e)}, status_code=400)

        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        if not accounts:
            try:
                account = proxy_normalize_account({
                    'name': str(req.username or '').strip() or 'Proxy',
                    'login': req.username,
                    'password': req.password,
                    'type': ('both' if (settings['socks_enabled']
                                        and settings['http_enabled'])
                             else ('http' if settings['http_enabled'] else 'socks5')),
                    'enabled': True,
                })
            except ValueError as e:
                return JSONResponse({'error': str(e)}, status_code=400)
            accounts = [proxy_assign_counters([], account)]

        ssh = get_ssh(server)
        ssh.connect()
        try:
            check_ports = []
            if settings['socks_enabled']:
                check_ports.append(settings['port'])
            if settings['http_enabled']:
                check_ports.append(settings['http_port'])
            busy = _proxy_busy_ports(ssh, check_ports, 'socks5')
            if busy:
                port, owner = busy[0]
                return JSONResponse(
                    {'error': f'Port {port}/tcp is already used by {owner}. '
                              f'Choose another port.'}, status_code=400)
            manager = get_protocol_manager(ssh, 'socks5')
            result = manager.install_protocol(
                protocol_type='socks5',
                port=settings['port'],
                username=accounts[0].get('login'),
                password=accounts[0].get('password'),
                http_port=int(settings['http_port']) if settings['http_port'] else None,
                http_enabled=bool(settings['http_enabled']),
                socks_enabled=bool(settings['socks_enabled']),
                accounts=accounts,
            )
        finally:
            ssh.disconnect()

        if not isinstance(result, dict):
            result = {'status': 'success', 'message': str(result)}
        if result.get('status') != 'success' or result.get('error'):
            message = result.get('message') or result.get('error') \
                or 'Proxy installation failed'
            return JSONResponse({'error': message}, status_code=400)

        record.update(settings)
        record['installed'] = True
        record['accounts'] = accounts
        record['base_protocol'] = 'socks5'
        record['instance'] = protocol_instance('socks5')
        record['display_name'] = protocol_display_name('socks5')
        record['container_name'] = protocol_container_name('socks5')
        protocols['socks5'] = record
        save_data(data)
        result['accounts'] = [proxy_account_view(server, 'socks5', account)
                              for account in accounts]
        return result
    except Exception as e:
        logger.exception("Error installing proxy")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/proxy/settings', tags=["Protocols"])
def api_proxy_settings(request: Request, server_id: int, req: ProxySettingsRequest):
    """Порты, DNS, лимит соединений и логи инстанса."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        try:
            settings, options = proxy_instance_settings(req.model_dump(exclude_unset=True), record)
        except ValueError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]

        # Занятость проверяем только у портов, которые реально меняются:
        # текущий порт держит наш же контейнер. Выключенный листенер порт
        # не занимает — его порт проверяем только при включении.
        check_ports = []
        socks_was_enabled = _proxy_bool(record.get('socks_enabled'), True)
        if settings['socks_enabled'] and (
                settings['port'] != str(record.get('port') or '')
                or not socks_was_enabled):
            check_ports.append(settings['port'])
        http_was_enabled = _proxy_bool(record.get('http_enabled'))
        if settings['http_enabled'] and (
                settings['http_port'] != str(record.get('http_port') or '')
                or not http_was_enabled):
            check_ports.append(settings['http_port'])

        ssh = get_ssh(server)
        ssh.connect()
        try:
            busy = _proxy_busy_ports(ssh, check_ports, 'socks5')
            if busy:
                port, owner = busy[0]
                return JSONResponse(
                    {'error': f'Port {port}/tcp is already used by {owner}. '
                              f'Choose another port.'}, status_code=400)
            manager = get_protocol_manager(ssh, 'socks5')
            result = manager.apply(
                accounts,
                int(settings['port']),
                http_port=int(settings['http_port']) if settings['http_port'] else None,
                http_enabled=bool(settings['http_enabled']),
                options=options,
                socks_enabled=bool(settings['socks_enabled']),
            )
        finally:
            ssh.disconnect()

        if not isinstance(result, dict) or result.get('status') != 'success':
            message = (result or {}).get('message') or 'Failed to apply proxy settings'
            return JSONResponse({'error': message}, status_code=400)

        record.update(settings)
        record['installed'] = True
        save_data(data)
        result['settings'] = settings
        return result
    except Exception as e:
        logger.exception("Error saving proxy settings")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/proxy/port-check', tags=["Protocols"])
def api_proxy_port_check(request: Request, server_id: int, req: ProxyPortCheckRequest):
    """Свободен ли порт: {free, holder, valid} для модалки настроек."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        port = _proxy_port(req.port, 'port')
    except ValueError as e:
        return JSONResponse({'error': str(e), 'free': False, 'holder': '',
                             'valid': False}, status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    ssh = None
    try:
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        scope = None
        if req.protocol:
            if protocol_base(req.protocol) != 'socks5':
                return JSONResponse({'error': 'protocol is not a proxy protocol'},
                                    status_code=400)
            scope = req.protocol
        busy = _proxy_busy_ports(ssh, [port], scope)
        holder = busy[0][1] if busy else ''
        return {'status': 'success', 'port': port, 'free': not holder,
                'holder': holder, 'valid': True}
    except Exception as e:
        logger.warning(f"Proxy port check on server {server_id} failed: {e}")
        return JSONResponse({'error': str(e)}, status_code=502)
    finally:
        if ssh is not None:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/proxy/accounts', tags=["Protocols"])
def api_proxy_create_account(request: Request, server_id: int,
                             req: ProxyAccountRequest):
    """Создать учётку: валидация → apply на сервере → сохранение."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        try:
            account = proxy_normalize_account(proxy_account_payload(req))
        except ValueError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        if any(str(a.get('login') or '') == account['login'] for a in accounts):
            return JSONResponse(
                {'error': f"Login {account['login']!r} is already used"},
                status_code=400)
        proxy_assign_counters(accounts, account, record)
        updated = accounts + [account]
        try:
            applied = _proxy_apply_accounts(server, record, updated)
        except ProxyApplyError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        record['accounts'] = updated
        save_data(data)
        return {'status': 'success',
                'account': proxy_account_view(server, 'socks5', account),
                'keys': proxy_account_keys(server, 'socks5', account),
                'log': applied.get('log') or []}
    except Exception as e:
        logger.exception("Error creating proxy account")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/proxy/accounts/{account_id}', tags=["Protocols"])
def api_proxy_update_account(request: Request, server_id: int, account_id: str,
                             req: ProxyAccountRequest):
    """Изменить учётку; пустое поле пароля генерирует новый пароль."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        index = _proxy_find_account(accounts, account_id)
        if index < 0:
            return JSONResponse({'error': 'Account not found'}, status_code=404)
        existing = accounts[index]
        try:
            account = proxy_normalize_account(proxy_account_payload(req),
                                              existing=existing)
        except ValueError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        if any(str(a.get('login') or '') == account['login']
               for position, a in enumerate(accounts) if position != index):
            return JSONResponse(
                {'error': f"Login {account['login']!r} is already used"},
                status_code=400)
        others = [a for position, a in enumerate(accounts) if position != index]
        proxy_assign_counters(others, account, record)
        updated = list(accounts)
        updated[index] = account
        try:
            applied = _proxy_apply_accounts(server, record, updated)
        except ProxyApplyError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        record['accounts'] = updated
        save_data(data)
        return {'status': 'success',
                'account': proxy_account_view(server, 'socks5', account),
                'keys': proxy_account_keys(server, 'socks5', account),
                'log': applied.get('log') or []}
    except Exception as e:
        logger.exception("Error updating proxy account")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.delete('/api/servers/{server_id}/proxy/accounts/{account_id}', tags=["Protocols"])
def api_proxy_delete_account(request: Request, server_id: int, account_id: str):
    """Удалить учётку; удаление последней разрешено (пустой users в конфиге)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        index = _proxy_find_account(accounts, account_id)
        if index < 0:
            return JSONResponse({'error': 'Account not found'}, status_code=404)
        updated = [a for position, a in enumerate(accounts) if position != index]
        try:
            applied = _proxy_apply_accounts(server, record, updated)
        except ProxyApplyError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        record['accounts'] = updated
        save_data(data)
        return {'status': 'success',
                'id': accounts[index].get('id'),
                'accounts': [proxy_account_view(server, 'socks5', account)
                             for account in updated],
                'log': applied.get('log') or []}
    except Exception as e:
        logger.exception("Error deleting proxy account")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/proxy/accounts/{account_id}/toggle',
          tags=["Protocols"])
def api_proxy_toggle_account(request: Request, server_id: int, account_id: str,
                             req: ProxyToggleRequest):
    """Включить/выключить учётку: disabled не попадает в users конфига."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        index = _proxy_find_account(accounts, account_id)
        if index < 0:
            return JSONResponse({'error': 'Account not found'}, status_code=404)
        account = dict(accounts[index])
        account['enabled'] = bool(req.enabled)
        updated = list(accounts)
        updated[index] = account
        try:
            applied = _proxy_apply_accounts(server, record, updated)
        except ProxyApplyError as e:
            return JSONResponse({'error': str(e)}, status_code=400)
        record['accounts'] = updated
        save_data(data)
        return {'status': 'success',
                'account': proxy_account_view(server, 'socks5', account),
                'keys': proxy_account_keys(server, 'socks5', account),
                'log': applied.get('log') or []}
    except Exception as e:
        logger.exception("Error toggling proxy account")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/servers/{server_id}/proxy/accounts/{account_id}/key',
         tags=["Protocols"])
def api_proxy_account_key(request: Request, server_id: int, account_id: str):
    """URL-ключи учётки; для both — socks5 и http."""
    actor = _check_admin(request)
    if not actor or (isinstance(actor, dict) and actor.get('role') != 'admin'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        record = _proxy_require_record(server)
        if record is None:
            return JSONResponse({'error': 'Proxy is not installed'}, status_code=400)
        accounts = [a for a in (record.get('accounts') or []) if isinstance(a, dict)]
        index = _proxy_find_account(accounts, account_id)
        if index < 0:
            return JSONResponse({'error': 'Account not found'}, status_code=404)
        account = accounts[index]
        return {'status': 'success', 'id': account.get('id'),
                'keys': proxy_account_keys(server, 'socks5', account)}
    except Exception as e:
        logger.exception("Error reading proxy account key")
        return JSONResponse({'error': str(e)}, status_code=500)


def _exit_manager_for(ssh):
    from managers.exit_manager import ExitManager
    return ExitManager(ssh)


@app.post('/api/servers/{server_id}/exit/peers', tags=["Protocols"])
def api_exit_peers(request: Request, server_id: int, req: ProtocolRequest):
    """Exit node endpoint data (public key, port, transit subnet, obfuscation)
    and its peers - the entry nodes linked to it - with live handshake and
    transfer counters."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            manager = _exit_manager_for(ssh)
            info = manager.get_info()
            peers = manager.list_peers()
        finally:
            ssh.disconnect()
        return {'status': 'success', 'info': info, 'peers': peers}
    except Exception as e:
        logger.exception("Error listing exit peers")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit/peers/add', tags=["Protocols"])
def api_exit_peer_add(request: Request, server_id: int, req: ExitPeerAddRequest):
    """Register a peer on the exit node by hand (a node not managed by this
    panel). Upserts by `peer_id`; returns the transit address, a fresh PSK and
    the exit's endpoint data for the peer's own WireGuard config."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not req.peer_id.strip() or not req.public_key.strip():
        return JSONResponse({'error': 'peer_id and public_key are required'}, status_code=400)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            manager = _exit_manager_for(ssh)
            peer = manager.add_peer(req.peer_id.strip(), req.name.strip() or req.peer_id.strip(),
                                    req.public_key.strip())
        finally:
            ssh.disconnect()
        return {'status': 'success', 'peer': peer}
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        logger.exception("Error adding exit peer")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit/peers/remove', tags=["Protocols"])
def api_exit_peer_remove(request: Request, server_id: int, req: ExitPeerRemoveRequest):
    """Drop a peer from the exit node by public key or by peer id."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not req.public_key.strip() and not req.peer_id.strip():
        return JSONResponse({'error': 'public_key or peer_id is required'}, status_code=400)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            manager = _exit_manager_for(ssh)
            removed = manager.remove_peer(public_key=req.public_key.strip() or None,
                                          peer_id=req.peer_id.strip() or None)
        finally:
            ssh.disconnect()
        return {'status': 'success', 'removed': removed}
    except Exception as e:
        logger.exception("Error removing exit peer")
        return JSONResponse({'error': str(e)}, status_code=500)


def _exit_link_error(e: ExitLinkError):
    return JSONResponse({'error': e.code, 'message': str(e)}, status_code=e.status_code)


def _smartroute_error(e: SmartRouteError):
    return JSONResponse({'error': e.code, 'message': str(e)}, status_code=e.status_code)


@app.get('/api/exit-nodes', tags=["Servers"])
def api_exit_nodes(request: Request):
    """Servers with an installed exit node, from data.json (no SSH)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return {'status': 'success', 'exit_nodes': exit_link_svc.list_exit_nodes(load_data())}


@app.post('/api/servers/{server_id}/exit-link', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_exit_link(request: Request, server_id: int, req: ExitLinkRequest):
    """Route all clients of an AWG instance through an exit node (by its
    server uid). Rolled back unless the exit answers within 15 s; `force`
    keeps the link anyway."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        server = data['servers'][server_id] if 0 <= server_id < len(data['servers']) else None
        if server is not None and srv_warp_ctx(server, req.protocol).get('active'):
            raise SrvWarpError('srv_warp_xor_conflict', 409)
        result = await exit_link_svc.link(server_id, req.protocol, req.exit_uid.strip(), force=bool(req.force))
        _invalidate_ip_status_for_server(server_id)
        return result
    except SrvWarpError:
        raise
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error linking to exit node")
        return JSONResponse({'error': str(e)}, status_code=500)


class ExitTransitVersionRequest(BaseModel):
    awg3: bool = True


@app.post('/api/exit-nodes/{exit_uid}/transit-version', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_exit_transit_version(request: Request, exit_uid: str,
                                   req: ExitTransitVersionRequest):
    """Switch an exit and every entry linked to it between the AWG 3.1 and 2.0
    transit parameter sets in place. Keys, PSKs, transit addresses and the peer
    list are preserved, so nothing has to be re-linked."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await exit_link_svc.set_transit_version(exit_uid.strip(), bool(req.awg3))
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error switching the transit AWG version")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/remove', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_exit_unlink(request: Request, server_id: int, req: ProtocolRequest):
    """Restore direct egress for an AWG instance and drop its peer on the exit."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        result = await exit_link_svc.unlink(server_id, req.protocol)
        _invalidate_ip_status_for_server(server_id)
        return result
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error unlinking from exit node")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/relink', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_exit_relink(request: Request, server_id: int, req: ProtocolRequest):
    """Re-establish an existing link (after a reinstall or a stale state)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        result = await exit_link_svc.relink_entry(server_id, req.protocol)
        _invalidate_ip_status_for_server(server_id)
        return result
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error re-linking to exit node")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/dns', tags=["Protocols"])
async def api_exit_link_dns(request: Request, server_id: int, req: ExitDnsRequest):
    """Resolve client DNS at the exit node instead of this one (requires
    AmneziaDNS on the exit)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        server = data['servers'][server_id] if 0 <= server_id < len(data['servers']) else None
        if server is not None and srv_warp_ctx(server, req.protocol).get('active'):
            raise SrvWarpError('srv_warp_xor_conflict', 409)
        return await exit_link_svc.set_dns_via_exit(server_id, req.protocol, req.enabled)
    except SrvWarpError:
        raise
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error switching the DNS route of an exit link")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/status', tags=["Protocols"])
async def api_exit_link_status(request: Request, server_id: int, req: ProtocolRequest):
    """Saved link plus live handshake/transfer, client MTU and IPv6 flags."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        payload = await exit_link_svc.status(server_id, req.protocol)
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error reading exit link status")
        return JSONResponse({'error': str(e)}, status_code=500)
    # Smart Route counters ride along best-effort: a probe failure must not
    # hide the whole link status.
    try:
        payload['smartroute'] = await smartroute_svc.counters(server_id, req.protocol)
    except Exception:
        logger.debug("smartroute counters unavailable for server %s %s",
                     server_id, req.protocol)
        payload['smartroute'] = None
    return payload


@app.post('/api/servers/{server_id}/exit-link/check-egress', tags=["Protocols"])
async def api_exit_link_check_egress(request: Request, server_id: int, req: ProtocolRequest):
    """Public IP the clients of this instance leave from, compared with the
    exit node address (two HTTP probes from inside the container)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await exit_link_svc.check_egress(server_id, req.protocol)
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error checking exit egress")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/failover', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_exit_link_failover(request: Request, server_id: int, req: ExitFailoverRequest):
    """Opt-in automatic failover for an AWG instance already linked to an
    exit node. Disabled by default; backups are addressed by server uid."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        payload = req.model_dump()
        protocol = payload.pop('protocol')
        fields = {key: value for key, value in payload.items()
                  if value is not None or key == 'enabled'}
        result = await exit_link_svc.configure_failover(server_id, protocol, **fields)
        _invalidate_ip_status_for_server(server_id)
        return result
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error saving exit failover settings")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/exit-link/failover/check', tags=["Protocols"])
async def api_exit_link_failover_check(request: Request, server_id: int, req: ProtocolRequest):
    """Run one failover health-check now (same work as the background tick)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        result = await exit_link_svc.tick_failover(server_id, req.protocol)
        data = load_data()
        try:
            entry, rec = exit_link_svc._entry(data, server_id, req.protocol)
        except ExitLinkError as e:
            return {**result, 'exit_failover': None, 'error': e.code}
        return {
            **result,
            'status': 'success',
            'exit_failover': exit_link_svc.failover_view(data, rec, entry.get('uid')),
        }
    except ExitLinkError as e:
        return _exit_link_error(e)
    except Exception as e:
        logger.exception("Error running exit failover check")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/install', tags=["Protocols"])
async def api_smartroute_install(request: Request, server_id: int):
    """Install the host-side Smart Route updater (lists + systemd timer).

    The install is phased and long, so it runs in the background and the page
    polls ``/smartroute/install/{operation_id}``.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        servers = data.get('servers') or []
        if not isinstance(server_id, int) or not 0 <= server_id < len(servers):
            return _smartroute_error(SmartRouteError('server_not_found',
                                                     'Server not found', 404))
        if (servers[server_id].get('smartroute') or {}).get('installed'):
            return JSONResponse(
                {'error': 'App is already installed; refresh its status',
                 'code': 'already_installed'},
                status_code=409)
        op, _claim_error = _claim_install_operation(
            server_id, 'smartroute', SMARTROUTE_INSTALL_TOTAL)
        if op is None:
            return JSONResponse(
                {'error': 'Smart Route installation is already running',
                 'code': 'install_in_progress'},
                status_code=409)
        asyncio.create_task(_run_smartroute_install(op['id'], server_id))
        return {'operation_id': op['id']}
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error installing Smart Route")
        return JSONResponse({'error': str(e)}, status_code=500)


async def _run_smartroute_install(op_id, server_id):
    """Background worker: every phase line becomes a progress line + log line."""
    op = _INSTALL_OPS.get(op_id)
    if not op:
        return
    try:
        op_log(op, 'start', 'Smart Route installation started')
        await smartroute_svc.install(
            server_id,
            progress=lambda stage, line: op_log(op, stage, line),
        )
        op_finish(op, 'success', result={'status': 'success'})
    except SmartRouteError as e:
        logger.warning("Smart Route install failed: %s (%s)", e, e.code)
        op_finish(op, 'failed', error={'code': e.code, 'message': str(e)})
    except Exception as e:
        logger.exception("Smart Route install failed")
        op_finish(op, 'failed',
                  error={'code': 'internal_error', 'message': str(e)})


@app.get('/api/servers/{server_id}/smartroute/install/{op_id}', tags=["Protocols"])
def api_smartroute_install_status(request: Request, server_id: int, op_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _install_ops_load()
    op = _install_op_of_server(op_id, server_id)
    if not op:
        return JSONResponse({'error': 'Operation not found', 'code': 'not_found'},
                            status_code=404)
    try:
        offset = max(0, int(request.query_params.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    return _install_op_payload(op, offset)


@app.post('/api/servers/{server_id}/smartroute/uninstall', tags=["Protocols"])
async def api_smartroute_uninstall(request: Request, server_id: int):
    """Remove Smart Route: every split instance is rolled back to full
    tunnel through the exit node first."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.uninstall(server_id)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error uninstalling Smart Route")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/update', tags=["Protocols"])
async def api_smartroute_update(request: Request, server_id: int):
    """Re-download the RU prefix lists and re-apply them now."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.run_update(server_id)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error updating Smart Route lists")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/own-subnets', tags=["Protocols"])
async def api_smartroute_own_subnets(request: Request, server_id: int,
                                     req: SmartRouteOwnSubnetsRequest):
    """Own subnets routed directly (merged into every split instance)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.set_own_subnets(
            server_id, req.cidrs, req.exit_cidrs)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error saving Smart Route own subnets")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/split', tags=["Protocols"])
async def api_smartroute_split(request: Request, server_id: int,
                               req: SmartRouteSplitRequest):
    """Toggle RU-direct split routing for one exit-linked instance."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.set_split(server_id, req.protocol, req.enabled)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error toggling Smart Route split")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/dns', tags=["Protocols"])
async def api_smartroute_dns(request: Request, server_id: int,
                             req: SmartRouteDnsRequest):
    """Resolve DNS at the exit node for all split instances of the server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.set_dns_via_exit(server_id, req.enabled)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error switching Smart Route DNS")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/enable', tags=["Protocols"])
async def api_smartroute_enable(request: Request, server_id: int,
                                req: SmartRouteEnableRequest):
    """Global pause/resume of Smart Route on the server (card toggle).

    Pausing rolls the split routing out of every split instance (traffic
    returns to the exit node); resuming re-applies it. Lists, timer and
    per-instance preferences are preserved."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.set_enabled(server_id, req.enabled)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error toggling Smart Route globally")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/smartroute/dns-servers', tags=["Protocols"])
async def api_smartroute_dns_servers(request: Request, server_id: int,
                                     req: SmartRouteDnsServersRequest):
    """Resolver pair for split instances: the direct resolver is expected to
    be a RU IP (routed directly), the exit resolver a foreign one (routed
    through the exit node). Stored server-wide and pushed into every split
    instance's client-config DNS line."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.set_dns_servers(server_id, req.direct, req.exit)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except Exception as e:
        logger.exception("Error saving Smart Route DNS pair")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/servers/{server_id}/smartroute/status', tags=["Protocols"])
async def api_smartroute_status(request: Request, server_id: int):
    """App state: host lists, timer, own subnets, DNS choice, split instances."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await smartroute_svc.status(server_id)
    except SmartRouteError as e:
        return _smartroute_error(e)
    except (peer_lifecycle_lock.PeerLifecycleBusy,
            peer_lifecycle_lock.PeerLifecycleUncertain):
        # Не маскировать жизненный цикл в generic 500: штатный обработчик
        # отдаёт 503 + code, и UI показывает реальную причину.
        raise
    except Exception as e:
        logger.exception("Error reading Smart Route status")
        return JSONResponse({'error': str(e)}, status_code=500)


# ===== AmneziaWG plugin (kernel module / userspace) updates =====
#
# A plugin update is a long SSH operation (DKMS builds take minutes), so it
# runs as a background task and the page polls a journal. The registry is
# process-local on purpose: an update must never be resumed by another worker
# that does not own the SSH session.

AWG_PLUGIN_OP_TTL = 60 * 60
AWG_PLUGIN_OP_KEEP = 20
_awg_plugin_ops = {}
_awg_plugin_active = {}
_awg_plugin_loaded = {'done': False}
# Serialises journal mutations and writes: parallel updates on different
# servers share this dict and the same journal file.
_awg_plugin_lock = threading.RLock()


def _awg_plugin_store_path():
    """Journal file next to data.json; an update outlives a panel restart."""
    return os.path.join(os.path.dirname(DATA_FILE), 'awg_plugin_ops.json')


def _awg_plugin_save():
    path = _awg_plugin_store_path()
    directory = os.path.dirname(path) or '.'
    try:
        with _awg_plugin_lock:
            payload = json.dumps(list(_awg_plugin_ops.values()), ensure_ascii=False)
            # Unique temp file in the same directory: two parallel updates must
            # not write into one shared ".tmp" and replace each other's data.
            fd, tmp = tempfile.mkstemp(prefix='.awg-plugin-ops-', suffix='.tmp',
                                      dir=directory)
            try:
                try:
                    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                except Exception:
                    # os.fdopen owns fd only after it succeeded; a failure
                    # before that would leak the descriptor.
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                os.replace(tmp, path)
                if os.name != 'nt':
                    # Make the rename itself durable, not only the file data.
                    directory_fd = os.open(directory, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
    except Exception:
        # Persistence is a convenience: never fail the update because the
        # journal file cannot be written.
        logger.warning("Cannot persist AWG plugin operations", exc_info=True)


def _awg_plugin_load():
    if _awg_plugin_loaded['done']:
        return
    _awg_plugin_loaded['done'] = True
    path = _awg_plugin_store_path()
    try:
        with open(path, encoding='utf-8') as handle:
            stored = json.load(handle)
    except Exception:
        return
    if not isinstance(stored, list):
        return
    for op in stored:
        if not isinstance(op, dict) or not op.get('id'):
            continue
        if op.get('state') == 'running':
            # The process that owned the SSH session is gone. Never report a
            # killed update as success; the admin must verify the version.
            op['state'] = 'failed'
            op['error'] = {
                'code': 'interrupted',
                'message': 'the panel restarted during the update; check the installed version',
            }
            op.setdefault('lines', []).append({
                'ts': datetime.now().isoformat(timespec='seconds'),
                'stage': 'error',
                'text': 'panel restarted before the operation finished',
            })
            op['finished_at'] = datetime.now().isoformat(timespec='seconds')
            op['finished_ts'] = datetime.now().timestamp()
        _awg_plugin_ops[op['id']] = op
    _awg_plugin_prune()


class AwgPluginUpdateRequest(BaseModel):
    component: str
    target: str | None = None
    allow_interrupt: bool = False


def _awg_plugin_updater(server_id):
    data = load_data()
    if not 0 <= server_id < len(data.get('servers', [])):
        raise PluginUpdateError('server_not_found', 'Server not found')
    return AwgPluginUpdater(get_ssh(data['servers'][server_id]))


def _awg_plugin_error(exc, status_code=400):
    return JSONResponse({'error': exc.message, 'code': exc.code}, status_code=status_code)


def _awg_plugin_prune():
    now = datetime.now().timestamp()
    for op_id, op in list(_awg_plugin_ops.items()):
        if op.get('finished_ts') and now - op['finished_ts'] > AWG_PLUGIN_OP_TTL:
            _awg_plugin_ops.pop(op_id, None)
    if len(_awg_plugin_ops) > AWG_PLUGIN_OP_KEEP:
        finished = sorted(
            (op for op in _awg_plugin_ops.values() if op.get('finished_ts')),
            key=lambda op: op['finished_ts'],
        )
        for op in finished[:len(_awg_plugin_ops) - AWG_PLUGIN_OP_KEEP]:
            _awg_plugin_ops.pop(op['id'], None)


@app.get('/api/servers/{server_id}/awg-plugin/status', tags=["Protocols"])
async def api_awg_plugin_status(request: Request, server_id: int):
    """Installed and published versions of the AWG components of this server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _awg_plugin_load()
    try:
        updater = await asyncio.to_thread(_awg_plugin_updater, server_id)
        result = await asyncio.to_thread(updater.status)
        return result
    except PluginUpdateError as e:
        return _awg_plugin_error(e, 502)
    except (peer_lifecycle_lock.PeerLifecycleBusy,
            peer_lifecycle_lock.PeerLifecycleUncertain):
        # См. /smartroute/status: штатный 503 + code вместо generic 500.
        raise
    except Exception as e:
        logger.exception("Error reading AWG plugin status")
        return JSONResponse({'error': str(e), 'code': 'internal_error'}, status_code=500)


@app.get('/api/servers/{server_id}/awg-plugin/changelog', tags=["Protocols"])
async def api_awg_plugin_changelog(request: Request, server_id: int, component: str, version: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if component not in AWG_PLUGIN_COMPONENTS:
        return JSONResponse({'error': 'Unknown component', 'code': 'unsupported'}, status_code=400)
    try:
        updater = await asyncio.to_thread(_awg_plugin_updater, server_id)
        entries = await asyncio.to_thread(updater.changelog, component, version)
        return {'component': component, 'version': version, 'entries': entries}
    except PluginUpdateError as e:
        return _awg_plugin_error(e, 502)


@app.post('/api/servers/{server_id}/awg-plugin/update', tags=["Protocols"])
async def api_awg_plugin_update(request: Request, server_id: int, req: AwgPluginUpdateRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if req.component not in AWG_PLUGIN_COMPONENTS:
        return JSONResponse({'error': 'Unknown component', 'code': 'unsupported'}, status_code=400)
    op, claim_error = _claim_awg_plugin_operation(
        server_id, req.component, AWG_PLUGIN_TOTAL_STEPS)
    if claim_error:
        return JSONResponse(
            {'error': 'An update of this component is already running',
             'code': 'update_in_progress'},
            status_code=409,
        )
    with _awg_plugin_lock:
        op['target'] = req.target
        _awg_plugin_save()
    asyncio.create_task(_run_awg_plugin_update(
        op['id'], server_id, req.component, req.target, bool(req.allow_interrupt),
    ))
    return {'operation_id': op['id']}


async def _run_awg_plugin_update(op_id, server_id, component, target, allow_interrupt):
    op = _awg_plugin_ops[op_id]

    def log(stage, message):
        with _awg_plugin_lock:
            op['lines'].append({
                'ts': datetime.now().isoformat(timespec='seconds'),
                'stage': stage,
                'text': str(message)[-2000:],
            })
            mapped = awg_plugin_stage_step(op['component'], stage)
            if mapped:
                step, total = mapped
                if step > op.get('step', 0):
                    op['step'] = step
                    op['total'] = total
                    op['percent'] = int(round(step * 100.0 / total))
                    if op.get('state') == 'running':
                        op['percent'] = min(op['percent'], 99)
            _awg_plugin_save()

    try:
        updater = await asyncio.to_thread(_awg_plugin_updater, server_id)
        if not target:
            latest = await asyncio.to_thread(updater.latest_versions)
            target = latest.get(component)
        op['target'] = target
        if not target:
            raise PluginUpdateError('unsupported', 'no published version to update to')
        log('start', 'updating %s to %s' % (component, target))
        result = await asyncio.to_thread(
            updater.update, component, target,
            allow_interrupt=allow_interrupt, log=log,
            should_cancel=lambda: bool(op.get('cancel_requested')),
        )
        op['result'] = result
        result_state = result.get('state')
        if result_state in ('manual_step_required', 'reboot_required'):
            op['state'] = result_state
        else:
            op['state'] = 'success'
        # Terminal state: allow the full 100% (the log caps it while running).
        op['percent'] = 100
        log('done', 'state: %s' % op['state'])
    except PluginUpdateError as e:
        op['state'] = 'cancelled' if e.code == 'cancelled' else 'failed'
        op['error'] = {'code': e.code, 'message': e.message}
        log('error', '%s: %s' % (e.code, e.message))
    except Exception as e:
        logger.exception("AWG plugin update failed")
        op['state'] = 'failed'
        op['error'] = {'code': 'internal_error', 'message': str(e)}
        log('error', str(e))
    finally:
        with _awg_plugin_lock:
            op['finished_at'] = datetime.now().isoformat(timespec='seconds')
            op['finished_ts'] = datetime.now().timestamp()
            _awg_plugin_active.pop((server_id, component), None)
            _awg_plugin_save()
        # A plugin update recreates the AWG containers, which wipes Smart
        # Route's table 200 and its accounting chains. Re-apply now instead of
        # waiting for the next periodic pass: until then RU traffic leaves
        # through the exit node. Never let this delay the operation result.
        if op.get('state') in ('success', 'manual_step_required'):
            # Обновление пересоздаёт контейнеры: подтверждение warp0 от
            # предыдущей версии больше не гарантирует работающий датаплейн.
            try:
                data = load_data()
                if 0 <= server_id < len(data.get('servers') or []):
                    uid = data['servers'][server_id].get('uid')
                    if uid:
                        warp_state_store.mutate(
                            lambda state: mark_warp_links_stale(
                                state, uid, None, STALE_CONTAINER_RECREATED))
            except Exception:
                logger.exception("Не удалось пометить warp-линки после обновления плагина")
            asyncio.create_task(_smartroute_reconcile_after(server_id))


async def _smartroute_reconcile_after(server_id):
    try:
        await smartroute_svc.reconcile(server_id)
    except Exception as e:
        logger.warning("Smart Route reconcile after plugin update failed: %s", e)


@app.post('/api/servers/{server_id}/awg-plugin/update/{op_id}/cancel', tags=["Protocols"])
def api_awg_plugin_update_cancel(request: Request, server_id: int, op_id: str):
    """Ask a running update to stop at the next safe boundary.

    The DKMS build itself cannot be interrupted; the operation aborts before
    the module switch or between containers, leaving the installed version in
    place.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    # Read and mutate the operation under its lock: _awg_plugin_load() and the
    # journal writers both touch the same registry.
    with _awg_plugin_lock:
        _awg_plugin_load()
        op = _awg_plugin_ops.get(op_id)
        if not op or op['server_id'] != server_id:
            return JSONResponse({'error': 'Operation not found', 'code': 'not_found'}, status_code=404)
        if op['state'] != 'running':
            return JSONResponse({'error': 'Operation is not running', 'code': 'not_running'}, status_code=409)
        op['cancel_requested'] = True
        op['lines'].append({
            'ts': datetime.now().isoformat(timespec='seconds'),
            'stage': 'cancel',
            'text': 'cancellation requested; stopping at the next safe boundary',
        })
        _awg_plugin_save()
    return {'status': 'cancelling'}


@app.get('/api/servers/{server_id}/awg-plugin/update/{op_id}', tags=["Protocols"])
def api_awg_plugin_update_status(request: Request, server_id: int, op_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _awg_plugin_load()
    try:
        offset = max(0, int(request.query_params.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    # One snapshot for the slice AND next_offset: a line appended between
    # them would otherwise be skipped by the next poll (it would be before
    # the new offset but never delivered).
    with _awg_plugin_lock:
        _awg_plugin_load()
        op = _awg_plugin_ops.get(op_id)
        if not op or op['server_id'] != server_id:
            return JSONResponse({'error': 'Operation not found', 'code': 'not_found'}, status_code=404)
        lines = list(op.get('lines') or [])
        percent = op.get('percent', 0)
        if op.get('state') == 'running':
            percent = min(percent, 99)
        snapshot = {
            'component': op.get('component'),
            'target': op.get('target'),
            'state': op.get('state'),
            'step': op.get('step', 0),
            'total': op.get('total', AWG_PLUGIN_TOTAL_STEPS),
            'percent': percent,
            'result': op.get('result'),
            'error': op.get('error'),
            'started_at': op.get('started_at'),
            'finished_at': op.get('finished_at'),
        }
    return {
        'operation_id': op_id,
        **snapshot,
        'lines': lines[offset:],
        'next_offset': len(lines),
    }



@app.get('/api/awg/i1/catalog', tags=["Protocols"])
def api_awg_i1_catalog(request: Request):
    """Masking domains and device presets for the I1 picker."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return {
        'domains': awg_i1_catalog(),
        'device_profiles': [{'key': key, 'domains': list(domains)}
                            for key, domains in AWG_I1_DEVICE_PROFILES],
    }


@app.post('/api/awg/i1/preview', tags=["Protocols"])
def api_awg_i1_preview(request: Request, req: I1PreviewRequest):
    """Build one I1 packet without touching any server (live preview)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        pool = (req.pool or '').strip().lower() or None
        domain = awg_i1_domain_from(req.domain, pool)
        value = awg_generate_i1(domain, pool)
    except ValueError as e:
        return JSONResponse({'error': str(e), 'code': 'bad_i1_domain'}, status_code=400)
    return {'i1': value, 'parsed': awg_parse_i1(value)}


@app.post('/api/servers/{server_id}/awg/settings', tags=["Protocols"])
def api_awg_settings_get(request: Request, server_id: int, req: ProtocolRequest):
    """Return MTU, DNS and the special junk packets I1-I5 of an AWG server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(req.protocol) not in AWG_PROTOCOLS:
        return JSONResponse({'error': 'Not an AmneziaWG protocol'}, status_code=400)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            settings = AWGManager(ssh).get_awg_settings(req.protocol)
        finally:
            ssh.disconnect()
        settings['dns1'], settings['dns2'] = split_dns(settings.get('dns'))
        return settings
    except Exception as e:
        logger.exception("Error getting AWG settings")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/awg/settings/save', tags=["Protocols"])
def api_awg_settings_save(request: Request, server_id: int, req: AwgSettingsRequest):
    """Update MTU, DNS and I1-I5 and apply them to the running interface."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(req.protocol) not in AWG_PROTOCOLS:
        return JSONResponse({'error': 'Not an AmneziaWG protocol'}, status_code=400)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        if srv_warp_ctx(server, req.protocol).get('active'):
            # The warp client budget/link owns MTU and DNS while linked.
            raise SrvWarpError('srv_warp_settings_locked', 409)
        special_junk = {key: getattr(req, key) for key in ('i1', 'i2', 'i3', 'i4', 'i5')}
        i1_value = None
        if req.regenerate_i1:
            # API path: generate and apply in one call. The panel UI previews
            # the packet first and then saves the literal, so this branch is
            # for scripted clients; it still replaces only I1.
            try:
                domain = awg_i1_domain_from(req.i1_domain, req.i1_pool)
            except ValueError as e:
                return JSONResponse({'error': str(e), 'code': 'bad_i1_domain'},
                                    status_code=400)
            i1_value = awg_generate_i1(domain, (req.i1_pool or '').strip().lower() or None)
            if all(value is None for key, value in special_junk.items() if key != 'i1'):
                special_junk = None
            else:
                special_junk['i1'] = i1_value
        if special_junk is not None and all(value is None for value in special_junk.values()):
            special_junk = None
        elif special_junk is not None:
            # Reject a malformed packet before opening an SSH connection.
            normalize_special_junk(special_junk)
        ssh = get_ssh(server)
        ssh.connect()
        try:
            # An empty string means "clear it", None means "leave it alone";
            # join_dns() collapses two blank fields to None, so restore the
            # distinction here or the DNS could never be reset from the UI.
            dns = None
            if req.dns1 is not None or req.dns2 is not None:
                dns = join_dns(req.dns1, req.dns2) or ''
            settings = AWGManager(ssh).update_awg_settings(
                req.protocol,
                mtu=req.mtu,
                dns=dns,
                special_junk=special_junk,
                dns6=req.dns6,
                i1_value=i1_value,
            )
        finally:
            ssh.disconnect()
        proto_record = server.setdefault('protocols', {}).get(req.protocol)
        if proto_record is not None:
            proto_record['mtu'] = settings.get('mtu')
            proto_record['dns'] = settings.get('dns')
            proto_record['dns6'] = settings.get('dns6')
            # I1-I5 live in the server config, but the panel keeps its own copy
            # for the instance card and for copying the instance to another
            # host. Without this the stored packet keeps the value from install
            # time and silently disagrees with the server after I1 is edited or
            # regenerated (PR #346). An empty value means "the packet is gone",
            # so the key is dropped instead of stored as ''.
            if settings.get('supports_special_junk'):
                params = proto_record.get('awg_params')
                if params is None or params == '':
                    # Instances installed before PR #346 carry no mapping.
                    params = {}
                elif not isinstance(params, dict):
                    # A hand-edited or damaged record: do not overwrite what
                    # the admin may still want to recover by hand.
                    logger.warning(
                        "awg_params for %s is %s, not a mapping; "
                        "skipping the I1-I5 write-back", req.protocol,
                        type(params).__name__)
                    params = None
                if params is not None:
                    for key in ('i1', 'i2', 'i3', 'i4', 'i5'):
                        raw = settings.get(key)
                        value = raw.strip() if isinstance(raw, str) else ''
                        if value:
                            params[key] = value
                        else:
                            params.pop(key, None)
                    if params or 'awg_params' in proto_record:
                        proto_record['awg_params'] = params
            save_data(data)
        settings['dns1'], settings['dns2'] = split_dns(settings.get('dns'))
        settings['status'] = 'success'
        return settings
    except SrvWarpError:
        raise
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        logger.exception("Error saving AWG settings")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/servers/{server_id}/xray/fingerprint', tags=["Protocols"])
def api_xray_fingerprint_get(request: Request, server_id: int, protocol: str = 'xray'):
    """The Reality fingerprint VLESS links are issued with on this connection."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(protocol) != 'xray':
        return JSONResponse({'error': 'Not an Xray protocol'}, status_code=400)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    return {
        'fingerprint': xray_stored_fingerprint(server, protocol) or XRAY_DEFAULT_FINGERPRINT,
        'choices': list(XRAY_FINGERPRINTS),
    }


@app.post('/api/servers/{server_id}/xray/fingerprint', tags=["Protocols"])
def api_xray_fingerprint_save(request: Request, server_id: int, req: XrayFingerprintRequest):
    """Remember the Reality fingerprint VLESS links are issued with.

    Panel-side only (a protocol record field in data.json): Reality does not
    pin the client hello, so the node is not touched and links already issued
    keep working. fingerprint=None resets to the built-in default.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(req.protocol) != 'xray':
        return JSONResponse({'error': 'Not an Xray protocol'}, status_code=400)
    fp = (req.fingerprint or '').strip() or None
    if fp is not None and fp not in XRAY_FINGERPRINTS:
        return JSONResponse({'error': 'Unknown fingerprint'}, status_code=400)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        # Never mint a protocol record from this endpoint: saving a
        # fingerprint for an uninstalled instance would leave a phantom
        # "installed but stopped" entry (multi-instance records survive
        # /check pruning).
        if req.protocol not in server.get('protocols', {}):
            return JSONResponse({'error': 'Protocol not found'}, status_code=404)
        record = server['protocols'][req.protocol]
        if fp is None:
            record.pop('fingerprint', None)
        else:
            record['fingerprint'] = fp
        save_data(data)
        return {'status': 'success', 'fingerprint': fp or XRAY_DEFAULT_FINGERPRINT}
    except Exception:
        logger.exception("Error saving Xray fingerprint")
        return JSONResponse({'error': 'internal_error', 'code': 'internal_error'},
                            status_code=500)


class XrayEncryptionRequest(BaseModel):
    protocol: str = 'xray'
    enable: bool


@app.get('/api/servers/{server_id}/xray/encryption', tags=["Protocols"])
def api_xray_encryption_state(request: Request, server_id: int,
                              protocol: str = 'xray'):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            manager = get_protocol_manager(ssh, protocol)
            state = manager.get_vless_encryption_state()
        finally:
            ssh.disconnect()
        return state
    except RuntimeError as e:
        return JSONResponse({'error': str(e)}, status_code=409)
    except Exception as e:
        logger.exception("Error reading the xray encryption state")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/xray/encryption', tags=["Protocols"])
async def api_xray_encryption_toggle(request: Request, server_id: int,
                                     req: XrayEncryptionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        ssh = get_ssh(data['servers'][server_id])
        ssh.connect()
        try:
            manager = get_protocol_manager(ssh, req.protocol)
            state = await asyncio.to_thread(manager.set_vless_encryption,
                                            req.enable)
        finally:
            ssh.disconnect()
        # The issued links changed (encryption parameter + flow): refresh
        # the subscription files of the users on this protocol.
        try:
            user_ids = [c['user_id'] for c in data.get('user_connections', [])
                        if c.get('server_id') == server_id
                        and protocol_base(c.get('protocol')) == protocol_base(req.protocol)]
            await asyncio.to_thread(auto_push_subscriptions, data, user_ids)
        except Exception:
            logger.warning("subscription auto-push failed after the vless "
                           "encryption toggle", exc_info=True)
        return {'status': 'success', **state}
    except RuntimeError as e:
        return JSONResponse({'error': str(e)}, status_code=409)
    except Exception as e:
        logger.exception("Error toggling the xray encryption layer")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/servers/{server_id}/xray/core', tags=["Protocols"])
async def api_xray_core_version(request: Request, server_id: int,
                                protocol: str = 'xray'):
    """Running Xray-core version of this connection and the latest release."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(protocol) != 'xray':
        return JSONResponse({'error': 'Not an Xray protocol'}, status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    try:
        ssh = get_ssh(server)
        await asyncio.to_thread(ssh.connect)
        try:
            manager = XrayManager(ssh, protocol)
            current = await asyncio.to_thread(manager.get_core_version)
        finally:
            await asyncio.to_thread(ssh.disconnect)
    except Exception:
        logger.warning("Xray core version probe failed for %s",
                       server.get('uid'), exc_info=True)
        current = None
    try:
        latest = await asyncio.to_thread(_xray_latest_release)
    except Exception:
        logger.warning("Xray release lookup failed", exc_info=True)
        latest = None
    update_available = bool(latest and (not current
                                        or current.lstrip('v') != latest.lstrip('v')))
    return {'version': current, 'latest': latest,
            'update_available': update_available}


@app.post('/api/servers/{server_id}/xray/update', tags=["Protocols"])
async def api_xray_update(request: Request, server_id: int,
                          req: XrayUpdateRequest):
    """Rebuild the image with a newer Xray-core and recreate the container.

    Runs as an install-flow operation: a rebuild takes minutes and the page
    watches the shared progress log. Only one server-wide operation at a time.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if protocol_base(req.protocol) != 'xray':
        return JSONResponse({'error': 'Not an Xray protocol'}, status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    op, claim_error = _claim_install_operation(
        server_id, 'xray_update', XRAY_UPDATE_TOTAL, protocol=req.protocol)
    if claim_error:
        return JSONResponse(
            {'error': 'Another operation is running on this server',
             'code': claim_error},
            status_code=409)
    # The worker starts later: remember which server this operation belongs to
    # so a reorder/delete in between cannot retarget it to another host.
    op['server_uid'] = (data['servers'][server_id] or {}).get('uid')
    _install_ops_save()
    asyncio.create_task(_run_xray_update(
        op, server_id, req.protocol, (req.target or '').strip() or None))
    return {'operation_id': op['id']}


async def _run_xray_update(op, server_id, protocol, target):
    ssh = None

    def progress(stage, message):
        op_log(op, stage, message)

    try:
        # Everything that can fail - state read, index, identity, SSH - is
        # inside the try: the operation must always reach a terminal state.
        data = load_data()
        servers = data.get('servers') or []
        if not 0 <= server_id < len(servers):
            raise RuntimeError('the server no longer exists')
        server = servers[server_id]
        expected_uid = op.get('server_uid')
        if expected_uid and server.get('uid') != expected_uid:
            raise RuntimeError('the server identity changed; refusing the update')
        ssh = get_ssh(server)
        op_log(op, 'start', f"updating Xray-core of {protocol}")
        await asyncio.to_thread(ssh.connect)
        manager = XrayManager(ssh, protocol)
        if not target:
            target = await asyncio.to_thread(_xray_latest_release)
        if not target:
            raise RuntimeError("cannot resolve the latest Xray-core release")
        result = await asyncio.to_thread(
            manager.update_core, target, progress,
            ingress_ip=(server.get('ingress_ip') or None))
        if result.get('status') != 'success':
            raise RuntimeError(result.get('message') or 'update failed')
        op_log(op, 'done', f"Xray-core is now {result.get('version')}")
        # Cache invalidation is not part of the update outcome: it must not
        # turn a successful update into a failed operation.
        try:
            _invalidate_ip_status(server.get('uid'))
        except Exception:
            logger.warning("could not invalidate the IP status cache", exc_info=True)
        op_finish(op, 'success', result=result)
    except Exception as e:
        logger.warning("Xray core update failed: %s", e, exc_info=True)
        # Logging must never prevent the terminal state.
        try:
            op_log(op, 'error', str(e))
        except Exception:
            logger.warning("could not append the error to the operation log",
                           exc_info=True)
        op_finish(op, 'failed', error={'code': 'update_failed', 'message': str(e)})
    finally:
        if ssh is not None:
            try:
                await asyncio.to_thread(ssh.disconnect)
            except Exception:
                pass


IPV6_CONFLICT_CODES = frozenset({
    'peers', 'peers_appeared', 'exit_link', 'server_off', 'docker_off',
    'needs_recreate', 'state_unreadable', 'env_off', 'env_on',
    'docker_pending', 'docker_flags_conflict', 'docker_bridge_ipv6_missing',
    'daemon_json_invalid', 'ip6tables_unsupported', 'ipv6_pool_exhausted',
    'ipv6_disabled_by_sysctl', 'docker_recovery_failed', 'operation_busy',
    'peer_lifecycle_busy', 'peer_lifecycle_still_running', 'bad_request',
})
# A transient server-side condition: retry later, not a client mistake.
IPV6_RETRY_CODES = frozenset({'peer_lifecycle_uncertain'})
IPV6_BAD_REQUEST_CODES = frozenset({'not_awg', 'bad_request'})

_IP_STATUS_TTL = 75.0
# A degraded or unknown payload is re-probed sooner: the next poll should not
# keep showing a stale error for the full healthy TTL.
_IP_STATUS_TTL_DEGRADED = 3.0
# An unreachable host is a state, not a server error: cache the failure for a
# short while so neither the 60 s poll nor a visibilitychange storm opens a new
# SSH connection every time (the connect cooldown only grows to 300 s).
_IP_STATUS_TTL_FAILED = 10.0
_IP_STATUS_CACHE = {}
_IP_STATUS_CACHE_LOCK = threading.Lock()
_OP_STORES = {}
_OP_LOCKS = {}


def _awg_protocols(server):
    """AWG protocols that exist on this server, in stable order."""
    return [proto for proto in (server.get('protocols') or {})
            if protocol_base(proto) in AWG_PROTOCOLS]


_XRAY_RELEASE_CACHE = {'ts': 0.0, 'tag': None}


def _xray_latest_release():
    """Latest published Xray-core tag, cached for an hour.

    The GitHub API allows 60 unauthenticated requests per hour per IP, and
    the update dialog polls it on every open — caching keeps the panel out
    of the rate limit.
    """
    now = time.monotonic()
    if _XRAY_RELEASE_CACHE['tag'] and now - _XRAY_RELEASE_CACHE['ts'] < 3600:
        return _XRAY_RELEASE_CACHE['tag']
    request = urllib.request.Request(
        'https://api.github.com/repos/XTLS/Xray-core/releases/latest',
        headers={'Accept': 'application/vnd.github+json',
                 'User-Agent': 'Amnezia-Web-Panel'})
    with urllib.request.urlopen(request, timeout=10) as response:
        tag = (json.load(response) or {}).get('tag_name')
    if tag:
        _XRAY_RELEASE_CACHE.update(ts=now, tag=tag)
    return _XRAY_RELEASE_CACHE['tag']
def _host_port_usage(ssh, server):
    """Running/client info of host-IP protocols, for the header IP chips.

    A failure on one connection is skipped, not fatal: the AWG part of the
    payload stays valid and the chip simply undercounts.
    """
    usage = []
    for proto in (server.get('protocols') or {}):
        if protocol_base(proto) not in {'xray', 'naive'}:
            continue
        try:
            usage.append(get_protocol_manager(ssh, proto).get_port_usage())
        except Exception:
            logger.warning("Host port usage failed for %s", proto, exc_info=True)
    return usage


def _ip_status_cache_ttl(payload):
    """75 s for a healthy payload, 10 s for an SSH failure, 3 s for degraded."""
    if not isinstance(payload, dict):
        return _IP_STATUS_TTL_DEGRADED
    if payload.get('state') == 'unknown' and payload.get('error') == 'ssh_failed':
        return _IP_STATUS_TTL_FAILED
    if payload.get('state') == 'ok' and not payload.get('error'):
        return _IP_STATUS_TTL
    return _IP_STATUS_TTL_DEGRADED


def _ip_status_cache_get(server_uid):
    with _IP_STATUS_CACHE_LOCK:
        entry = _IP_STATUS_CACHE.get(server_uid)
        if not entry:
            return None
        stamp, payload, ttl = entry
        if time.time() - stamp > ttl:
            _IP_STATUS_CACHE.pop(server_uid, None)
            return None
    return payload


def _ip_status_cache_put(server_uid, payload):
    with _IP_STATUS_CACHE_LOCK:
        _IP_STATUS_CACHE[server_uid] = (time.time(), payload,
                                        _ip_status_cache_ttl(payload))


def _invalidate_ip_status(server_uid=None):
    """Drop one cached status, or all of them after a global change.

    Снимок /check (?boot=1) инвалидируется вместе с ip-status: после
    установки, удаления или переключения протокола страница не должна
    показывать состояние до мутации.
    """
    with _CHECK_CACHE_LOCK:
        if server_uid is None:
            _CHECK_CACHE.clear()
        else:
            _CHECK_CACHE.pop(server_uid, None)
    with _IP_STATUS_CACHE_LOCK:
        if server_uid is None:
            _IP_STATUS_CACHE.clear()
        else:
            _IP_STATUS_CACHE.pop(server_uid, None)


def _invalidate_ip_status_for_server(server_id):
    """Drop the cache entry of an endpoint that only knows the server index."""
    try:
        data = load_data()
        servers = data.get('servers') or []
        if 0 <= server_id < len(servers):
            server = servers[server_id]
            _invalidate_ip_status(server.get('uid') or f'#{server_id}')
    except Exception:
        logger.debug("Cannot resolve server %s for IP status invalidation",
                     server_id, exc_info=True)


def _op_store():
    path = panel_data_file() + '.operations.json'
    store = _OP_STORES.get(path)
    if store is None:
        store = OperationStore(path)
        _OP_STORES[path] = store
    return store


def panel_data_file():
    """Current data path. Tests swap it, so never capture it at import."""
    return DATA_FILE


def _op_lock(server_uid):
    lock = _OP_LOCKS.get(server_uid)
    if lock is None:
        lock = threading.Lock()
        _OP_LOCKS[server_uid] = lock
    return lock


def _ipv6_error(exc, default='state_unreadable'):
    """Turn an IPv6 RuntimeError into a JSON error response.

    Only known codes reach the client. An unexpected RuntimeError is an
    internal fault: answer 500 and keep the raw text in the log, not in the
    response, because it can carry shell output.
    """
    code = str(exc).strip() or default
    if code in IPV6_RETRY_CODES:
        return JSONResponse({'error': code, 'code': code}, status_code=503)
    if code not in IPV6_CONFLICT_CODES and code not in IPV6_BAD_REQUEST_CODES:
        logger.warning("Unexpected IPv6 failure: %s", code)
        return JSONResponse({'error': 'internal_error',
                             'code': 'internal_error'}, status_code=500)
    status = 400 if code in IPV6_BAD_REQUEST_CODES else 409
    return JSONResponse({'error': code, 'code': code}, status_code=status)


@app.get('/api/servers/{server_id}/ip-status', tags=["Protocols"])
def api_ip_status(request: Request, server_id: int):
    """IPv4/IPv6 state of the host, Docker, every AWG instance and the
    Xray/NaiveProxy connections (running instances use the host IPv4).

    Cached for 75 s per server (one poll interval plus headroom): the page
    polls it every 60 s and every miss costs several SSH round-trips.
    Mutations drop the entry themselves; an unreachable host is cached for
    10 s so it is not re-probed on every visibilitychange.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    uid = server.get('uid') or f'#{server_id}'
    status = _ip_status_cache_get(uid)
    if status is None:
        try:
            ssh = get_ssh(server)
            ssh.connect()
            try:
                status = AWGManager(ssh).get_ip_status(
                    _awg_protocols(server), port_usage=_host_port_usage(ssh, server))
            finally:
                ssh.disconnect()
            _ip_status_cache_put(uid, status)
        except Exception:
            # A dead host is a state, not a server error: the page shows grey.
            logger.warning("IP status unavailable for server %s", uid,
                           exc_info=True)
            status = {'state': 'unknown', 'error': 'ssh_failed',
                      'host': {}, 'docker': {}, 'instances': []}
            # Cache the failure too: without this every 60 s poll and every
            # visibilitychange opened a new SSH connection to a dead host.
            _ip_status_cache_put(uid, status)
    status = dict(status)
    status['preference'] = {
        'new_instances': server.get('ipv6_new_instances'),
        'env_override': (os.environ.get('AWG_IPV6') or 'auto').strip().lower(),
    }
    status['can_write'] = bool(_require_admin_strict(request))
    return status


@app.post('/api/servers/{server_id}/ipv6', tags=["Protocols"])
def api_server_ipv6_preference(request: Request, server_id: int,
                               req: Ipv6PreferenceRequest):
    """Set whether new instances on this server get IPv6. None = auto.

    A repeated request is a no-op: `changed` is false and data.json is not
    written again.
    """
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if req.enabled is not None and not isinstance(req.enabled, bool):
        return JSONResponse({'error': 'bad_request', 'code': 'bad_request'},
                            status_code=400)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        uid = server.get('uid') or f'#{server_id}'
        current = server.get('ipv6_new_instances')
        changed = current is not req.enabled
        if changed:
            if req.enabled is None:
                server.pop('ipv6_new_instances', None)
            else:
                server['ipv6_new_instances'] = req.enabled
            save_data(data)
            _invalidate_ip_status(uid)
        return {'status': 'success', 'changed': changed,
                'preference': {
                    'new_instances': server.get('ipv6_new_instances'),
                    'env_override': (os.environ.get('AWG_IPV6') or 'auto').strip().lower(),
                }}
    except Exception:
        logger.exception("Error saving IPv6 preference")
        return JSONResponse({'error': 'internal_error', 'code': 'internal_error'},
                            status_code=500)


@app.post('/api/servers/{server_id}/docker/ipv6/apply', tags=["Protocols"])
def api_docker_ipv6_apply(request: Request, server_id: int,
                          req: DockerIpv6ApplyRequest):
    """Write Docker IPv6 settings and restart Docker in the background.

    Returns 202 with an operation id: the restart drops every VPN session and
    can take 10-30 s, so the request must not wait for it. The op lock is
    host-level and separate from the peer lifecycle lock.
    """
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    confirm = (req.confirm or '').strip().lower()
    if confirm not in ('yes', 'true', '1', 'restart-docker'):
        return JSONResponse({'error': 'confirm_required',
                             'code': 'confirm_required'}, status_code=400)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    uid = server.get('uid') or f'#{server_id}'
    # Reserve under the claim lock: an install cannot start between this
    # check and the Docker restart, and the reservation is visible to every
    # later claim. Released by every exit path below.
    docker_token = _aux_reserve(server_id, 'docker_ipv6')
    if not docker_token:
        return JSONResponse({'error': 'operation_busy',
                             'code': 'operation_busy'}, status_code=409)
    lock = _op_lock(uid)
    if not lock.acquire(blocking=False):
        _aux_release(server_id, docker_token)
        return JSONResponse({'error': 'operation_busy',
                             'code': 'operation_busy'}, status_code=409)
    store = _op_store()
    try:
        operation = store.create(uid, 'docker_ipv6')
    except Exception:
        # Without this the lock stays taken and every later IPv6 mutation
        # answers operation_busy until the panel restarts.
        logger.exception("Failed to create Docker IPv6 operation")
        lock.release()
        _aux_release(server_id, docker_token)
        return JSONResponse({'error': 'internal_error', 'code': 'internal_error'},
                            status_code=500)

    def work():
        try:
            store.update(operation['id'], step='restarting_docker')
            ssh = get_ssh(server)
            ssh.connect()
            try:
                AWGManager(ssh).enable_docker_ipv6(restart=True)
            finally:
                ssh.disconnect()
            store.update(operation['id'], state='done', step='done')
        except OperationStoreError:
            # The journal itself is unreadable: a second update would raise
            # again and kill the thread with a traceback. The file is left
            # untouched and the poll endpoint answers 503.
            logger.error("Docker IPv6 operation journal is unreadable; status not recorded")
        except RuntimeError as exc:
            code = str(exc).strip() or 'docker_bridge_ipv6_missing'
            if code not in IPV6_CONFLICT_CODES:
                code = 'internal_error'
            store.update(operation['id'], state='failed', reason=code)
        except Exception:
            logger.exception("Docker IPv6 operation failed")
            store.update(operation['id'], state='failed', reason='internal_error')
        finally:
            _invalidate_ip_status(uid)
            lock.release()
            _aux_release(server_id, docker_token)

    try:
        threading.Thread(target=work, name=f'ipv6-docker-{operation["id"][:8]}',
                         daemon=True).start()
    except Exception:
        # The worker never ran, so its finally cannot release the op lock.
        logger.exception("Failed to start Docker IPv6 worker")
        try:
            store.update(operation['id'], state='failed', reason='internal_error')
        except Exception:
            logger.exception("Could not record the failed Docker IPv6 operation")
        finally:
            lock.release()
            _aux_release(server_id, docker_token)
        return JSONResponse({'error': 'internal_error',
                             'code': 'internal_error'}, status_code=500)
    return JSONResponse({'op_id': operation['id'], 'state': 'running'},
                        status_code=202)


AWG_SWITCHABLE_BASES = frozenset({'awg', 'awg2', 'awg3'})


def _is_switchable_awg(proto):
    return is_valid_protocol(proto) and protocol_base(proto) in AWG_SWITCHABLE_BASES


@app.post('/api/servers/{server_id}/protocol/{proto}/ipv6', tags=["Protocols"])
@serialize_peer_lifecycle
def api_instance_ipv6(request: Request, server_id: int, proto: str,
                      req: InstanceIpv6Request):
    """Enable or disable IPv6 on one instance.

    A plain switch is synchronous (200). When the container predates Docker
    IPv6 it must be rebuilt: that path returns 202 with an operation id.
    """
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not _is_switchable_awg(proto):
        return JSONResponse({'error': 'Not an AmneziaWG protocol',
                             'code': 'not_awg'}, status_code=400)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    if proto not in (server.get('protocols') or {}):
        return JSONResponse({'error': 'Protocol not found',
                             'code': 'not_awg'}, status_code=404)
    uid = server.get('uid') or f'#{server_id}'
    # Same claim as every operation-creating flow: an install cannot start
    # between this check and the operation record, and this reservation is
    # visible to every later claim through _install_running().
    instance_token = _aux_reserve(server_id, 'instance_ipv6')
    if not instance_token:
        return JSONResponse({'error': 'operation_busy',
                             'code': 'operation_busy'}, status_code=409)
    lock = _op_lock(uid)
    if not lock.acquire(blocking=False):
        _aux_release(server_id, instance_token)
        return JSONResponse({'error': 'operation_busy',
                             'code': 'operation_busy'}, status_code=409)
    handed_off = False
    try:
        ssh = get_ssh(server)
        ssh.connect()
        try:
            manager = AWGManager(ssh)
            before = manager.get_instance_ipv6_state(proto)
        finally:
            ssh.disconnect()
        blocked = before.get('blocked_reason') or 'none'
        # Preconditions are checked before any operation exists. The rebuild
        # path is the only 202; a peer block, an exit link or a dead Docker
        # must answer 409 now, not fail later inside the operation.
        if req.enabled and blocked not in ('needs_recreate', 'none'):
            return _ipv6_error(RuntimeError(blocked))
        if req.enabled and blocked == 'needs_recreate':
            store = _op_store()
            try:
                operation = store.create(uid, 'instance_ipv6', proto)
            except OperationStoreError:
                # An unreadable journal is not a generic internal error: say
                # what it is and never let the create overwrite it.
                logger.error('IPv6 operation journal is unreadable', exc_info=True)
                return JSONResponse(
                    {'error': 'operation journal is unreadable',
                     'code': 'operation_journal_unreadable'}, status_code=503)
            handed_off = True

            def work():
                try:
                    store.update(operation['id'], step='rebuilding_container')
                    worker_ssh = get_ssh(server)
                    worker_ssh.connect()
                    try:
                        AWGManager(worker_ssh).set_instance_ipv6(proto, True)
                    finally:
                        worker_ssh.disconnect()
                    store.update(operation['id'], state='done', step='done')
                except OperationStoreError:
                    logger.error("IPv6 operation journal is unreadable for %s; status not recorded", proto)
                except RuntimeError as exc:
                    code = str(exc).strip() or 'env_off'
                    if code not in IPV6_CONFLICT_CODES:
                        code = 'internal_error'
                    store.update(operation['id'], state='failed', reason=code)
                except Exception:
                    logger.exception("IPv6 rebuild failed for %s", proto)
                    store.update(operation['id'], state='failed',
                                 reason='internal_error')
                finally:
                    _invalidate_ip_status(uid)
                    lock.release()
                    _aux_release(server_id, instance_token)

            try:
                threading.Thread(
                    target=work, name=f'ipv6-rebuild-{operation["id"][:8]}',
                    daemon=True).start()
            except Exception:
                logger.exception("Failed to start IPv6 rebuild thread")
                try:
                    store.update(operation['id'], state='failed',
                                 reason='internal_error')
                except Exception:
                    logger.exception("Could not record the failed IPv6 operation")
                finally:
                    lock.release()
                    _aux_release(server_id, instance_token)
                return JSONResponse({'error': 'internal_error', 'code': 'internal_error'}, status_code=500)
            return JSONResponse({'op_id': operation['id'], 'state': 'running'},
                                status_code=202)
        state = manager.set_instance_ipv6(proto, bool(req.enabled),
                                          allow_repair=bool(req.repair))
        _invalidate_ip_status(uid)
        return {'status': 'success', 'instance': state}
    except RuntimeError as e:
        return _ipv6_error(e)
    except Exception:
        logger.exception("Error switching instance IPv6")
        return JSONResponse({'error': 'internal_error', 'code': 'internal_error'},
                            status_code=500)
    finally:
        if not handed_off:
            lock.release()
            _aux_release(server_id, instance_token)


@app.get('/api/servers/{server_id}/operations/{op_id}', tags=["Protocols"])
def api_ipv6_operation(request: Request, server_id: int, op_id: str):
    """Poll a long IPv6 operation started by this panel."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    uid = server.get('uid') or f'#{server_id}'
    try:
        operation = _op_store().get(op_id)
    except OperationStoreError:
        # An unreadable journal is not "no such operation": say so, and never
        # let a poll silently trigger a rewrite of the journal.
        logger.error('IPv6 operation journal is unreadable', exc_info=True)
        return JSONResponse({'error': 'operation journal is unreadable',
                             'code': 'operation_journal_unreadable'},
                            status_code=503)
    if not operation or operation.get('server_uid') != uid:
        return JSONResponse({'error': 'Operation not found'}, status_code=404)
    return operation


@app.post('/api/servers/{server_id}/uninstall', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_uninstall_protocol(request: Request, server_id: int, req: ProtocolRequest,
                                 archive_blocking: bool = False):
    admin = _require_admin_strict(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        guard = _traffic_removal_guard(data, server_id=server_id, protocol=req.protocol)
        if guard is not None and (not archive_blocking or protocol_base(req.protocol) != 'xray'):
            return guard
        server = data['servers'][server_id]
        if srv_warp_ctx(server, req.protocol).get('active'):
            # Drop the warp link from the WARP card first: uninstall must not
            # tear down a container whose egress rules are still applied.
            raise SrvWarpError('srv_warp_xor_conflict', 409)
        base = protocol_base(req.protocol)
        blocked = (ownership_rows(data, server_id=server_id, protocol=req.protocol)
                   if archive_blocking else [])
        archive_states = {}
        archive_baselines = {c.get('id'): c.get('last_bytes') for c in blocked}
        for conn in blocked:
            observed, quiescent = await asyncio.to_thread(_probe_blocking_peer, server, conn)
            if not quiescent:
                return JSONResponse({
                    'error': 'A peer linked to this protocol is still active; '
                             'stop or remove it before archiving its accounting.',
                    'code': 'blocked_peer_still_active',
                    'blocking': [_blocking_row_public(conn)],
                }, status_code=409)
            archive_states[conn.get('id')] = observed
        if blocked:
            async with DATA_LOCK:
                current = load_data()
                current_blocked = ownership_rows(
                    current, server_id=server_id, protocol=req.protocol)
                if [c.get('id') for c in current_blocked] != [c.get('id') for c in blocked]:
                    return JSONResponse({
                        'error': 'Connection accounting changed; refresh the server page and retry.',
                        'code': 'traffic_finalization_required',
                        'blocking': [_blocking_row_public(c) for c in current_blocked],
                    }, status_code=409)
        if base in AWG_PROTOCOLS and ((server.get('protocols') or {}).get(req.protocol) or {}).get('exit_link'):
            # Drop our peer on the exit while the container still exists
            try:
                await exit_link_svc.unlink(server_id, req.protocol)
            except Exception as e:
                logger.warning(f"unlink before uninstall failed: {e}")
            data = load_data()
            server = data['servers'][server_id]
        ssh = await asyncio.to_thread(get_ssh, server)
        await asyncio.to_thread(ssh.connect)
        manager = get_protocol_manager(ssh, req.protocol)
        if base in ('xray', 'wireguard'):
            await asyncio.to_thread(manager.remove_container)
        else:
            await asyncio.to_thread(manager.remove_container, req.protocol)
        archived = 0
        if blocked:
            async with DATA_LOCK:
                with STATE_FILE_LOCK:
                    data = load_data()
                    current = data['servers'][server_id]
                    current_blocked = ownership_rows(
                        data, server_id=server_id, protocol=req.protocol)
                    if (current.get('uid') != server.get('uid')
                            or [c.get('id') for c in current_blocked] != [c.get('id') for c in blocked]):
                        return JSONResponse({
                            'error': 'Connection accounting changed; refresh the server page and retry.',
                            'code': 'traffic_finalization_required',
                            'blocking': [_blocking_row_public(c) for c in current_blocked],
                        }, status_code=409)
                    before = pathlib_read_data_bytes()
                    operation_id = uuid.uuid4().hex
                    actor = _actor_id(request, admin)
                    for conn in current_blocked:
                        observed = archive_states.get(conn.get('id'))
                        if conn.get('last_bytes') != archive_baselines.get(conn.get('id')):
                            # A newer accounting scrape owns this baseline now. Never
                            # reinterpret the older probe as a counter reset.
                            observed = None
                        finalize_connection_record(
                            data, conn, current, observed,
                            time.time(), 'protocol_uninstall_absent', operation_id, True)
                    if req.protocol in current.get('protocols', {}):
                        del current['protocols'][req.protocol]
                    commit_finalize(
                        DATA_FILE, operation_id, actor, 'protocol_archive_uninstall',
                        recovery_digest({'server_uid': current.get('uid'),
                                         'protocol': req.protocol,
                                         'mode': 'protocol_uninstall_absent'}),
                        before, data)
                    archived = len(current_blocked)
                    server = current
                    _invalidate_ip_status(server.get('uid'))
        else:
            if req.protocol in server.get('protocols', {}):
                del server['protocols'][req.protocol]
                save_data(data)
                _invalidate_ip_status(server.get('uid'))
            # The instance is gone: its peers are gone with it, so connections
            # pointing at this (server, protocol) would dangle forever — the
            # modal would list a phantom that errors with 'Client not found'
            # on every action. Purge them like server/user deletion does.
            data['user_connections'] = [
                c for c in data.get('user_connections', [])
                if not (c.get('server_id') == server_id
                        and c.get('protocol') == req.protocol)
            ]
            save_data(data)
        # The instance is gone, so its warp record must go too. Without this
        # the card kept showing it as installed and a host-level install was
        # allowed to register a second account beside the leftover record.
        # An Xray instance's identity goes with it, out of its config directory.
        if req.protocol not in (server.get('protocols') or {}):
            _drop_warp_instance_state(server.get('uid'), req.protocol, ssh=ssh)
        ssh.disconnect()
        if base == 'exit':
            detached = await exit_link_svc.detach_entries_for_exit(server.get('uid'), 'exit_uninstalled')
            return {'status': 'success', 'detached': detached}
        if base == 'dns':
            # queries sent here through a link would go nowhere now
            restored = await exit_link_svc.disable_dns_via_exit_for_exit(server.get('uid'))
            if restored:
                return {'status': 'success', 'dns_restored': restored}
        response = {'status': 'success'}
        if archived:
            response['archived'] = archived
        return response
    except SrvWarpError:
        raise
    except Exception as e:
        logger.exception("Error uninstalling protocol")
        return JSONResponse({'error': str(e)}, status_code=500)


CONTAINER_NAMES = {
    'awg': 'amnezia-awg',
    'awg2': 'amnezia-awg2',
    'awg3': 'amnezia-awg3',
    'awg_legacy': 'amnezia-awg-legacy',
    'xray': 'amnezia-xray',
    'naive': 'amnezia-naive',
    'telemt': 'telemt',
    'dns': 'amnezia-dns',
    'wireguard': 'amnezia-wireguard',
    'socks5': 'amnezia-socks5proxy',
    'adguard': 'amnezia-adguard',
    'nginx': 'amnezia-nginx',
    'haproxy': 'amnezia-haproxy',
}



@app.post('/api/servers/{server_id}/backups', tags=["Protocols"])
def api_protocol_backups_list(request: Request, server_id: int, req: ProtocolRequest):
    """List backups created on the remote server for one protocol."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(req.protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    ssh = None
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        result = BackupManager(ssh).list_backups(req.protocol)
        if result.get('status') == 'error':
            return JSONResponse({'error': result.get('message', 'Failed to list backups')}, status_code=500)
        return result
    except Exception as e:
        logger.exception("Error listing protocol backups")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        if ssh:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/backups/create', tags=["Protocols"])
def api_protocol_backup_create(request: Request, server_id: int, req: ProtocolRequest):
    """Create a protocol backup archive on the remote server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(req.protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    ssh = None
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        container = protocol_container_name(req.protocol)
        if not container:
            return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        result = BackupManager(ssh).create_backup(req.protocol, container)
        if result.get('status') == 'error':
            return JSONResponse({'error': result.get('message', 'Failed to create backup')}, status_code=500)
        return result
    except Exception as e:
        logger.exception("Error creating protocol backup")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        if ssh:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/backups/download', tags=["Protocols"])
def api_protocol_backup_download(request: Request, server_id: int, req: BackupDownloadRequest):
    """Download one remote protocol backup archive through the panel."""
    actor = _check_admin(request)
    if not actor or (isinstance(actor, dict) and actor.get('role') != 'admin'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(req.protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    manager = BackupManager(None)
    safe_proto = manager.safe_protocol(req.protocol)
    filename = manager.safe_filename(req.filename)
    if not filename:
        return JSONResponse({'error': 'Invalid backup filename'}, status_code=400)
    ssh = None
    tmp_path = None
    remote_path = f'{manager.BACKUP_ROOT}/{safe_proto}/{filename}'
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        # mktemp creates a mode-0700 directory owned by the SSH/SFTP user. The
        # root copy is chowned to that SFTP user and made 0600: readable by the
        # transfer, invisible to every other local user.
        uid, gid = ssh.remote_identity()
        with ssh.private_staging(sudo_cleanup=True) as remote_temp_dir:
            tmp_remote = remote_temp_dir + '/' + filename
            quoted_remote = shlex.quote(remote_path)
            quoted_tmp = shlex.quote(tmp_remote)
            copy_cmd = (
                f"test -f {quoted_remote} && cp -- {quoted_remote} {quoted_tmp}"
                f" && chown {uid}:{gid} -- {quoted_tmp}"
                f" && chmod 0600 -- {quoted_tmp}"
            )
            # `sudo <a> && <b>` elevates only `<a>`; the whole chain needs one shell
            _, err, code = ssh.run_sudo_command(
                f"sh -c {shlex.quote(copy_cmd)}"
            )
            if code != 0:
                return JSONResponse({'error': err or 'Backup not found'}, status_code=404)
            fd, tmp_path = tempfile.mkstemp(prefix='amnezia-backup-', suffix='.tar.gz')
            os.close(fd)
            with ssh.sftp_transfer() as sftp:
                sftp.get(tmp_remote, tmp_path)
        return FileResponse(
            tmp_path,
            media_type='application/gzip',
            filename=filename,
            background=BackgroundTask(lambda p=tmp_path: os.path.exists(p) and os.remove(p)),
        )
    except Exception as e:
        logger.exception("Error downloading protocol backup")
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        if ssh:
            try:
                ssh.disconnect()
            except Exception:
                pass


@app.post('/api/servers/{server_id}/backups/upload', tags=["Protocols"])
async def api_protocol_backup_upload(
    request: Request,
    server_id: int,
    protocol: str = Form(...),
    file: UploadFile = File(...),
):
    """Upload a protocol backup archive onto the remote server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    ssh = None
    tmp_path = None
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        content = await file.read(BackupManager.MAX_UPLOAD_BYTES + 1)
        if not content:
            return JSONResponse({'error': 'Empty file'}, status_code=400)
        if len(content) > BackupManager.MAX_UPLOAD_BYTES:
            return JSONResponse({'error': 'Backup file is too large'}, status_code=413)
        fd, tmp_path = tempfile.mkstemp(prefix='amnezia-backup-upload-', suffix='.tar.gz')
        os.write(fd, content)
        os.close(fd)
        fd = None
        server = data['servers'][server_id]
        ssh = await asyncio.to_thread(get_ssh, server)
        await asyncio.to_thread(ssh.connect)
        result = await asyncio.to_thread(BackupManager(ssh).upload_backup, protocol, file.filename, tmp_path)
        if result.get('status') == 'error':
            return JSONResponse({'error': result.get('message', 'Failed to upload backup')}, status_code=400)
        return result
    except Exception as e:
        logger.exception("Error uploading protocol backup")
        return JSONResponse({'error': 'Internal server error'}, status_code=500)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
        if ssh:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/backups/restore', tags=["Protocols"])
@serialize_peer_lifecycle
async def api_protocol_backup_restore(request: Request, server_id: int, req: BackupDownloadRequest):
    """Restore a protocol from a backup archive on the remote server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(req.protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    filename = BackupManager.safe_filename(req.filename)
    if not filename:
        return JSONResponse({'error': 'Invalid backup filename'}, status_code=400)
    ssh = None
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        guard = _traffic_removal_guard(data, server_id=server_id, protocol=req.protocol, include_archived=True)
        if guard is not None:
            return guard
        server = data['servers'][server_id]
        container = protocol_container_name(req.protocol)
        if not container:
            return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
        ssh = await asyncio.to_thread(get_ssh, server)
        await asyncio.to_thread(ssh.connect)
        result = await asyncio.to_thread(BackupManager(ssh).restore_backup, req.protocol, container, filename)
        if result.get('status') == 'error':
            return JSONResponse({'error': result.get('message', 'Failed to restore backup')}, status_code=500)
        ssh.disconnect()
        ssh = None
        if protocol_base(req.protocol) in ('xray', 'naive'):
            # The archive owns the configuration directory and never carries
            # the identity, whatever configuration it holds (see
            # BackupManager): what the panel remembered of a link or of a
            # registration went with the directory, and a restored tunnel
            # cuts the instance off until it is bound again.
            _warp_note_restored(server, req.protocol,
                                bool(result.get('warp_outbound')))
        # The archive owns the files an exit link lives in, so the restored
        # container and data.json can now disagree. Never fails the restore.
        try:
            result.update(await exit_link_svc.reconcile_after_restore(server_id, req.protocol))
        except Exception as e:
            logger.warning(f"exit-link reconcile after restore failed: {e}")
        _invalidate_ip_status(server.get('uid'))
        return result
    except Exception as e:
        logger.exception("Error restoring protocol backup")
        return JSONResponse({'error': 'Internal server error'}, status_code=500)
    finally:
        if ssh:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/backups/delete', tags=["Protocols"])
def api_protocol_backup_delete(request: Request, server_id: int, req: BackupDownloadRequest):
    """Delete one protocol backup archive on the remote server."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_valid_protocol(req.protocol):
        return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
    filename = BackupManager.safe_filename(req.filename)
    if not filename:
        return JSONResponse({'error': 'Invalid backup filename'}, status_code=400)
    ssh = None
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        result = BackupManager(ssh).delete_backup(req.protocol, filename)
        if result.get('status') == 'error':
            return JSONResponse({'error': result.get('message', 'Failed to delete backup')}, status_code=404)
        return result
    except Exception as e:
        logger.exception("Error deleting protocol backup")
        return JSONResponse({'error': 'Internal server error'}, status_code=500)
    finally:
        if ssh:
            ssh.disconnect()


# ===== Copy one AWG instance to another server =====
INSTANCE_COPY_TTL = 60 * 60
INSTANCE_COPY_KEEP = 20
_inst_copy_ops = {}
_inst_copy_active = {'op_id': None}
_inst_copy_loaded = {'done': False}


def _instance_copy_store_path():
    return os.path.join(os.path.dirname(DATA_FILE), 'instance_copy_ops.json')


def _instance_copy_save():
    path = _instance_copy_store_path()
    # Unique temp name: the worker (event loop) and the start handler
    # (threadpool) can save at the same time and must not overwrite each other.
    tmp = '%s.%s.tmp' % (path, uuid.uuid4().hex)
    try:
        with open(tmp, 'w', encoding='utf-8') as handle:
            json.dump(list(_inst_copy_ops.values()), handle, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        logger.warning("Cannot persist instance copy operations", exc_info=True)


def _instance_copy_prune():
    now = datetime.now().timestamp()
    for op_id, op in list(_inst_copy_ops.items()):
        if op.get('finished_ts') and now - op['finished_ts'] > INSTANCE_COPY_TTL:
            _inst_copy_ops.pop(op_id, None)
    if len(_inst_copy_ops) > INSTANCE_COPY_KEEP:
        finished = sorted(
            (op for op in _inst_copy_ops.values() if op.get('finished_ts')),
            key=lambda op: op['finished_ts'],
        )
        for op in finished[:len(_inst_copy_ops) - INSTANCE_COPY_KEEP]:
            _inst_copy_ops.pop(op['id'], None)


def _instance_copy_load():
    if _inst_copy_loaded['done']:
        return
    _inst_copy_loaded['done'] = True
    try:
        with open(_instance_copy_store_path(), encoding='utf-8') as handle:
            stored = json.load(handle)
    except Exception:
        return
    for op in stored if isinstance(stored, list) else []:
        if not isinstance(op, dict) or not op.get('id'):
            continue
        if op.get('state') == 'running':
            # The process that owned the SSH session is gone.
            op['state'] = 'failed'
            op['error'] = {
                'code': 'interrupted',
                'message': 'the panel restarted during the copy; check the target server',
            }
            op.setdefault('lines', []).append({
                'ts': datetime.now().isoformat(timespec='seconds'),
                'stage': 'error',
                'text': 'panel restarted before the operation finished',
            })
            op['finished_at'] = datetime.now().isoformat(timespec='seconds')
            op['finished_ts'] = datetime.now().timestamp()
        _inst_copy_ops[op['id']] = op
    _instance_copy_prune()


def _instance_copy_error(exc, status_code=400):
    return JSONResponse({'error': exc.message, 'code': exc.code}, status_code=status_code)


def _warp_import_sources(data, server_id):
    """Other panel servers that can donate a WARP profile.

    Only servers with an AmneziaWG instance are useful: the profile lives
    inside such a container. The target server itself is excluded, so the UI
    cannot offer an import onto the same host.
    """
    sources = []
    for index, server in enumerate(data.get('servers', [])):
        if index == server_id:
            continue
        uid = server.get('uid') or ''
        if not uid:
            continue
        awg = [proto for proto in (server.get('protocols') or {})
               if protocol_base(proto) in ('awg', 'awg2', 'awg3')]
        if not awg:
            continue
        sources.append({
            'uid': uid,
            'name': server.get('name') or server.get('host') or uid,
            'host': server.get('host') or '',
            'protocols': awg,
        })
    return sources


def _instance_copy_targets(data, server_id):
    return [
        {'id': index, 'name': server.get('name') or server.get('host'),
         'host': server.get('host')}
        for index, server in enumerate(data.get('servers', []))
        if index != server_id
    ]


def _instance_copy_source(data, server_id, protocol):
    """(server, protocol_key, panel_entry, container) or raises InstanceCopyError."""
    if server_id < 0 or server_id >= len(data.get('servers', [])):
        raise InstanceCopyError('server_not_found', 'Server not found')
    server = data['servers'][server_id]
    protocols = server.get('protocols') or {}
    entry = protocols.get(protocol)
    if not isinstance(entry, dict):
        raise InstanceCopyError('protocol_not_found', 'Protocol is not installed on this server')
    if instance_copy_base(protocol) not in ('awg', 'awg2', 'awg3'):
        raise InstanceCopyError('unsupported', 'Only AmneziaWG instances can be copied')
    container = entry.get('container_name') or protocol_container_name(protocol)
    if not container:
        raise InstanceCopyError('unsupported', 'Unknown container for this protocol')
    return server, entry, container


def _instance_copy_apply(plan, source_server_id, target_server_id, source_protocol):
    """Write the copied instance and its user bindings into data.json."""
    data = load_data()
    if target_server_id < 0 or target_server_id >= len(data.get('servers', [])):
        raise InstanceCopyError('server_not_found', 'Target server not found')
    source_entry = data['servers'][source_server_id]['protocols'][source_protocol]
    target = data['servers'][target_server_id]
    protocols = target.setdefault('protocols', {})
    if plan['target_key'] in protocols:
        raise InstanceCopyError('name_taken', 'Target instance name is already in use')

    entry = copy_module.deepcopy(source_entry)
    entry['container_name'] = plan['target_container']
    entry['instance'] = plan['target_index']
    entry['port'] = str(plan['port'])
    params = entry.get('awg_params')
    if isinstance(params, dict):
        params['port'] = str(plan['port'])
    for key in ('public_host', 'public_port'):
        value = source_entry.get(key)
        if value:
            entry[key] = value
        else:
            entry.pop(key, None)
    entry['installed'] = True
    # The source exit-link keys belong to the source peer id. The target is
    # linked afterwards by the worker as a fresh peer on the same exit node.
    entry.pop('exit_link', None)
    display = str(entry.get('display_name') or '').strip()
    if plan['target_index'] > 1 and '#' not in display:
        display = ('%s #%d' % (display, plan['target_index'])).strip()
    entry['display_name'] = display or plan['target_key']
    protocols[plan['target_key']] = entry

    now = datetime.now().isoformat(timespec='seconds')
    connections = data.setdefault('user_connections', [])
    copied = 0
    for connection in list(connections):
        if (connection.get('server_id') != source_server_id
                or connection.get('protocol') != source_protocol):
            continue
        connections.append({
            'id': str(uuid.uuid4()),
            'user_id': connection.get('user_id'),
            'server_id': target_server_id,
            'protocol': plan['target_key'],
            'client_id': connection.get('client_id'),
            'name': connection.get('name'),
            'created_at': connection.get('created_at') or now,
            # Traffic belongs to the source host; the copy starts at zero.
            'last_bytes': 0,
            'last_rx_bytes': 0,
            'last_tx_bytes': 0,
            # Nothing to finalize on the copy until it actually carries traffic:
            # without this flag the usage-accounting guard blocks uninstalling
            # the instance the copy just created (peer_accounting.ownership_rows).
            'accounting_unowned': True,
        })
        copied += 1
    save_data(data)
    return copied


def _instance_copy_restore_smart_route_prev_dns(source_link, target_server_id, target_key):
    """Keep the source DNS snapshot after Smart Route is enabled on the copy."""
    if 'smart_route_prev_dns' not in source_link:
        return False
    data = load_data()
    servers = data.get('servers') or []
    if not isinstance(target_server_id, int) or not 0 <= target_server_id < len(servers):
        return False
    rec = ((servers[target_server_id].get('protocols') or {}).get(target_key) or {})
    link = rec.get('exit_link')
    if not isinstance(link, dict):
        return False
    link['smart_route_prev_dns'] = copy_module.deepcopy(source_link['smart_route_prev_dns'])
    save_data(data)
    return True


async def _instance_copy_enable_smart_route(source_link, target_server_id, target_key):
    """Enable Smart Route split on the copy only where the target supports it.

    Copying the source `smart_route` flag without touching the target smart
    router would leave split=true in data.json while the copy routes
    everything through exit0. Delegate the enable to the real service; when
    the target has no active Smart Route, leave the copy unsplit and report
    a warning instead.
    """
    if not source_link.get('smart_route'):
        return None
    data = load_data()
    servers = data.get('servers') or []
    if not isinstance(target_server_id, int) or not 0 <= target_server_id < len(servers):
        return {'status': 'skipped',
                'warning': 'Smart Route is not installed on the target; split was not enabled'}
    sm = servers[target_server_id].get('smartroute') or {}
    if not sm.get('installed'):
        return {'status': 'skipped',
                'warning': 'Smart Route is not installed on the target; split was not enabled'}
    if not sm.get('enabled', True):
        return {'status': 'skipped',
                'warning': 'Smart Route is paused on the target; split was not enabled'}
    try:
        await smartroute_svc.set_split(target_server_id, target_key, True)
    except Exception as exc:
        logger.warning(
            'instance copy: Smart Route split failed for %s/%s: %s',
            target_server_id, target_key, exc)
        return {'status': 'failed', 'error': str(exc)}
    warning = None
    if 'smart_route_prev_dns' in source_link:
        try:
            async with DATA_LOCK:
                restored = await asyncio.to_thread(
                    _instance_copy_restore_smart_route_prev_dns, source_link,
                    target_server_id, target_key)
            if not restored:
                warning = 'Smart Route previous DNS snapshot was not restored'
        except Exception as exc:
            logger.warning(
                'instance copy: keep Smart Route DNS snapshot failed for %s/%s: %s',
                target_server_id, target_key, exc)
            warning = 'Smart Route previous DNS snapshot was not restored: %s' % exc
    return {'status': 'enabled', 'warning': warning} if warning else {'status': 'enabled'}


def _instance_copy_apply_public_forward(target_ssh, target_server_id, target_key):
    """Publish the copy's inherited public port on the target host.

    The public host/port now travel with the copy. A custom port still needs
    its own forward rule on the target, otherwise it points at the source
    container. Best effort; returns a warning or ''.
    """
    data = load_data()
    servers = data.get('servers') or []
    if not isinstance(target_server_id, int) or not 0 <= target_server_id < len(servers):
        return ''
    target = servers[target_server_id]
    entry = (target.get('protocols') or {}).get(target_key)
    if not isinstance(entry, dict):
        return ''
    public_port = str(entry.get('public_port') or '').strip()
    listen_port = str(entry.get('port') or '').strip()
    if not public_port or not listen_port or public_port == listen_port:
        return ''
    return _apply_public_port_forward(
        target_ssh, target, target_key, public_port, listen_port) or ''


def _instance_copy_disable_failover(target_server_id, target_key):
    """An unlinked copy must not keep inherited exit-failover enabled."""
    data = load_data()
    servers = data.get('servers') or []
    if not isinstance(target_server_id, int) or not 0 <= target_server_id < len(servers):
        return False
    rec = ((servers[target_server_id].get('protocols') or {}).get(target_key) or {})
    failover = rec.get('exit_failover')
    if not isinstance(failover, dict) or not failover.get('enabled'):
        return False
    failover['enabled'] = False
    state = failover.get('state')
    if isinstance(state, dict):
        state.update({
            'active_uid': '',
            'consecutive_failures': 0,
            'consecutive_successes': 0,
            'primary_healthy_since': None,
            'last_reason': 'not_linked',
        })
    save_data(data)
    return True


def _instance_copy_rollback_panel(plan, target_server_id):
    try:
        data = load_data()
        target = data['servers'][target_server_id]
        protocols = target.get('protocols') or {}
        entry = protocols.get(plan['target_key'])
        if (isinstance(entry, dict)
                and entry.get('container_name') != plan['target_container']):
            # A concurrent install took the same key after planning: that
            # instance is not ours, so keep it and its user bindings.
            return
        protocols.pop(plan['target_key'], None)
        connections = data.get('user_connections') or []
        data['user_connections'] = [
            connection for connection in connections
            if not (connection.get('server_id') == target_server_id
                    and connection.get('protocol') == plan['target_key'])
        ]
        save_data(data)
    except Exception:
        logger.warning("instance copy: cannot roll back data.json", exc_info=True)


async def _run_instance_copy(op_id):
    """Worker: SSH work in a thread, panel state on the event loop."""
    op = _inst_copy_ops[op_id]
    source_ssh = target_ssh = None
    plan = None
    copier = None
    stage_steps = {
        'planning': (1, 12), 'inspecting': (2, 25), 'patching': (2, 32),
        'image': (3, 45), 'creating': (4, 55), 'uploading': (5, 70),
        'starting': (6, 80), 'verifying': (7, 90), 'tools': (7, 93),
        # 'done' inside copier.execute() is not the end: the worker still
        # records the copy in the panel and relinks the exit node, so the
        # bar must stay below 100 (and the Cancel button alive) until the
        # terminal success below sets percent=100.
        'done': (8, 99),
    }

    def log(stage, text):
        step, percent = stage_steps.get(stage, (op.get('step', 0), op.get('percent', 0)))
        op['step'] = max(op.get('step', 0), step)
        op['percent'] = max(op.get('percent', 0), percent)
        op['lines'].append({
            'ts': datetime.now().isoformat(timespec='seconds'),
            'stage': stage,
            'text': text,
        })

    try:
        data = load_data()
        source_server, source_entry, container = _instance_copy_source(
            data, op['source_server_id'], op['protocol'])
        source_exit_link = None
        if isinstance(source_entry, dict):
            candidate = source_entry.get('exit_link')
            if isinstance(candidate, dict) and candidate.get('exit_uid'):
                source_exit_link = copy_module.deepcopy(candidate)
        if op['target_server_id'] < 0 or op['target_server_id'] >= len(data.get('servers') or []):
            # The panel state may change between the start request and the
            # worker (a server removed in between must not crash the task).
            raise InstanceCopyError('server_not_found', 'Target server not found')
        target_server = data['servers'][op['target_server_id']]
        log('planning', 'connecting to %s and %s' % (
            source_server.get('name') or source_server['host'],
            target_server.get('name') or target_server['host']))
        source_ssh = await asyncio.to_thread(get_ssh, source_server)
        await asyncio.to_thread(source_ssh.connect)
        target_ssh = await asyncio.to_thread(get_ssh, target_server)
        await asyncio.to_thread(target_ssh.connect)

        copier = InstanceCopier(source_ssh, target_ssh)
        plan = await asyncio.to_thread(
            copier.plan, op['protocol'], container, target_server.get('protocols') or {})
        op['target_key'] = plan['target_key']
        op['target_container'] = plan['target_container']
        op['port'] = plan['port']
        log('planning', 'target instance %s, port %d, %d peers' % (
            plan['target_key'], plan['port'], plan['peers']))

        result = await asyncio.to_thread(
            copier.execute, plan, log, lambda: bool(op.get('cancel_requested')))

        try:
            # Hold the panel write lock across load_data/save_data: a traffic
            # update landing in between would otherwise be overwritten by the
            # copy snapshot.
            async with DATA_LOCK:
                copied = await asyncio.to_thread(
                    _instance_copy_apply, plan, op['source_server_id'],
                    op['target_server_id'], op['protocol'])
        except Exception:
            # The container exists but the panel cannot record it: drop the
            # partial panel entry under the same lock the successful write
            # uses (a traffic update must not be overwritten by the snapshot),
            # then remove the container.
            async with DATA_LOCK:
                await asyncio.to_thread(
                    _instance_copy_rollback_panel, plan, op['target_server_id'])
            await asyncio.to_thread(copier.destroy, plan)
            raise
        result['connections'] = copied
        public_warning = None
        try:
            public_warning = await asyncio.to_thread(
                _instance_copy_apply_public_forward, target_ssh,
                op['target_server_id'], plan['target_key'])
        except Exception as exc:
            public_warning = str(exc)
        if public_warning:
            result['public_port_warning'] = public_warning
            log('verifying', 'public port forward warning: %s' % public_warning)
        if source_exit_link:
            exit_uid = source_exit_link['exit_uid']
            exit_name = source_exit_link.get('exit_name') or exit_uid
            log('verifying', 'linking the copy to exit node %s' % exit_name)
            try:
                link_result = await exit_link_svc.link(
                    op['target_server_id'], plan['target_key'], exit_uid,
                    dns_via_exit=source_exit_link.get('dns_via_exit'))
                result['exit_link'] = {
                    'status': 'linked',
                    'exit_uid': exit_uid,
                    'exit_name': exit_name,
                    'warnings': list((link_result or {}).get('warnings') or []),
                }
                log('verifying', 'exit link restored: %s' % exit_name)
                for warning in result['exit_link']['warnings']:
                    log('verifying', 'exit link warning: %s' % warning)
            except Exception as exc:
                logger.warning(
                    'instance copy: exit link relink failed for %s/%s: %s',
                    target_server.get('name') or target_server.get('host'),
                    plan['target_key'], exc)
                try:
                    async with DATA_LOCK:
                        await asyncio.to_thread(
                            _instance_copy_disable_failover,
                            op['target_server_id'], plan['target_key'])
                except Exception:
                    logger.warning(
                        'instance copy: cannot disable failover on unlinked copy',
                        exc_info=True)
                result['exit_link'] = {
                    'status': 'failed',
                    'exit_uid': exit_uid,
                    'exit_name': exit_name,
                    'error': str(exc),
                }
                log('verifying', 'exit link relink failed: %s' % exc)
            else:
                # Smart Route is enabled only after the exit link is in place.
                # Its failure must not turn the working exit link into a
                # failed relink.
                smart_route_result = await _instance_copy_enable_smart_route(
                    source_exit_link, op['target_server_id'], plan['target_key'])
                if smart_route_result:
                    result['smart_route'] = smart_route_result
                    smart_warning = (smart_route_result.get('warning')
                                     or smart_route_result.get('error'))
                    if smart_warning:
                        log('verifying', 'Smart Route warning: %s' % smart_warning)
        op['result'] = result
        op['state'] = 'success'
        op['step'] = op['total']
        op['percent'] = 100
        log('done', 'instance %s is ready on %s' % (
            plan['target_key'], target_server.get('name') or target_server['host']))
    except CopyCancelled:
        op['state'] = 'cancelled'
        log('error', 'copy cancelled; the target container was removed')
    except InstanceCopyError as exc:
        op['state'] = 'failed'
        op['error'] = {'code': exc.code, 'message': exc.message}
        log('error', exc.message)
    except Exception as exc:
        logger.exception("Instance copy failed")
        op['state'] = 'failed'
        op['error'] = {'code': 'internal_error', 'message': str(exc)}
        log('error', 'unexpected error: %s' % exc)
    finally:
        op['finished_at'] = datetime.now().isoformat(timespec='seconds')
        op['finished_ts'] = datetime.now().timestamp()
        _inst_copy_active['op_id'] = None
        _instance_copy_save()
        for ssh in (source_ssh, target_ssh):
            if ssh:
                try:
                    ssh.disconnect()
                except Exception:
                    logger.debug("instance copy: disconnect failed", exc_info=True)


@app.post('/api/servers/{server_id}/copy/preflight', tags=["Protocols"])
def api_instance_copy_preflight(request: Request, server_id: int, req: InstanceCopyRequest):
    """Resolve the target instance name, port and warnings. Changes nothing."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if req.target_server_id == server_id:
        return JSONResponse({'error': 'Choose another server', 'code': 'same_server'},
                            status_code=400)
    source_ssh = target_ssh = None
    try:
        data = load_data()
        _server, _entry, container = _instance_copy_source(data, server_id, req.protocol)
        if req.target_server_id < 0 or req.target_server_id >= len(data['servers']):
            return JSONResponse({'error': 'Target server not found', 'code': 'server_not_found'},
                                status_code=404)
        target = data['servers'][req.target_server_id]
        source_ssh = get_ssh(data['servers'][server_id])
        source_ssh.connect()
        target_ssh = get_ssh(target)
        target_ssh.connect()
        plan = InstanceCopier(source_ssh, target_ssh).plan(
            req.protocol, container, target.get('protocols') or {})
        payload = dict(plan)
        payload['status'] = 'ok'
        payload['protocol'] = req.protocol
        return payload
    except InstanceCopyError as e:
        return _instance_copy_error(e)
    except Exception as e:
        logger.exception("Error planning instance copy")
        return JSONResponse({'error': str(e), 'code': 'internal_error'}, status_code=500)
    finally:
        for ssh in (source_ssh, target_ssh):
            if ssh:
                ssh.disconnect()


@app.post('/api/servers/{server_id}/copy', tags=["Protocols"])
async def api_instance_copy_start(request: Request, server_id: int, req: InstanceCopyRequest):
    """Start copying one instance; only one copy runs in the whole panel."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if req.target_server_id == server_id:
        return JSONResponse({'error': 'Choose another server', 'code': 'same_server'},
                            status_code=400)
    _instance_copy_load()
    _instance_copy_prune()
    if _inst_copy_active['op_id']:
        return JSONResponse(
            {'error': 'Another instance copy is already running', 'code': 'copy_in_progress'},
            status_code=409)
    try:
        data = load_data()
        _instance_copy_source(data, server_id, req.protocol)
        if req.target_server_id < 0 or req.target_server_id >= len(data['servers']):
            raise InstanceCopyError('server_not_found', 'Target server not found')
    except InstanceCopyError as e:
        return _instance_copy_error(e)

    op_id = uuid.uuid4().hex
    op = {
        'id': op_id,
        'source_server_id': server_id,
        'target_server_id': req.target_server_id,
        'protocol': req.protocol,
        'state': 'running',
        'lines': [],
        'result': None,
        'error': None,
        'cancel_requested': False,
        'step': 0,
        'total': INSTANCE_COPY_STEPS,
        'percent': 0,
        'started_at': datetime.now().isoformat(timespec='seconds'),
    }
    _inst_copy_ops[op_id] = op
    _instance_copy_save()
    _inst_copy_active['op_id'] = op_id
    asyncio.create_task(_run_instance_copy(op_id))
    return {'operation_id': op_id}


@app.get('/api/servers/{server_id}/copy/{op_id}', tags=["Protocols"])
async def api_instance_copy_status(request: Request, server_id: int, op_id: str, offset: int = 0):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _instance_copy_load()
    op = _inst_copy_ops.get(op_id)
    if not op:
        return JSONResponse({'error': 'Operation not found', 'code': 'not_found'}, status_code=404)
    lines = op.get('lines') or []
    offset = max(0, min(int(offset or 0), len(lines)))
    percent = op.get('percent', 0)
    if op.get('state') == 'running':
        percent = min(percent, 99)
    return {
        'operation_id': op_id,
        'state': op.get('state'),
        'step': op.get('step', 0),
        'total': op.get('total', INSTANCE_COPY_STEPS),
        'percent': percent,
        'lines': lines[offset:],
        'next_offset': len(lines),
        'result': op.get('result'),
        'error': op.get('error'),
        'target_key': op.get('target_key'),
        'target_container': op.get('target_container'),
        'port': op.get('port'),
    }


@app.post('/api/servers/{server_id}/copy/{op_id}/cancel', tags=["Protocols"])
async def api_instance_copy_cancel(request: Request, server_id: int, op_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    _instance_copy_load()
    op = _inst_copy_ops.get(op_id)
    if not op:
        return JSONResponse({'error': 'Operation not found', 'code': 'not_found'}, status_code=404)
    if op.get('state') == 'running':
        op['cancel_requested'] = True
        return {'status': 'cancelling'}
    return {'status': op.get('state')}


def _await_container_running(ssh, container, timeout=8.0):
    """Wait for a started container to reach a stable 'running' state.

    `docker start` exits 0 even when the entrypoint dies immediately, so the
    exit code alone reports a restart loop as success. The state is polled
    until it is 'running' on two consecutive checks, or until it is known to
    be dead (restarting/exited/dead) - then waiting cannot help.
    """
    deadline = time.time() + timeout
    status = 'unknown'
    running_seen = False
    while True:
        out, _err, _code = ssh.run_sudo_command(
            "docker inspect -f '{{.State.Status}} {{.State.Restarting}}' "
            + container)
        parts = (out or '').split()
        status = parts[0] if parts else 'unknown'
        restarting = len(parts) > 1 and parts[1].lower() == 'true'
        if status == 'running' and not restarting:
            if running_seen:
                return True, status
            running_seen = True
            time.sleep(0.4)
            continue
        running_seen = False
        if status in ('restarting', 'exited', 'dead'):
            return False, status
        if time.time() >= deadline:
            return False, status
        time.sleep(0.4)


@app.post('/api/servers/{server_id}/container/toggle', tags=["Protocols"])
def api_container_toggle(request: Request, server_id: int, req: ContainerToggleRequest):
    """Start or stop a protocol Docker container. Stopping an exit node that
    entries route through is refused (409 `exit_in_use`) unless `force` is
    set - their clients would silently land on the kill-switch."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        container = protocol_container_name(req.protocol)
        if not container:
            return JSONResponse({'error': 'Unknown protocol'}, status_code=400)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        # Check current state. A container in a restart loop has
        # .State.Running=true but is not 'Up' (what the UI reads from
        # `docker ps`), so counting it as running made a 'Старт' click run
        # `docker stop`.
        out, _, _ = ssh.run_sudo_command(
            "docker inspect -f '{{.State.Running}} {{.State.Restarting}}' "
            + container + " 2>/dev/null")
        parts = (out or '').split()
        is_running = (bool(parts) and parts[0].lower() == 'true'
                      and not (len(parts) > 1 and parts[1].lower() == 'true'))
        if is_running and protocol_base(req.protocol) == 'exit' and not req.force:
            entries = exit_link_svc.linked_entries(data, server.get('uid'))
            if entries:
                ssh.disconnect()
                return JSONResponse({'error': 'exit_in_use', 'entries': entries}, status_code=409)
        if is_running:
            if protocol_base(req.protocol) == 'naive':
                manager = get_protocol_manager(ssh, req.protocol)
                manager.stop_containers()
            else:
                ssh.run_sudo_command(f"docker stop {container}")
            action = 'stopped'
        else:
            if protocol_base(req.protocol) == 'naive':
                manager = get_protocol_manager(ssh, req.protocol)
                manager.start_containers()
                _out, err, code = '', '', 0
            else:
                _out, err, code = ssh.run_sudo_command(f"docker start {container}")
            if code != 0:
                ssh.disconnect()
                return JSONResponse(
                    {'error': 'start_failed', 'container': container,
                     'detail': (err or _out or '').strip()}, status_code=500)
            healthy, state = _await_container_running(ssh, container)
            if not healthy:
                logs, _e, _c = ssh.run_sudo_command(
                    f"docker logs --tail 20 {container} 2>&1")
                # Known cause: the entrypoint lost its executable bit, so
                # Docker loops on 'Permission denied'. Repair it once and
                # retry before reporting a failure to the user.
                if 'permission denied' in (logs or '').lower():
                    repaired, detail = ensure_start_script_executable(ssh, container)
                    logger.warning("start.sh repair attempt on %s: %s",
                                   container, detail)
                    if repaired:
                        ssh.run_sudo_command(f"docker start {container}")
                        healthy, state = _await_container_running(ssh, container)
                if not healthy:
                    ssh.disconnect()
                    return JSONResponse(
                        {'error': 'container_failed_to_start',
                         'container': container, 'state': state,
                         'log': (logs or '').strip()[-2000:]},
                        status_code=500)
            action = 'started'
        if hasattr(ssh, 'docker_ps_invalidate'):
            ssh.docker_ps_invalidate()
        ssh.disconnect()
        # Контейнер перезапущен: warp0 внутри него поднимается заново, поэтому
        # старое подтверждение датаплейна больше не описывает линк.
        try:
            uid = server.get('uid')
            if uid:
                warp_state_store.mutate(
                    lambda state: mark_warp_links_stale(
                        state, uid, None, STALE_CONTAINER_RESTART))
        except Exception:
            logger.exception("Не удалось пометить warp-линки после перезапуска контейнера")
        _invalidate_ip_status(server.get('uid') or f'#{server_id}')
        return {'status': 'success', 'action': action, 'container': container}
    except Exception as e:
        logger.exception("Error toggling container")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/server_config', tags=["Protocols"])
@serialize_peer_lifecycle
def api_server_config(request: Request, server_id: int, req: ProtocolRequest, server_uid: str | None = None):
    """Get the raw server-side WireGuard/Xray configuration."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    ssh = None
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        if server_uid is not None and server.get('uid') != server_uid:
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        ssh = get_ssh(server)
        ssh.connect()
        current = load_data()
        if (not 0 <= server_id < len(current['servers']) or
                traffic_server_identity(current['servers'][server_id]) != traffic_server_identity(server)):
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        if protocol_base(req.protocol) == 'xray':
            from managers.xray_manager import XrayManager
            mgr = XrayManager(ssh, req.protocol)
            data_json = mgr._get_server_json()
            import json as _json
            config = _json.dumps(data_json, indent=2, ensure_ascii=False) if data_json else ''
        elif protocol_base(req.protocol) == 'naive':
            from managers.naive_manager import NaiveManager
            mgr = NaiveManager(ssh, req.protocol)
            config = mgr._get_server_config(req.protocol)
        elif protocol_base(req.protocol) == 'telemt':
            from managers.telemt_manager import TelemtManager
            mgr = TelemtManager(ssh, req.protocol)
            config = mgr._get_server_config()
        elif protocol_base(req.protocol) == 'wireguard':
            from managers.wireguard_manager import WireGuardManager
            mgr = WireGuardManager(ssh)
            config = mgr._get_server_config()
        elif protocol_base(req.protocol) == 'nginx':
            from managers.nginx_manager import NginxManager
            mgr = NginxManager(ssh, req.protocol)
            config = mgr._get_server_config(req.protocol)
        elif protocol_base(req.protocol) == 'haproxy':
            from managers.haproxy_manager import HaproxyManager
            mgr = HaproxyManager(ssh, req.protocol)
            config = mgr._get_server_config(req.protocol)
        else:
            mgr = AWGManager(ssh)
            config = mgr._get_server_config(req.protocol)
        latest = load_data()
        if (not 0 <= server_id < len(latest['servers']) or
                traffic_server_identity(latest['servers'][server_id]) != traffic_server_identity(server)):
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        return {'config': config}
    except Exception as e:
        logger.exception("Error getting server config")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        if ssh is not None:
            try:
                ssh.disconnect()
            except Exception:
                logger.warning('Config session disconnect failed')


@app.post('/api/servers/{server_id}/ssh_cooldown', tags=["Servers"])
async def api_ssh_cooldown(request: Request, server_id: int):
    """Set the per-server SSH circuit-breaker base cooldown (seconds)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        body = await request.json()
        seconds = float(body.get('seconds', 30))
    except Exception:
        return JSONResponse({'error': 'Invalid value'}, status_code=400)
    if not (5 <= seconds <= 300):
        return JSONResponse({'error': 'Value must be between 5 and 300 seconds'}, status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    data['servers'][server_id]['ssh_cooldown_base'] = seconds
    save_data(data)
    return {'ok': True, 'ssh_cooldown_base': seconds}


# Allowed live peer-list refresh intervals (seconds); 0 disables polling.
PEER_POLL_INTERVALS = (0, 5, 10, 15, 20, 45, 120, 300, 600)


@app.post('/api/servers/{server_id}/peer_poll_interval', tags=["Servers"])
async def api_peer_poll_interval(request: Request, server_id: int):
    """Set the per-server live peer-list refresh interval (0 = off).

    Polling is opt-in: every poll is a full connections read over SSH, which
    is cheap on fast servers but painful on slow/flaky ones."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        body = await request.json()
        seconds = int(body.get('seconds', 0))
    except Exception:
        return JSONResponse({'error': 'Invalid value'}, status_code=400)
    if seconds not in PEER_POLL_INTERVALS:
        return JSONResponse(
            {'error': 'Value must be one of ' + ','.join(map(str, PEER_POLL_INTERVALS))},
            status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    data['servers'][server_id]['peer_poll_interval'] = seconds
    save_data(data)
    return {'ok': True, 'peer_poll_interval': seconds}


@app.post('/api/servers/{server_id}/host_tuning', tags=["Protocols"])
def api_host_tuning(request: Request, server_id: int):
    """Server-level network tuning summary (host sysctls + AWG containers)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        mgr = AWGManager(ssh)
        info = mgr.get_host_tuning()
        ssh.disconnect()
        info['panel'] = {'ssh_cooldown_base': float(server.get('ssh_cooldown_base') or 30)}
        return info
    except Exception as e:
        logger.exception("Error getting host tuning info")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/wgeasy/preview', tags=["Protocols"])
def api_wgeasy_preview(request: Request, server_id: int, req: WgEasyPreviewRequest):
    """Fetch the client list from a wg-easy / amnezia-wg-easy panel running on
    this server (via its local web API over SSH). No secrets are returned."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    from managers.wgeasy_import import WgEasyError
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        try:
            from managers.wgeasy_import import WgEasyImporter, normalize_clients
            importer = WgEasyImporter(ssh, web_port=req.web_port)
            backup = importer.fetch_backup(req.password, req.username or 'admin')
            clients = normalize_clients(backup)
            _, listen_port, _, obfuscation = importer.detect_source()
        finally:
            ssh.disconnect()
        return {
            'status': 'success',
            'release': backup.get('_release'),
            'server_address': (backup.get('server') or {}).get('address', ''),
            'listen_port': int(listen_port),
            'obfuscation': bool(obfuscation),
            'recommended_target': 'awg2' if obfuscation else 'wireguard',
            'clients': [{
                'id': c['id'],
                'name': c['name'],
                'address': c['address'],
                'enabled': c['enabled'],
            } for c in clients],
            'has_server_private_key': bool((backup.get('server') or {}).get('privateKey')),
        }
    except WgEasyError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        logger.exception("Error previewing wg-easy import")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/protocol/rename', tags=["Protocols"])
def api_rename_protocol(request: Request, server_id: int, req: RenameProtocolRequest):
    """Set or clear a custom display name for an installed protocol instance."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        proto = req.protocol.strip()
        if proto not in server.get('protocols', {}):
            return JSONResponse({'error': 'Protocol not found'}, status_code=404)
        # The modal caps input at 64 chars; the API has to cap it too, or a
        # direct call parks an unbounded string in data.json forever.
        name = req.name.strip()[:CUSTOM_PROTOCOL_NAME_MAX]
        if name:
            server['protocols'][proto]['custom_name'] = name
        else:
            server['protocols'][proto].pop('custom_name', None)
        save_data(data)
        return {'status': 'success', 'protocol': proto, 'name': name}
    except Exception as e:
        logger.exception("Error renaming protocol")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/protocol/public-endpoint', tags=["Protocols"])
async def api_set_protocol_public_endpoint(request: Request, server_id: int, req: PublicEndpointRequest):
    """Set or clear the address clients dial for one protocol instance.

    Both fields are optional and empty means "as before": the server's own
    address, the instance's listen port. Useful when an instance answers on a
    second IP of the same box, behind a port forward, or under a domain name.
    A custom public port on this same box is published automatically: a DNAT
    rule in iptables/ip6tables sends it straight to the container, the same
    path Docker uses. Unverified Docker publications are never redirected.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        proto = req.protocol.strip()
        if proto not in server.get('protocols', {}):
            return JSONResponse({'error': 'Protocol not found'}, status_code=404)
        try:
            host = normalize_public_host(req.public_host)
            port = normalize_public_port(req.public_port)
        except ValueError as e:
            return JSONResponse({'error': str(e)}, status_code=400)

        record = server['protocols'][proto]
        old_public_port = str(record.get('public_port') or '').strip()
        listen_port = str(record.get('port') or '').strip()
        for key, value in (('public_host', host), ('public_port', port)):
            if value:
                record[key] = value
            else:
                record.pop(key, None)
        save_data(data)

        # The override reaches the server in two ways: telemt composes its own
        # tg:// links from config.toml, and a custom public port on this same
        # box is published with owned DNAT straight to the verified container.
        # The record is
        # saved either way: a box that is down right now must not lose the
        # setting, and the next save re-applies it.
        warning = ''
        ssh = None
        try:
            base = protocol_base(proto)
            needs_forward_sync = any(base in protocols for protocols in PUBLIC_FORWARD_L4.values())
            if base == 'telemt':
                pub_host, pub_port = protocol_public_endpoint(server, proto)
                ssh = await asyncio.to_thread(get_ssh, server)
                await asyncio.to_thread(ssh.connect)
                manager = get_protocol_manager(ssh, proto)
                await asyncio.to_thread(
                    manager.set_public_endpoint, pub_host, pub_port or record.get('port', '443'))
            # A previous cleanup may have failed after the override was saved.
            # Repeated clears must still reconcile the stable ownership marker.
            if ssh is None and needs_forward_sync:
                ssh = await asyncio.to_thread(get_ssh, server)
                await asyncio.to_thread(ssh.connect)
            if ssh is not None and needs_forward_sync:
                warning = await asyncio.to_thread(
                    _apply_public_port_forward, ssh, server, proto, port, listen_port, old_public_port)
        except Exception as e:
            logger.warning(f"Could not apply the public endpoint to {proto}: {e}")
            warning = str(e)
        finally:
            if ssh is not None:
                ssh.disconnect()

        return {'status': 'success', 'protocol': proto,
                'public_host': host, 'public_port': port, 'warning': warning}
    except Exception as e:
        logger.exception("Error setting protocol public endpoint")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/protocol/config-name', tags=["Protocols"])
async def api_set_protocol_config_name(request: Request, server_id: int, req: ConfigNameTemplateRequest):
    """Set or clear the client-facing config name template for one protocol instance."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            data = load_data()
            if server_id < 0 or server_id >= len(data['servers']):
                return JSONResponse({'error': 'Server not found'}, status_code=404)
            server = data['servers'][server_id]
            if req.server_uid is not None and req.server_uid != server.get('uid'):
                return JSONResponse({'error': 'Server identity changed'}, status_code=409)
            proto = req.protocol.strip()
            protocols = server.get('protocols') or {}
            if proto not in protocols or protocol_base(proto) not in AWG_PROTOCOLS + ('wireguard', 'xray'):
                return JSONResponse({'error': 'Protocol not found'}, status_code=404)
            template = config_naming.normalize_config_name_template(req.template)
            record = protocols[proto]
            if req.preview:
                preview_server = {
                    **server,
                    'protocols': {**protocols, proto: {**record, 'config_name_template': template}},
                }
                name, filename = _config_names(preview_server, proto, 'Alice')
                if not template and protocol_base(proto) != 'xray':
                    filename = 'Alice.conf'
                return {'vpn_name': name, 'conf_filename': filename}
            if template:
                record['config_name_template'] = template
            else:
                record.pop('config_name_template', None)
            save_data(data)
        return {'status': 'success', 'protocol': proto, 'template': template}
    except Exception as e:
        logger.exception("Error setting protocol config name template")
        return JSONResponse({'error': str(e)}, status_code=500)


# Public ports are published on the box itself: UDP for the WireGuard family,
# TCP for the rest. DNS resolvers and the exit node have nothing to publish.
PUBLIC_FORWARD_L4 = {
    'udp': ('awg', 'awg2', 'awg3', 'awg_legacy', 'wireguard'),
    'tcp': ('xray', 'naive', 'telemt', 'socks5', 'nginx', 'haproxy'),
}

# Seconds before the startup re-apply touches SSH, so the panel is serving
# first. Patched to 0 in tests.
RESTORE_FORWARD_DELAY = 10

# Seconds between periodic re-applies of the public-port forwards. A VPS can
# reboot on its own while the panel keeps running, and hand-made iptables
# rules do not come back - the panel owns putting them back, again and again.
# Every round is cheap and idempotent: the -C probe runs first and a write
# happens only when the live rule is missing or still points at a container
# address Docker has replaced. The interval is short enough to repair a
# recreated container before clients notice.
RESTORE_FORWARD_INTERVAL = 60

# Smart Route self-heal. Recreating an AWG container (kernel/plugin upgrade,
# docker restart, host reboot) wipes table 200 and the split accounting chains,
# and the panel keeps believing the instance is split: Russian traffic silently
# goes through the exit node until the host-side hourly timer re-applies the
# list - and if that timer is stuck, never. The panel therefore reads the throw
# count itself and re-applies a lost split right away. The startup pass covers
# a panel restart; the loop covers container work done while the panel runs.
SMARTR_RECONCILE_DELAY = 25
SMARTR_RECONCILE_INTERVAL = 300

# One-shot rewrite of the host timer installed by panels up to v1.8.14: they
# wrote OnUnitActiveSec, a monotonic schedule that silently stops arming when
# the service's activation stamp goes stale (host-a and host-b, 2026-11-19: the
# timer stayed "active" for 9 days without a single run). The unit is written
# only at install time, so existing installations keep the broken timer forever
# without this pass. Off switch for tests and for admins who manage the unit
# themselves.
SMARTR_TIMER_MIGRATION = os.environ.get(
    'AWP_SMARTR_TIMER_MIGRATION', '1').lower() not in ('0', 'false', 'no', 'off')
SMARTR_TIMER_MIGRATION_DELAY = 40      # after the reconcile pass and the boot probes
SMARTR_TIMER_MIGRATION_KEY = 'smartroute_timer_v1'


async def smartroute_timer_migration():
    """Rewrite legacy Smart Route timers once, per host, fail-soft."""
    if not SMARTR_TIMER_MIGRATION:
        logger.info("Smart Route timer migration disabled by AWP_SMARTR_TIMER_MIGRATION")
        return
    await asyncio.sleep(SMARTR_TIMER_MIGRATION_DELAY)
    try:
        data = load_data()
    except Exception as e:
        logger.warning(f"Smart Route timer migration: cannot read data: {e}")
        return
    rec = (data.get('panel_migrations') or {}).get(SMARTR_TIMER_MIGRATION_KEY) or {}
    if rec.get('done_at'):
        return
    try:
        report = await smartroute_svc.migrate_timer()
    except Exception as e:
        logger.warning(f"Smart Route timer migration failed: {e}")
        return
    migrated = [r['server'] for r in report if r.get('state') == 'migrated']
    failed = [r['server'] for r in report if str(r.get('state', '')).startswith('failed')]
    if migrated:
        logger.warning("Smart Route timer rewritten on: " + ', '.join(migrated))
    if failed:
        logger.warning("Smart Route timer migration still pending on: " + ', '.join(failed))
    await _smartroute_timer_migration_finish(bool(failed), len(failed))


async def _smartroute_timer_migration_finish(pending, count):
    try:
        async with DATA_LOCK:
            data = load_data()
            rec = (data.setdefault('panel_migrations', {})
                   .setdefault(SMARTR_TIMER_MIGRATION_KEY, {}))
            rec['last_attempt_at'] = datetime.now(timezone.utc).isoformat()
            rec['pending'] = count
            if not pending:
                rec['done_at'] = rec['last_attempt_at']
            save_data(data)
    except Exception as e:
        logger.warning(f"Smart Route timer migration: cannot record the result: {e}")


async def smartroute_reconcile_pass():
    """One self-heal round over every server with Smart Route installed."""
    try:
        report = await smartroute_svc.reconcile()
    except Exception as e:
        logger.warning(f"Smart Route reconcile pass failed: {e}")
        return []
    repaired = [r for r in report if r.get('repaired')]
    for item in report:
        if item.get('error'):
            logger.warning(f"Smart Route reconcile: {item['server']}/"
                           f"{item['protocol']}: {item['error']}")
    if repaired:
        logger.warning("Smart Route re-applied after container recreation: " +
                       ', '.join(f"{r['server']}/{r['protocol']}" for r in repaired))
    return report


async def smartroute_reconcile_loop():
    """Periodic self-heal. Never raises - the next round retries."""
    await asyncio.sleep(SMARTR_RECONCILE_DELAY)
    while True:
        await smartroute_reconcile_pass()
        await asyncio.sleep(SMARTR_RECONCILE_INTERVAL)


async def restore_public_port_forwards():
    """Re-apply public-port DNAT rules on every server at panel startup.

    Hosts have no uniform persistence for hand-made iptables rules (netfilter
    -persistent exists on some boxes only, docker restores only its own), so
    after a server or panel restart the panel's own forwards were gone. The
    panel owns these rules -- it puts them back. Idempotent: additions are
    serialized on the SSH host; only owned rules are reconciled.
    """
    await asyncio.sleep(RESTORE_FORWARD_DELAY)  # let the panel finish booting
    data = load_data()
    for server in data.get('servers', []):
        pending = []
        for proto, record in (server.get('protocols') or {}).items():
            if not isinstance(record, dict):
                continue
            public_port = str(record.get('public_port') or '').strip()
            listen_port = str(record.get('port') or '').strip()
            if not public_port or not listen_port:
                continue
            pending.append((proto, public_port, listen_port))
        if not pending:
            continue
        ssh = None
        try:
            ssh = get_ssh(server)
            await asyncio.to_thread(ssh.connect)
            for proto, public_port, listen_port in pending:
                try:
                    warning = await asyncio.to_thread(
                        _apply_public_port_forward, ssh, server, proto, public_port, listen_port)
                    if warning:
                        logger.warning("Public port forward on %s: %s", proto, warning)
                except Exception as e:
                    logger.warning("Could not re-apply public port forward on %s: %s", proto, e)
        except Exception as e:
            logger.warning(f"Could not re-apply public port forwards on "
                           f"{server.get('name') or server.get('host')}: {e}")
        finally:
            if ssh is not None:
                ssh.disconnect()


async def restore_public_port_forwards_loop():
    """Re-apply the forwards periodically, not only at panel startup: a VPS
    rebooted independently leaves its DNAT rules gone until someone
    restarts the panel. Never raises - the next round retries."""
    while True:
        await asyncio.sleep(RESTORE_FORWARD_INTERVAL)
        try:
            await restore_public_port_forwards()
        except Exception as e:
            logger.warning(f"Periodic public port forward re-apply failed: {e}")


def _forward_family_dests(public_ip):
    """Per-address-family -d scoping for the public-port forward rules.

    Returns ({4: addrs|None, 6: addrs|None}, warning): None means the family
    stays unrestricted, [] means the family is skipped entirely (a resolved
    host with no addresses of that family publishes nothing there), a list
    scopes every rule of that family to those addresses. An IP literal
    restricts its own family only; a domain resolves on the panel machine.
    An unresolvable domain produces no rules and a warning.
    """
    if not public_ip:
        return {4: None, 6: None}, ''
    host = str(public_ip).strip()
    try:
        addr = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        addr = None
    if addr is not None:
        fam = {4: [], 6: []}
        fam[addr.version] = [str(addr)]
        return fam, ''
    v4, v6 = [], []
    try:
        for info in socket.getaddrinfo(host, None):
            if info[0] == socket.AF_INET:
                v4.append(info[4][0])
            elif info[0] == socket.AF_INET6:
                v6.append(info[4][0])
    except OSError:
        pass
    v4, v6 = sorted(set(v4)), sorted(set(v6))
    if not v4 and not v6:
        return {4: [], 6: []}, (f'could not restrict the forward rule to the public IP: '
                                    f'{host} does not resolve')
    return {4: v4, 6: v6}, ''


def public_port_forward_commands(protocol, public_port, listen_port, old_public_port='',
                                 public_ip='', server_uid=''):
    """One privileged process: inspect, validate, lock, reconcile and verify.

    No remote shell interpolation of Docker output, no REDIRECT fallback and
    no deletion of unmarked legacy/foreign rules. Public Endpoint fields and
    the API's saved-setting + warning contract stay unchanged.
    """
    base = protocol_base(protocol)
    l4 = next((k for k, v in PUBLIC_FORWARD_L4.items() if base in v), None)
    if l4 is None:
        return None, ''
    try:
        listen_port = public_port_forward.port(listen_port)
        if public_port:
            public_port = public_port_forward.port(public_port)
        if old_public_port:
            public_port_forward.port(old_public_port)
        if not server_uid:
            raise ValueError('missing stable server UID; forward unchanged')
    except ValueError as e:
        return None, str(e)
    # Deleting our marker needs neither Docker discovery nor working DNS.
    fam, warning = (_forward_family_dests(public_ip) if public_port and public_port != listen_port
                    else ({4: [], 6: []}, ''))
    if warning:
        return None, warning
    request = {'protocol': protocol, 'container': protocol_container_name(protocol),
               'server_uid': server_uid, 'l4': l4, 'listen_port': listen_port,
               'public_port': public_port, 'old_public_port': old_public_port,
               'scopes': {k: (v if v is not None else ['']) for k, v in fam.items()}}
    with open(public_port_forward.__file__, encoding='utf-8') as f:
        source = f.read()
    return ['python3 -c ' + shlex.quote(source) + ' ' + shlex.quote(json.dumps(request))], ''



def _apply_public_port_forward(ssh, server, proto, public_port, listen_port, old_public_port=''):
    pub_host, _ = protocol_public_endpoint(server, proto)
    commands, warning = public_port_forward_commands(
        proto, public_port, listen_port, old_public_port, pub_host,
        server_uid=server.get('uid', ''))
    if warning or not commands:
        return warning
    # A catalog reorder must not retarget a queued SSH operation. Check the
    # stable identity, SSH endpoint and requested record again after connect.
    def current():
        matches = [s for s in load_data().get('servers', []) if s.get('uid') == server.get('uid')]
        return (len(matches) == 1
                and all(matches[0].get(k) == server.get(k) for k in ('host', 'ssh_port', 'username', 'private_key', 'password'))
                and matches[0].get('protocols', {}).get(proto) == server.get('protocols', {}).get(proto))
    if not current():
        return 'server identity or endpoint changed; forward unchanged'
    out, _, code = ssh.run_sudo_command(commands[0], timeout=120)
    try:
        warning = json.loads(out)['warning']
        if not isinstance(warning, str):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        warning = 'forward command failed or returned an invalid result'
    if code and not warning:
        warning = 'forward command failed; reconciliation required'
    if not current():
        return 'server identity changed during forwarding; reconciliation required'
    return warning



def _parse_ss_listeners(output):
    """Turn `ss -tulpnH` output into [{proto, address, process, pid}]."""
    listeners = []
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        fields = line.split(None, 5)
        if len(fields) < 5 or fields[0] not in ('tcp', 'udp'):
            continue
        process, pid = '', ''
        if len(fields) > 5:
            m = re.search(r'\("([^"]+)",pid=(\d+)', fields[5])
            if m:
                process, pid = m.group(1), m.group(2)
        listeners.append({'proto': fields[0], 'address': fields[4],
                          'process': process, 'pid': pid})
    return listeners


@app.get('/api/servers/{server_id}/protocol/port-check', tags=["Protocols"])
async def api_check_protocol_port(request: Request, server_id: int, port: str = ''):
    """Who is listening on a candidate port on the server.

    For the public-endpoint modal: before a custom port is published in
    client configs the admin should see whether (and by what) it is taken.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        port = normalize_public_port(port)
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    if not port:
        return JSONResponse({'error': 'Port is required'}, status_code=400)
    data = load_data()
    if not 0 <= server_id < len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    ssh = None
    try:
        ssh = get_ssh(server)
        await asyncio.to_thread(ssh.connect)
        out, _, _ = await asyncio.to_thread(
            ssh.run_command, "ss -tulpnH '( sport = :%d )'" % int(port))
        listeners = _parse_ss_listeners(out)
        resp = {'port': int(port), 'in_use': bool(listeners), 'listeners': listeners}
        if listeners:
            foreign = [l for l in listeners
                       if not re.match(r'^(docker-proxy|dockerd)$', l.get('process', ''))]
            if not foreign:
                resp['warning'] = (f'Port {port} is held by Docker; a forward on this port '
                                   f'conflicts with the container publish unless it is removed.')
        return resp
    except Exception as e:
        logger.warning(f"Port check on server {server_id} failed: {e}")
        return JSONResponse({'error': str(e)}, status_code=502)
    finally:
        if ssh is not None:
            ssh.disconnect()


@app.post('/api/servers/{server_id}/wgeasy/import', tags=["Protocols"])
def api_wgeasy_import(request: Request, server_id: int, req: WgEasyImportRequest):
    """Migrate clients from a wg-easy panel on this server into a panel-managed
    WireGuard instance, preserving keys/IPs/port so client configs keep working."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    from managers.wgeasy_import import WgEasyError  # noqa: needed in except below
    log = []
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        if 'protocols' not in server:
            server['protocols'] = {}
        ssh = get_ssh(server)
        ssh.connect()
        try:
            from managers.wgeasy_import import WgEasyImporter, WgEasyError, run_import
            importer = WgEasyImporter(ssh, web_port=req.web_port)
            backup = importer.fetch_backup(req.password, req.username or 'admin')
            _, _, _, obfuscation = importer.detect_source()
            target = req.target if req.target in ('wireguard', 'awg2') else (
                'awg2' if obfuscation else 'wireguard')
            # Additional instances are supported for AWG 2.0: when the first
            # slot is taken, import as the next free instance key (awg2__2,
            # awg2__3, ...). WireGuard is single-instance for now.
            if target in server['protocols'] and target != 'awg2':
                return JSONResponse(
                    {'error': f'Protocol {target} is already installed on this server. '
                              'Remove it first if you want to re-import.'}, status_code=400)
            if target == 'awg2' and any(k.split('__', 1)[0] == 'awg2'
                                        for k in server['protocols']):
                target = next_protocol_key(server['protocols'], 'awg2')
            result = run_import(ssh, backup, client_ids=req.client_ids,
                                target=target, log=log)
            result['log'] = log
        finally:
            ssh.disconnect()

        server['protocols'][target] = {
            'installed': True,
            'port': result['port'],
            'awg_params': {},
            'base_protocol': protocol_base(target),
            'instance': protocol_instance(target),
            # wg-easy imports only AWG 2.0 parameters, not 3.x config keys.
            'protocol_version': '2.0' if protocol_base(target) == 'awg2' else None,
            'display_name': protocol_display_name(target, protocol_version='2.0'),
            'container_name': protocol_container_name(target),
        }
        save_data(data)
        return result
    except WgEasyError as e:
        return JSONResponse({'error': str(e), 'log': log}, status_code=400)
    except Exception as e:
        logger.exception("Error importing from wg-easy")
        return JSONResponse({'error': str(e), 'log': log}, status_code=500)


@app.post('/api/servers/{server_id}/server_config/save', tags=["Protocols"])
@serialize_peer_lifecycle
def api_server_config_save(request: Request, server_id: int, req: ServerConfigSaveRequest, server_uid: str | None = None):
    """Save the raw server-side WireGuard/Xray configuration and apply changes."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    ssh = None
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        guard = _traffic_removal_guard(data, server_id=server_id, protocol=req.protocol, include_archived=True)
        server = data['servers'][server_id]
        if server_uid is not None and server.get('uid') != server_uid:
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        # An AmneziaWG instance linked to WARP has its MTU and DNS owned by
        # the warp budget. An Xray instance keeps its editor: the tunnel is an
        # outbound of the very configuration being edited, and it is put back
        # below when an edit dropped it.
        warp_linked = srv_warp_ctx(server, req.protocol).get('active')
        if warp_linked and protocol_base(req.protocol) != 'xray':
            raise SrvWarpError('srv_warp_settings_locked', 409)
        base = protocol_base(req.protocol)
        from peer_accounting import _protocol_scope
        scope = _protocol_scope(req.protocol)
        def ownership(state):
            # Ignore live traffic deltas, but not replacement owners/peers,
            # archived receipts or changes to the protected routing scope.
            return (
                [(c.get('id'), c.get('user_id'), c.get('client_id'), c.get('protocol'))
                 for c in state.get('user_connections', [])
                 if c.get('server_id') == server_id and _protocol_scope(c.get('protocol')) == scope],
                [r for r in state.get('accounting_recoveries', [])
                 if r['scope']['server_uid'] == server.get('uid')
                 and _protocol_scope(r['connection'].get('protocol')) == scope],
                [(key, info.get('exit_link')) for key, info in state['servers'][server_id].get('protocols', {}).items()
                 if _protocol_scope(key) == scope])
        original_ownership = ownership(data)
        protected = guard is not None or any(info.get('exit_link') for key, info in server.get('protocols', {}).items()
                                              if _protocol_scope(key) == scope)
        def parsed(content):
            # Compare parsed values, never an edited text with peers/commands
            # stripped out. A no-op needs no write, reload or counter reset.
            if base in ('xray', 'naive'):
                def unique(pairs):
                    value = {}
                    for key, item in pairs:
                        if key in value:
                            raise ValueError('Duplicate JSON key')
                        value[key] = item
                    return value
                value = json.loads(content, object_pairs_hook=unique)
                if not isinstance(value, dict) or not value:
                    raise ValueError('Invalid JSON configuration')
            elif base == 'telemt':
                import tomllib
                value = tomllib.loads(content)
                if not value:
                    raise ValueError('Invalid TOML configuration')
            elif base in AWG_PROTOCOLS or base == 'wireguard':
                value = []
                for line in content.splitlines():
                    line = line.strip()
                    if line.startswith('#') and re.match(r'^#\s*DNS\s*=', line):
                        line = line.lstrip('#').strip()  # Client defaults are meaningful too.
                    elif not line or line.startswith('#'):
                        continue
                    if line in ('[Interface]', '[Peer]'):
                        value.append([line, {}])
                    else:
                        if not value or '=' not in line:
                            raise ValueError('Invalid WireGuard configuration')
                        key, item = (s.strip() for s in line.split('=', 1))
                        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', key) or not item:
                            raise ValueError('Invalid WireGuard setting')
                        value[-1][1].setdefault(key, []).append(item)
                if (not value or value[0][0] != '[Interface]'
                        or sum(section == '[Interface]' for section, _ in value) != 1
                        or len(value[0][1].get('PrivateKey', [])) != 1
                        or any(len(fields.get('PublicKey', [])) != 1 for section, fields in value[1:])):
                    raise ValueError('Incomplete WireGuard configuration')
            else:
                raise ValueError('No safe comparison for this protocol')
            return json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':'))

        if protected:
            try:
                proposed = parsed(req.config)
            except (ValueError, TypeError):
                return JSONResponse({'error': 'Invalid or ambiguous configuration; accounted peers and exit links were not changed.',
                                     'code': 'traffic_finalization_required'}, status_code=409)
        ssh = get_ssh(server)
        ssh.connect()
        # Lifecycle serialization excludes cooperating peer/inventory writes.
        # Recheck current identity/ownership after the potentially slow connect.
        current = load_data()
        if (not 0 <= server_id < len(current['servers']) or
                traffic_server_identity(current['servers'][server_id]) != traffic_server_identity(server)):
            return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
        if ownership(current) != original_ownership:
            return JSONResponse({'error': 'Accounting ownership or exit link changed; refresh the configuration',
                                 'code': 'traffic_finalization_required'}, status_code=409)
        current_guard = _traffic_removal_guard(current, server_id=server_id, protocol=req.protocol, include_archived=True)
        if not protected and current_guard is not None:
            return current_guard
        if not protected and any(info.get('exit_link') for key, info in current['servers'][server_id].get('protocols', {}).items()
                                 if _protocol_scope(key) == scope):
            return JSONResponse({'error': 'Exit link changed; refresh the configuration'}, status_code=409)
        # A warp link created while SSH was connecting owns MTU/DNS too.
        warp_linked = srv_warp_ctx(
            current['servers'][server_id], req.protocol).get('active')
        if warp_linked and protocol_base(req.protocol) != 'xray':
            raise SrvWarpError('srv_warp_settings_locked', 409)
        if protected:
            mgr = get_protocol_manager(ssh, req.protocol)
            if base == 'xray':
                # Read the running container's raw JSON: the manager's parsed
                # getter collapses duplicate keys and may fall back to a host copy.
                actual, _, code = ssh.run_sudo_command(
                    f'docker exec {shlex.quote(mgr.container_name)} cat {shlex.quote(mgr._config_path())}')
                if code != 0:
                    actual = ''
            elif base in ('wireguard', 'telemt'):
                actual = mgr._get_server_config()
            else:
                actual = mgr._get_server_config(req.protocol)
            latest = load_data()
            if (not 0 <= server_id < len(latest['servers']) or
                    traffic_server_identity(latest['servers'][server_id]) != traffic_server_identity(server)):
                return JSONResponse({'error': 'Server identity changed; refresh the inventory'}, status_code=409)
            if ownership(latest) != original_ownership:
                return JSONResponse({'error': 'Accounting ownership or exit link changed; refresh the configuration',
                                     'code': 'traffic_finalization_required'}, status_code=409)
            try:
                unchanged = parsed(actual) == proposed
            except (ValueError, TypeError):
                unchanged = False
            if unchanged:
                return {'status': 'success', 'unchanged': True}
            if base not in ('xray', 'naive'):
                # Other protocols have no counter-preserving apply; keep
                # their accounted configs read-only.
                return JSONResponse({'error': 'Applying this configuration may restart the protocol and reset peer counters. A counter-preserving apply procedure is required.',
                                     'code': 'traffic_finalization_required'}, status_code=409)
            # Counter-preserving apply for Xray and NaiveProxy: commit the
            # owned peers' current counters against their baselines, apply the
            # config, then move baselines to the restarted core's zero counters.
            owned_rows = ownership_rows(current, server_id=server_id,
                                        protocol=req.protocol)
            now = time.time()
            for conn in owned_rows:
                observed, _quiescent = read_peer_state(
                    mgr, conn['protocol'], conn.get('client_id'))
                if observed is not None:
                    apply_final_sample(current, conn, server, observed, now)
                else:
                    # Peer gone or counters unreadable: the restart resets
                    # the core counters to zero anyway — rebase up front.
                    conn['last_bytes'] = 0
            save_data(current)
        if protocol_base(req.protocol) == 'xray':
            from managers.xray_manager import XrayManager
            mgr = XrayManager(ssh, req.protocol)
            import json as _json
            try:
                data_json = _json.loads(req.config)
            except Exception as e:
                return JSONResponse({'error': f'Invalid JSON format: {str(e)}'}, status_code=400)
            if warp_linked and isinstance(data_json, dict):
                # The tunnel is part of this configuration. An edit that
                # dropped it, an older configuration pasted back for one,
                # would have put client traffic on the server's own address
                # while the card still said WARP.
                mgr.warp_keep_bound(data_json)
            mgr._save_server_json(data_json)
            if protected and owned_rows:
                # The recreation restarted the core with zeroed counters:
                # move the owned peers' baselines with them, otherwise the
                # first poll would read observed < baseline.
                owned_ids = {(c.get('user_id'), c.get('client_id'))
                             for c in owned_rows}
                data = load_data()
                for conn in data.get('user_connections', []):
                    if (conn.get('server_id') == server_id
                            and protocol_base(conn.get('protocol')) == base
                            and (conn.get('user_id'), conn.get('client_id')) in owned_ids):
                        conn['last_bytes'] = 0
                save_data(data)
        elif protocol_base(req.protocol) == 'naive':
            from managers.naive_manager import NaiveManager
            mgr = NaiveManager(ssh, req.protocol)
            mgr.save_server_config(req.protocol, req.config)
        elif protocol_base(req.protocol) == 'telemt':
            from managers.telemt_manager import TelemtManager
            mgr = TelemtManager(ssh, req.protocol)
            mgr.save_server_config(req.protocol, req.config)
        elif protocol_base(req.protocol) == 'wireguard':
            from managers.wireguard_manager import WireGuardManager
            mgr = WireGuardManager(ssh)
            mgr.save_server_config(req.config)
        elif protocol_base(req.protocol) == 'nginx':
            from managers.nginx_manager import NginxManager
            mgr = NginxManager(ssh, req.protocol)
            mgr.save_server_config(req.protocol, req.config)
        elif protocol_base(req.protocol) == 'haproxy':
            from managers.haproxy_manager import HaproxyManager
            mgr = HaproxyManager(ssh, req.protocol)
            mgr.save_server_config(req.protocol, req.config)
        elif protocol_base(req.protocol) == 'exit':
            # The exit container has its own path/template; AWGManager would
            # write into the awg container instead.
            from managers.exit_manager import ExitManager
            mgr = ExitManager(ssh, req.protocol)
            ctx = srv_warp_ctx(server, req.protocol)
            if ctx.get('active'):
                mgr.save_server_config(req.protocol, req.config, warp_ctx=ctx)
            else:
                mgr.save_server_config(req.protocol, req.config)
        else:
            mgr = AWGManager(ssh)
            ctx = srv_warp_ctx(server, req.protocol)
            if ctx.get('active'):
                mgr.save_server_config(req.protocol, req.config, warp_ctx=ctx)
            else:
                mgr.save_server_config(req.protocol, req.config)
        _invalidate_ip_status(server.get('uid'))
        return {'status': 'success'}
    except XrayConfigRejected as e:
        # The core refused the submitted configuration; nothing on the
        # server changed, so this is not a server fault.
        logger.warning("Xray rejected the configuration for server %s: %s", server_id, e)
        return JSONResponse({'error': str(e)}, status_code=400)
    except SrvWarpError:
        raise
    except Exception as e:
        logger.exception("Error saving server config")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        if ssh is not None:
            try:
                ssh.disconnect()
            except Exception:
                logger.warning('Config session disconnect failed')





@app.post('/api/servers/{server_id}/nginx/site', tags=["Protocols"])
def api_nginx_site_get(request: Request, server_id: int, req: ProtocolRequest):
    """Return editable NGINX site index.html."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        if protocol_base(req.protocol) not in ('nginx', 'naive'):
            return JSONResponse({'error': 'Invalid protocol type'}, status_code=400)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        mgr = get_protocol_manager(ssh, req.protocol)
        html = mgr.get_site_index(req.protocol)
        ssh.disconnect()
        return {'status': 'success', 'html': html}
    except Exception as e:
        logger.exception("Error getting NGINX site")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/nginx/site/save', tags=["Protocols"])
def api_nginx_site_save(request: Request, server_id: int, req: NginxSiteSaveRequest):
    """Save editable NGINX site index.html."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        if protocol_base(req.protocol) not in ('nginx', 'naive'):
            return JSONResponse({'error': 'Invalid protocol type'}, status_code=400)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        mgr = get_protocol_manager(ssh, req.protocol)
        mgr.save_site_index(req.protocol, req.html)
        ssh.disconnect()
        return {'status': 'success'}
    except Exception as e:
        logger.exception("Error saving NGINX site")
        return JSONResponse({'error': str(e)}, status_code=500)

@app.get('/api/servers/{server_id}/connections', tags=["Connections"])
def api_get_connections(request: Request, server_id: int, protocol: str = Query(default='awg')):
    if not protocol:
        protocol = 'awg'
    actor = _check_admin(request)
    if not actor:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, protocol)
        conn_monitor = None
        if isinstance(manager, AWGManager):
            clients, conn_monitor = manager.get_clients_with_conn_monitor(
                protocol, allow_refresh=(actor.get('role') == 'admin'))
        elif protocol_base(protocol) == 'naive':
            clients = _manager_call(
                manager, 'get_clients', protocol,
                enforce_quota=(actor.get('role') == 'admin'))
        else:
            clients = _manager_call(manager, 'get_clients', protocol)
        ssh.disconnect()

        # Enrich with user info from user_connections
        user_conns = data.get('user_connections', [])
        users = data.get('users', [])
        users_map = {u['id']: u for u in users}
        for client in clients:
            cid = client.get('clientId', '')
            for uc in user_conns:
                if uc.get('client_id') == cid and uc.get('server_id') == server_id and uc.get('protocol') == protocol:
                    uid = uc.get('user_id')
                    u = users_map.get(uid)
                    if u:
                        client['assigned_user'] = u['username']
                        client['assigned_user_id'] = uid
                    break
        # Один базовый ответ до торрент-ветвления: conn_monitor присутствует
        # и без плагина, и при пустом clients.
        response = {'clients': clients}
        if conn_monitor is not None:
            response['conn_monitor'] = conn_monitor
        # Плагин «Защита от торрентов»: метки, режим и здоровье фильтра
        # добавляются только когда он установлен на этом сервере. Иначе в
        # ответе нет ни одного торрент-поля — ядро не отдаёт данные фичи,
        # которой на сервере нет.
        if not torrent_plugin.installed(server):
            return response
        buckets = torrent_plugin.peer_buckets(server, protocol)
        torrent_mode = torrent_plugin.mode_of(server, protocol)
        for client in clients:
            user_data = client.get('userData') or {}
            ip = user_data.get('clientIp') or ''
            if not ip:
                m = re.search(r'(\d+\.\d+\.\d+\.\d+)',
                              user_data.get('allowedIps') or '')
                ip = m.group(1) if m else ''
            bucket = buckets.get(ip) or {}
            owner = bucket.get('client_id') or ''
            cid = client.get('clientId') or ''
            # Адрес переиспользуется: удалили ключ — адрес выдали новому.
            # История прежнего владельца новому не показывается.
            if owner and cid and owner != cid:
                bucket = {}
            events = (bucket.get('events') or []) if ip else []
            if events:
                client['torrentEvents'] = events
                client['torrentIp'] = ip
            client['torrentGuard'] = torrent_mode
        response['torrent_guard'] = torrent_mode
        response['torrent_guard_health'] = torrent_plugin.health_for(server)
        return response
    except Exception as e:
        logger.exception("Error getting connections")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/add', tags=["Connections"])
@serialize_peer_lifecycle
def api_add_connection(request: Request, server_id: int, req: AddConnectionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        proto_info = server.get('protocols', {}).get(req.protocol, {})
        port = proto_info.get('port', '55424')
        pub_host, pub_port = protocol_public_endpoint(server, req.protocol)
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, req.protocol)
        
        if protocol_base(req.protocol) == 'naive':
            result = manager.add_client(
                req.protocol, req.name, pub_host, port,
                public_port=pub_port, naive_quota=req.naive_quota,
                **protocol_link_kwargs(server, req.protocol))
        elif protocol_base(req.protocol) == 'telemt':
            result = manager.add_client(
                req.protocol, req.name, pub_host, pub_port or port,
                telemt_quota=req.telemt_quota,
                telemt_max_ips=req.telemt_max_ips,
                telemt_expiry=req.telemt_expiry,
                secret=req.telemt_secret,
                user_ad_tag=req.telemt_ad_tag,
                max_tcp_conns=req.telemt_max_conns
            )
        elif protocol_base(req.protocol) == 'wireguard':
            result = manager.add_client(req.name, pub_host, public_port=pub_port)
        elif protocol_base(req.protocol) == 'xray':
            result = manager.add_client(req.protocol, req.name, pub_host, port,
                                        public_port=pub_port,
                                        fingerprint=xray_stored_fingerprint(server, req.protocol),
                                        warp_ctx=srv_warp_ctx(server, req.protocol))
        else:
            result = manager.add_client(req.protocol, req.name, pub_host, port,
                                        public_port=pub_port,
                                        warp_ctx=srv_warp_ctx(server, req.protocol))
        ssh.disconnect()

        if result.get('config'):
            result.update(config_payloads(result['config'], server, req.protocol, client_name=req.name))

        # Link connection to user if specified
        if req.user_id and result.get('client_id'):
            conn = {
                'id': str(uuid.uuid4()),
                'user_id': req.user_id,
                'server_id': server_id,
                'protocol': req.protocol,
                'client_id': result['client_id'],
                'name': req.name,
                'created_at': datetime.now().isoformat(),
            }
            data['user_connections'].append(conn)
            save_data(data)
            if _subscription_carries(data, req.protocol):
                # Refresh the owner's subscription file right away; the
                # periodic monitor covers every other change source.
                try:
                    auto_push_subscriptions(data, [req.user_id])
                except Exception:
                    logger.warning("subscription auto-push failed", exc_info=True)

        _invalidate_ip_status(server.get('uid'))
        return result
    except Exception as e:
        logger.exception("Error adding connection")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/remove', tags=["Connections"])
@serialize_peer_lifecycle
async def api_remove_connection(request: Request, server_id: int, req: ConnectionActionRequest):
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        if not req.client_id:
            return JSONResponse({'error': 'Client ID is required'}, status_code=400)

        actor = _actor_id(request, admin)
        try:
            return await _finalize_and_remove_peer(
                server, req.protocol, req.client_id, actor=actor,
                kind='peer_remove', server_id=server_id,
                allow_unverified=req.allow_unverified)
        except FinalizationError as exc:
            return _finalization_error_response(exc)
    except Exception as e:
        logger.exception("Error removing connection")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/edit', tags=["Connections"])
@serialize_peer_lifecycle
def api_edit_connection(request: Request, server_id: int, req: EditConnectionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, req.protocol)
        
        edit_params = {}
        if protocol_base(req.protocol) == 'naive':
            edit_params['naive_quota'] = req.naive_quota
        elif protocol_base(req.protocol) == 'telemt':
            edit_params['telemt_quota'] = req.telemt_quota
            edit_params['telemt_max_ips'] = req.telemt_max_ips
            edit_params['telemt_expiry'] = req.telemt_expiry
            edit_params['secret'] = req.telemt_secret
            edit_params['user_ad_tag'] = req.telemt_ad_tag
            edit_params['max_tcp_conns'] = req.telemt_max_conns
            
        result = manager.edit_client(req.protocol, req.client_id, edit_params)
        ssh.disconnect()
        return result
    except Exception as e:
        logger.exception("Error editing connection")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/clear_warnings', tags=["Connections"])
def api_clear_conn_warnings(request: Request, server_id: int, req: ConnectionActionRequest):
    """Clear recorded connection-flood (torrent) warnings for one peer."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, req.protocol)
        result = _manager_call(manager, 'clear_conn_warnings', req.protocol, req.client_id) or {}
        ssh.disconnect()
        return result
    except Exception as e:
        logger.exception("Error clearing connection warnings")
        return JSONResponse({'error': str(e)}, status_code=500)




# ===== Плагин «Защита от торрентов»: API =====
# Роуты плагина, а не ядра: без установки на сервере они отвечают 409, и
# ядровых торрент-роутов в приложении больше нет.

async def _torrent_plugin_body(request):
    try:
        payload = await request.json()
    except Exception:                                   # noqa: BLE001
        payload = None
    return payload if isinstance(payload, dict) else {}


def _torrent_plugin_error(exc):
    if isinstance(exc, TorrentPluginError):
        return JSONResponse(exc.as_dict(), status_code=exc.status)
    logger.exception('torrent plugin operation failed')
    return JSONResponse({'error': str(exc) or 'operation failed',
                         'code': 'internal_error'}, status_code=500)


def _torrent_plugin_server(data, server_id):
    if server_id < 0 or server_id >= len(data.get('servers', [])):
        return None
    return data['servers'][server_id]


def _torrent_plugin_require_installed(server):
    """409 до любого SSH: у неустановленного плагина нет ни правил, ни прав."""
    if not torrent_plugin.installed(server):
        raise TorrentPluginError('plugin_not_installed',
                                 'Torrent guard plugin is not installed', 409)


def _torrent_plugin_guards(server):
    """Фабрика guard'ов и закрытие SSH. Без подходящих инстансов SSH не нужен.

    Возвращает (factory, close). Фабрика вызывается только для инстансов,
    которые сервис считает подходящими; всё остальное — явная ошибка.
    """
    if not torrent_plugin.capable(server, True):
        def factory(proto):
            raise TorrentPluginError(
                'unsupported_protocol',
                'Protocol %s does not support torrent guard' % proto, 400)
        return factory, lambda: None
    ssh = get_ssh(server)
    ssh.connect()

    def factory(proto):
        manager = get_protocol_manager(ssh, proto)
        make = getattr(manager, 'torrent_guard', None)
        if not callable(make):
            raise TorrentPluginError(
                'unsupported_protocol',
                'Protocol %s does not support torrent guard' % proto, 400)
        return make(proto)

    def close():
        try:
            ssh.disconnect()
        except Exception:                               # noqa: BLE001
            pass

    return factory, close


@app.get('/api/servers/{server_id}/plugins/torrent_guard', tags=["Servers"])
def api_torrent_plugin_state(request: Request, server_id: int):
    """Состояние плагина на сервере. Работает и без установки: 200 + installed=false."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    server = _torrent_plugin_server(data, server_id)
    if server is None:
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    return torrent_plugin.status(server)


@app.get('/api/plugins/torrent_guard/flags', tags=["Servers"])
def api_torrent_plugin_flags(request: Request):
    """Метки торрент-активности для плиток — только по установленным серверам."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    return {'flags': torrent_plugin.flags(data.get('servers', []))}


async def _torrent_plugin_persist(server_id, changes, remove_mode_keys=False):
    """Пишет только режимы плагина в СВЕЖИЙ data.json под DATA_LOCK.

    SSH-операция длится секунды-минуты; держать всё это время снимок
    data.json нельзя — параллельный писатель (пир, пользователь, другой
    сервер) потерялся бы при сохранении старого снимка.
    """
    if not changes and not remove_mode_keys:
        return
    async with DATA_LOCK:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return
        protocols = server.get('protocols') or {}
        for proto, mode in (changes or {}).items():
            entry = protocols.get(proto)
            if not isinstance(entry, dict):
                continue
            if mode is None:
                entry.pop('torrent_guard', None)
            else:
                entry['torrent_guard'] = mode
        if remove_mode_keys:
            server.pop('torrent_guard_enabled', None)
        save_data(data)


def _torrent_plugin_run(server, action):
    """SSH-операция в отдельном потоке: sync-вызов из async роута вешает loop."""
    factory, close = _torrent_plugin_guards(server)
    try:
        return action(factory)
    finally:
        close()


async def _torrent_plugin_finish(server_id, result):
    """Сохраняет изменения и отдаёт статус, посчитанный по свежим данным."""
    await _torrent_plugin_persist(server_id,
                                  result.get('changes') or {},
                                  bool(result.get('remove_mode_keys')))
    data = load_data()
    server = _torrent_plugin_server(data, server_id)
    status = torrent_plugin.status(server) if server is not None else result
    status['errors'] = result.get('errors') or []
    return status


@app.post('/api/servers/{server_id}/plugins/torrent_guard/install', tags=["Servers"])
async def api_torrent_plugin_install(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    settings = body.get('settings') if isinstance(body.get('settings'), dict) else {}
    reapply = bool(body.get('reapply'))
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        # Валидация и «уже установлен» — до SSH.
        if settings:
            torrent_plugin.merge_settings(torrent_plugin.settings(server),
                                          settings)
        if torrent_plugin.installed(server) and not reapply:
            status = torrent_plugin.status(server)
            status['errors'] = []
            return status
        result = await asyncio.to_thread(
            _torrent_plugin_run, server,
            lambda factory: torrent_plugin.install(
                server, factory, settings=settings, reapply=reapply))
        return await _torrent_plugin_finish(server_id, result)
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/uninstall', tags=["Servers"])
async def api_torrent_plugin_uninstall(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        if not torrent_plugin.installed(server):
            return torrent_plugin.status(server)
        result = await asyncio.to_thread(
            _torrent_plugin_run, server,
            lambda factory: torrent_plugin.uninstall(
                server, factory, force=bool(body.get('force'))))
        result['remove_mode_keys'] = True
        return await _torrent_plugin_finish(server_id, result)
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/settings', tags=["Servers"])
async def api_torrent_plugin_settings(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    patch = body.get('settings') if isinstance(body.get('settings'), dict) \
        else {k: v for k, v in body.items() if k != 'settings'}
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        record = torrent_plugin.record(server)
        if not record or not record.get('installed'):
            raise TorrentPluginError('plugin_not_installed',
                                     'Torrent guard plugin is not installed', 409)
        # Валидация до SSH: кривая настройка не должна стоить коннекта.
        torrent_plugin.merge_settings(record.get('settings') or {}, patch)
        if torrent_plugin.excluded_wireguard(server, patch):
            result = await asyncio.to_thread(
                _torrent_plugin_run, server,
                lambda factory: torrent_plugin.set_settings(server, factory, patch))
        else:
            result = await asyncio.to_thread(
                torrent_plugin.set_settings, server, None, patch)
        return await _torrent_plugin_finish(server_id, result)
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/enabled', tags=["Servers"])
async def api_torrent_plugin_enabled(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        _torrent_plugin_require_installed(server)
        result = await asyncio.to_thread(
            _torrent_plugin_run, server,
            lambda factory: torrent_plugin.set_enabled(
                server, factory, bool(body.get('enabled'))))
        return await _torrent_plugin_finish(server_id, result)
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/mode', tags=["Servers"])
async def api_torrent_plugin_mode(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    proto = str(body.get('protocol') or '')
    mode = str(body.get('mode') or '').strip().lower()
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        _torrent_plugin_require_installed(server)
        # Параметры проверяем до SSH: неверный режим — это 400, а не 502.
        if mode not in TORRENT_MODES:
            raise TorrentPluginError('invalid_mode',
                                     'Mode must be one of %s'
                                     % ', '.join(TORRENT_MODES), 400)
        if proto not in torrent_plugin.capable(server, True):
            raise TorrentPluginError(
                'unsupported_protocol',
                'Protocol %s does not support torrent guard' % proto, 400)
        result = await asyncio.to_thread(
            _torrent_plugin_run, server,
            lambda factory: torrent_plugin.set_mode(server, factory, proto, mode))
        return await _torrent_plugin_finish(server_id, result)
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/refresh', tags=["Servers"])
def api_torrent_plugin_refresh(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        _torrent_plugin_require_installed(server)
        factory, close = _torrent_plugin_guards(server)
        try:
            result = torrent_plugin.refresh(server, factory)
        finally:
            close()
        return result
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/plugins/torrent_guard/marks/clear', tags=["Servers"])
async def api_torrent_plugin_marks_clear(request: Request, server_id: int):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    body = await _torrent_plugin_body(request)
    try:
        data = load_data()
        server = _torrent_plugin_server(data, server_id)
        if server is None:
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        _torrent_plugin_require_installed(server)
        removed = torrent_plugin.clear_marks(
            server, str(body.get('protocol') or ''),
            str(body.get('client_id') or ''), str(body.get('ip') or ''))
        return {'status': 'success', 'removed': removed}
    except Exception as exc:                            # noqa: BLE001
        return _torrent_plugin_error(exc)


@app.post('/api/servers/{server_id}/connections/rename', tags=["Connections"])
@serialize_peer_lifecycle
async def api_rename_connection(request: Request, server_id: int, req: RenameConnectionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        new_name = (req.new_name or '').strip()
        if not new_name:
            return JSONResponse({'error': 'New name is required'}, status_code=400)
        if not req.client_id:
            return JSONResponse({'error': 'Client ID is required'}, status_code=400)
        if req.protocol not in (server.get('protocols') or {}):
            return JSONResponse({'error': 'Protocol not installed'}, status_code=404)
        awg_rename = protocol_base(req.protocol) in AWG_PROTOCOLS
        connection_ids = {
            conn['id'] for conn in data.get('user_connections', [])
            if conn.get('id') and conn.get('client_id') == req.client_id
            and conn.get('server_id') == server_id and conn.get('protocol') == req.protocol
        }

        def rename_peer():
            ssh = get_ssh(server)
            try:
                ssh.connect()
                manager = get_protocol_manager(ssh, req.protocol)
                if awg_rename and req.max_speed >= 0:
                    # Один сериализованный write берёт имя и скорость сразу:
                    # второй set_speed_limit гнался бы с этим rename.
                    result = _manager_call(manager, 'rename_client', req.protocol,
                                           req.client_id, new_name,
                                           max_speed=req.max_speed) or {}
                    return result, result.get('speed_warning')
                result = _manager_call(manager, 'rename_client', req.protocol, req.client_id, new_name) or {}
                speed_warning = None
                if req.max_speed >= 0 and hasattr(manager, 'set_speed_limit'):
                    try:
                        _manager_call(manager, 'set_speed_limit', req.protocol, req.client_id, req.max_speed)
                    except Exception as se:
                        logger.warning(f"set_speed_limit failed: {se}")
                        speed_warning = str(se)
                return result, speed_warning
            finally:
                ssh.disconnect()

        # Blocking SSH stays outside DATA_LOCK and off the event loop.
        result, speed_warning = await asyncio.to_thread(rename_peer)
        # Telemt rename may also change client_id (username is the identity there)
        new_client_id = result.get('client_id', req.client_id)
        stored_name = result.get('name', new_name)
        async with DATA_LOCK:
            current = load_data()
            changed = False
            for conn in current.get('user_connections', []):
                if (conn.get('id') in connection_ids and conn.get('client_id') == req.client_id
                        and conn.get('server_id') == server_id and conn.get('protocol') == req.protocol):
                    conn['name'] = stored_name
                    conn['client_id'] = new_client_id
                    changed = True
            if changed:
                save_data(current)
        resp = {
            'status': ('partial' if result.get('status') == 'partial' or speed_warning else 'success'),
            'name': stored_name,
            'client_id': new_client_id,
        }
        if 'limits_applied' in result:
            resp['limits_applied'] = bool(result['limits_applied'])
        elif req.max_speed >= 0 and not awg_rename:
            resp['limits_applied'] = not bool(speed_warning)
        if speed_warning:
            resp['speed_warning'] = speed_warning
        if 'max_speed' in result:
            resp['max_speed'] = result['max_speed']
        elif req.max_speed >= 0 and not awg_rename and not speed_warning:
            resp['max_speed'] = req.max_speed
        return resp
    except Exception as e:
        logger.exception("Error renaming connection")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/speed', tags=["Connections"])
async def api_set_connection_speed(request: Request, server_id: int, req: ConnectionSpeedRequest):
    actor = _check_admin(request)
    if not actor or actor.get('role') != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if (not math.isfinite(req.max_speed) or not 0 <= req.max_speed <= 1000000
            or round(req.max_speed, 1) != req.max_speed):
        return JSONResponse({'error': 'max_speed must be finite, 0..1000000 Mbit/s, in steps of 0.1'}, status_code=400)
    data = load_data()
    if server_id < 0 or server_id >= len(data['servers']):
        return JSONResponse({'error': 'Server not found'}, status_code=404)
    server = data['servers'][server_id]
    if req.protocol not in (server.get('protocols') or {}):
        return JSONResponse({'error': 'Protocol not installed'}, status_code=404)

    def set_peer_speed():
        ssh = get_ssh(server)
        try:
            ssh.connect()
            manager = get_protocol_manager(ssh, req.protocol)
            if not callable(getattr(manager, 'set_speed_limit', None)):
                return JSONResponse({'error': 'Speed limits are not supported by this protocol'}, status_code=501)
            clients = _manager_call(manager, 'get_clients', req.protocol)
            if not any(c.get('clientId') == req.client_id for c in clients):
                return JSONResponse({'error': 'Client not found'}, status_code=404)
            result = _manager_call(manager, 'set_speed_limit', req.protocol, req.client_id, req.max_speed)
            if not isinstance(result, dict) or result.get('status') != 'success' or result.get('speed_warning'):
                raise RuntimeError('Speed limit application was not confirmed')
            clients = _manager_call(manager, 'get_clients', req.protocol)
            peer = next((c for c in clients if c.get('clientId') == req.client_id), None)
            if peer is None or float((peer.get('userData') or {}).get('maxSpeed') or 0) != req.max_speed:
                raise RuntimeError('Speed limit read-back mismatch')
            return {'status': 'success', 'server_id': server_id, 'protocol': req.protocol,
                    'client_id': req.client_id, 'max_speed': req.max_speed}
        finally:
            ssh.disconnect()

    try:
        # No rename, local JSON write, or DATA_LOCK held across SSH.
        return await asyncio.to_thread(set_peer_speed)
    except Exception:
        logger.exception('Error applying connection speed limit')
        return JSONResponse({'error': 'Speed limit could not be applied or verified'}, status_code=502)


def _resolve_client_name(data, server_id, protocol, client_id, explicit_name=None, manager=None):
    name = str(explicit_name or '').strip()
    if name:
        return name
    conn = find_connection(data, server_id, protocol, client_id)
    if conn and str(conn.get('name') or '').strip():
        return str(conn['name']).strip()
    server = (data.get('servers') or [])[server_id] if 0 <= server_id < len(data.get('servers') or []) else {}
    tmpl = config_naming.resolve_config_name_template(server, protocol)
    if manager is not None and '{client}' in tmpl and client_id:
        try:
            clients = _manager_call(manager, 'get_clients', protocol)
            if isinstance(clients, list):
                for item in clients:
                    if not isinstance(item, dict):
                        continue
                    cid = item.get('clientId') or item.get('id') or item.get('uuid') or item.get('name')
                    if str(cid) == str(client_id):
                        found = (item.get('userData') or {}).get('clientName') or item.get('name') or ''
                        if str(found).strip():
                            return str(found).strip()
        except Exception:
            pass
    return ''


@app.post('/api/servers/{server_id}/connections/config/save', tags=["Connections"])
@serialize_peer_lifecycle
def api_save_connection_config(request: Request, server_id: int, req: SaveConnectionConfigRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        config_text = (req.config or '').strip()
        if not config_text:
            return JSONResponse({'error': 'Config is required'}, status_code=400)
        if not req.client_id:
            return JSONResponse({'error': 'Client ID is required'}, status_code=400)
        # The editor shows the config with the bypass list expanded; store it
        # folded so the client keeps following later changes to the list.
        config_text = split_tunnel.fold_config(config_text)
        ssh = get_ssh(server)
        try:
            ssh.connect()
            manager = get_protocol_manager(ssh, req.protocol)
            _manager_call(manager, 'save_client_config', req.protocol, req.client_id,
                          config_text, warp_ctx=srv_warp_ctx(server, req.protocol))
            client_name = _resolve_client_name(
                data, server_id, req.protocol, req.client_id, getattr(req, 'client_name', None), manager=manager)
        finally:
            ssh.disconnect()
        shown = split_tunnel.apply_to_config(config_text)
        return {'status': 'success', **config_payloads(shown, server, req.protocol, client_name=client_name)}
    except Exception as e:
        logger.exception("Error saving connection config")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/config', tags=["Connections"])
def api_get_connection_config(request: Request, server_id: int, req: ConnectionActionRequest):
    user = _request_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        # Only explicit privileged roles may view unowned connections.
        if user.get('role') not in ('admin', 'support'):
            owned = any(
                c for c in data.get('user_connections', [])
                if c.get('client_id') == req.client_id
                and c.get('server_id') == server_id
                and c.get('user_id') == user['id']
                and c.get('protocol')
                # Preserve manager aliases such as awg and awg__1.
                and protocol_base(c['protocol']) == protocol_base(req.protocol)
                and protocol_instance(c['protocol']) == protocol_instance(req.protocol)
            )
            if not owned:
                return JSONResponse({'error': 'Forbidden'}, status_code=403)
        server = data['servers'][server_id]
        expected_uid = getattr(req, 'server_uid', None)
        if expected_uid is not None and server.get('uid') != expected_uid:
            return JSONResponse({'error': 'Server identity changed'}, status_code=409)
        endpoint = (server.get('uid'), server.get('host'), server.get('ssh_port', 22), server.get('username'))
        if not req.client_id:
            return JSONResponse({'error': 'Client ID is required'}, status_code=400)
        if expected_uid is not None and req.protocol not in server.get('protocols', {}):
            return JSONResponse({'error': 'Protocol instance not found'}, status_code=404)
        proto_info = server.get('protocols', {}).get(req.protocol, {})
        instance_fields = ('installed', 'base_protocol', 'instance', 'container_name',
                           'port', 'public_host', 'public_port', 'config_name_template', 'custom_name')
        instance_identity = tuple(proto_info.get(key) for key in instance_fields)
        port = proto_info.get('port', '55424')
        pub_host, pub_port = protocol_public_endpoint(server, req.protocol)
        client_name = _resolve_client_name(
            data, server_id, req.protocol, req.client_id, getattr(req, 'client_name', None))
        ssh = get_ssh(server)
        try:
            ssh.connect()
            manager = get_protocol_manager(ssh, req.protocol)
            config = _manager_call(
                manager,
                'get_client_config',
                req.protocol,
                req.client_id,
                pub_host,
                port,
                public_port=pub_port,
                **protocol_link_kwargs(server, req.protocol)
            )
            if not client_name:
                client_name = _resolve_client_name(
                    data, server_id, req.protocol, req.client_id, None, manager=manager)
        finally:
            ssh.disconnect()

        if expected_uid is not None:
            fresh = load_data()
            latest = fresh.get('servers', [])
            current = latest[server_id] if 0 <= server_id < len(latest) else {}
            actual = (
                current.get('uid'),
                current.get('host'),
                current.get('ssh_port', 22),
                current.get('username')
            )
            current_info = current.get('protocols', {}).get(req.protocol, {})
            if (actual != endpoint or req.protocol not in current.get('protocols', {})
                    or tuple(current_info.get(key) for key in instance_fields) != instance_identity):
                return JSONResponse({'error': 'Server identity changed'}, status_code=409)

            actor = next(
                (u for u in fresh.get('users', [])
                 if u.get('id') == user['id']), None
            )
            if not actor or not actor.get('enabled', True):
                return JSONResponse({'error': 'Forbidden'}, status_code=403)

            if actor.get('role') not in ('admin', 'support') and not any(
                c.get('user_id') == actor['id']
                and c.get('server_id') == server_id
                and c.get('client_id') == req.client_id
                and protocol_base(c.get('protocol', '')) == protocol_base(req.protocol)
                and protocol_instance(c.get('protocol', '')) == protocol_instance(req.protocol)
                for c in fresh.get('user_connections', [])
            ):
                return JSONResponse({'error': 'Forbidden'}, status_code=403)

        return {'config': config, **config_payloads(config, server, req.protocol, client_name=client_name)}
    except Exception as e:
        logger.exception("Error getting connection config")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/servers/{server_id}/connections/toggle', tags=["Connections"])
@serialize_peer_lifecycle
def api_toggle_connection(request: Request, server_id: int, req: ToggleConnectionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        if not req.client_id:
            return JSONResponse({'error': 'Client ID is required'}, status_code=400)
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, req.protocol)
        _manager_call(manager, 'toggle_client', req.protocol, req.client_id, req.enable)
        ssh.disconnect()
        _invalidate_ip_status(server.get('uid') or f'#{server_id}')
        status = 'enabled' if req.enable else 'disabled'
        return {'status': 'success', 'enabled': req.enable, 'message': f'Connection {status}'}
    except Exception as e:
        logger.exception("Error toggling connection")
        return JSONResponse({'error': str(e)}, status_code=500)


# ======================== USER API (admin only) ========================

@app.get('/api/users', tags=["Users"])
def api_list_users(request: Request, search: str = '', page: int = 1, size: int = 10):
    actor = _check_admin(request)
    if not actor:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    all_users = data.get('users', [])
    conns = data.get('user_connections', [])
    sub = subscription_settings(data)
    subscriptions = (sub['enabled'] and actor.get('role') == 'admin'
                     and subscription_nginx_server(data, sub) is not None)
    
    # Filter
    filtered = []
    search = search.lower()
    for u in all_users:
        if search:
            match = (search in u['username'].lower() or 
                     (u.get('email') and search in u['email'].lower()) or 
                     (u.get('telegramId') and search in str(u['telegramId']).lower()))
            if not match:
                continue
        filtered.append(u)
        
    total = len(filtered)
    start = (page - 1) * size
    end = start + size
    page_items = filtered[start:end]
    
    users = []
    for u in page_items:
        can_rebuild = subscriptions and bool(_subscription_user_targets(data, u))
        user_connections = [
            conn for conn in conns
            if conn.get('user_id') == u['id'] and conn.get('created_at')
        ]
        connection_dates = sorted(str(conn['created_at']) for conn in user_connections)
        users.append({
            'id': u['id'], 'username': u['username'], 'role': u['role'],
            'enabled': u.get('enabled', True),
            'status': 'active' if u.get('enabled', True) else 'disabled',
            'disable_reasons': u.get('disable_reasons', [] if u.get('enabled', True) else ['legacy']),
            'access_revision': u.get('access_revision', 0),
            'access_sync_pending': u.get('access_sync_pending', False),
            'created_at': u.get('created_at', ''),
            'telegramId': u.get('telegramId'),
            'email': u.get('email'),
            'description': u.get('description'),
            'connections_count': sum(1 for c in conns if c['user_id'] == u['id']),
            # These are retained connection record dates, not network activity
            # timestamps. Removed connection history is not available here.
            'first_connection': connection_dates[0] if connection_dates else None,
            'last_connection': connection_dates[-1] if connection_dates else None,
            'max_connections': u.get('max_connections', 0),
            'traffic_used': u.get('traffic_used', 0),
            'traffic_total': u.get('traffic_total', 0),
            'traffic_limit': u.get('traffic_limit', 0),
            'traffic_reset_strategy': u.get('traffic_reset_strategy', 'never'),
            'last_reset_at': u.get('last_reset_at'),
            "expiration_date": u.get("expiration_date"),
            'share_enabled': u.get('share_enabled', False),
            'share_token': u.get('share_token'),
            'has_share_password': bool(u.get('share_password_hash')),
            'can_rebuild_subscription': can_rebuild,
            'sub_url': _cached_subscription_url(u, sub) if can_rebuild else None,
            'source': 'Remnawave' if u.get('remnawave_uuid') else 'Local'
        })
    return {
        'users': users,
        'total': total,
        'page': page,
        'size': size,
        'pages': (total + size - 1) // size
    }


@app.post('/api/users/bulk', tags=["Users"])
async def api_bulk_users(request: Request, req: BulkUserRequest):
    actor = _request_user(request)
    if not actor or actor.get('role') != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    user_ids = list(dict.fromkeys(req.user_ids))
    if not user_ids:
        return JSONResponse({'error': 'At least one user must be selected'}, status_code=400)
    if req.operation not in ('update', 'toggle', 'reset_traffic', 'delete'):
        return JSONResponse({'error': 'Unsupported bulk operation'}, status_code=400)

    async with DATA_LOCK:
        data = load_data()
        users = data.get('users', [])
        selected = [u for u in users if u.get('id') in user_ids]
        if len(selected) != len(user_ids):
            return JSONResponse({'error': 'One or more selected users were not found'}, status_code=404)
        if actor.get('id') in user_ids and req.operation == 'delete':
            return JSONResponse({'error': 'Cannot delete the current user'}, status_code=400)
        changes = dict(req.changes or {})
        if req.operation == 'delete':
            guard = _traffic_removal_guard(data, user_ids=set(user_ids))
            if guard is not None:
                return guard
            data['users'] = [u for u in users if u.get('id') not in user_ids]
        elif req.operation == 'toggle':
            if not isinstance(changes.get('enabled'), bool):
                return JSONResponse({'error': 'enabled must be a boolean'}, status_code=400)
            for user in selected:
                reconcile_user_state(user, datetime.now(), manual=changes['enabled'])
        elif req.operation == 'reset_traffic':
            now = datetime.now().isoformat()
            for user in selected:
                user['traffic_used'] = 0
                user['last_reset_at'] = now
                reconcile_user_state(user, datetime.now())
        else:
            allowed = {'email', 'description', 'telegramId', 'traffic_limit_gb',
                       'traffic_reset_strategy', 'expiration_date', 'max_connections', 'enabled'}
            unknown = sorted(set(changes) - allowed)
            if unknown:
                return JSONResponse({'error': 'Unsupported bulk fields: ' + ', '.join(unknown)}, status_code=400)
            if 'telegramId' in changes:
                try:
                    changes['telegramId'] = _normalize_telegram_id(changes['telegramId'])
                except ValueError as exc:
                    return JSONResponse({'error': str(exc)}, status_code=400)
            if 'traffic_limit_gb' in changes:
                try:
                    changes['traffic_limit_gb'] = float(changes['traffic_limit_gb'])
                    if changes['traffic_limit_gb'] < 0:
                        raise ValueError
                except (TypeError, ValueError):
                    return JSONResponse({'error': 'traffic_limit_gb must be a non-negative number'}, status_code=400)
            if 'traffic_reset_strategy' in changes and changes['traffic_reset_strategy'] not in ('never', 'daily', 'weekly', 'monthly'):
                return JSONResponse({'error': 'Invalid traffic reset strategy'}, status_code=400)
            if 'max_connections' in changes:
                try:
                    changes['max_connections'] = int(changes['max_connections'])
                    if not 0 <= changes['max_connections'] <= 100:
                        raise ValueError
                except (TypeError, ValueError):
                    return JSONResponse({'error': 'max_connections must be between 0 and 100'}, status_code=400)
            if 'enabled' in changes and not isinstance(changes['enabled'], bool):
                return JSONResponse({'error': 'enabled must be a boolean'}, status_code=400)
            for user in selected:
                for field in ('email', 'description', 'telegramId', 'expiration_date', 'max_connections'):
                    if field in changes:
                        user[field] = changes[field]
                if 'traffic_limit_gb' in changes:
                    user['traffic_limit'] = int(changes['traffic_limit_gb'] * 1024**3)
                if 'traffic_reset_strategy' in changes:
                    user['traffic_reset_strategy'] = changes['traffic_reset_strategy']
                    user['last_reset_at'] = datetime.now().isoformat()
                if 'enabled' in changes:
                    reconcile_user_state(user, datetime.now(), manual=changes['enabled'])
        save_data(data)
    return {'status': 'success', 'operation': req.operation, 'updated': len(selected)}


@app.post('/api/users/add', tags=["Users"])
@serialize_peer_lifecycle
def api_add_user(request: Request, req: AddUserRequest):
    cur = _request_user(request)
    if not cur or cur['role'] != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        lang = request.cookies.get('lang', 'ru')
        try:
            telegram_id = _normalize_telegram_id(req.telegramId)
        except ValueError as exc:
            return JSONResponse({'error': str(exc)}, status_code=400)
        # Check duplicate
        if any(u['username'] == req.username for u in data.get('users', [])):
            return JSONResponse({'error': _t('user_exists', lang)}, status_code=400)
        if req.role not in ('admin', 'support', 'user', 'none'):
            return JSONResponse({'error': _t('invalid_role', lang)}, status_code=400)
        if req.role != 'none' and not req.password:
            return JSONResponse({'error': _t('password_required_for_role', lang)}, status_code=400)
        if (req.server_id is not None and req.protocol
                and not is_user_connection_protocol(req.protocol)):
            return JSONResponse(
                {'error': f"Protocol '{req.protocol}' does not support user connections"},
                status_code=400)
        new_user = {
            'id': str(uuid.uuid4()),
            'username': req.username,
            'password_hash': hash_password(req.password) if req.password else None,
            'role': req.role,
            'telegramId': telegram_id,
            'email': req.email,
            'description': req.description,
            'traffic_limit': int(req.traffic_limit * 1024**3) if req.traffic_limit else 0,
            'max_connections': req.max_connections,
            'traffic_reset_strategy': req.traffic_reset_strategy or 'never',
            'traffic_used': 0,
            'traffic_total': 0,
            'last_reset_at': datetime.now().isoformat(),
            'expiration_date': req.expiration_date,
            'enabled': True,
            'created_at': datetime.now().isoformat(),
            'remnawave_uuid': None,
            'share_enabled': False,
            'share_token': secrets.token_urlsafe(16),
            'share_password_hash': None,
        }
        data['users'].append(new_user)
        save_data(data)

        result = {'status': 'success', 'user_id': new_user['id']}

        # Auto-create connection if server & protocol specified
        if req.server_id is not None and req.protocol:
            if 0 <= req.server_id < len(data['servers']):
                server = data['servers'][req.server_id]
                proto_info = server.get('protocols', {}).get(req.protocol, {})
                port = proto_info.get('port', '55424')
                pub_host, pub_port = protocol_public_endpoint(server, req.protocol)
                conn_name = req.connection_name or f"{req.username}_vpn"
                ssh = get_ssh(server)
                ssh.connect()
                manager = get_protocol_manager(ssh, req.protocol)
                if protocol_base(req.protocol) == 'naive':
                    conn_result = manager.add_client(
                        req.protocol, conn_name, pub_host, port,
                        public_port=pub_port, naive_quota=req.naive_quota,
                        **protocol_link_kwargs(server, req.protocol))
                elif protocol_base(req.protocol) == 'telemt':
                    conn_result = manager.add_client(
                        req.protocol, conn_name, pub_host, pub_port or port,
                        telemt_quota=req.telemt_quota,
                        telemt_max_ips=req.telemt_max_ips,
                        telemt_expiry=req.telemt_expiry,
                        secret=req.telemt_secret,
                        user_ad_tag=req.telemt_ad_tag,
                        max_tcp_conns=req.telemt_max_conns
                    )
                else:
                    conn_result = manager.add_client(
                        req.protocol, conn_name, pub_host, port,
                        public_port=pub_port,
                        warp_ctx=srv_warp_ctx(server, req.protocol))
                ssh.disconnect()

                if conn_result.get('client_id'):
                    conn = {
                        'id': str(uuid.uuid4()),
                        'user_id': new_user['id'],
                        'server_id': req.server_id,
                        'protocol': req.protocol,
                        'client_id': conn_result['client_id'],
                        'name': conn_name,
                        'created_at': datetime.now().isoformat(),
                    }
                    data = load_data()  # reload
                    data['user_connections'].append(conn)
                    save_data(data)
                    result['connection_created'] = True
                    if conn_result.get('config'):
                        result['config'] = conn_result['config']
                        result.update(config_payloads(conn_result['config'], server, req.protocol, client_name=conn_name))
        return result
    except Exception as e:
        logger.exception("Error adding user")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/users/{user_id}/update', tags=["Users"])
async def api_update_user(request: Request, user_id: str, req: UpdateUserRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            data = load_data()
            user = next((u for u in data['users'] if u['id'] == user_id), None)
            if not user:
                return JSONResponse({'error': 'User not found'}, status_code=404)

            if req.username is not None:
                new_name = req.username.strip()
                lang = request.cookies.get('lang', 'ru')
                if not new_name:
                    return JSONResponse({'error': _t('username_empty', lang)}, status_code=400)
                if any(u['username'] == new_name and u['id'] != user_id for u in data.get('users', [])):
                    return JSONResponse({'error': _t('user_exists', lang)}, status_code=400)
                user['username'] = new_name
            if req.telegramId is not None:
                try:
                    user['telegramId'] = _normalize_telegram_id(req.telegramId)
                except ValueError as exc:
                    return JSONResponse({'error': str(exc)}, status_code=400)
            if req.email is not None: user['email'] = req.email
            if req.description is not None: user['description'] = req.description
            if req.max_connections is not None:
                user['max_connections'] = req.max_connections
            if req.traffic_limit is not None:
                new_limit = int(req.traffic_limit * 1024**3)
                user['traffic_limit'] = new_limit

            if req.traffic_reset_strategy is not None:
                user['traffic_reset_strategy'] = req.traffic_reset_strategy
                user['last_reset_at'] = datetime.now().isoformat()

            req_fields = getattr(req, 'model_fields_set', getattr(req, '__fields_set__', set()))
            if 'expiration_date' in req_fields:
                user['expiration_date'] = req.expiration_date or None

            if req.password:
                user['password_hash'] = hash_password(req.password)

            old_enabled = user.get('enabled', True)
            if (req.traffic_limit is not None or req.traffic_reset_strategy is not None
                    or 'expiration_date' in req_fields):
                reconcile_user_state(user, datetime.now())
            pending = user.get('access_sync_pending', False)
            wait_for_ssh = pending and (old_enabled != user['enabled'] or user_id not in _USER_STATE_TASKS)
            save_data(data)

        if wait_for_ssh and not await perform_toggle_user(data, user_id, user['enabled']):
            return JSONResponse({'error': 'Access intent saved; SSH application pending'}, status_code=503)

        return {'status': 'success'}
    except Exception as e:
        logger.exception("Error updating user")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/users/{user_id}/delete', tags=["Users"])
@serialize_peer_lifecycle
async def api_delete_user(request: Request, user_id: str):
    cur = _request_user(request)
    if not cur or cur['role'] != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    lang = request.cookies.get('lang', 'ru')
    if cur['id'] == user_id:
        return JSONResponse({'error': _t('cannot_delete_self', lang)}, status_code=400)
    try:
        # A linked user is rejected without SSH; deleting an empty user is a
        # short local mutation. Resolve it under the lock so concurrent linking
        # cannot disappear through the previous stale snapshot save.
        async with DATA_LOCK:
            data = load_data()
            guard = _traffic_removal_guard(data, user_ids={user_id})
            if guard is not None:
                return guard
            if not perform_delete_user(data, user_id):
                return JSONResponse({'error': 'User not found'}, status_code=404)
            save_data(data)
        return {'status': 'success'}
    except Exception as e:
        logger.exception("Error deleting user")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/users/{user_id}/toggle', tags=["Users"])
async def api_toggle_user(request: Request, user_id: str, req: ToggleUserRequest):
    cur = _request_user(request)
    if not cur or cur['role'] != 'admin':
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            data = load_data()
            user = next((u for u in data['users'] if u['id'] == user_id), None)
            if not user:
                return JSONResponse({'error': 'User not found'}, status_code=404)
            reconcile_user_state(user, datetime.now(), manual=req.enabled)
            save_data(data)
        # SSH only propagates the committed intent; it must not save an old
        # full-data snapshot when it completes.
        if not await perform_toggle_user(data, user_id, user['enabled']):
            return JSONResponse({'error': 'Access intent saved; SSH application pending'}, status_code=503)
        current = load_data()
        user = next((u for u in current['users'] if u['id'] == user_id), None)
        return {'status': 'success', 'enabled': user['enabled'] if user else False}
    except Exception as e:
        logger.exception("Error toggling user")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/users/{user_id}/traffic/reset', tags=["Users"])
async def api_reset_user_traffic(request: Request, user_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        async with DATA_LOCK:
            data = load_data()
            user = next((u for u in data.get('users', []) if u.get('id') == user_id), None)
            if not user:
                return JSONResponse({'error': 'User not found'}, status_code=404)
            user['traffic_used'] = 0
            user['last_reset_at'] = datetime.now().isoformat()
            reconcile_user_state(user, datetime.now())
            save_data(data)
        if user.get('access_sync_pending') and not await perform_toggle_user(data, user_id, user['enabled']):
            return JSONResponse({'error': 'Traffic reset saved; SSH application pending'}, status_code=503)
        return {
            'status': 'success',
            'traffic_used': user['traffic_used'],
            'last_reset_at': user['last_reset_at']
        }
    except Exception as e:
        logger.exception("Error resetting user traffic")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/users/{user_id}/connections/add', tags=["Users"])
@serialize_peer_lifecycle
async def api_add_user_connection(request: Request, user_id: str, req: AddUserConnectionRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not is_user_connection_protocol(req.protocol):
        return JSONResponse(
            {'error': f"Protocol '{req.protocol}' does not support user connections"},
            status_code=400)
    try:
        if not req.client_id and protocol_base(req.protocol) in ('awg', 'awg2', 'awg3', 'awg_legacy'):
            options = {}
            if getattr(req, 'server_uid', None) is not None:
                options['expected_server_uid'] = req.server_uid
            result = await peer_creates.create(user_id, req.server_id, req.protocol,
                                               req.name, req.operation_id, **options)
            data = load_data()
            operation = peer_creates.journal.read()[result['operation_id']]
            server = next(server for server in data['servers']
                          if server.get('uid') == operation['identity'][1])
            response = {'status': 'success', 'operation_id': result['operation_id']}
            if result.get('config'):
                response['config'] = result['config']
                response.update(config_payloads(result['config'], server, req.protocol, client_name=req.name))
            return response
        data = load_data()
        user = next((u for u in data['users'] if u['id'] == user_id), None)
        if not user:
            return JSONResponse({'error': 'User not found'}, status_code=404)
        if not 0 <= req.server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][req.server_id]

        if req.client_id:
            # A peer is a single on/off entity on the server: linking it to a
            # second panel user would make both cards control the same peer.
            # Reject any double-link, even to the same user.
            clash = next(
                (c for c in data.get('user_connections', [])
                 if c.get('client_id') == req.client_id
                 and c.get('server_id') == req.server_id
                 and c.get('protocol') == req.protocol),
                None,
            )
            if clash:
                lang = request.cookies.get('lang', 'ru')
                if clash.get('user_id') == user_id:
                    return JSONResponse({'error': _t('peer_already_linked_self', lang)}, status_code=400)
                owner = next((u for u in data['users'] if u['id'] == clash.get('user_id')), None)
                owner_name = owner['username'] if owner else '?'
                return JSONResponse({'error': _t('peer_already_linked', lang).replace('{}', owner_name)}, status_code=400)
        proto_info = server.get('protocols', {}).get(req.protocol, {})
        port = proto_info.get('port', '55424')
        pub_host, pub_port = protocol_public_endpoint(server, req.protocol)
        ssh = await asyncio.to_thread(get_ssh, server)
        await asyncio.to_thread(ssh.connect)
        manager = get_protocol_manager(ssh, req.protocol)
        
        if req.client_id:
            # Use existing client
            target_client_id = req.client_id
            # Retrieve config for existing client
            config = await asyncio.to_thread(_manager_call, manager, 'get_client_config', req.protocol, req.client_id, pub_host, port, public_port=pub_port, **protocol_link_kwargs(server, req.protocol))
            result = {'client_id': target_client_id, 'config': config}
        else:
            # Create new client
            if protocol_base(req.protocol) == 'naive':
                result = await asyncio.to_thread(
                    manager.add_client, req.protocol, req.name, pub_host, port,
                    public_port=pub_port, naive_quota=req.naive_quota,
                    **protocol_link_kwargs(server, req.protocol))
            elif protocol_base(req.protocol) == 'telemt':
                result = await asyncio.to_thread(
                    manager.add_client, req.protocol, req.name, pub_host, pub_port or port,
                    telemt_quota=req.telemt_quota,
                    telemt_max_ips=req.telemt_max_ips,
                    telemt_expiry=req.telemt_expiry,
                    secret=req.telemt_secret,
                    user_ad_tag=req.telemt_ad_tag,
                    max_tcp_conns=req.telemt_max_conns
                )
            elif protocol_base(req.protocol) == 'xray':
                result = await asyncio.to_thread(
                    manager.add_client, req.protocol, req.name, pub_host, port,
                    public_port=pub_port,
                    fingerprint=xray_stored_fingerprint(server, req.protocol)
                )
            else:
                result = await asyncio.to_thread(manager.add_client, req.protocol, req.name, pub_host, port, public_port=pub_port)
        
        await asyncio.to_thread(ssh.disconnect)

        if result.get('client_id'):
            conn = {
                'id': str(uuid.uuid4()),
                'user_id': user_id,
                'server_id': req.server_id,
                'protocol': req.protocol,
                'client_id': result['client_id'],
                'name': req.name,
                'created_at': datetime.now().isoformat(),
            }
            data = load_data()
            data['user_connections'].append(conn)
            save_data(data)
            if _subscription_carries(data, req.protocol):
                # Refresh the user's subscription file right away; the
                # periodic monitor covers every other change source.
                try:
                    await asyncio.to_thread(auto_push_subscriptions, data,
                                            [user_id])
                except Exception:
                    logger.warning("subscription auto-push failed", exc_info=True)

        resp = {'status': 'success'}
        if result.get('config'):
            resp['config'] = result['config']
            resp.update(config_payloads(result['config'], server, req.protocol, client_name=req.name))
        return resp
    except PeerCreateError as error:
        return JSONResponse({'error': str(error), 'operation_id': error.operation_id},
                            status_code=error.status_code)
    except Exception as e:
        logger.exception("Error adding user connection")
        return JSONResponse({'error': str(e)}, status_code=500)


class UnlinkConnectionRequest(BaseModel):
    server_id: int = Field(ge=0, strict=True)
    protocol: str = 'awg'
    client_id: str = ''
    stop: bool = False
    allow_unverified: bool = False


@app.post('/api/users/{user_id}/connections/unlink', tags=["Users"])
@serialize_peer_lifecycle
async def api_unlink_user_connection(request: Request, user_id: str, req: UnlinkConnectionRequest):
    """Unlink a peer from its owner, finalizing accounting first.

    * Disabled/absent peers can be unlinked directly (no traffic is possible).
    * Active peers require ``stop=True``; the endpoint disables the peer first.
    * A failed final counter read returns 409 with ``can_force=True`` so the
      UI can ask for explicit confirmation before ``allow_unverified=True``.
    """
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)

    actor = _actor_id(request, admin)
    operation_id = uuid.uuid4().hex

    async with DATA_LOCK:
        data = load_data()
        if req.server_id < 0 or req.server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][req.server_id]
        conn = find_connection(data, req.server_id, req.protocol, req.client_id,
                               user_id=user_id)
        if conn is None:
            return JSONResponse({'error': 'Connection link not found'}, status_code=404)
        scope = connection_scope(conn, server)
        kind = 'peer_unlink'
        intent = make_intent(scope, 'unlink')

    observed_bytes = None
    quiescent = False
    ssh = None
    try:
        ssh = get_ssh(server)
        await asyncio.to_thread(ssh.connect)
        manager = get_protocol_manager(ssh, req.protocol)
        observed_bytes, quiescent = await asyncio.to_thread(
            read_peer_state, manager, req.protocol, req.client_id)

        if not quiescent and not req.stop:
            return JSONResponse({
                'error': 'Peer is active. Stop it first or use stop-and-unlink.',
                'code': 'peer_active_stop_required',
                'can_stop': True,
            }, status_code=409)

        if not quiescent and req.stop:
            await asyncio.to_thread(_manager_call, manager, 'toggle_client',
                                    req.protocol, req.client_id, False)
            observed_bytes, quiescent = await asyncio.to_thread(
                read_peer_state, manager, req.protocol, req.client_id)
            if not quiescent:
                return JSONResponse({
                    'error': 'Peer could not be stopped; unlink aborted.',
                    'code': 'peer_stop_failed',
                }, status_code=409)

        if observed_bytes is None and not quiescent and not req.allow_unverified:
            return JSONResponse({
                'error': 'Could not read the final traffic counter.',
                'code': 'final_counter_read_failed',
                'can_force': True,
            }, status_code=409)
    except FinalizationError as exc:
        return JSONResponse({'error': str(exc), 'code': exc.code,
                             'can_force': exc.can_force}, status_code=409)
    except Exception as exc:
        logger.exception("Error during unlink finalization SSH")
        return JSONResponse({'error': str(exc), 'code': 'finalization_ssh_failed'},
                            status_code=502)
    finally:
        if ssh:
            try:
                ssh.disconnect()
            except Exception:
                pass

    async with DATA_LOCK:
        before = pathlib_read_data_bytes() if os.path.exists(DATA_FILE) else b''
        data = load_data()
        conn = find_connection(data, req.server_id, req.protocol, req.client_id,
                               user_id=user_id)
        if conn is None:
            return JSONResponse({'error': 'Connection link not found'},
                                status_code=404)
        mode = 'unlink_stopped' if req.stop else 'unlink_finalized'
        accounting = finalize_connection_record(
            data, conn, server, observed_bytes, time.time(), mode,
            operation_id, quiescent)
        result = await asyncio.to_thread(
            commit_finalize, DATA_FILE, operation_id, actor, kind, intent,
            before, data)
        result['accounting'] = accounting
        return result


@app.get('/api/users/{user_id}/connections', tags=["Users"])
def api_get_user_connections(request: Request, user_id: str, live: str = '1'):
    user = _request_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    # Users can only see their own, admin/support can see all
    if user['role'] in ('user', 'none') and user['id'] != user_id:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if live not in (0, 1, '0', '1'):
        return JSONResponse({'error': 'live must be 0 or 1'}, status_code=400)

    data = load_data()
    db_fields = ('id', 'user_id', 'server_id', 'protocol', 'client_id',
                 'name', 'created_at')
    conns = []
    for c in data.get('user_connections', []):
        if c['user_id'] != user_id:
            continue
        sid = c.get('server_id', 0)
        # Skip links to uninstalled instances: the peer is gone with the
        # container, and every action on such a phantom ends in
        # 'Client not found'. (Uninstall purges them; this is the belt.)

        # Corrupted saved indices (None/str/bool/negative/out of range)
        # are phantom links too: they must not resolve to an unrelated node.
        server, _error = _server_or_404(data, sid)
        if server is None:
            continue

        if c.get('protocol') not in (server.get('protocols') or {}):
            continue

        row = {field: c[field] for field in db_fields if field in c}
        row['server_name'] = server.get('name', '')
        row['protocol_name'] = server_protocol_names(
            server
        ).get(c.get('protocol', 'awg'), '')
        conns.append(row)

    if str(live) == '0':
        # DB-first first paint: the light rows come from data.json and the
        # modal asks for live=1 right after. The template still starts its
        # polling loop only when live_pending is true, so the fast path is
        # also the contract the UI reads.
        return {'connections': conns, 'live_pending': True}

    def apply_fields(c, cl, live):
        ud = cl.get('userData', {}) or {}
        c['peer_name'] = ud.get('clientName') or cl.get('name', '')
        enabled = cl.get('enabled', ud.get('enabled', True))
        c['enabled'] = enabled if enabled is not None else True
        c['allowed_ips'] = ud.get('allowedIps', '')
        c['latest_handshake'] = ud.get('latestHandshake', '') if live else ''
        c['data_received'] = ud.get('dataReceived', '') if live else ''
        c['data_sent'] = ud.get('dataSent', '') if live else ''
        c['max_speed'] = ud.get('maxSpeed', 0) or 0

    from collections import defaultdict
    by_server = defaultdict(lambda: defaultdict(list))
    for c in conns:
        by_server[c.get('server_id', 0)][c.get('protocol', 'awg')].append(c)

    complete = True
    for sid, proto_groups in by_server.items():
        server, _error = _server_or_404(data, sid)
        if server is None:
            continue

        ssh = None
        try:
            ssh = get_ssh(server)
            ssh.connect()
            awg_protos = [p for p in proto_groups if protocol_base(p) in AWG_PROTOCOLS]
            awg_manager = None
            usage_cache = None
            if awg_protos:
                awg_manager = get_protocol_manager(ssh, awg_protos[0])
                prefetch_protos = []
                seen_containers = set()
                for proto in awg_protos:
                    # The prefetch composite only reads awg0.conf; legacy
                    # instances use wg0.conf and read their table directly.
                    if protocol_base(proto) == 'awg_legacy':
                        continue
                    container = protocol_container_name(proto) or proto
                    if container in seen_containers:
                        continue
                    seen_containers.add(container)
                    prefetch_protos.append(proto)
                if prefetch_protos:
                    try:
                        awg_manager.prefetch_awg_state(prefetch_protos)
                    except Exception as e:
                        logger.warning(
                            f"Could not prefetch AWG state for server {sid}: {e}")
                # Usage (handshake/transfer) for the light rows: one composite
                # `show all` per server instead of one round trip per instance.
                try:
                    usage_cache = awg_manager.prefetch_awg_usage(awg_protos)
                    if usage_cache is None:
                        # The composite failed internally (SSH/exec/timeout).
                        # Without this check the rows would keep empty usage
                        # while live_complete stayed true: a false success.
                        complete = False
                except Exception as e:
                    complete = False
                    logger.warning(
                        f"Could not prefetch AWG usage for server {sid}: {e}")

            for proto, items in proto_groups.items():
                try:
                    base = protocol_base(proto)
                    if base in AWG_PROTOCOLS and awg_manager is not None:
                        basic = awg_manager.get_clients_basic(proto)
                        basic_by_id = {cl.get('clientId'): cl for cl in basic}
                        missing = [c.get('client_id') for c in items
                                   if c.get('client_id') not in basic_by_id]
                        heavy_by_id = {}
                        # A non-empty table with a missing linked ID means a
                        # conf-only/native peer: one heavy fallback for this
                        # group only. Empty tables (stopped/absent containers)
                        # never trigger wg show or conn-monitor.
                        if basic and missing:
                            try:
                                heavy = _manager_call(awg_manager, 'get_clients', proto)
                                heavy_by_id = {cl.get('clientId'): cl for cl in heavy}
                            except Exception as e:
                                complete = False
                                logger.warning(
                                    f"Could not enrich missing peers on {sid}/{proto}: {e}")
                        # `show all` was prefetched once per server; the per-peer
                        # usage is merged into the light row before applying, so
                        # the key list carries handshake/transfer again.
                        usage, usage_rc = awg_manager.usage_for(proto, usage_cache)
                        if usage_rc not in (0, None):
                            complete = False
                            logger.warning(
                                f"AWG usage dump failed for {sid}/{proto} "
                                f"(exit {usage_rc})")
                        # A non-zero exit code means the dump is not trustworthy;
                        # rows keep the empty usage and the UI shows "—".
                        usable_usage = usage if usage_rc == 0 else None
                        for c in items:
                            cid = c.get('client_id')
                            if cid in basic_by_id:
                                row = basic_by_id[cid]
                                show = (usable_usage or {}).get(cid)
                                if show:
                                    row = dict(row)
                                    user_data = dict(row.get('userData') or {})
                                    user_data.update(show)
                                    row['userData'] = user_data
                                apply_fields(c, row, live=bool(show))
                            elif cid in heavy_by_id:
                                apply_fields(c, heavy_by_id[cid], live=True)
                            else:
                                # Stopped/absent instance or a peer removed since
                                # the DB snapshot: nothing live to show is not a
                                # failure, but the usage fields must still exist
                                # so the UI renders "—" instead of an endless
                                # skeleton.
                                c['data_sent'] = ''
                                c['data_received'] = ''
                                c['latest_handshake'] = ''
                    else:
                        manager = get_protocol_manager(ssh, proto)
                        if protocol_base(proto) == 'naive':
                            clients = _manager_call(
                                manager, 'get_clients', proto,
                                enforce_quota=(user.get('role') == 'admin'))
                        else:
                            clients = _manager_call(manager, 'get_clients', proto)
                        by_id = {cl.get('clientId'): cl for cl in clients}
                        for c in items:
                            cl = by_id.get(c.get('client_id'))
                            if cl:
                                apply_fields(c, cl, live=True)
                            else:
                                c['data_sent'] = ''
                                c['data_received'] = ''
                                c['latest_handshake'] = ''
                except Exception as e:
                    complete = False
                    logger.warning(f"Could not enrich connections from server {sid}/{proto}: {e}")
                    continue
        except Exception as e:
            complete = False
            logger.warning(f"Could not enrich connections from server {sid}: {e}")
        finally:
            if ssh:
                try:
                    ssh.disconnect()
                except Exception:
                    pass
    return {'connections': conns, 'live_complete': complete}

# ======================== MY CONNECTIONS API (for user role) ========================

@app.get('/api/my/connections', tags=["Self-service"])
def api_my_connections(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    conns = [c for c in data.get('user_connections', []) if c['user_id'] == user['id']]
    for c in conns:
        sid = c.get('server_id', 0)
        # A corrupted saved id must not resolve to servers[-1] or raise
        # TypeError; the row stays visible but loses its server label.
        server, _error = _server_or_404(data, sid)
        record = {}
        if server is None:
            c['server_name'] = 'Unknown'
        else:
            c['server_name'] = server.get('name', '')
            record = (server.get('protocols') or {}).get(c.get('protocol')) or {}
        c['protocol_name'] = protocol_display_name(c.get('protocol', ''), record.get('header_protection'), record.get('protocol_version'))
    return {'connections': conns}


@app.get('/api/my/connections/options', tags=["Self-service"])
async def api_my_connection_options(request: Request):
    user = get_current_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await self_service_connections.get_self_service_options(user['id'], 'web')
    except Exception as exc:
        return _self_service_error_response(exc)


@app.post('/api/my/connections/add', tags=["Self-service"])
async def api_my_connection_add(request: Request, payload: SelfServiceConnectionRequest):
    user = get_current_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await self_service_connections.create_user_connection(
            user['id'], payload.server_id, payload.protocol, payload.name, 'web'
        )
    except Exception as exc:
        return _self_service_error_response(exc)


@app.post('/api/my/connections/{connection_id}/delete', tags=["Self-service"])
async def api_my_connection_delete(request: Request, connection_id: str):
    user = get_current_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await self_service_connections.delete_user_connection(user['id'], connection_id, 'web')
    except Exception as exc:
        return _self_service_error_response(exc, request.cookies.get('lang', 'en'))


@app.post('/api/users/{user_id}/share/setup', tags=["Users"])
def api_user_share_setup(user_id: str, req: ShareSetupRequest, request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    user = next((u for u in data['users'] if u['id'] == user_id), None)
    if not user:
        return JSONResponse({'error': 'User not found'}, status_code=404)
    
    # Revoke signed cookies without changing the public URL. Missing revisions
    # on existing records start at zero; legacy boolean cookies are rejected.
    if not req.enabled or req.password is not None:
        user['share_auth_revision'] = user.get('share_auth_revision', 0) + 1
    user['share_enabled'] = req.enabled
    if not user.get('share_token'):
        user['share_token'] = secrets.token_urlsafe(16)
    if req.password:
        user['share_password_hash'] = hash_password(req.password)
    elif req.password == "": # Clear
        user['share_password_hash'] = None
        
    save_data(data)
    return {'status': 'success', 'share_token': user.get('share_token')}


def _share_session_authorized(user, request):
    if not user.get('share_password_hash'):
        return True
    revision = request.session.get(f"share_auth_{user['share_token']}")
    # bool is an int subclass: require the exact type to reject old True cookies.
    return type(revision) is int and revision == user.get('share_auth_revision', 0)


@app.get('/share/{token}', response_class=HTMLResponse, tags=["System Templates"])
def share_page(token: str, request: Request):
    data = load_data()
    user = next((u for u in data['users'] if u.get('share_token') == token), None)
    if not user or not user.get('share_enabled'):
        lang = request.cookies.get('lang', 'ru')
        return HTMLResponse(f"<h1>{_t('share_not_found', lang)}</h1><p>{_t('share_not_found_desc', lang)}</p>", status_code=404)
    
    need_password = not _share_session_authorized(user, request)
    share_captcha_required = False
    if need_password:
        from auth_throttle import auth_throttle as _throttle, request_client_ip as _request_ip
        client_key = _request_ip(request)
        if client_key:
            share_captcha_required = bool(
                _throttle.check('share', client_key).captcha_required)
    
    return tpl(request, 'user_share.html', 
               share_user=user, 
               need_password=need_password, 
               share_captcha_required=share_captcha_required,
               token=token)


@app.post('/api/share/{token}/auth', tags=["Sharing"])
def api_share_auth(token: str, req: ShareAuthRequest, request: Request):
    data = load_data()
    user = next((u for u in data['users'] if u.get('share_token') == token), None)
    if not user or not user.get('share_enabled'):
        return JSONResponse({'error': 'Link expired or disabled'}, status_code=404)

    already_authorized = _share_session_authorized(user, request)
    captcha_required = False
    if not already_authorized:
        from auth_throttle import auth_throttle as _throttle, request_client_ip as _request_ip
        state = getattr(request, 'state', None)
        if state is not None and hasattr(state, '_auth_share_captcha_required'):
            captcha_required = bool(state._auth_share_captcha_required)
        else:
            client_key = _request_ip(request)
            captcha_required = bool(
                _throttle.check('share', client_key).captcha_required) if client_key else False
    lang = request.cookies.get('lang', 'ru')
    if captcha_required:
        from captcha_challenges import captcha_challenges as _challenges
        challenge_id = request.session.pop('captcha_challenge_id', None)
        if not _challenges.consume(challenge_id, getattr(req, 'captcha', None)):
            return JSONResponse({'error': _t('invalid_captcha', lang)}, status_code=400)
    
    if verify_password(req.password, user.get('share_password_hash', '')):
        request.session[f'share_auth_{token}'] = user.get('share_auth_revision', 0)
        return {'status': 'success'}
    else:
        try:
            request.state._auth_password_failed = True
        except Exception:
            pass
        return JSONResponse({'error': _t('wrong_share_password', lang)}, status_code=401)


@app.get('/api/share/{token}/connections', tags=["Sharing"])
def api_share_connections(token: str, request: Request):
    data = load_data()
    user = next((u for u in data['users'] if u.get('share_token') == token), None)
    if not user or not user.get('share_enabled'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    
    if not _share_session_authorized(user, request):
        return JSONResponse({'error': 'Unauthorized'}, status_code=401)
            
    conns = [dict(c) for c in data.get('user_connections', []) if c['user_id'] == user['id']]
    for c in conns:
        server, _ = _server_or_404(data, c['server_id'])
        if server is None:
            c['server_name'] = 'Unknown'
        else:
            c['server_name'] = server.get('name') or server['host']
            
    return {'connections': conns, 'username': user['username']}


@app.post('/api/share/{token}/config/{connection_id}', tags=["Sharing"])
def api_share_config(token: str, connection_id: str, request: Request):
    data = load_data()
    user = next((u for u in data['users'] if u.get('share_token') == token), None)
    if not user or not user.get('share_enabled'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    
    if not _share_session_authorized(user, request):
        return JSONResponse({'error': 'Unauthorized'}, status_code=401)
            
    conn = next((c for c in data.get('user_connections', []) if c['id'] == connection_id and c['user_id'] == user['id']), None)
    if not conn:
        return JSONResponse({'error': 'Not found'}, status_code=404)
        
    ssh = None
    try:
        sid = conn['server_id']
        server, error = _server_or_404(data, sid)
        if error:
            return error
        proto_info = server.get('protocols', {}).get(conn['protocol'], {})
        port = proto_info.get('port', '55424')
        pub_host, pub_port = protocol_public_endpoint(server, conn['protocol'])
        ssh = get_ssh(server)
        ssh.connect()
        # Use appropriate manager for the protocol
        manager = get_protocol_manager(ssh, conn['protocol'])
        config = _manager_call(manager, 'get_client_config', conn['protocol'], conn['client_id'], pub_host, port, public_port=pub_port, **protocol_link_kwargs(server, conn['protocol']))
        return {'config': config, **config_payloads(
            config, server, conn['protocol'], client_name=conn.get('name', ''))}
    except Exception:
        # Never echo the exception: it may carry SSH details or host paths.
        logger.exception("Error getting shared config")
        return JSONResponse({'error': 'Internal server error'}, status_code=500)
    finally:
        if ssh is not None:
            try:
                ssh.disconnect()
            except Exception:
                pass


@app.post('/api/my/connections/{connection_id}/config', tags=["Self-service"])
def api_my_connection_config(request: Request, connection_id: str):
    user = get_current_user(request)
    if not user:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        conn = next(
            (c for c in data.get('user_connections', []) if c['id'] == connection_id and c['user_id'] == user['id']),
            None
        )
        if not conn:
            return JSONResponse({'error': 'Connection not found'}, status_code=404)
        sid = conn['server_id']
        server, error = _server_or_404(data, sid)
        if error:
            return error
        proto_info = server.get('protocols', {}).get(conn['protocol'], {})
        port = proto_info.get('port', '55424')
        pub_host, pub_port = protocol_public_endpoint(server, conn['protocol'])
        ssh = get_ssh(server)
        ssh.connect()
        # Use appropriate manager for the protocol (fixes Telemt/Xray not working for users)
        manager = get_protocol_manager(ssh, conn['protocol'])
        config = _manager_call(manager, 'get_client_config', conn['protocol'], conn['client_id'], pub_host, port, public_port=pub_port, **protocol_link_kwargs(server, conn['protocol']))
        ssh.disconnect()
        return {'config': config, **config_payloads(
            config, server, conn['protocol'], client_name=conn.get('name', ''))}
    except Exception as e:
        logger.exception("Error getting my connection config")
        return JSONResponse({'error': str(e)}, status_code=500)


# ======================== SPLIT TUNNEL: NETWORKS OUTSIDE THE VPN ========================

class SplitTunnelSaveRequest(BaseModel):
    enabled: bool = False
    networks: str = ''
    source: str = 'manual'


class SplitTunnelPublicRequest(BaseModel):
    country: str = 'RU'
    shorten: bool = True


def _split_tunnel_error(exc: split_tunnel.SplitTunnelError):
    status = 502 if exc.code == 'fetch_failed' else 400
    return JSONResponse({'error': str(exc), 'code': exc.code, **exc.details}, status_code=status)


@app.get('/api/settings/split-tunnel', tags=["Settings"])
def api_split_tunnel_get(request: Request):
    """The bypass list and what it costs a client (AllowedIPs entries)."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return split_tunnel.describe(load_data()['settings'].get('split_tunnel'))


@app.post('/api/settings/split-tunnel', tags=["Settings"])
def api_split_tunnel_save(request: Request, req: SplitTunnelSaveRequest):
    """Store a typed or uploaded list and the on/off switch. Every WireGuard/
    AmneziaWG config generated afterwards routes these networks outside the
    tunnel; server-side peers are not touched."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        networks, invalid, ipv6_skipped = split_tunnel.parse_networks(req.networks)
        if invalid:
            return JSONResponse({'error': 'Invalid networks', 'code': 'invalid_networks',
                                 'invalid': invalid[:20], 'invalid_count': len(invalid)},
                                status_code=400)
        data = load_data()
        settings = data['settings']
        current = settings.get('split_tunnel') or {}
        networks = split_tunnel.normalize(networks)
        if networks == list(current.get('networks') or []):
            # Same list (a toggle, or a re-save): keep where it came from.
            updated = {**current, 'enabled': bool(req.enabled)}
        else:
            source = req.source if req.source in ('manual', 'file') else 'manual'
            updated = split_tunnel.settings_update(current, networks, source, enabled=req.enabled)
        settings['split_tunnel'] = updated
        save_data(data)
    except split_tunnel.SplitTunnelError as exc:
        return _split_tunnel_error(exc)
    return {**split_tunnel.describe(updated), 'ipv6_skipped': ipv6_skipped}


@app.post('/api/settings/split-tunnel/public', tags=["Settings"])
def api_split_tunnel_public(request: Request, req: SplitTunnelPublicRequest):
    """One click: fetch the country's networks from public registries
    (RIPEstat, then ipdeny / country-ip-blocks), shorten them unless told
    not to, store the list and switch it on."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        result = split_tunnel.build_public_list(req.country, shorten_list=req.shorten)
        data = load_data()
        settings = data['settings']
        updated = split_tunnel.settings_update(
            settings.get('split_tunnel'), result['networks'], result['source'],
            source_detail=result['source_detail'], shortened=result['shortened'], enabled=True)
        settings['split_tunnel'] = updated
        save_data(data)
    except split_tunnel.SplitTunnelError as exc:
        return _split_tunnel_error(exc)
    return {**split_tunnel.describe(updated), 'full_count': result['full_count'],
            'unresolved_hosts': result['unresolved_hosts']}


# ======================== EMAIL DELIVERY (admin) ========================

@app.post('/api/settings/mail/test', tags=["Email"])
async def api_mail_test(request: Request, req: MailTestRequest):
    """Send a one-liner through the stored SMTP settings to prove they work."""
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    lang = request.cookies.get('lang', 'en')
    recipient = (req.recipient or '').strip() or str(admin.get('email') or '').strip()
    try:
        return await asyncio.to_thread(mail_svc.send_test, recipient, lang)
    except MailError as exc:
        return _mail_error_response(exc, lang)
    except Exception as exc:
        logger.exception("Mail: test send failed")
        return JSONResponse({'error': str(exc)}, status_code=502)


@app.post('/api/users/mail/bulk', tags=["Email"])
def api_mail_send_bulk(request: Request, req: MailBulkRequest):
    """Start a mass send. Returns immediately with the initial job state --
    reading a few hundred configs over SSH takes minutes, far longer than a
    browser waits, so the run continues in a worker thread and the page polls
    /api/users/mail/bulk/status."""
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    lang = request.cookies.get('lang', 'en')
    try:
        options = MailOptions.from_dict(req.dict())
        return mail_svc.start_bulk(options, lang=lang, user_ids=req.user_ids,
                                   started_by=admin.get('username', ''))
    except MailError as exc:
        return _mail_error_response(exc, lang)
    except Exception as exc:
        logger.exception("Mail: bulk send failed to start")
        return JSONResponse({'error': str(exc)}, status_code=500)


@app.get('/api/users/mail/bulk/status', tags=["Email"])
def api_mail_bulk_status(request: Request):
    """Progress of the current (or last) mass send."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return mail_svc.bulk_status()


@app.post('/api/users/{user_id}/mail/send', tags=["Email"])
async def api_mail_send_user(request: Request, user_id: str, req: MailSendRequest):
    """Email one user their configs and/or proxy links."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    lang = request.cookies.get('lang', 'en')
    try:
        options = MailOptions.from_dict(req.dict())
        return await asyncio.to_thread(mail_svc.send_to_user, user_id, options, lang)
    except MailError as exc:
        return _mail_error_response(exc, lang)
    except Exception as exc:
        logger.exception("Mail: send to user failed")
        return JSONResponse({'error': str(exc)}, status_code=502)


@app.get('/settings', tags=["System Templates"])
def settings_page(request: Request):
    user = _check_admin(request)
    if not user:
        return RedirectResponse('/login')
    data = load_data()
    backup_csrf = request.session.setdefault('backup_csrf', secrets.token_urlsafe(32)) if user['role'] == 'admin' else ''
    # Bucket and endpoint details are admin-only, like backups: support never gets them.
    storage_status = panel_storage.status() if user['role'] == 'admin' else {}
    return tpl(
        request,
        'settings.html',
        settings=data.get('settings', {}),
        servers=data.get('servers', []),
        # Полные записи остаются для Jinja; браузер получает только белый список.
        servers_public=public_servers(data.get('servers', [])),
        backup_csrf=backup_csrf,
        storage_status=storage_status,
        self_service_protocol_choices=self_service_protocol_choices(),
        cheburcheck_targets=_cheburcheck_targets_context(data),
        subscription_settings=subscription_settings(data),
        subscription_servers=[
            {'uid': server.get('uid'), 'label': server.get('name') or server.get('host')}
            for server in data.get('servers', [])
            if any(protocol_base(key) == 'nginx'
                   for key in (server.get('protocols') or {}))
        ],
    )


# ===== Subscriptions (Xray / NaiveProxy): the panel builds each user's link
# list and pushes ready base64 files into the html root of an NGINX mask server,
# where clients fetch them over the entry domain. The panel itself stays
# unreachable from the internet — it only initiates outbound SSH. =====

def normalize_subscription_update_interval(value):
    """Hours advertised through profile-update-interval; 0 disables updates."""
    if isinstance(value, bool):
        return 6
    try:
        interval = int(value)
    except (TypeError, ValueError):
        return 6
    if isinstance(value, float) and not value.is_integer():
        return 6
    return interval if 0 <= interval <= 8760 else 6


def subscription_settings(data):
    settings = (data.get('settings') or {}).get('subscription') or {}
    try:
        path = normalize_subscription_path(settings.get('path'))
    except ValueError:
        path = 'sub'
    # server_uid is the stable reference (indexes shift when servers are
    # deleted or reordered). Legacy settings stored a list index - resolve
    # it once here; the next settings save persists the uid.
    server_uid = settings.get('server_uid')
    if not server_uid:
        legacy = settings.get('server_id')
        if isinstance(legacy, int) and 0 <= legacy < len(data.get('servers', [])):
            server_uid = data['servers'][legacy].get('uid')
    return {'enabled': bool(settings.get('enabled')),
            'server_uid': server_uid,
            'path': path,
            'name': normalize_subscription_name(settings.get('name')),
            'include_awg': bool(settings.get('include_awg')),
            'update_interval_hours': normalize_subscription_update_interval(
                settings.get('update_interval_hours', 6))}


def normalize_subscription_path(path):
    path = (path or '').strip().strip('/').lower() or 'sub'
    if not re.fullmatch(r'[a-z0-9][a-z0-9/_-]{0,63}', path):
        raise ValueError('Invalid subscription path')
    return path


def normalize_subscription_name(name):
    return ' '.join((name or '').split())[:96]


def _subscription_profile_title(name):
    """profile-title header value: raw when ASCII-safe, base64-prefixed
    otherwise (the widely supported way to carry non-ASCII names)."""
    name = name or ''
    if all(32 <= ord(c) < 127 for c in name):
        return name
    return 'base64:' + base64.b64encode(name.encode()).decode()


def _nginx_quote(value):
    """Escape a value for an nginx double-quoted config string."""
    value = str(value).replace(chr(92), chr(92) * 2)
    value = value.replace(chr(34), chr(92) + chr(34))
    return value


def _subscription_userinfo(user):
    """subscription-userinfo header value: the user's used quota and
    expiry, as of the last push. Clients render it as a traffic bar."""
    parts = ['upload=0']
    used = user.get('traffic_used')
    if isinstance(used, int) and used >= 0:
        parts.append('download=' + str(used))
    limit = user.get('traffic_limit')
    if isinstance(limit, int) and limit > 0:
        parts.append('total=' + str(limit))
    expires = user.get('expiration_date')
    if expires:
        try:
            ts = int(datetime.fromisoformat(str(expires)).timestamp())
            if ts > 0:
                parts.append('expire=' + str(ts))
        except (ValueError, TypeError):
            pass
    return '; '.join(parts)


def _subscription_config_entries(data):
    """[(token, userinfo), ...] for users with a token and subscription targets."""
    entries = []
    for user in data.get('users', []):
        token = user.get('sub_token')
        if (not re.fullmatch(r'[0-9a-f]{32}', str(token or ''))
                or not _subscription_user_targets(data, user)):
            continue
        entries.append((token, _subscription_userinfo(user)))
    return entries


def _subscription_config_block(sub_path, profile_title, entries=(),
                               update_interval_hours=6):
    """Only exact valid-token URLs identify a subscription. The ordinary URL
    selects Shadowrocket's converted payload by User-Agent; unknown tokens and
    site paths always get a plain 404 without subscription headers."""
    nl = chr(10)
    update_interval_hours = normalize_subscription_update_interval(
        update_interval_hours)
    lines = [nl + '    # === panel subscription (managed) ===']
    for token, userinfo in entries:
        for suffix in ('', '.shadowrocket'):
            lines.append(f'    location = /{sub_path}/{token}{suffix} ' + chr(123))
            lines.append('        add_header subscription-userinfo "'
                         + _nginx_quote(userinfo) + '" always;')
            lines.append('        add_header profile-title "'
                         + _nginx_quote(profile_title) + '" always;')
            lines.append('        add_header profile-update-interval "'
                         + str(update_interval_hours) + '" always;')
            lines.append('        add_header Cache-Control "no-store" always;')
            if not suffix:
                # Keep the public URL stable: Shadowrocket needs the converted
                # NaiveProxy links, while other clients receive naive+https.
                lines.append('        add_header Vary "User-Agent" always;')
                lines.append('        try_files $uri$panel_subscription_suffix =404;')
            else:
                lines.append('        try_files $uri =404;')
            lines.append('    ' + chr(125))
    lines.append(f'    location /{sub_path}/ ' + chr(123))
    lines.append('        try_files $uri =404;')
    lines.append('    ' + chr(125))
    lines.append('    # === end panel subscription block ===')
    return nl.join(lines) + nl


def _nginx_server_end(config, opening_brace):
    """Matching brace of one server block, ignoring comments and strings."""
    depth = 0
    quote = None
    escaped = False
    comment = False
    for index in range(opening_brace, len(config)):
        char = config[index]
        if comment:
            if char == '\n':
                comment = False
            continue
        if quote:
            if escaped:
                escaped = False
            elif char == chr(92):
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char == '#':
            comment = True
        elif char in ('"', "'"):
            quote = char
        elif char == '{':
            depth += 1
        elif char == '}':
            depth -= 1
            if depth == 0:
                return index
    return -1


def _nginx_mask_privacy_defaults(config):
    """Migrate existing masks without touching their user-owned HTML."""
    config = re.sub(
        r'(?m)^([ \t]*try_files[ \t]+\$uri[ \t]+\$uri/)[ \t]+/index\.html[ \t]*;',
        r'\1 =404;', config or '')
    matches = list(re.finditer(r'(?m)^([ \t]*)server[ \t]*\{', config))
    for match in reversed(matches):
        end = _nginx_server_end(config, match.end() - 1)
        if end < 0:
            continue
        block = config[match.start():end]
        normalized, count = re.subn(
            r'(?m)^([ \t]*)server_tokens[ \t]+(?:on|off)[ \t]*;',
            r'\1server_tokens off;', block)
        if not count:
            line_end = normalized.find('\n') + 1
            if line_end == 0:
                line_end = len(normalized)
            normalized = (normalized[:line_end] + match.group(1)
                          + '    server_tokens off;\n' + normalized[line_end:])
        config = config[:match.start()] + normalized + config[end:]
    return config


def _apply_subscription_config_text(config, sub_path='sub', profile_title='',
                                    entries=(), remove=False,
                                    update_interval_hours=6):
    """Inject/replace/remove managed exact token locations in the last
    server block. Site hardening stays in place even when subscriptions are
    disabled; the administrator's index.html is never read or rewritten."""
    client_map = (
        '# === panel subscription client map (managed) ===\n'
        'map $http_user_agent $panel_subscription_suffix {\n'
        '    default "";\n'
        '    ~*Shadowrocket ".shadowrocket";\n'
        '}\n'
        '# === end panel subscription client map ===\n\n')
    config = _nginx_mask_privacy_defaults(config)
    # Remove the current and the pre-exact-location managed variants.
    cleaned = re.sub(r"\n[ \t]*# === panel subscription \(managed\) ===.*?"
                     r"# === end panel subscription block ===\n",
                     "", config, flags=re.S)
    cleaned = re.sub(
        r'\A# === panel subscription client map \(managed\) ===\n.*?'
        r'# === end panel subscription client map ===\n\n?',
        '', cleaned, flags=re.S)
    if remove:
        return cleaned
    index = cleaned.rstrip().rfind('}')
    if index == -1:
        raise RuntimeError('unexpected NGINX config shape')
    return (client_map + cleaned[:index]
            + _subscription_config_block(
                sub_path, profile_title, entries,
                update_interval_hours=update_interval_hours)
            + cleaned[index:])


def _apply_subscription_config(nginx_server, nginx_protocol, sub_settings,
                               entries=(), remove=False):
    """Apply the managed subscription location on the live mask (nginx -t
    validated by save_server_config, which reverts on failure). Skips the
    write when the live config already matches."""
    from managers.nginx_manager import NginxManager
    ssh = get_ssh(nginx_server)
    ssh.connect()
    try:
        nginx = NginxManager(ssh)
        config = nginx._get_server_config(nginx_protocol)
        new_config = _apply_subscription_config_text(
            config, sub_settings['path'],
            _subscription_profile_title(sub_settings.get('name')),
            entries=entries, remove=remove,
            update_interval_hours=sub_settings.get('update_interval_hours', 6))
        if new_config == config:
            return False
        return nginx.save_server_config(nginx_protocol, new_config)
    finally:
        ssh.disconnect()


def subscription_nginx_server(data, sub_settings):
    """The NGINX server chosen as the subscription file host, or None."""
    server_uid = sub_settings.get('server_uid')
    if not server_uid:
        return None
    for server in data.get('servers', []):
        if (server.get('uid') == server_uid
                and any(protocol_base(key) == 'nginx'
                        for key in (server.get('protocols') or {}))):
            return server
    return None


def _matching_connection_rows(data, server_id, protocol, client_id):
    from peer_accounting import _protocol_scope
    scope = _protocol_scope(protocol)
    return [
        conn for conn in data.get('user_connections', [])
        if conn.get('server_id') == server_id
        and _protocol_scope(conn.get('protocol')) == scope
        and conn.get('client_id') == client_id
    ]


async def _commit_batch_delete_finalization(server_id, server, protocol, client_ids,
                                             observed, quiescent, expected_links,
                                             actor):
    """Commit final usage for successfully deleted linked peers atomically."""
    from peer_accounting import _protocol_scope
    outcomes = {}
    async with DATA_LOCK:
        peer_lifecycle_lock.check_remote_fence()
        before = pathlib_read_data_bytes() if os.path.exists(DATA_FILE) else b''
        current = load_data()
        if server_id < 0 or server_id >= len(current.get('servers', [])):
            for cid in client_ids:
                outcomes[cid] = {'ok': False, 'code': 'ownership_changed',
                                  'error': 'Server disappeared during removal.'}
            return outcomes
        current_server = current['servers'][server_id]
        if traffic_server_identity(current_server) != traffic_server_identity(server):
            for cid in client_ids:
                outcomes[cid] = {'ok': False, 'code': 'ownership_changed',
                                  'error': 'Server identity changed during removal.'}
            return outcomes
        scope = _protocol_scope(protocol)
        now = time.time()
        operation_id = uuid.uuid4().hex
        matches_by_id = {}
        for cid in client_ids:
            matches = [
                conn for conn in current.get('user_connections', [])
                if conn.get('server_id') == server_id
                and _protocol_scope(conn.get('protocol')) == scope
                and conn.get('client_id') == cid
            ]
            expected = expected_links.get(cid) or []
            current_identity = sorted(
                (str(conn.get('id')), str(conn.get('user_id'))) for conn in matches)
            expected_identity = sorted(
                (str(item.get('id')), str(item.get('user_id'))) for item in expected)
            if (len(matches) != 1 or not expected
                    or current_identity != expected_identity):
                outcomes[cid] = {
                    'ok': False, 'code': 'ownership_changed',
                    'error': 'Connection ownership changed during removal.',
                }
                continue
            matches_by_id[cid] = matches[0]
        after = current
        accepted = {}
        for cid, conn in matches_by_id.items():
            observed_bytes = observed.get(cid)
            mode = 'delete_unverified' if observed_bytes is None else 'delete_finalized'
            try:
                accepted[cid] = finalize_connection_record(
                    after, conn, current_server, observed_bytes, now, mode,
                    operation_id, bool(quiescent.get(cid)))
            except Exception:
                logger.error('Batch peer accounting could not be prepared')
                for pending in matches_by_id:
                    outcomes[pending] = {
                        'ok': False, 'code': 'accounting_commit_failed',
                        'error': 'Could not finalize usage accounting for this connection.',
                    }
                return outcomes
        if accepted:
            intent = make_intent({
                'server_uid': current_server.get('uid'),
                'protocol': protocol,
                'client_ids': list(accepted),
            }, 'batch_remove')
            try:
                await asyncio.to_thread(
                    commit_finalize, DATA_FILE, operation_id, actor,
                    'peer_batch_remove', intent, before, after)
            except (TimeoutError, ConnectionError):
                raise
            except Exception:
                logger.error('Batch peer accounting commit failed')
                for cid in accepted:
                    outcomes[cid] = {
                        'ok': False, 'code': 'accounting_commit_failed',
                        'error': 'Could not persist usage accounting for this connection.',
                    }
                return outcomes
        for cid, accounting in accepted.items():
            outcomes[cid] = {'ok': True, 'accounting': accounting}
    return outcomes


@app.post('/api/servers/{server_id}/connections/batch', tags=["Connections"])
@serialize_peer_lifecycle
async def api_batch_connection_actions(request: Request, server_id: int,
                                        req: BatchConnectionActionRequest):
    """Apply one homogeneous action to up to 25 AWG peers as one batch.

    Supported only for AWG/AWG2/AWG3/AWG-legacy instances (including
    ``protocol__N``). Every response carries one ordered result per client_id;
    lifecycle admission failures keep their original 503 codes.
    """
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    action = (req.action or '').strip()
    if action not in PEER_BATCH_ACTIONS:
        return JSONResponse({'error': 'Action must be delete, enable or disable',
                             'code': 'invalid_batch_action'}, status_code=400)
    client_ids = list(req.client_ids or [])
    if not client_ids or len(client_ids) > PEER_BATCH_LIMIT:
        return JSONResponse({
            'error': f'client_ids must contain 1..{PEER_BATCH_LIMIT} items',
            'code': 'invalid_client_ids',
        }, status_code=400)
    if any(not isinstance(cid, str) or not cid.strip() or len(cid) > 256
           for cid in client_ids):
        return JSONResponse({'error': 'Invalid client ID',
                             'code': 'invalid_client_ids'}, status_code=400)
    if len(set(client_ids)) != len(client_ids):
        return JSONResponse({'error': 'Duplicate client IDs are not allowed',
                             'code': 'duplicate_client_ids'}, status_code=400)
    try:
        async with DATA_LOCK:
            data = load_data()
        if server_id < 0 or server_id >= len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        protocol = req.protocol or 'awg'
        base = protocol_base(protocol)
        if base not in AWG_PROTOCOLS:
            return JSONResponse({
                'error': 'Batch actions are supported only for AWG protocols; use single connection routes',
                'code': 'peer_batch_unsupported',
            }, status_code=400)
        if (not re.fullmatch(re.escape(base) + r'(?:__[1-9][0-9]*)?', protocol)
                or protocol not in (server.get('protocols') or {})):
            return JSONResponse({'error': 'Protocol instance not found',
                                 'code': 'protocol_not_found'}, status_code=404)
        actor = _actor_id(request, admin)
        ssh = None
        expected_links, ambiguous = {}, {}
        try:
            ssh = await asyncio.to_thread(get_ssh, server)
            await asyncio.to_thread(ssh.connect)
            async with DATA_LOCK:
                current = load_data()
            if (server_id < 0 or server_id >= len(current.get('servers', []))
                    or traffic_server_identity(current['servers'][server_id])
                    != traffic_server_identity(server)):
                return JSONResponse({
                    'error': 'Server identity changed; refresh the inventory',
                }, status_code=409)
            if action == 'delete':
                for cid in client_ids:
                    matches = _matching_connection_rows(
                        current, server_id, protocol, cid)
                    if len(matches) > 1:
                        ambiguous[cid] = (
                            'Several connections or owners reference this peer; '
                            'resolve the ownership ambiguity manually.')
                    elif len(matches) == 1:
                        expected_links[cid] = [{
                            'id': matches[0].get('id'),
                            'user_id': matches[0].get('user_id'),
                        }]
            manager = get_protocol_manager(ssh, protocol)
            outcome = await asyncio.to_thread(
                batch_peer_action, manager, protocol, action, client_ids,
                accounting_ids=set(expected_links), rejected_ids=ambiguous)
        finally:
            if ssh is not None:
                try:
                    ssh.disconnect()
                except Exception:
                    logger.warning('Batch peer action disconnect failed')
        results = outcome['results']
        if action == 'delete':
            observed = outcome.get('observed') or {}
            quiescent = outcome.get('quiescent') or {}
            to_finalize = [
                item['client_id'] for item in results
                if item.get('status') == 'success'
                and item.get('client_id') in expected_links
            ]
            final_outcomes = {}
            if to_finalize:
                final_outcomes = await _commit_batch_delete_finalization(
                    server_id, server, protocol, to_finalize, observed,
                    quiescent, expected_links, actor)
            for item in results:
                if item.get('status') != 'success':
                    continue
                cid = item.get('client_id')
                if cid in expected_links:
                    final = final_outcomes.get(cid) or {
                        'ok': False, 'code': 'accounting_commit_failed',
                        'error': 'Usage accounting was not finalized.',
                    }
                    if final.get('ok'):
                        item['finalized'] = True
                        item['accounting'] = final.get('accounting')
                    else:
                        item['status'] = 'uncertain'
                        item['code'] = final.get('code') or 'accounting_commit_failed'
                        item['error'] = (final.get('error')
                                          or 'Could not finalize usage accounting.')
                else:
                    item['finalized'] = False
        _invalidate_ip_status(server.get('uid') or f'#{server_id}')
        return {'results': results}
    except (TimeoutError, ConnectionError,
            peer_lifecycle_lock.PeerLifecycleBusy,
            peer_lifecycle_lock.PeerLifecycleUncertain):
        raise
    except Exception:
        logger.exception('Error in batch connection action')
        return JSONResponse({'error': 'Batch connection action failed',
                             'code': 'peer_batch_failed'}, status_code=500)


def _cached_subscription_url(user, settings):
    """Never turn a stale path or a previous token into a QR code."""
    url = user.get('sub_url')
    token = user.get('sub_token')
    if not isinstance(url, str) or not re.fullmatch(r'[0-9a-f]{32}', str(token)):
        return None
    path = re.escape(settings['path'])
    if re.fullmatch(rf'https://[a-zA-Z0-9.-]+(?::[0-9]+)?/{path}/{token}', url):
        return url
    return None


def ensure_subscription_token(user):
    token = user.get('sub_token')
    if not token or not re.fullmatch(r'[0-9a-f]{32}', str(token)):
        token = secrets.token_hex(16)
        user['sub_token'] = token
    return token


def _subscription_mask_domain(nginx_server):
    """Read only metadata (config as fallback), never the full service status:
    container, version and certbot checks are irrelevant to a public URL."""
    try:
        from managers.nginx_manager import NginxManager
        protocol = next(key for key in (nginx_server.get('protocols') or {})
                        if protocol_base(key) == 'nginx')
        ssh = get_ssh(nginx_server)
        ssh.connect()
        try:
            nginx = NginxManager(ssh, protocol)
            domain = (nginx._read_metadata() or {}).get('domain')
            if not domain:
                domain = nginx._parse_domain(nginx._get_server_config(protocol))
            return domain
        finally:
            ssh.disconnect()
    except Exception:
        logger.warning("subscription mask domain lookup failed", exc_info=True)
        return None


def amneziawg_share_link(config_text, name):
    """`amneziawg://<base64url of the wg-quick config>#name`, the AmneziaWG
    share link YPtun reads: it decodes the body and hands the whole config
    to its core. Not a standard scheme, which is why it is opt-in."""
    payload = base64.urlsafe_b64encode(
        config_text.strip().encode('utf-8')).decode('ascii').rstrip('=')
    return f'amneziawg://{payload}#{urllib.parse.quote(name)}'


def _subscription_carries(data, protocol):
    """Whether subscriptions carry connections of this protocol: Xray and
    NaiveProxy always, AmneziaWG when the admin opted in (not every client
    understands those links)."""
    base = protocol_base(protocol or '')
    if base in ('xray', 'naive'):
        return True
    return base in AWG_PROTOCOLS and subscription_settings(data)['include_awg']


def _subscription_user_targets(data, user):
    """[(server, [connection, ...])] for the user's connections a
    subscription carries."""
    groups = {}
    for conn in data.get('user_connections', []):
        if conn.get('user_id') != user.get('id'):
            continue
        if not _subscription_carries(data, conn.get('protocol')):
            continue
        server_id = conn.get('server_id')
        if isinstance(server_id, int) and 0 <= server_id < len(data.get('servers', [])):
            groups.setdefault(server_id, []).append(conn)
    return [(data['servers'][server_id], conns)
            for server_id, conns in groups.items()]


def _subscription_connection_link(ssh, server, conn, instance_names,
                                  build_context=None):
    """One connection as the subscription carries it, or None when the panel
    has nothing to hand out for it. A build context shares immutable instance
    snapshots across users, never across rebuilds."""
    protocol = conn['protocol']
    base = protocol_base(protocol)
    proto_info = server.get('protocols', {}).get(protocol, {})
    port = proto_info.get('port', 443 if base in ('xray', 'naive') else 55424)
    pub_host, pub_port = protocol_public_endpoint(server, protocol)
    # An AmneziaWG config follows the instance's WARP link the way it did
    # when the connection was created: the budget MTU, no IPv6 resolver
    # through warp0.
    if base in AWG_PROTOCOLS:
        warp_ctx = (build_context.warp_context(server, protocol, srv_warp_ctx)
                    if build_context is not None else srv_warp_ctx(server, protocol))
        extra = {'warp_ctx': warp_ctx}
    else:
        extra = protocol_link_kwargs(server, protocol)
    manager = (build_context.manager(ssh, server, protocol, get_protocol_manager)
               if build_context is not None else get_protocol_manager(ssh, protocol))
    config = _manager_call(
        manager, 'get_client_config', protocol, conn.get('client_id'), pub_host, port,
        public_port=pub_port, **extra)
    if not config:
        return None
    # The link fragment is what the user sees in their client: "server ·
    # instance". The panel-side connection name is the admin's private note
    # and must not leak into the subscription.
    instance_name = (proto_info.get('custom_name')
                     or instance_names.get(protocol)
                     or protocol_display_name(protocol))
    entry_name = (f"{server.get('name') or server.get('host')}"
                  f" · {instance_name}")
    if base in AWG_PROTOCOLS:
        # AmneziaWG travels as its wg-quick config
        return amneziawg_share_link(config, entry_name)
    fragment = urllib.parse.quote(entry_name)
    return (config.rpartition('#')[0] + '#' + fragment
            if '#' in config
            else config + '#' + fragment)


def shadowrocket_naive_link(link):
    """Convert a NaiveProxy URI to Shadowrocket's HTTP/2 share-link form.

    Shadowrocket base64-encodes the complete ``user:pass@host:port`` authority,
    rather than accepting the literal credentials used by ``naive+https://``.
    Keep the original percent escapes intact so reserved characters in the
    credentials remain unambiguous after Shadowrocket decodes the authority.
    """
    parts = urllib.parse.urlsplit(link)
    if parts.scheme != 'naive+https':
        return link
    authority = base64.b64encode(parts.netloc.encode('utf-8')).decode('ascii')
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    # sing-box rejects CONNECT without Naive's Padding header. Shadowrocket
    # enables that header through padding=1; explicit peer/ALPN also preserve
    # the TLS and HTTP/2 semantics of the original naive+https link.
    for key, value in (('peer', parts.hostname), ('alpn', 'h2,http/1.1'),
                       ('padding', '1')):
        if value and key not in dict(query):
            query.append((key, value))
    return urllib.parse.urlunsplit((
        'http2', authority.rstrip('='), '',
        urllib.parse.urlencode(query, safe=',/'), parts.fragment))


def push_user_subscription(data, user, sub_settings, nginx_server,
                           build_context=None, file_batch=None, connection_groups=None):
    """Build one user's two base64 representations. With a file batch the
    mask is touched once per rebuild; without it retain the single-user API."""
    from managers.nginx_manager import NginxManager
    token = ensure_subscription_token(user)
    links = []
    errors = []
    if connection_groups is None:
        connection_groups = _subscription_user_targets(data, user)
    for server, conns in connection_groups:
        instance_names = server_protocol_names(server)
        try:
            ssh = get_ssh(server)
            ssh.connect()
            try:
                for conn in conns:
                    try:
                        link = _subscription_connection_link(
                            ssh, server, conn, instance_names,
                            build_context=build_context)
                    except Exception as e:
                        # A connection the panel cannot build (a peer that
                        # is gone, a client without a stored key) must not
                        # take the user's other links on this server with it.
                        errors.append(f"{server.get('host')}: {e}")
                        continue
                    if link:
                        links.append(link)
            finally:
                ssh.disconnect()
        except Exception as e:
            errors.append(f"{server.get('host')}: {e}")
    if not links:
        raise RuntimeError('no links collected: '
                           + ('; '.join(errors) or 'no connections to carry'))
    payload = base64.b64encode('\n'.join(links).encode()).decode()
    # Shadowrocket imports NaiveProxy as HTTP/2, while other clients use the
    # explicit naive+https scheme. Keep one public token and let the NGINX mask
    # select this alternate representation by User-Agent.
    shadowrocket_links = [shadowrocket_naive_link(link) for link in links]
    shadowrocket_payload = base64.b64encode(
        '\n'.join(shadowrocket_links).encode()).decode()
    sub_dir = f"{NginxManager.HTML_DIR}/{sub_settings['path']}"
    remote_path = f"{sub_dir}/{token}"
    if file_batch is not None:
        unchanged = file_batch.stage(token, payload, shadowrocket_payload)
        return token, len(links), errors, unchanged
    files = ((remote_path, payload),
             (remote_path + '.shadowrocket', shadowrocket_payload))
    ssh = get_ssh(nginx_server)
    ssh.connect()
    try:
        # Skip each write when the served file is already current: the
        # periodic auto-push runs this for every user around the clock.
        stale = []
        for path, content in files:
            out, _, _ = ssh.run_sudo_command(f"cat {shlex.quote(path)} 2>/dev/null")
            if (out or '').strip() != content:
                stale.append((path, content))
        if not stale:
            return token, len(links), errors, True
        ssh.run_sudo_command(f"mkdir -p {shlex.quote(sub_dir)}")
        for path, content in stale:
            # Served by the nginx worker (non-root in the container): must stay
            # readable by that service; this is the deliberately "mask" file.
            ssh.upload_file_sudo(content, path, mode=0o644)
    finally:
        ssh.disconnect()
    return token, len(links), errors, False


_SUBSCRIPTION_BUILD_LOCK = threading.Lock()


def _subscription_nginx_key(server):
    return next((key for key in (server.get('protocols') or {})
                 if protocol_base(key) == 'nginx'), None)


def _subscription_result_row(user, original_token, server_uid):
    return {'user_id': user.get('id'), 'original_token': original_token,
            'server_uid': server_uid,
            'sub_token': user.get('sub_token'), 'sub_url': user.get('sub_url')}


def _persist_subscription_results(results):
    """Merge only token/URL fields into the latest document. A token reset
    or host switch during SSH work wins the compare-and-swap check."""
    rows = [row for row in results if row.get('user_id')]
    if not rows:
        return 0
    from peer_recovery import STATE_FILE_LOCK
    with STATE_FILE_LOCK:
        latest = load_data()
        server_uid = subscription_settings(latest)['server_uid']
        users = {user.get('id'): user for user in latest.get('users', [])}
        changed = 0
        for row in rows:
            if row.get('server_uid') != server_uid:
                continue
            user = users.get(row['user_id'])
            if user is None or user.get('sub_token') != row.get('original_token'):
                continue
            before = (user.get('sub_token'), user.get('sub_url'))
            token, url = row.get('sub_token'), row.get('sub_url')
            if token:
                user['sub_token'] = token
            else:
                user.pop('sub_token', None)
            if url:
                user['sub_url'] = url
            else:
                user.pop('sub_url', None)
            if before != (user.get('sub_token'), user.get('sub_url')):
                changed += 1
        if changed:
            save_data(latest)
        return changed


def _open_subscription_batch(nginx_server, sub_settings):
    from managers.nginx_manager import NginxManager
    from subscription_runtime import SubscriptionFileBatch
    ssh = get_ssh(nginx_server)
    ssh.connect()
    try:
        sub_dir = f"{NginxManager.HTML_DIR}/{sub_settings['path']}"
        return ssh, SubscriptionFileBatch(ssh, sub_dir)
    except Exception:
        ssh.disconnect()
        raise


def auto_push_subscriptions(data, user_ids=None):
    """Best-effort targeted rebuild. A full run also prunes stale tokens;
    targeted runs never remove files belonging to temporarily failing users."""
    if not _SUBSCRIPTION_BUILD_LOCK.acquire(blocking=False):
        logger.info('subscription auto-push skipped: another rebuild is running')
        return {'status': 'busy'}
    try:
        if user_ids is None:
            data = load_data()
        return _auto_push_subscriptions_locked(data, user_ids)
    finally:
        _SUBSCRIPTION_BUILD_LOCK.release()


def _auto_push_subscriptions_locked(data, user_ids):
    started = time.monotonic()
    ssh = None
    try:
        sub_settings = subscription_settings(data)
        if not sub_settings['enabled']:
            logger.debug("subscription auto-push skipped: disabled")
            return {'status': 'disabled'}
        nginx_server = subscription_nginx_server(data, sub_settings)
        if nginx_server is None:
            logger.warning("subscription auto-push skipped: no NGINX host selected")
            return {'status': 'error', 'error': 'no_nginx'}
        domain_started = time.monotonic()
        domain = _subscription_mask_domain(nginx_server)
        domain_seconds = time.monotonic() - domain_started
        users_by_id = {u.get('id'): u for u in data.get('users', [])}
        users = (users_by_id.values() if user_ids is None else
                 (users_by_id[uid] for uid in dict.fromkeys(user_ids) if uid in users_by_id))
        targets = [(user, _subscription_user_targets(data, user)) for user in users]
        full_sync = user_ids is None
        batch = None
        if full_sync or any(groups for _, groups in targets):
            ssh, batch = _open_subscription_batch(nginx_server, sub_settings)
        from subscription_runtime import SubscriptionBuildContext
        context = SubscriptionBuildContext()
        valid_tokens = set()
        results = []
        updated = 0
        failed = []
        partial = []
        links_started = time.monotonic()
        for user, groups in targets:
            original_token = user.get('sub_token')
            if not groups:
                user.pop('sub_url', None)
                results.append(_subscription_result_row(user, original_token, sub_settings['server_uid']))
                continue
            token = ensure_subscription_token(user)
            if full_sync:
                # Preserve the last working file when this rebuild fails.
                valid_tokens.add(token)
            try:
                token, count, errors, unchanged = push_user_subscription(
                    data, user, sub_settings, nginx_server,
                    build_context=context, file_batch=batch, connection_groups=groups)
                eligible = sum(len(conns) for _, conns in groups)
                if errors or count < eligible:
                    partial.append(user.get('id'))
                    logger.warning('subscription auto-push partial for %s: %d/%d links, %s',
                                   user.get('username'), count, eligible,
                                   '; '.join(errors) or 'missing config')
                if domain:
                    user['sub_url'] = (f"https://{domain}/{sub_settings['path']}/"
                                       f"{token}")
                if not unchanged:
                    updated += 1
            except Exception as e:
                failed.append(user.get('id'))
                logger.warning("subscription auto-push failed for %s: %s",
                               user.get('username'), e)
            results.append(_subscription_result_row(user, original_token, sub_settings['server_uid']))
        links_seconds = time.monotonic() - links_started
        commit_started = time.monotonic()
        committed = (batch.commit(valid_tokens if full_sync else None)
                     if batch is not None else {'changed': 0, 'removed': 0})
        commit_seconds = time.monotonic() - commit_started
        _persist_subscription_results(results)
        config_started = time.monotonic()
        nginx_key = _subscription_nginx_key(nginx_server)
        if nginx_key:
            try:
                _apply_subscription_config(
                    nginx_server, nginx_key, sub_settings,
                    entries=_subscription_config_entries(data))
            except Exception:
                logger.warning("subscription userinfo refresh failed", exc_info=True)
        config_seconds = time.monotonic() - config_started
        logger.info(
            'subscription auto-push timing: total=%.2fs domain=%.2fs links=%.2fs '
            'commit=%.2fs nginx=%.2fs users=%d updated=%d changed_files=%d '
            'removed_files=%d failed=%d',
            time.monotonic() - started, domain_seconds, links_seconds,
            commit_seconds, config_seconds, len(targets), updated,
            committed['changed'], committed['removed'], len(failed))
        return {'status': 'success', 'updated': updated, 'failed_users': failed,
                'domain': domain, 'partial_users': partial, **committed}
    except Exception as e:
        logger.warning('subscription auto-push failed: %s', e, exc_info=True)
        return {'status': 'error', 'error': str(e)}
    finally:
        if ssh is not None:
            ssh.disconnect()


class _SubscriptionsDisabled(RuntimeError):
    pass


def push_all_subscriptions():
    # Pruning uses the complete token set. A snapshot taken before waiting
    # can remove a newly issued file or restore a revoked one.
    with _SUBSCRIPTION_BUILD_LOCK:
        return _push_all_subscriptions(load_data())


def _push_all_subscriptions(data):
    started = time.monotonic()
    sub_settings = subscription_settings(data)
    if not sub_settings['enabled']:
        raise _SubscriptionsDisabled('Subscriptions are disabled')
    nginx_server = subscription_nginx_server(data, sub_settings)
    if nginx_server is None:
        raise ValueError('No NGINX server selected for subscriptions')
    domain_started = time.monotonic()
    domain = _subscription_mask_domain(nginx_server)
    domain_seconds = time.monotonic() - domain_started
    pushed, errors, results = [], [], []
    valid_tokens = set()
    original_tokens = {user.get('id'): user.get('sub_token')
                       for user in data.get('users', [])}
    for user in data.get('users', []):
        if _subscription_user_targets(data, user):
            valid_tokens.add(ensure_subscription_token(user))
    ssh, batch = _open_subscription_batch(nginx_server, sub_settings)
    try:
        from subscription_runtime import SubscriptionBuildContext
        context = SubscriptionBuildContext()
        links_started = time.monotonic()
        for user in data.get('users', []):
            original_token = original_tokens.get(user.get('id'))
            if not _subscription_user_targets(data, user):
                user.pop('sub_url', None)
                results.append(_subscription_result_row(user, original_token, sub_settings['server_uid']))
                continue
            try:
                token, count, user_errors, unchanged = push_user_subscription(
                    data, user, sub_settings, nginx_server,
                    build_context=context, file_batch=batch)
                errors.extend(f"{user.get('username')}: {text}" for text in user_errors)
                url = (f"https://{domain}/{sub_settings['path']}/{token}"
                       if domain else None)
                if url:
                    user['sub_url'] = url
                pushed.append({
                    'username': user.get('username'), 'token': token, 'links': count,
                    'unchanged': unchanged, 'url': url,
                    'shadowrocket_url': url + '.shadowrocket' if url else None,
                })
            except Exception as e:
                errors.append(f"{user.get('username')}: {e}")
            results.append(_subscription_result_row(user, original_token, sub_settings['server_uid']))
        links_seconds = time.monotonic() - links_started
        commit_started = time.monotonic()
        committed = batch.commit(valid_tokens)
        commit_seconds = time.monotonic() - commit_started
    finally:
        ssh.disconnect()
    _persist_subscription_results(results)
    config_started = time.monotonic()
    try:
        nginx_key = _subscription_nginx_key(nginx_server)
        if nginx_key:
            _apply_subscription_config(
                nginx_server, nginx_key, sub_settings,
                entries=_subscription_config_entries(data))
    except Exception as e:
        logger.warning("subscription NGINX config refresh failed", exc_info=True)
        raise RuntimeError(f'Could not update NGINX subscription config: {e}') from e
    config_seconds = time.monotonic() - config_started
    duration = time.monotonic() - started
    logger.info(
        'subscription manual rebuild timing: total=%.2fs domain=%.2fs links=%.2fs '
        'commit=%.2fs nginx=%.2fs users=%d errors=%d changed_files=%d removed_files=%d',
        duration, domain_seconds, links_seconds, commit_seconds, config_seconds,
        len(data.get('users', [])), len(errors), committed['changed'],
        committed['removed'])
    return {'pushed': pushed, 'errors': errors,
            'path': sub_settings['path'], 'domain': domain,
            'changed_files': committed['changed'],
            'removed_files': committed['removed'],
            'duration_seconds': round(duration, 3)}


def _subscription_prune_stale_files(data, nginx_server, sub_settings,
                                    valid_tokens):
    """Remove subscription files of users that no longer exist (deleting a
    user does not walk the mask's html root)."""
    from managers.nginx_manager import NginxManager
    sub_dir = f"{NginxManager.HTML_DIR}/{sub_settings['path']}"
    ssh = get_ssh(nginx_server)
    ssh.connect()
    try:
        out, _, code = ssh.run_sudo_command(
            f"ls -1 {shlex.quote(sub_dir)} 2>/dev/null")
        if code != 0 or not (out or '').strip():
            return
        stale = []
        for name in out.strip().split('\n'):
            name = name.strip()
            match = re.fullmatch(r'([0-9a-f]{32})(?:\.shadowrocket)?', name)
            if match and match.group(1) not in valid_tokens:
                stale.append(name)
        for name in stale:
            ssh.run_sudo_command(f"rm -f {shlex.quote(f'{sub_dir}/{name}')}")
        if stale:
            logger.info("removed %d stale subscription files", len(stale))
    finally:
        ssh.disconnect()


def _remove_subscription_files(nginx_server, sub_settings, token):
    """Remove both representations of one previously issued token."""
    if not re.fullmatch(r'[0-9a-f]{32}', str(token or '')):
        return
    from managers.nginx_manager import NginxManager
    sub_dir = f"{NginxManager.HTML_DIR}/{sub_settings['path']}"
    paths = (f"{sub_dir}/{token}", f"{sub_dir}/{token}.shadowrocket")
    ssh = get_ssh(nginx_server)
    ssh.connect()
    try:
        ssh.run_sudo_command('rm -f ' + ' '.join(shlex.quote(path) for path in paths))
    finally:
        ssh.disconnect()


class SubscriptionSettingsRequest(BaseModel):
    enabled: bool = False
    server_uid: Optional[str] = None
    path: Optional[str] = None
    name: Optional[str] = None
    include_awg: bool = False
    update_interval_hours: int = Field(6, ge=0, le=8760, strict=True)


@app.get('/api/subscription/status', tags=["Settings"])
def api_subscription_status(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    sub_settings = subscription_settings(data)
    nginx_server = (subscription_nginx_server(data, sub_settings)
                    if sub_settings['enabled'] else None)
    domain = _subscription_mask_domain(nginx_server) if nginx_server is not None else None
    urls = []
    if nginx_server is not None:
        prefix = f"https://{domain or '<mask-domain>'}/{sub_settings['path']}/"
        for user in data.get('users', []):
            token = user.get('sub_token')
            if token and _subscription_user_targets(data, user):
                urls.append({'username': user.get('username'),
                             'url': prefix + token,
                             'shadowrocket_url': prefix + token + '.shadowrocket'})
    return {**sub_settings, 'domain': domain, 'urls': urls}


@app.post('/api/settings/subscription', tags=["Settings"])
def api_subscription_settings_save(request: Request, req: SubscriptionSettingsRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    # The settings write replaces the whole document, including user tokens.
    with _SUBSCRIPTION_BUILD_LOCK:
        return _save_subscription_settings_locked(req)


def _save_subscription_settings_locked(req):
    try:
        data = load_data()
        sub_path = normalize_subscription_path(req.path)
        sub_name = normalize_subscription_name(req.name)
        old = subscription_settings(data)
        if req.enabled:
            probe = subscription_nginx_server(
                data, {'enabled': True, 'server_uid': req.server_uid})
            if probe is None:
                return JSONResponse(
                    {'error': 'Select a server with NGINX installed'}, status_code=400)
        settings = data.setdefault('settings', {}).setdefault('subscription', {})
        settings['enabled'] = req.enabled
        settings['server_uid'] = req.server_uid
        settings.pop('server_id', None)  # legacy index format
        settings['path'] = sub_path
        settings['name'] = sub_name
        settings['include_awg'] = req.include_awg
        settings['update_interval_hours'] = req.update_interval_hours
        if old['server_uid'] != req.server_uid:
            # The path and token can still match a URL hosted by the old mask.
            for user in data.get('users', []):
                user.pop('sub_url', None)
        save_data(data)
        result = {'status': 'success', 'enabled': req.enabled, 'path': sub_path,
                  'pushed': [], 'errors': []}
        if req.enabled:
            outcome = _push_all_subscriptions(data)
            result['pushed'] = outcome['pushed']
            result['errors'] = outcome['errors']
            result['domain'] = outcome.get('domain')
        elif old['enabled']:
            old_server = subscription_nginx_server(data, {'server_uid': old['server_uid']})
            nginx_key = next((key for key in (old_server.get('protocols') or {})
                              if protocol_base(key) == 'nginx'), None) \
                if old_server is not None else None
            if nginx_key:
                # Strip the managed location the previous configuration added
                # and stop serving the files entirely.
                _apply_subscription_config(old_server, nginx_key,
                                           subscription_settings(data),
                                           remove=True)
                try:
                    from managers.nginx_manager import NginxManager
                    ssh = get_ssh(old_server)
                    ssh.connect()
                    try:
                        ssh.run_sudo_command(
                            f"rm -rf {shlex.quote(NginxManager.HTML_DIR + '/' + old['path'])}")
                    finally:
                        ssh.disconnect()
                except Exception:
                    logger.warning("subscription file cleanup failed", exc_info=True)
            results = []
            for user in data.get('users', []):
                original_token = user.get('sub_token')
                user.pop('sub_url', None)
                results.append(_subscription_result_row(user, original_token, req.server_uid))
            _persist_subscription_results(results)
        return result
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        logger.exception("subscription settings save failed")
        return JSONResponse({'error': str(e)}, status_code=500)


class SubscriptionPushRequest(BaseModel):
    background: bool = False


_SUBSCRIPTION_PUSH_JOBS = {}
_SUBSCRIPTION_PUSH_JOBS_LOCK = threading.Lock()


def _update_subscription_push_job(job_id, **fields):
    with _SUBSCRIPTION_PUSH_JOBS_LOCK:
        job = _SUBSCRIPTION_PUSH_JOBS.get(job_id)
        if job is not None:
            job.update(fields)


def _run_subscription_push_job(job_id):
    _update_subscription_push_job(job_id, status='running')
    try:
        outcome = push_all_subscriptions()
        _update_subscription_push_job(job_id, status='success', result=outcome)
    except Exception as e:
        logger.exception('background subscription push failed')
        _update_subscription_push_job(job_id, status='failed', error=str(e))


def _start_subscription_push_job():
    now = time.time()
    with _SUBSCRIPTION_PUSH_JOBS_LOCK:
        for job in _SUBSCRIPTION_PUSH_JOBS.values():
            if job['status'] in ('queued', 'running'):
                return dict(job)
        # Bounded in-memory history; active jobs are never evicted.
        for job_id, job in list(_SUBSCRIPTION_PUSH_JOBS.items()):
            if now - job['created_at'] > 86400:
                _SUBSCRIPTION_PUSH_JOBS.pop(job_id, None)
        job_id = uuid.uuid4().hex
        job = {'job_id': job_id, 'status': 'queued', 'created_at': now}
        _SUBSCRIPTION_PUSH_JOBS[job_id] = job
    threading.Thread(target=_run_subscription_push_job, args=(job_id,),
                     daemon=True, name='subscription-manual-push').start()
    return dict(job)


@app.post('/api/subscription/push', tags=["Settings"])
def api_subscription_push(request: Request,
                          req: SubscriptionPushRequest = SubscriptionPushRequest()):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        if req.background:
            if not subscription_settings(load_data())['enabled']:
                return JSONResponse({'error': 'Subscriptions are disabled'}, status_code=409)
            return _start_subscription_push_job()
        outcome = push_all_subscriptions()
        return {'status': 'success', **outcome}
    except _SubscriptionsDisabled as e:
        return JSONResponse({'error': str(e)}, status_code=409)
    except ValueError as e:
        return JSONResponse({'error': str(e)}, status_code=400)
    except Exception as e:
        logger.exception("subscription push failed")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/subscription/push/{job_id}', tags=["Settings"])
def api_subscription_push_status(request: Request, job_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    with _SUBSCRIPTION_PUSH_JOBS_LOCK:
        job = _SUBSCRIPTION_PUSH_JOBS.get(job_id)
        if job is None:
            return JSONResponse({'error': 'Job not found'}, status_code=404)
        result = dict(job)
    outcome = result.pop('result', None)
    if outcome:
        result.update(outcome)
    result.pop('created_at', None)
    return result


@app.post('/api/users/{user_id}/subscription/rebuild', tags=["Users"])
def api_user_subscription_rebuild(request: Request, user_id: str):
    """Refresh only this user's files, without revoking an issued URL."""
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    # Read the token only after excluding resets, not before waiting for SSH.
    if not _SUBSCRIPTION_BUILD_LOCK.acquire(blocking=False):
        return JSONResponse({'error': 'Subscription build busy', 'code': 'busy'}, status_code=409)
    try:
        return _rebuild_user_subscription_locked(user_id)
    finally:
        _SUBSCRIPTION_BUILD_LOCK.release()


def _rebuild_user_subscription_locked(user_id):
    data = load_data()
    user = next((u for u in data.get('users', []) if u.get('id') == user_id), None)
    if user is None:
        return JSONResponse({'error': 'User not found'}, status_code=404)
    settings = subscription_settings(data)
    if (not settings['enabled'] or subscription_nginx_server(data, settings) is None
            or not _subscription_user_targets(data, user)):
        return JSONResponse({'error': 'No subscription available'}, status_code=409)

    outcome = _auto_push_subscriptions_locked(data, [user_id])
    if (outcome['status'] != 'success' or outcome.get('failed_users') or not outcome.get('domain')):
        return JSONResponse({'error': 'Subscription build failed'}, status_code=502)

    # A reset during SSH work wins the token compare-and-swap. Never return
    # the stale snapshot's link when the new file was not adopted.
    latest = load_data()
    current = next((u for u in latest.get('users', []) if u.get('id') == user_id), None)
    token = user.get('sub_token')
    url = f"https://{outcome['domain']}/{settings['path']}/{token}"
    if (not current or _cached_subscription_url(current, settings) != url
            or subscription_settings(latest) != settings or not _subscription_user_targets(latest, current)):
        return JSONResponse({'error': 'Subscription changed during rebuild'}, status_code=409)
    return {'status': 'success', 'url': url, 'partial': bool(outcome.get('partial_users'))}


@app.post('/api/users/{user_id}/subscription/reset', tags=["Settings"])
def api_subscription_reset(request: Request, user_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if not _SUBSCRIPTION_BUILD_LOCK.acquire(blocking=False):
        return JSONResponse({'error': 'Subscription build busy', 'code': 'busy'}, status_code=409)
    try:
        data = load_data()
        sub_settings = subscription_settings(data)
        nginx_server = subscription_nginx_server(data, sub_settings)
        if nginx_server is None:
            return JSONResponse({'error': 'Subscriptions are disabled'},
                                status_code=409)
        user = next((u for u in data.get('users', []) if u.get('id') == user_id), None)
        if not user:
            return JSONResponse({'error': 'User not found'}, status_code=404)
        _remove_subscription_files(nginx_server, sub_settings, user.get('sub_token'))
        user['sub_token'] = secrets.token_hex(16)  # force a fresh token
        token, count, errors, _ = push_user_subscription(data, user, sub_settings,
                                                         nginx_server)
        save_data(data)
        domain = _subscription_mask_domain(nginx_server)
        url = (f"https://{domain}/{sub_settings['path']}/{token}"
               if domain else None)
        if url:
            user['sub_url'] = url
        save_data(data)
        return {'status': 'success', 'token': token, 'links': count,
                'url': url, 'errors': errors}
    except Exception as e:
        logger.exception("subscription token reset failed")
        return JSONResponse({'error': str(e)}, status_code=500)
    finally:
        _SUBSCRIPTION_BUILD_LOCK.release()


# Settings keys that must never reach a read-only support session: reusable
# secrets (bot/API credentials, SMTP password, DNS provider token, TLS private
# key). Admin sees them; support gets the structure with the values blanked.
SUPPORT_HIDDEN_SETTINGS = (
    ('telegram', 'token'), ('mail', 'password'), ('duckdns', 'token'),
    ('sync', 'remnawave_api_key'), ('ssl', 'key_text'),
)


def redact_settings_for_support(settings):
    """Copy of settings with reusable secrets blanked for the support role."""
    result = copy_module.deepcopy(settings)
    for section, key in SUPPORT_HIDDEN_SETTINGS:
        block = result.get(section)
        if isinstance(block, dict) and key in block:
            block[key] = ''
    return result


@app.get('/api/settings', tags=["Settings"])
def api_get_settings(request: Request):
    actor = _check_admin(request)
    if not actor:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    settings = dict(data.get('settings', {}))
    # API-токен cheburcheck — только на запись: из общего ответа настроек он
    # вырезается, иначе утекает в каждый GET /api/settings.
    cb = settings.get('cheburcheck')
    if isinstance(cb, dict) and 'api_token' in cb:
        settings['cheburcheck'] = {k: v for k, v in cb.items()
                                   if k != 'api_token'}
    if not isinstance(actor, dict) or actor.get('role') != 'admin':
        settings = redact_settings_for_support(settings)
    return settings


@app.get('/api/settings/tunnels/status', tags=["Settings"])
def api_tunnels_status(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return {
        'local_server': get_panel_local_url(request),
        'cloudflare': get_tunnel_status('cloudflare'),
        'ngrok': get_tunnel_status('ngrok'),
        'warp': get_warp_status(),
    }


@app.post('/api/settings/tunnels/{provider}/install', tags=["Settings"])
async def api_tunnel_install(request: Request, provider: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if provider not in TUNNEL_RUNTIMES:
        return JSONResponse({'error': 'Unsupported tunnel provider'}, status_code=400)
    try:
        await asyncio.to_thread(install_tunnel_binary, provider)
        return get_tunnel_status(provider)
    except Exception as e:
        logger.exception(f"Error installing {provider} tunnel")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/settings/tunnels/{provider}/start', tags=["Settings"])
async def api_tunnel_start(request: Request, provider: str, payload: TunnelStartRequest = TunnelStartRequest()):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if provider not in TUNNEL_RUNTIMES:
        return JSONResponse({'error': 'Unsupported tunnel provider'}, status_code=400)
    try:
        local_url = get_panel_tunnel_target_url()
        await asyncio.to_thread(start_tunnel, provider, local_url, payload.authtoken or '')
        status = await wait_for_tunnel_url(provider)
        if not status.get('running'):
            return JSONResponse({'error': status.get('last_error') or 'Tunnel process stopped'}, status_code=500)
        return status
    except Exception as e:
        logger.exception(f"Error starting {provider} tunnel")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/settings/tunnels/{provider}/stop', tags=["Settings"])
async def api_tunnel_stop(request: Request, provider: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if provider not in TUNNEL_RUNTIMES:
        return JSONResponse({'error': 'Unsupported tunnel provider'}, status_code=400)
    try:
        await asyncio.to_thread(stop_tunnel, provider)
        return get_tunnel_status(provider)
    except Exception as e:
        logger.exception(f"Error stopping {provider} tunnel")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.delete('/api/settings/tunnels/{provider}', tags=["Settings"])
async def api_tunnel_delete(request: Request, provider: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    if provider not in TUNNEL_RUNTIMES:
        return JSONResponse({'error': 'Unsupported tunnel provider'}, status_code=400)
    try:
        await asyncio.to_thread(delete_tunnel_binary, provider)
        return get_tunnel_status(provider)
    except Exception as e:
        logger.exception(f"Error deleting {provider} tunnel")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/settings/warp/connect', tags=["Settings"])
async def api_warp_connect(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await asyncio.to_thread(enable_warp)
    except Exception as e:
        logger.exception("Error connecting Cloudflare WARP")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.post('/api/settings/warp/disconnect', tags=["Settings"])
async def api_warp_disconnect(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        return await asyncio.to_thread(disable_warp)
    except Exception as e:
        logger.exception("Error disconnecting Cloudflare WARP")
        return JSONResponse({'error': str(e)}, status_code=500)


# @app.post('/api/settings/save')
# async def api_save_settings(request: Request, body: SaveSettingsRequest):
#     _check_admin(request)
#     data = load_data()
#     data['settings'] = body.dict()
#     save_data(data)
    
#     # Trigger sync if enabled
#     if body.sync.remnawave_sync_users:
#         await sync_users_with_remnawave(data)
#         save_data(data)
        
#     return {'status': 'success'}

@app.post('/api/settings/save', tags=["Settings"])
async def save_settings(request: Request, payload: SaveSettingsRequest):
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    async with DATA_LOCK:
        return await _save_settings(request, payload)


async def _save_settings(request: Request, payload: SaveSettingsRequest):
    if (payload.sync.remnawave_create_conns
            and not is_user_connection_protocol(payload.sync.remnawave_protocol)):
        return JSONResponse(
            {'error': f"Protocol '{payload.sync.remnawave_protocol}' does not support user connections"},
            status_code=400)
    data = load_data()
    settings = data.setdefault('settings', {})
    settings['appearance'] = payload.appearance.dict()
    settings['christmas'] = payload.christmas.dict()
    settings['sync'] = payload.sync.dict()
    settings['captcha'] = payload.captcha.dict()
    jump_host_uid = (payload.ssh_jump.jump_host_uid or '').strip()
    if jump_host_uid and not any(server.get('uid') == jump_host_uid
                                 for server in data.get('servers', [])):
        return JSONResponse({'error': 'Selected SSH jump host is no longer available'},
                            status_code=400)
    previous_jump_uid = ((settings.get('ssh_jump') or {}).get('jump_host_uid') or '')
    settings['ssh_jump'] = {'jump_host_uid': jump_host_uid}
    previous_telegram = dict(settings.get('telegram') or {})
    settings['telegram'] = payload.telegram.dict()
    # Only the lifecycle endpoint changes intent. Old/stale settings pages may
    # still submit enabled based on runtime state; never let that disable boot.
    settings['telegram']['enabled'] = bool(previous_telegram.get('enabled'))
    settings['ssl'] = payload.ssl.dict()
    settings['mail'] = merge_mail_settings(settings.get('mail'), payload.mail.dict())

    # Panel access control: validate the list before storing anything, so a
    # typo cannot leave the panel half-configured.
    raw_entries = [ln.strip() for ln in (payload.panel_access.ip_allowlist or '').splitlines()
                   if ln.strip()]
    access_entries = []
    for entry in raw_entries:
        try:
            access_entries.append(str(ipaddress.ip_network(entry, strict=False)))
        except ValueError:
            return JSONResponse({'error': 'invalid_ip_allowlist_entry', 'entry': entry},
                                status_code=400)
    access_domain = (payload.panel_access.allowed_domain or '').strip().lower()
    if payload.panel_access.domain_only:
        access_domain = access_domain or str(settings['ssl'].get('domain') or '').strip().lower()
        if not access_domain:
            return JSONResponse({'error': 'domain_required_for_domain_only'},
                                status_code=400)
    # Never lock the admin out with the very save that enables the list: the
    # caller's own address is added when the submitted list does not cover it.
    if payload.panel_access.ip_allowlist_enabled:
        client_ip = _request_client_ip(request)
        try:
            me = ipaddress.ip_address(client_ip)
            covered = False
            for entry in access_entries:
                net = ipaddress.ip_network(entry, strict=False)
                if me.version == net.version and me in net:
                    covered = True
                    break
            if not covered:
                access_entries.append(str(me))
        except ValueError:
            pass
    settings['panel_access'] = {
        'ip_allowlist_enabled': bool(payload.panel_access.ip_allowlist_enabled),
        'ip_allowlist': access_entries,
        'domain_only': bool(payload.panel_access.domain_only),
        'allowed_domain': access_domain,
    }

    old_auto_backup = settings.get('auto_backup', {}) or {}
    interval_hours = max(1, min(24, int(payload.auto_backup.interval_hours or 24)))
    settings['auto_backup'] = {
        'enabled': bool(payload.auto_backup.enabled),
        'interval_hours': interval_hours,
        'last_run_at': old_auto_backup.get('last_run_at'),
        'last_status': old_auto_backup.get('last_status'),
        'last_created_count': old_auto_backup.get('last_created_count', 0),
        'last_error': old_auto_backup.get('last_error')
    }
    self_service = payload.self_service.dict()
    self_service['allowed_protocols'] = sanitize_allowed_protocols(self_service.get('allowed_protocols'))
    settings['self_service'] = self_service

    warnings = []
    default_exit_uid = (payload.exit_nodes.default_exit_uid or '').strip()
    if default_exit_uid and not any(n['uid'] == default_exit_uid
                                    for n in exit_link_svc.list_exit_nodes(data)):
        # the node was uninstalled or deleted between opening and saving
        default_exit_uid = ''
        warnings.append('exit_default_cleared')
    settings['exit_nodes'] = {'default_exit_uid': default_exit_uid}
    save_data(data)
    _refresh_panel_access(data)
    if previous_jump_uid != jump_host_uid:
        with _SSH_POOL_LOCK:
            pooled = list(_SSH_POOL.values())
            _SSH_POOL.clear()
        for ssh in pooled:
            try:
                ssh.force_disconnect()
            except Exception:
                pass
    logger.info("Settings saved (including captcha, telegram and auto backup)")

    # This handler runs on the application loop: launch_bot uses create_task.
    tg_cfg = settings['telegram']
    if previous_telegram.get('token') != tg_cfg.get('token') or not tg_cfg.get('token') or not tg_cfg['enabled']:
        await tg_bot.stop_bot()
    if tg_cfg['enabled'] and tg_cfg.get('token') and not tg_bot.is_running():
        _launch_telegram_bot(tg_cfg['token'])

    return {"status": "success", "bot_running": tg_bot.is_running(),
            "bot_enabled": tg_cfg['enabled'], "warnings": warnings}


# ----- DuckDNS: free domain + one-click auto-renewed Let's Encrypt cert -----

DUCKDNS_CERT_DIR = '/etc/amnezia'
DUCKDNS_UPDATE_INTERVAL = 600


def _duckdns_normalize_domain(domain):
    """Accept 'example' or 'example.duckdns.org', return the full domain."""
    d = (domain or '').strip().lower().rstrip('.')
    if d.endswith('.duckdns.org'):
        d = d[:-len('.duckdns.org')]
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,61}[a-z0-9]|[a-z0-9]', d or ''):
        return ''
    return f"{d}.duckdns.org"


def _duckdns_update_ip(domain, token):
    """Point the duckdns domain at this server's public IP.

    An empty ip= makes duckdns use the caller's address, which is exactly
    the panel server. Returns (ok, detail)."""
    subdomain = domain[:-len('.duckdns.org')]
    url = ('https://www.duckdns.org/update?domains=%s&token=%s&ip='
           % (urllib.parse.quote(subdomain), urllib.parse.quote(token)))
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            body = resp.read().decode('utf-8', 'replace').strip()
    except Exception as e:
        return False, str(e)
    return (body.upper().startswith('OK'), body)


def _duckdns_issue_cert(domain, token):
    """Issue a Let's Encrypt cert via acme.sh DNS-01 (duckdns plugin) and
    install it where the panel ssl settings expect. acme.sh drops its own
    cron entry, so renewal (and the panel restart via --reloadcmd under
    systemd) is automatic from then on. Returns (ok, log_tail)."""
    if os.name == 'nt':
        return False, 'DuckDNS auto-cert is supported on Linux panel hosts only'
    acme = os.path.expanduser('~/.acme.sh/acme.sh')
    logs = []
    if not os.path.exists(acme):
        inst = subprocess.run(
            'curl -s https://get.acme.sh | sh -s email=admin@%s' % domain,
            shell=True, capture_output=True, text=True, timeout=300)
        logs.append(((inst.stdout or '') + (inst.stderr or ''))[-2000:])
        if not os.path.exists(acme):
            return False, 'acme.sh install failed:\n' + '\n'.join(logs)
    env = dict(os.environ, DuckDNS_Token=token)
    issue = subprocess.run(
        [acme, '--issue', '--dns', 'dns_duckdns', '-d', domain,
         '--server', 'letsencrypt'],
        capture_output=True, text=True, timeout=300, env=env)
    logs.append(((issue.stdout or '') + (issue.stderr or ''))[-4000:])
    # rc 2 = "Skip, next renewal time" (a valid cert already exists) — fine,
    # --install-cert below will still export it to the panel paths.
    if issue.returncode not in (0, 2):
        return False, 'certificate issue failed:\n' + '\n'.join(logs)
    os.makedirs(DUCKDNS_CERT_DIR, exist_ok=True)
    key_file = os.path.join(DUCKDNS_CERT_DIR, 'duckdns.key.pem')
    cert_file = os.path.join(DUCKDNS_CERT_DIR, 'duckdns.cert.pem')
    cmd = [acme, '--install-cert', '-d', domain,
           '--key-file', key_file, '--fullchain-file', cert_file]
    if os.environ.get('INVOCATION_ID'):
        # renewed/installed cert -> restart the panel so uvicorn picks it up.
        # Delayed AND detached: a plain 'systemctl restart' here would kill
        # the very HTTP request that is running this install-cert (observed
        # on the first apply: files installed, child SIGTERMed, 502).
        cmd += ['--reloadcmd',
                "sh -c '(sleep 5 && systemctl restart amnezia-panel) >/dev/null 2>&1 &'"]
    install = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env)
    logs.append(((install.stdout or '') + (install.stderr or ''))[-2000:])
    if install.returncode != 0 or not (os.path.exists(key_file) and os.path.exists(cert_file)):
        return False, 'certificate install failed:\n' + '\n'.join(logs)
    return True, '\n'.join(logs)


@app.post('/api/settings/duckdns/apply', tags=["Settings"])
def api_duckdns_apply(request: Request, payload: DuckDNSApplyRequest):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    settings = data.setdefault('settings', {})
    stored = settings.get('duckdns', {}) or {}
    domain = _duckdns_normalize_domain(payload.domain) or stored.get('domain', '')
    token = payload.token.strip() or stored.get('token', '')
    if payload.enabled and (not domain or not token):
        return JSONResponse({'error': 'duckdns_domain_token_required'}, status_code=400)
    settings['duckdns'] = {
        'enabled': bool(payload.enabled),
        'domain': domain,
        'token': token,
    }
    result = {'status': 'success', 'domain': domain}
    if payload.enabled:
        ok, detail = _duckdns_update_ip(domain, token)
        result['ip_update'] = {'ok': ok, 'detail': detail}
        if not ok:
            save_data(data)
            return JSONResponse(
                {'error': 'duckdns_ip_update_failed', 'detail': detail},
                status_code=502)
        ok, log = _duckdns_issue_cert(domain, token)
        if not ok:
            save_data(data)
            return JSONResponse(
                {'error': 'duckdns_cert_failed', 'detail': log[-3000:]},
                status_code=502)
        # The duckdns card drives the SAME ssl config as the manual card:
        # issued paths are written into settings['ssl'].
        ssl_conf = settings.setdefault('ssl', {})
        ssl_conf.update({
            'enabled': True,
            'domain': domain,
            'cert_path': os.path.join(DUCKDNS_CERT_DIR, 'duckdns.cert.pem'),
            'key_path': os.path.join(DUCKDNS_CERT_DIR, 'duckdns.key.pem'),
            'cert_text': '',
            'key_text': '',
        })
        if os.environ.get('INVOCATION_ID'):
            # install-cert's detached reloadcmd restarts the panel in ~5s,
            # switching it to HTTPS on its own
            result['restarting'] = True
        else:
            result['restart_required'] = True
    save_data(data)
    logger.info(f"DuckDNS settings applied: enabled={payload.enabled} domain={domain}")
    return result


_duckdns_monitor_started = False


def _duckdns_monitor_loop():
    """Keep the duckdns record pointed at this server's current public IP."""
    while True:
        try:
            d = load_data().get('settings', {}).get('duckdns', {}) or {}
            if d.get('enabled') and d.get('domain') and d.get('token'):
                ok, detail = _duckdns_update_ip(d['domain'], d['token'])
                if not ok:
                    logger.warning(f"duckdns monitor: ip update failed: {detail}")
        except Exception as e:
            logger.warning(f"duckdns monitor loop: {e}")
        time.sleep(DUCKDNS_UPDATE_INTERVAL)


def _start_duckdns_monitor():
    global _duckdns_monitor_started
    if _duckdns_monitor_started:
        return
    _duckdns_monitor_started = True
    threading.Thread(target=_duckdns_monitor_loop, daemon=True,
                     name='duckdns-monitor').start()
    logger.info(f"DuckDNS monitor started (every {DUCKDNS_UPDATE_INTERVAL}s)")


@app.post('/api/settings/telegram/toggle', tags=["Settings"])
async def api_telegram_toggle(request: Request, payload: Optional[TelegramToggleRequest] = None):
    """Persist explicit intent, independently of whether the task is alive.

    An empty POST remains supported for older clients, toggling saved intent.
    """
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    async with DATA_LOCK:
        data = load_data()
        tg_cfg = data.setdefault('settings', {}).setdefault('telegram', {})
        enabled = payload.enabled if payload is not None else not bool(tg_cfg.get('enabled'))
        token = tg_cfg.get('token', '')
        if enabled and not token:
            return JSONResponse({'error': 'Telegram token not set in settings'}, status_code=400)
        tg_cfg['enabled'] = enabled
        save_data(data)
        if enabled:
            if not tg_bot.is_running():
                _launch_telegram_bot(token)
        else:
            await tg_bot.stop_bot()
        return {'status': 'started' if enabled else 'stopped',
                'bot_enabled': enabled, 'bot_running': tg_bot.is_running()}


@app.post('/api/settings/sync_now', tags=["Settings"])
async def api_sync_now(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    count, msg = await sync_users_with_remnawave(data)
    return {'status': 'success', 'count': count, 'message': msg}


@app.post('/api/settings/sync_delete', tags=["Settings"])
async def api_sync_delete(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    to_delete_ids = [u['id'] for u in data['users'] if u.get('remnawave_uuid')]
    guard = _traffic_removal_guard(data, user_ids=set(to_delete_ids))
    if guard is not None:
        return guard
    if to_delete_ids:
        await perform_mass_operations(delete_uids=to_delete_ids)
    return {'status': 'success', 'count': len(to_delete_ids)}


@app.get('/api/servers/{server_id}/{protocol}/clients', tags=["Connections"])
def api_get_server_clients(request: Request, server_id: int, protocol: str):
    actor = _check_admin(request)
    if not actor:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        if not 0 <= server_id < len(data['servers']):
            return JSONResponse({'error': 'Server not found'}, status_code=404)
        server = data['servers'][server_id]
        ssh = get_ssh(server)
        ssh.connect()
        manager = get_protocol_manager(ssh, protocol)
        if protocol_base(protocol) == 'naive':
            clients = _manager_call(
                manager, 'get_clients', protocol,
                enforce_quota=(actor.get('role') == 'admin'))
        else:
            clients = _manager_call(manager, 'get_clients', protocol)
        ssh.disconnect()
        
        # Filter: only show clients that are not assigned to anyone in the panel
        assigned_ids = {c['client_id'] for c in data.get('user_connections', []) if c['server_id'] == server_id and c['protocol'] == protocol}
        
        filtered = []
        for c in clients:
            if c['clientId'] not in assigned_ids:
                filtered.append({
                    'id': c['clientId'],
                    'name': c.get('userData', {}).get('clientName', 'Unnamed')
                })
        
        return {'clients': filtered}
    except Exception as e:
        logger.exception("Error getting server clients")
        return JSONResponse({'error': str(e)}, status_code=500)


@app.get('/api/settings/tokens', tags=["API Tokens"])
def api_list_tokens(request: Request):
    """List metadata for every API token. The raw token value is never
    returned by this endpoint — only its prefix and timestamps are visible
    after creation, by design."""
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    data = load_data()
    users_by_id = {u['id']: u for u in data.get('users', [])}
    tokens = []
    for t in data.get('api_tokens', []):
        owner = users_by_id.get(t.get('user_id'))
        tokens.append({
            'id': t.get('id'),
            'name': t.get('name', ''),
            'token_prefix': t.get('token_prefix', ''),
            'created_at': t.get('created_at'),
            'last_used_at': t.get('last_used_at'),
            'owner': owner['username'] if owner else None,
            'owner_id': t.get('user_id'),
        })
    return {'tokens': tokens}


@app.post('/api/settings/tokens', tags=["API Tokens"])
async def api_create_token(request: Request, req: CreateApiTokenRequest):
    """Issue a new bearer token. The full token value is returned **once** in
    the response and never persisted in plaintext — only its SHA-256 hash is
    stored, so a leaked data.json file alone cannot be used to authenticate.
    Save the value at creation time; if it's lost the token must be recreated.
    """
    cur = _require_admin_strict(request)
    if not cur:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    name = (req.name or '').strip()
    if not name:
        return JSONResponse({'error': 'Token name is required'}, status_code=400)

    raw = _generate_api_token()
    token_id = str(uuid.uuid4())
    # Show enough of the token in the UI to identify it later, but not enough
    # to reconstruct it: the prefix + first 4 chars of the secret part.
    token_prefix = raw[:len(API_TOKEN_PREFIX) + 4]

    entry = {
        'id': token_id,
        'name': name,
        'token_hash': _hash_api_token(raw),
        'token_prefix': token_prefix,
        'user_id': cur['id'],
        'created_at': datetime.now().isoformat(),
        'last_used_at': None,
    }
    async with DATA_LOCK:
        data = load_data()
        data.setdefault('api_tokens', []).append(entry)
        save_data(data)

    # `token` is returned only here — subsequent reads will not see it.
    return {
        'status': 'success',
        'id': token_id,
        'name': name,
        'token': raw,
        'token_prefix': token_prefix,
        'created_at': entry['created_at'],
    }


@app.delete('/api/settings/tokens/{token_id}', tags=["API Tokens"])
async def api_revoke_token(request: Request, token_id: str):
    """Permanently revoke a token. The associated bearer value can never be
    used again, even if the same name is reissued — every token has its own hash."""
    if not _require_admin_strict(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    async with DATA_LOCK:
        data = load_data()
        before = len(data.get('api_tokens', []))
        data['api_tokens'] = [t for t in data.get('api_tokens', []) if t.get('id') != token_id]
        if len(data['api_tokens']) == before:
            return JSONResponse({'error': 'Token not found'}, status_code=404)
        save_data(data)
    return {'status': 'success'}


def _backup_admin(request):
    """Panel backups contain secrets and can inject accounts/inventory.

    Keep backup download/restore admin-only without changing the wider
    admin/support policy used by the rest of the panel.
    """
    actor = _check_admin(request)
    if not actor:
        return None
    if isinstance(actor, dict) and actor.get('role') != 'admin':
        return None
    return actor


# Optional S3 mirror of the data directory (docs/S3_STORAGE.md); every hook is a
# no-op unless PANEL_STORAGE=s3. Registered after startup(), so the sync thread
# starts only once PanelLease is held and the migrations have been saved.
@app.on_event('startup')
async def start_panel_storage():
    panel_storage.start()


@app.on_event('shutdown')
async def stop_panel_storage():
    # Requests the final flush at once and polls for it: the default executor may be
    # full of slow SSH calls, and a queued stop() could miss the pod's grace period.
    await panel_storage.stop_async()


@app.get('/api/settings/storage', tags=["Settings"])
def api_storage_status(request: Request):
    # Bucket, endpoint and lease owner: same audience as backups (admin only).
    if not _backup_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403,
                            headers=PRIVATE_HEADERS)
    return JSONResponse(panel_storage.status(), headers=PRIVATE_HEADERS)


@app.get('/api/integration/inventory', tags=["Servers"])
async def api_integration_inventory(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403,
                            headers=PRIVATE_HEADERS)
    from integration_inventory import integration_inventory
    try:
        async with DATA_LOCK:
            result = integration_inventory(load_data(), protocol_base)
        return JSONResponse(result, headers=PRIVATE_HEADERS)
    except (ValueError, TypeError, AttributeError):
        return JSONResponse({'error': 'Inventory cannot be verified'},
                            status_code=503, headers=PRIVATE_HEADERS)


@app.get('/api/settings/backup/download', tags=["Settings"])
def api_backup_download(request: Request):
    if not _backup_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403,
                            headers=PRIVATE_HEADERS)
    # The legacy endpoint returned the raw state file (historically including
    # reusable SSH credentials). Use the complete, access-controlled archive.
    return JSONResponse({
        'error': 'Legacy plaintext state export is disabled. Use the complete backup archive.',
        'code': 'legacy_backup_disabled',
    }, status_code=410, headers=PRIVATE_HEADERS)


class PrivateBackupResponse(StreamingResponse):
    def __init__(self, job):
        self.job = job
        job.file.seek(0, os.SEEK_END)
        size = job.file.tell()
        job.file.seek(0)
        name = 'amnezia-panel-backup-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S') + '.zip'
        super().__init__(job.chunks(), media_type='application/zip', headers={
            **PRIVATE_HEADERS, 'Content-Disposition': 'attachment; filename="' + name + '"',
            'Content-Length': str(size)})

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.job.close()


@app.post('/api/settings/backup/archive', tags=['Settings'])
async def api_backup_archive(request: Request):
    # Unlike the legacy JSON endpoint, a complete archive is admin-only.
    if not _ssh_trust_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403, headers=PRIVATE_HEADERS)
    bearer = not get_current_user(request) and request.headers.get('authorization', '').lower().startswith('bearer ')
    expected = request.session.get('backup_csrf', '')
    if not bearer and (not expected or not secrets.compare_digest(expected.encode(), request.headers.get('x-backup-csrf', '').encode())):
        return JSONResponse({'error': 'CSRF check failed'}, status_code=403, headers=PRIVATE_HEADERS)
    if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
        return JSONResponse({'error': 'JSON request required'}, status_code=415, headers=PRIVATE_HEADERS)
    job = ArchiveJob()
    try:
        # Bounded queue admission. No DATA_LOCK is held over an SSH operation.
        async with peer_lifecycle_lock.snapshot_interlock():
            async with DATA_LOCK:
                if not _ssh_trust_admin(request):
                    return JSONResponse({'error': 'Forbidden'}, status_code=403, headers=PRIVATE_HEADERS)
                await _finish_locked_worker(lambda: job.create(
                    DATA_FILE, ssh_trust.trust_path(), CURRENT_VERSION,
                    journal_lock=peer_creates.journal.lock, trust_lock=ssh_trust.LOCK,
                    system_trust=os.path.expanduser('~/.ssh/known_hosts')))
        return PrivateBackupResponse(job)
    except peer_lifecycle_lock.PeerLifecycleBusy:
        job.close()
        return JSONResponse({'error': 'State is busy; retry after pending operations finish.',
                             'code': 'panel_backup_busy'}, status_code=503, headers=PRIVATE_HEADERS)
    except asyncio.CancelledError:
        job.close()
        raise
    except Exception:
        job.close()
        logger.warning('Complete panel backup unavailable; inspect private storage permissions/state')
        return JSONResponse({'error': 'Complete backup could not be created. No partial archive was returned.',
                             'code': 'panel_backup_unavailable'}, status_code=503, headers=PRIVATE_HEADERS)


def _prepare_restore_credentials(current, backup):
    """Seal legacy backup credentials and keep envelopes stable when unchanged.

    Online restore compares server records strictly. Reusing the existing
    envelope for identical credentials prevents random nonces from looking like
    a topology change; changed credentials still fail that guard as before.
    """
    store = _credential_store()
    current_servers = current.get('servers', [])
    for server in backup.get('servers', []):
        match = next((s for s in current_servers
                      if s.get('uid') and s.get('uid') == server.get('uid')), None)
        if match and all(server.get(k) == match.get(k)
                         for k in ('host', 'ssh_port', 'username')):
            if store.resolve(server) == store.resolve(match) and match.get('ssh_credentials'):
                server.pop('password', None)
                server.pop('private_key', None)
                server['ssh_credentials'] = dict(match['ssh_credentials'])
                continue
        store.seal_document({'servers': [server]})


@app.post('/api/settings/backup/restore', tags=["Settings"])
@serialize_peer_lifecycle
async def api_backup_restore(request: Request, file: UploadFile = File(...),
                             operation_id: Optional[str] = Form(None)):
    backup_actor = _backup_admin(request)
    if not backup_actor:
        return JSONResponse({'error': 'Forbidden'}, status_code=403,
                            headers=PRIVATE_HEADERS)
    if request is not None and not _same_origin_request(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403,
                            headers=PRIVATE_HEADERS)
    try:
        # Limit the in-memory JSON read; enforce request-body limits at the
        # reverse proxy too, since multipart parsing happens before this handler.
        max_backup_bytes = 32 * 1024 * 1024
        content = await file.read(max_backup_bytes + 1)
        if len(content) > max_backup_bytes:
            return JSONResponse({'error': 'Backup exceeds the 32 MiB limit'}, status_code=413)
        if not content:
            return JSONResponse({'error': 'Empty file'}, status_code=400)
        
        try:
            backup_data = validate_backup(content)
        except (json.JSONDecodeError, UnicodeDecodeError, RecoveryError):
            return JSONResponse({'error': 'Invalid JSON format'}, status_code=400)

        # Basic structure validation
        if not isinstance(backup_data, dict):
            return JSONResponse({'error': 'Invalid structure: expected a JSON object'}, status_code=400)
        required_keys = ['servers', 'users']
        missing = [k for k in required_keys if k not in backup_data]
        if missing:
            return JSONResponse({'error': f'Invalid structure. Missing keys: {", ".join(missing)}'}, status_code=400)

        # Ensure types are correct
        if not isinstance(backup_data['servers'], list) or not isinstance(backup_data['users'], list):
            return JSONResponse({'error': 'Invalid structure: servers and users must be lists'}, status_code=400)

        # Save the new data; older backups predate server uids, mint them now
        # so the file on disk is complete without waiting for the next restart.
        backfill_server_uids(backup_data['servers'])
        async with DATA_LOCK:
            # Even identical-looking old backups can rewind traffic baselines.
            current = load_data()
            if not _backup_admin(request):
                return JSONResponse({'error': 'Forbidden'}, status_code=403,
                                    headers=PRIVATE_HEADERS)
            _prepare_restore_credentials(current, backup_data)
            # Bearer-admin restores have no session, so the resolved token
            # owner is the audit actor; session restores keep the same id.
            actor = str(backup_actor.get('id') if isinstance(backup_actor, dict)
                        else get_current_user(request)['id'])
            store = RecoveryStore(DATA_FILE)
            op = operation_id if isinstance(operation_id, str) else secrets.token_hex(16)
            intent = recovery_digest({'backup_sha256': hashlib.sha256(content).hexdigest()})
            replay = store.replay(op, actor, 'ordinary_restore', intent)
            if replay:
                return replay
            from peer_recovery import prepare_online_restore
            try:
                backup_data = prepare_online_restore(current, backup_data)
            except RecoveryError:
                return JSONResponse({
                    'error': 'Online restore requires unchanged servers, connections and user policy; current traffic accounting is retained. Use the offline administrator disaster-recovery workflow for incompatible backups.',
                    'code': 'traffic_finalization_required',
                    'recovery': 'scripts/panel_recovery.py'}, status_code=409)
            with STATE_FILE_LOCK:
                check_create_journal(DATA_FILE, replacement=backup_data)
                before = pathlib_read_data_bytes() if os.path.exists(DATA_FILE) else b''
                result = store.commit(op, actor, 'ordinary_restore', intent, before, backup_data)
        
        # Full disaster recovery is deliberately separate and offline; see
        # scripts/panel_recovery.py. Never use a force flag on this endpoint.
        return result if isinstance(operation_id, str) else {'status': 'success'}
    except Exception:
        logger.exception("Error during restore")
        return JSONResponse({'error': 'Restore failed'}, status_code=500,
                            headers=PRIVATE_HEADERS)


class OrphanRecoveryRequest(BaseModel):
    operation_id: str
    connection_id: str
    expected_digest: str
    expected_peer_digest: str
    mode: str
    target_user_id: Optional[str] = None
    confirmation: str


@app.get('/api/recovery/status', tags=['Settings'])
def api_recovery_status(request: Request):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    return peer_lifecycle_lock.diagnostics()


def _probe_blocking_peer(server, conn):
    """Return (observed_bytes, quiescent) for a leftover accounting row.

    ``quiescent`` is True only when the peer cannot carry traffic on the
    live instance: absent from it, explicitly disabled there, or — for
    xray — gone from the runtime config while only lingering in the
    clientsTable (a hand-edited config carries no traffic).  Unknown
    state is NOT quiescent.
    """
    ssh = get_ssh(server)
    try:
        ssh.connect()
        manager = get_protocol_manager(ssh, conn['protocol'])
        runtime_ids = None
        if protocol_base(conn['protocol']) == 'xray':
            try:
                runtime_ids = manager.get_runtime_client_ids()
            except RuntimeError as error:
                raise RecoveryError('incomplete_peer_state') from error
            if conn.get('client_id') not in runtime_ids:
                # Absent from the live config: nothing can flow through it,
                # whatever the clientsTable says. The table may still hold
                # final counters worth archiving.
                try:
                    clients = manager.get_clients(conn['protocol'], strict=True)
                except RuntimeError as error:
                    clients = None
                peers = [c for c in (clients or [])
                         if isinstance(c, dict) and c.get('clientId') == conn.get('client_id')]
                observed = None
                if len(peers) == 1:
                    ud = peers[0].get('userData') or {}
                    rx, tx = ud.get('dataReceivedBytes'), ud.get('dataSentBytes')
                    if type(rx) is int and type(tx) is int and rx >= 0 and tx >= 0:
                        observed = rx + tx
                return observed, True
        else:
            clients = _manager_call(manager, 'get_clients', conn['protocol'])
            if not isinstance(clients, list):
                raise RecoveryError('incomplete_peer_state')
            peers = [c for c in clients
                     if isinstance(c, dict) and c.get('clientId') == conn.get('client_id')]
            if len(peers) > 1:
                raise RecoveryError('peer_identity_ambiguous')
            if not peers:
                return None, True
            ud = peers[0].get('userData') or {}
            rx, tx = ud.get('dataReceivedBytes'), ud.get('dataSentBytes')
            observed = (rx + tx if type(rx) is int and type(tx) is int
                        and rx >= 0 and tx >= 0 else None)
            return observed, not bool(ud.get('enabled', True))
        # Xray peer present in the live config: traffic can flow through it —
        # the clientsTable enabled flag does not gate the core.
        try:
            clients = manager.get_clients(conn['protocol'], strict=True)
        except RuntimeError as error:
            raise RecoveryError('incomplete_peer_state') from error
        peers = [c for c in clients
                 if isinstance(c, dict) and c.get('clientId') == conn.get('client_id')]
        if len(peers) > 1:
            raise RecoveryError('peer_identity_ambiguous')
        if not peers:
            return None, True
        ud = peers[0].get('userData') or {}
        rx, tx = ud.get('dataReceivedBytes'), ud.get('dataSentBytes')
        observed = (rx + tx if type(rx) is int and type(tx) is int
                    and rx >= 0 and tx >= 0 else None)
        return observed, False
    finally:
        ssh.disconnect()


def _read_orphan_peers(server, conn, strict_absence=False):
    ssh = get_ssh(server)
    try:
        ssh.connect()
        manager = get_protocol_manager(ssh, conn['protocol'])
        clients = _manager_call(manager, 'get_clients', conn['protocol'])
        if not isinstance(clients, list) or any(not isinstance(c, dict) or not isinstance(c.get('clientId'), str) for c in clients):
            raise RecoveryError('incomplete_peer_state')
        peers = [c for c in clients if c['clientId'] == conn['client_id']]
        if len(peers) > 1:
            raise RecoveryError('peer_identity_ambiguous')
        if strict_absence:
            verify_awg_peer_absent(ssh, conn['protocol'], conn['client_id'])
        return peers
    finally:
        ssh.disconnect()


@app.get('/api/recovery/orphans/{connection_id}', tags=['Settings'])
def api_orphan_recovery_preview(request: Request, connection_id: str):
    if not _check_admin(request):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        data = load_data()
        conn, server, scope = orphan_scope(data, connection_id)
        peers = _read_orphan_peers(server, conn)
        return {'scope': scope, 'expected_digest': recovery_digest(data),
                'expected_peer_digest': recovery_digest(peers),
                'peer_status': 'present' if peers else 'absence_not_yet_verified',
                'last_observed_bytes': conn.get('last_bytes'),
                'counters_verified_final': False,
                'warning': 'Restore ownership first. Emergency archival requires a verified absent peer; available counters are NOT a final receipt.'}
    except RecoveryError as error:
        return JSONResponse({'error': str(error)}, status_code=409)


@app.post('/api/recovery/orphans', tags=['Settings'])
@serialize_peer_lifecycle
async def api_orphan_recovery(request: Request, req: OrphanRecoveryRequest):
    admin = _check_admin(request)
    if not admin:
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    # A cross-origin browser must not turn confirmation strings into a CSRF bypass.
    origin = request.headers.get('origin')
    if origin and origin.rstrip('/') != str(request.base_url).rstrip('/'):
        return JSONResponse({'error': 'Forbidden'}, status_code=403)
    try:
        actor = _actor_id(request, admin)
        phrases = {'repair': 'RESTORE OWNERSHIP; USAGE IS UNVERIFIED',
                   'archive_absent': 'ARCHIVE ABSENT PEER; FINAL USAGE IS UNKNOWN'}
        if req.mode not in phrases or req.confirmation != phrases[req.mode]:
            raise RecoveryError('explicit_confirmation_required')
        intent = recovery_digest(req.model_dump())
        store = RecoveryStore(DATA_FILE)
        async with DATA_LOCK:
            with STATE_FILE_LOCK:
                replay = store.replay(req.operation_id, actor, req.mode, intent)
                if replay:
                    return replay
                data = load_data()
                if recovery_digest(data) != req.expected_digest:
                    raise RecoveryError('recovery_state_changed')
                conn, server, scope = orphan_scope(data, req.connection_id)
                check_create_journal(DATA_FILE, scope=scope)
                if req.mode == 'repair':
                    require_repair_target(data, req.target_user_id)
        # Probe the exact physical protocol instance; no keys/config are returned
        # to the caller and no DATA_LOCK is held over SSH.
        peers = await asyncio.to_thread(_read_orphan_peers, server, conn, req.mode == 'archive_absent')
        if recovery_digest(peers) != req.expected_peer_digest:
            raise RecoveryError('peer_state_changed')
        if req.mode == 'repair' and not peers:
            raise RecoveryError('peer_state_unknown')
        if req.mode == 'archive_absent' and peers:
            raise RecoveryError('peer_still_present_restore_ownership_instead')
        async with DATA_LOCK:
            with STATE_FILE_LOCK:
                current = load_data()
                if recovery_digest(current) != req.expected_digest:
                    raise RecoveryError('recovery_state_changed')
                latest, latest_server, latest_scope = orphan_scope(current, req.connection_id)
                if latest_scope != scope:
                    raise RecoveryError('peer_identity_changed')
                before = pathlib_read_data_bytes()
                # Include the complete original row and last live observation in
                # the protected snapshot/tombstone, never the public audit summary.
                observed = (peers[0].get('userData') or {}) if peers else {}
                counters = {k: observed[k] for k in ('dataReceivedBytes', 'dataSentBytes') if type(observed.get(k)) is int and observed[k] >= 0}
                evidence = {'operation_id': req.operation_id, 'scope': scope,
                            'connection': dict(latest), 'observed_counters': counters,
                            'counters_verified_final': False}
                current.setdefault('accounting_recoveries', []).append(evidence)
                if req.mode == 'repair':
                    latest['user_id'] = req.target_user_id
                    latest['accounting_recovery_id'] = req.operation_id
                else:
                    current['user_connections'] = [c for c in current['user_connections'] if c['id'] != req.connection_id]
                return store.commit(req.operation_id, actor, req.mode, intent, before, current)
    except RecoveryError as error:
        return JSONResponse({'error': str(error), 'code': 'recovery_not_completed'}, status_code=409)
    except Exception:
        logger.error('Orphan recovery failed; inspect owner-only recovery journal')
        return JSONResponse({'error': 'Recovery did not complete. Retry the same operation ID.',
                             'code': 'recovery_not_completed'}, status_code=503)


def panel_bind_host(ssl_conf: dict) -> str:
    # Docker/.env can override the saved choice without rewriting data.json.
    # Unknown values fail closed to loopback; an unset variable preserves the
    # administrator's explicit setting from the Settings page.
    override = os.environ.get('PANEL_BIND_ALL_INTERFACES')
    if override is not None:
        enabled = override.strip().lower() in ('1', 'true', 'yes', 'on')
        return '0.0.0.0' if enabled else '127.0.0.1'
    # Bind locally by default; public exposure requires explicit opt-in.
    return '0.0.0.0' if ssl_conf.get('bind_all_interfaces') is True else '127.0.0.1'


def pathlib_read_data_bytes():
    # Kept separate so failure injection can prove there is no destructive write.
    with open(DATA_FILE, 'rb') as source:
        return source.read()


# ===== Network diagnostics add-ons: Ookla Speedtest + packet loss =====
#
# Two marketplace add-ons measure the server's own channel, on demand only:
#   speedtest - Ookla Speedtest CLI from Ookla's apt repository (license is
#               accepted per run with --accept-license --accept-gdpr)
#   loss      - iputils-ping for the measurement + mtr-tiny for per-hop loss
# Nothing polls in the background: a run is one explicit admin request, and
# results live in .diagnostics_state.json, never in a data.json snapshot.

DIAG_STATE_PATH = DATA_FILE + '.diagnostics_state.json'
diag_store = DiagnosticsStore(DIAG_STATE_PATH)
_DIAG_ACTIVE = set()
_DIAG_STARTED = {}
_DIAG_ACTIVE_LOCK = threading.Lock()
_DIAG_INSTALL_TASKS = set()


def _diag_server(server_id):
    servers = load_data().get('servers') or []
    if not isinstance(server_id, int) or not 0 <= server_id < len(servers):
        return None
    return servers[server_id]


def _diag_uid(server, server_id):
    return str(server.get('uid') or server.get('host') or server_id)


def _diag_any_installed(server, server_id):
    """Stored add-on state only: no SSH probe when rendering the page."""
    apps = diag_store.read(_diag_uid(server, server_id)).get('apps') or {}
    return any(isinstance(apps.get(name), dict) and bool(apps[name].get('installed'))
               for name in ('speedtest', 'loss'))


def _diag_begin(server_uid, kind):
    """One measurement per server and kind: two speedtests would halve both."""
    key = (server_uid, kind)
    with _DIAG_ACTIVE_LOCK:
        if key in _DIAG_ACTIVE:
            return None
        _DIAG_ACTIVE.add(key)
        return key


def _diag_end(key):
    with _DIAG_ACTIVE_LOCK:
        _DIAG_ACTIVE.discard(key)
        _DIAG_STARTED.pop(key, None)


def _diag_ssh(server, command, timeout):
    ssh = get_ssh(server)
    ssh.connect()
    try:
        out, err, code = ssh.run_command(command, timeout=timeout)
    finally:
        ssh.disconnect()
    return (out or ''), (err or ''), code


def _diag_sudo_ssh(server, script, timeout, on_line=None):
    """Run the entire script under sudo; SSH handles passwords via stdin."""
    ssh = get_ssh(server)
    ssh.connect()
    try:
        wrapped = 'sh -c ' + shlex.quote(script)
        out, err, code = ssh.run_sudo_command(
            wrapped, timeout=timeout, on_line=on_line)
    finally:
        ssh.disconnect()
    return (out or ''), (err or ''), code


async def _diag_body(request):
    try:
        payload = await request.json()
    except Exception:
        payload = None
    return payload if isinstance(payload, dict) else {}


def _diag_failure(code, message, status):
    return JSONResponse({'error': message, 'code': code}, status_code=status)


@app.get('/api/servers/{server_id}/diagnostics/status', tags=["Servers"])
def api_diag_status(request: Request, server_id: int):
    """Stored add-on state: installed apps, targets and the last measurements."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    return diag_store.read(_diag_uid(server, server_id))


@app.post('/api/servers/{server_id}/diagnostics/probe', tags=["Servers"])
def api_diag_probe(request: Request, server_id: int):
    """Ask the host whether speedtest/mtr/ping are actually present."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = _diag_begin(uid, 'probe')
    if key is None:
        return _diag_failure('busy', 'Diagnostics is already running', 409)
    try:
        try:
            out, err, _ = _diag_ssh(server, DIAG_PROBE_COMMAND, 20)
        except Exception as exc:
            logger.exception('Diagnostics probe failed')
            return _diag_failure('ssh_failed', str(exc) or 'SSH failed', 502)
        apps = diag_parse_probe(out)
        at = int(time.time())
        for app in apps.values():
            app['at'] = at

        def apply(record):
            record['apps'] = apps
            return diag_state_view(record)

        return diag_store.update(uid, apply)
    finally:
        _diag_end(key)


DIAG_INSTALL_DEADLINE = 300
DIAG_INSTALL_PROBE_TIMEOUT = 20


def _diag_iso_unix(value):
    if not value:
        return None
    try:
        return int(datetime.fromisoformat(str(value)).timestamp())
    except (TypeError, ValueError, OverflowError):
        return None


def _diag_install_started_unix(op):
    try:
        if op.get('started_ts') is not None:
            return int(float(op['started_ts']))
    except (TypeError, ValueError, OverflowError):
        pass
    return _diag_iso_unix(op.get('started_at'))


def _diag_install_finished_unix(op):
    try:
        if op.get('finished_ts') is not None:
            return int(float(op['finished_ts']))
    except (TypeError, ValueError, OverflowError):
        pass
    return _diag_iso_unix(op.get('finished_at'))


def _diag_install_payload(op, offset=0):
    """Flat polling payload of one diagnostics install operation.

    ``offset`` is an absolute, monotonic line cursor. The ring keeps the
    latest lines; a cursor that fell behind them receives a notice plus the
    retained tail, while an up-to-date cursor receives only new lines.
    """
    lines = op.get('lines') or []
    try:
        offset = max(0, int(offset or 0))
    except (TypeError, ValueError):
        offset = 0
    try:
        total = (int(op.get('lines_total'))
                 if op.get('lines_total') is not None else len(lines))
    except (TypeError, ValueError, OverflowError):
        total = len(lines)
    if total < len(lines):
        total = len(lines)
    first = max(0, total - len(lines))
    if offset < first:
        omitted = first - offset
        tail = lines[-(INSTALL_OP_LINE_LIMIT - 1):]
        notice_ts = (tail[0].get('ts') if tail and isinstance(tail[0], dict)
                     and tail[0].get('ts')
                     else datetime.now().isoformat(timespec='seconds'))
        selected = [{
            'ts': notice_ts,
            'stage': 'notice',
            'text': '%d earlier log lines omitted' % omitted,
        }] + tail
    else:
        index = max(0, offset - first)
        selected = lines[index:] if index < len(lines) else []
    state = op.get('state')
    return {
        'operation_id': op.get('id'),
        'app': op.get('app'),
        'state': state,
        'stage': op.get('stage'),
        'step': op.get('step', 0),
        'total': op.get('total', 0),
        'percent': op.get('percent', 0),
        'lines': selected,
        'next_offset': total,
        'error': op.get('error'),
        'started_at': _diag_install_started_unix(op),
        'finished_at': _diag_install_finished_unix(op),
        'cancelling': bool(op.get('cancel_requested')) and state == 'running',
    }


def _diag_install_get(server_id, uid, operation_id):
    op = _INSTALL_OPS.get(operation_id)
    if not op or op.get('flow') not in DIAG_INSTALL_FLOW_SET:
        return None
    if op.get('server_id') != server_id or op.get('server_uid') != uid:
        return None
    return op


def _diag_install_latest(server_id, uid):
    for op in reversed(list(_INSTALL_OPS.values())):
        if (op.get('flow') in DIAG_INSTALL_FLOW_SET
                and op.get('server_id') == server_id
                and op.get('server_uid') == uid):
            return op
    return None


def _diag_install_running_uid(uid):
    for op in _INSTALL_OPS.values():
        if (op.get('flow') in DIAG_INSTALL_FLOW_SET
                and op.get('server_uid') == uid
                and op.get('state') == 'running'):
            return True
    return False


def _diag_abort_install_start(op, message):
    """Mark a newly registered install failed without touching other keys."""
    op_log(op, 'error', message)
    op_finish(op, 'failed', error={
        'code': 'install_failed', 'message': message})


def _diag_install_task_done(op_id, task):
    """Release the server if the background task stopped without finishing."""
    try:
        error = task.exception()
    except asyncio.CancelledError:
        logger.warning('Diagnostics install task was cancelled')
    else:
        if error is not None:
            logger.error('Diagnostics install task failed: %r', error)
    op = _INSTALL_OPS.get(op_id)
    if not op or op.get('state') != 'running':
        return
    _diag_abort_install_start(op, 'Installation task stopped unexpectedly')


@app.post('/api/servers/{server_id}/diagnostics/install/start', tags=["Servers"])
async def api_diag_install_start(request: Request, server_id: int):
    """Start one add-on install; the page polls the operation by id."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    body = await _diag_body(request)
    app_name = str(body.get('app') or '')
    flow = DIAG_INSTALL_FLOWS.get(app_name)
    if not flow:
        return _diag_failure('invalid_app', 'Unknown add-on', 400)
    uid = _diag_uid(server, server_id)
    _install_ops_load()
    busy_message = None
    with _INSTALL_CLAIM_LOCK:
        if _diag_install_running_uid(uid):
            busy_message = 'An add-on install is already running'
        else:
            with _DIAG_ACTIVE_LOCK:
                diag_active = (uid, 'install') in _DIAG_ACTIVE
            if _install_running(server_id) or diag_active:
                busy_message = 'The server is busy with another operation'
        op = None
        if busy_message is None:
            total = (DIAG_SPEEDTEST_INSTALL_TOTAL if app_name == 'speedtest'
                     else DIAG_LOSS_INSTALL_TOTAL)
            op = op_create(server_id, flow, total, app=app_name,
                           server_uid=uid, cancel_requested=False)
    if op is None:
        return _diag_failure('busy', busy_message, 409)
    coro = _run_diag_install(op['id'], server_id, uid, app_name)
    try:
        task = asyncio.create_task(coro)
    except Exception:
        logger.exception('Failed to start diagnostics install task')
        try:
            coro.close()
        except Exception:
            pass
        _diag_abort_install_start(op, 'Could not start installation')
        return _diag_failure('install_failed',
                             'Could not start installation', 500)
    _DIAG_INSTALL_TASKS.add(task)
    task.add_done_callback(_DIAG_INSTALL_TASKS.discard)
    task.add_done_callback(
        lambda done, op_id=op['id']: _diag_install_task_done(op_id, done))
    return {'operation_id': op['id']}


@app.get('/api/servers/{server_id}/diagnostics/install/current', tags=["Servers"])
def api_diag_install_current(request: Request, server_id: int):
    """Flat payload of the latest diagnostics install for this server/uid."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    _install_ops_load()
    op = _diag_install_latest(server_id, uid)
    if not op:
        return {}
    return _diag_install_payload(op, 0)


@app.get('/api/servers/{server_id}/diagnostics/install/{operation_id}', tags=["Servers"])
def api_diag_install_status(request: Request, server_id: int, operation_id: str):
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    _install_ops_load()
    op = _diag_install_get(server_id, uid, operation_id)
    if not op:
        return _diag_failure('not_found', 'Operation not found', 404)
    try:
        offset = max(0, int(request.query_params.get('offset', 0)))
    except (TypeError, ValueError):
        offset = 0
    return _diag_install_payload(op, offset)


@app.post('/api/servers/{server_id}/diagnostics/install/{operation_id}/cancel', tags=["Servers"])
def api_diag_install_cancel(request: Request, server_id: int, operation_id: str):
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    _install_ops_load()
    op = _diag_install_get(server_id, uid, operation_id)
    if not op:
        return _diag_failure('not_found', 'Operation not found', 404)
    if op.get('state') != 'running':
        return _diag_failure('not_running', 'Operation is not running', 409)
    op['cancel_requested'] = True
    _install_ops_save()
    return {'status': 'cancelling'}


def _diag_install_stages(app_name, temp_dir):
    if app_name == 'speedtest':
        return (
            ('prepare', diag_speedtest_prepare_command(temp_dir), 120),
            ('download', diag_speedtest_download_command(temp_dir), 180),
            ('extract', diag_speedtest_extract_command(temp_dir), 60),
            ('install', diag_speedtest_install_command(temp_dir), 60),
            ('verify', diag_speedtest_verify_command(), 30),
        )
    return (
        ('install', DIAG_LOSS_INSTALL, 300),
        ('verify', DIAG_LOSS_VERIFY_COMMAND, 20),
    )


def _diag_relay(server, temp_dir, timeout):
    from diagnostics_transfer import relay_download
    ssh = get_ssh(server)
    ssh.connect()
    try:
        return relay_download(ssh, temp_dir, timeout)
    finally:
        ssh.disconnect()


async def _diag_install_stage(op, server, stage, command, timeout, deadline, temp_dir=None):
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return ('failed', {'code': 'timeout',
                           'message': 'Installation timed out'}, None)
    op_log(op, stage, '%s started' % stage)
    stream_lock = threading.Lock()
    stream_state = {'closed': False, 'live': False}

    def close_stream():
        with stream_lock:
            stream_state['closed'] = True

    def on_line(raw):
        text = diag_error_text(raw, '', 2000)
        if not text:
            return
        with stream_lock:
            if stream_state['closed'] or op.get('state') != 'running':
                return
            stream_state['live'] = True
            _install_append_line(op, stage, text)

    out = ''
    err = ''
    code = None
    try:
        try:
            out, err, code = await asyncio.to_thread(
                _diag_sudo_ssh, server, command,
                max(1.0, min(float(timeout), remaining)), on_line=on_line)
            if (stage == 'download' and temp_dir and code in (6, 7, 28)
                    and not op.get('cancel_requested')
                    and deadline - time.monotonic() > 45):
                close_stream()
                op_log(op, stage, 'Direct download failed (curl %s); trying verified panel transfer' % code)
                with stream_lock:
                    stream_state['live'] = False
                out, err, code = await asyncio.to_thread(
                    _diag_relay, server, temp_dir, 40)
        finally:
            close_stream()
    except Exception as exc:
        message = diag_error_tail(exc, 'Installation failed', 1500)
        timed = (isinstance(exc, TimeoutError)
                 or 'timed out' in message.lower()
                 or 'timeout' in message.lower()
                 or time.monotonic() > deadline)
        return ('failed', {
            'code': 'timeout' if timed else 'install_failed',
            'message': message or ('Installation timed out' if timed
                                   else 'Installation failed'),
        }, None)
    if not stream_state['live']:
        for line in (out or '').splitlines():
            line = diag_error_text(line, '', 2000)
            if line:
                op_log(op, stage, line)
        for line in (err or '').splitlines():
            line = diag_error_text(line, '', 2000)
            if line:
                op_log(op, stage, line)
    if code != 0:
        raw_combined = (out or '') + '\n' + (err or '')
        combined = raw_combined.lower()
        timed = ('timed out' in combined or 'timeout' in combined
                 or code == 124 or time.monotonic() > deadline)
        message = diag_error_tail(raw_combined, 'Installation failed', 1500)
        if timed:
            return ('failed', {'code': 'timeout',
                               'message': message or 'Installation timed out'},
                    None)
        return ('failed', {'code': 'install_failed',
                           'message': message or 'Installation failed'}, None)
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    op_log(op, stage, '%s finished' % stage)
    return ('ok', None, None)


async def _diag_install_confirm(op, server, app_name, deadline):
    """Re-probe the host after the last step and update the stored apps."""
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    server_id = op.get('server_id')
    current = _diag_server(server_id)
    if current is None or _diag_uid(current, server_id) != op.get('server_uid'):
        return ('failed', {
            'code': 'server_changed',
            'message': 'Server identity changed; refresh the inventory',
        }, None)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return ('failed', {'code': 'timeout',
                           'message': 'Installation timed out'}, None)
    probe_exc = None
    out = err = ''
    code = None
    try:
        out, err, code = await asyncio.to_thread(
            _diag_ssh, server, DIAG_PROBE_COMMAND,
            max(1.0, min(float(DIAG_INSTALL_PROBE_TIMEOUT), remaining)))
    except Exception as exc:
        probe_exc = exc
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    if time.monotonic() > deadline:
        return ('failed', {'code': 'timeout',
                           'message': 'Installation timed out'}, None)
    if probe_exc is not None:
        message = diag_error_tail(probe_exc, 'Probe failed', 1500)
        timed = (isinstance(probe_exc, TimeoutError)
                 or 'timed out' in message.lower()
                 or 'timeout' in message.lower())
        return ('failed', {
            'code': 'timeout' if timed else 'install_failed',
            'message': message or 'Probe failed',
        }, None)
    if code != 0:
        message = diag_error_tail(
            (out or '') + '\n' + (err or ''), 'Probe failed', 1500)
        if (code == 124 or (code == -1
                            and ('timed out' in message.lower()
                                 or 'timeout' in message.lower()))):
            return ('failed', {'code': 'timeout',
                               'message': message or 'Installation timed out'},
                    None)
        return ('failed', {'code': 'install_failed',
                           'message': message or 'Probe failed'}, None)
    for line in (out or '').splitlines():
        line = diag_error_text(line, '', 2000)
        if line:
            op_log(op, 'verify', line)
    for line in (err or '').splitlines():
        line = diag_error_text(line, '', 2000)
        if line:
            op_log(op, 'verify', line)
    apps = diag_parse_probe(out)
    app_state = apps.get(app_name) if isinstance(apps, dict) else None
    if not isinstance(app_state, dict) or not app_state.get('installed'):
        return ('failed', {
            'code': 'install_failed',
            'message': '%s is not installed after the install' % app_name,
        }, None)
    at = int(time.time())
    for app in apps.values():
        if isinstance(app, dict):
            app['at'] = at
    uid = op.get('server_uid')

    def apply(record):
        record.setdefault('apps', {}).update(apps)
        return None

    diag_store.update(uid, apply)
    return ('ok', None, None)


async def _diag_install_execute(op, server, app_name, temp_dir, deadline):
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    if time.monotonic() > deadline:
        return ('failed', {'code': 'timeout',
                           'message': 'Installation timed out'}, None)
    if app_name == 'speedtest':
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ('failed', {'code': 'timeout',
                               'message': 'Installation timed out'}, None)
        try:
            check_out, check_err, check_code = await asyncio.to_thread(
                _diag_sudo_ssh, server, diag_speedtest_existing_command(),
                max(1.0, min(30.0, remaining)))
        except Exception as exc:
            message = diag_error_tail(exc, 'Installation failed', 1500)
            timed = (isinstance(exc, TimeoutError)
                     or 'timed out' in message.lower()
                     or 'timeout' in message.lower()
                     or time.monotonic() > deadline)
            return ('failed', {
                'code': 'timeout' if timed else 'install_failed',
                'message': message or 'Installation failed',
            }, None)
        if check_code != 0:
            message = diag_error_tail(
                (check_out or '') + '\n' + (check_err or ''),
                'Installation failed', 1500)
            return ('failed', {'code': 'install_failed',
                               'message': message or 'Installation failed'},
                    None)
        existing_path = ''
        for line in (check_out or '').splitlines():
            line = line.strip()
            if line.startswith(DIAG_SPEEDTEST_EXISTING_MARKER):
                existing_path = line[len(DIAG_SPEEDTEST_EXISTING_MARKER):].strip()
                break
        if existing_path:
            op_log(op, 'prepare',
                   'existing Ookla Speedtest binary found in PATH: %s'
                   % existing_path)
            state, error, result = await _diag_install_confirm(
                op, server, app_name, deadline)
            if state != 'ok':
                return state, error, result
            if op.get('cancel_requested'):
                return ('cancelled', {'code': 'cancelled',
                                      'message': 'Installation cancelled'}, None)
            if time.monotonic() > deadline:
                return ('failed', {'code': 'timeout',
                                   'message': 'Installation timed out'}, None)
            return 'success', None, {'status': 'success', 'app': app_name,
                                     'existing': True}
    for stage, command, timeout in _diag_install_stages(app_name, temp_dir):
        state, error, result = await _diag_install_stage(
            op, server, stage, command, timeout, deadline, temp_dir)
        if state != 'ok':
            return state, error, result
    state, error, result = await _diag_install_confirm(
        op, server, app_name, deadline)
    if state != 'ok':
        return state, error, result
    if op.get('cancel_requested'):
        return ('cancelled', {'code': 'cancelled',
                              'message': 'Installation cancelled'}, None)
    if time.monotonic() > deadline:
        return ('failed', {'code': 'timeout',
                           'message': 'Installation timed out'}, None)
    return 'success', None, {'status': 'success', 'app': app_name}


async def _run_diag_install(op_id, server_id, uid, app_name):
    op = _INSTALL_OPS.get(op_id)
    if not op:
        return
    key = _diag_begin(uid, 'install')
    if key is None:
        op_log(op, 'error', 'An add-on install is already running')
        op_finish(op, 'failed', error={
            'code': 'busy', 'message': 'An add-on install is already running'})
        return
    temp_dir = None
    cleanup_server = None
    outcome = ('failed', {'code': 'install_failed',
                          'message': 'Installation failed'}, None)
    try:
        data = load_data()
        servers = data.get('servers') or []
        if not (isinstance(server_id, int) and 0 <= server_id < len(servers)):
            outcome = ('failed', {'code': 'server_not_found',
                                  'message': 'Server not found'}, None)
        else:
            server = dict(servers[server_id])
            if _diag_uid(server, server_id) != uid:
                outcome = ('failed', {
                    'code': 'server_changed',
                    'message': 'Server identity changed; refresh the inventory',
                }, None)
            else:
                cleanup_server = server
                label = ('Speedtest (Ookla) installation started'
                         if app_name == 'speedtest'
                         else 'Ping / MTR installation started')
                op_log(op, 'start', label)
                if app_name == 'speedtest':
                    temp_dir = diag_new_install_temp_dir()
                deadline = time.monotonic() + DIAG_INSTALL_DEADLINE
                outcome = await _diag_install_execute(
                    op, server, app_name, temp_dir, deadline)
    except Exception as exc:
        logger.exception('Diagnostics install failed')
        outcome = ('failed', {
            'code': 'install_failed',
            'message': diag_error_tail(exc, 'Installation failed', 1500)
                       or 'Installation failed',
        }, None)
    finally:
        if temp_dir and cleanup_server:
            try:
                await asyncio.to_thread(
                    _diag_sudo_ssh, cleanup_server,
                    diag_speedtest_cleanup_command(temp_dir), 20)
            except Exception:
                logger.warning('Diagnostics install cleanup failed', exc_info=True)
        state, error, result = outcome
        try:
            if state == 'success':
                op_log(op, 'done', 'installation complete')
            elif state == 'failed':
                op_log(op, 'error',
                       (error or {}).get('message') or 'Installation failed')
            op_finish(op, state, result=result, error=error)
        finally:
            _diag_end(key)


@app.post('/api/servers/{server_id}/diagnostics/speedtest', tags=["Servers"])
async def api_diag_speedtest(request: Request, server_id: int):
    """Run Ookla Speedtest once against the server's own uplink."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = _diag_begin(uid, 'speedtest')
    if key is None:
        return _diag_failure('busy', 'Speedtest is already running', 409)
    try:
        state = diag_store.read(uid)
        speed_app = (state.get('apps') or {}).get('speedtest') or {}
        if speed_app and not speed_app.get('installed'):
            return _diag_failure(
                'not_installed', 'Speedtest (Ookla) is not installed', 409)
        command = diag_speedtest_command(speed_app.get('path'))
        try:
            out, err, code = await asyncio.to_thread(
                _diag_ssh, server, command, 180)
        except Exception as exc:
            logger.exception('Speedtest run failed')
            return _diag_failure('ssh_failed',
                                 diag_error_text(exc, 'SSH failed', 300), 502)
        if code != 0 and re.search(r'speedtest:\s*(command\s+)?not found',
                                   err + '\n' + out):
            return _diag_failure(
                'not_installed', 'Speedtest is not installed', 409)
        combined = (err or '') + '\n' + (out or '')
        if 'ConfigurationError' in combined or \
                'Could not retrieve or read configuration' in combined:
            logger.warning('Speedtest config endpoint unreachable: %r',
                           combined.strip()[-300:])
            return _diag_failure(
                'speedtest_unreachable',
                'Speedtest cannot reach cli.speedtest.net / www.speedtest.net', 502)
        if code != 0:
            detail = (err or out).strip().splitlines()[-1:] or ['speedtest failed']
            return _diag_failure('speedtest_failed',
                                 diag_error_text(detail[0], 'speedtest failed', 300),
                                 502)
        if not (out or '').strip():
            # A look-alike CLI (speedtest-cli) exits 0 with empty stdout on
            # Ookla flags; that is "not installed", not an unreadable result.
            return _diag_failure(
                'not_installed', 'Speedtest (Ookla) is not installed', 409)
        try:
            result = diag_parse_speedtest(out)
        except ValueError:
            logger.warning('Unreadable speedtest output: %r', (out or '')[:300])
            return _diag_failure('speedtest_failed', 'Unreadable speedtest output', 502)

        def apply(record):
            record['speedtest'] = result
            return diag_state_view(record)

        return diag_store.update(uid, apply)
    finally:
        _diag_end(key)


@app.post('/api/servers/{server_id}/diagnostics/speedtest/start', tags=["Servers"])
async def api_diag_speedtest_start(request: Request, server_id: int):
    """Start Ookla detached on the host and let the page poll its JSONL tail."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = _diag_begin(uid, 'speedtest')
    if key is None:
        return _diag_failure('busy', 'Speedtest is already running', 409)
    state = diag_store.read(uid)
    speed_app = (state.get('apps') or {}).get('speedtest') or {}
    if speed_app and not speed_app.get('installed'):
        _diag_end(key)
        return _diag_failure(
            'not_installed', 'Speedtest (Ookla) is not installed', 409)
    try:
        out, err, code = await asyncio.to_thread(
            _diag_ssh, server,
            diag_speedtest_job_start(speed_app.get('path')), 30)
    except Exception as exc:
        _diag_end(key)
        logger.exception('Speedtest start failed')
        return _diag_failure('ssh_failed',
                             diag_error_text(exc, 'SSH failed', 300), 502)
    if code != 0:
        _diag_end(key)
        detail = (err or out).strip().splitlines()[-1:] or ['start failed']
        return _diag_failure('speedtest_failed',
                             diag_error_text(detail[0], 'start failed', 300),
                             502)
    with _DIAG_ACTIVE_LOCK:
        _DIAG_STARTED[key] = time.time()
    return {'status': 'started'}


@app.get('/api/servers/{server_id}/diagnostics/speedtest/progress', tags=["Servers"])
async def api_diag_speedtest_progress(request: Request, server_id: int):
    """Poll the detached run: real download/upload numbers, then the result."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = (uid, 'speedtest')
    if key not in _DIAG_ACTIVE:
        return {'state': 'idle'}
    try:
        out, err, _ = await asyncio.to_thread(
            _diag_ssh, server, diag_speedtest_progress_command(), 30)
    except Exception as exc:
        logger.exception('Speedtest progress failed')
        try:
            await asyncio.to_thread(
                _diag_ssh, server, diag_speedtest_stop_command(), 20)
        except Exception:
            logger.warning('Speedtest progress: stop after SSH error failed',
                           exc_info=True)
        _diag_end(key)
        return _diag_failure('ssh_failed',
                             diag_error_text(exc, 'SSH failed', 300), 502)
    state = diag_parse_speedtest_progress(out)
    if state.get('state') == 'done' and state.get('result'):
        result = state['result']

        def apply(record):
            record['speedtest'] = result
            return diag_state_view(record)

        diag_store.update(uid, apply)
        _diag_end(key)
        return {'state': 'done', 'result': result}
    if state.get('state') == 'failed':
        _diag_end(key)
        detail = state.get('error') or err or 'speedtest failed'
        return _diag_failure('speedtest_failed',
                             diag_error_text(detail, 'speedtest failed', 300),
                             502)
    started = _DIAG_STARTED.get(key)
    if started and time.time() - started > 240:
        try:
            await asyncio.to_thread(
                _diag_ssh, server, diag_speedtest_stop_command(), 20)
        except Exception:
            logger.warning('Speedtest timeout: group stop failed', exc_info=True)
        _diag_end(key)
        return _diag_failure('speedtest_timeout', 'Speedtest timed out', 504)
    return state


@app.post('/api/servers/{server_id}/diagnostics/speedtest/cancel', tags=["Servers"])
async def api_diag_speedtest_cancel(request: Request, server_id: int):
    """Abort a running speedtest: closing the modal must not leave it running.

    The process is killed by its group (start uses setsid), the busy slot is
    released, and stale pid/rc files are removed so the next start is clean.
    """
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = (uid, 'speedtest')
    if key not in _DIAG_ACTIVE:
        return {'state': 'idle'}
    try:
        await asyncio.to_thread(
            _diag_ssh, server, diag_speedtest_stop_command(), 20)
    except Exception:
        logger.warning('Speedtest cancel: stop command failed', exc_info=True)
    _diag_end(key)
    return {'state': 'cancelled'}


@app.post('/api/servers/{server_id}/diagnostics/loss', tags=["Servers"])
async def api_diag_loss(request: Request, server_id: int):
    """Ping every saved target once; results are merged into the store."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    uid = _diag_uid(server, server_id)
    key = _diag_begin(uid, 'loss')
    if key is None:
        return _diag_failure('busy', 'A packet-loss check is already running', 409)
    try:
        targets = diag_store.read(uid)['targets']
        if not targets:
            return _diag_failure('no_targets', 'No ping targets configured', 409)

        def measure():
            results = {}
            for target in targets:
                at = int(time.time())
                try:
                    out, err, code = _diag_ssh(
                        server, diag_ping_command(target), 45)
                except Exception as exc:
                    parsed = diag_parse_ping('')
                    parsed['at'] = at
                    parsed['error'] = diag_error_text(exc, 'ping_failed', 200)
                    results[target] = parsed
                    continue
                parsed = diag_parse_ping(out)
                parsed['at'] = at
                if not diag_ping_valid(parsed):
                    detail = ''
                    if err:
                        for line in reversed(err.splitlines()):
                            if line.strip():
                                detail = line.strip()
                                break
                    parsed['error'] = diag_error_text(
                        detail, 'ping_failed', 200) if detail else 'ping_failed'
                results[target] = parsed
            return results

        results = await asyncio.to_thread(measure)

        def apply(record):
            record.setdefault('loss', {}).update(results)
            return diag_state_view(record)

        return diag_store.update(uid, apply)
    finally:
        _diag_end(key)


@app.post('/api/servers/{server_id}/diagnostics/mtr', tags=["Servers"])
async def api_diag_mtr(request: Request, server_id: int):
    """Bounded MTR JSON report for one saved target; nothing is stored."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    body = await _diag_body(request)
    target = diag_normalize_target(body.get('target'))
    if not target:
        return _diag_failure('invalid_target', 'Invalid target', 400)
    uid = _diag_uid(server, server_id)
    state = diag_store.read(uid)
    targets = state.get('targets') or []
    if target not in targets:
        return _diag_failure('target_not_found', 'Target not found', 400)
    key = _diag_begin(uid, 'mtr')
    if key is None:
        return _diag_failure('busy', 'An MTR check is already running', 409)
    try:
        loss_app = (state.get('apps') or {}).get('loss') or {}
        if loss_app and not loss_app.get('installed'):
            return _diag_failure('mtr_unavailable', 'MTR is not installed', 409)
        try:
            out, err, code = await asyncio.to_thread(
                _diag_ssh, server, diag_mtr_command(target), 35)
        except Exception as exc:
            logger.exception('MTR check failed')
            return _diag_failure(
                'mtr_failed', diag_error_text(exc, 'MTR failed', 200), 502)
        combined = ((out or '') + '\n' + (err or ''))
        lower = combined.lower()
        unavailable = (code == 127 or '__awp_mtr_missing__' in lower
                       or 'mtr: command not found' in lower
                       or 'mtr: not found' in lower)
        if unavailable:
            return _diag_failure('mtr_unavailable', 'MTR is not installed', 409)
        if code != 0:
            detail = ''
            for line in reversed(combined.splitlines()):
                if line.strip():
                    detail = line.strip()
                    break
            return _diag_failure(
                'mtr_failed', diag_error_text(detail, 'MTR failed', 200), 502)
        try:
            hops = diag_parse_mtr(out)
        except ValueError:
            return _diag_failure('mtr_failed', 'Unreadable MTR output', 502)
        return {'target': target, 'hops': hops}
    finally:
        _diag_end(key)


def _diag_begin_uninstall(server_uid, app_name):
    """Reserve install + app-measurement slots atomically for uninstall."""
    keys = [(server_uid, 'install')]
    if app_name == 'speedtest':
        keys.append((server_uid, 'speedtest'))
    else:
        keys.extend([(server_uid, 'loss'), (server_uid, 'mtr')])
    with _DIAG_ACTIVE_LOCK:
        if any(key in _DIAG_ACTIVE for key in keys):
            return None
        if _diag_install_running_uid(server_uid):
            return None
        for key in keys:
            _DIAG_ACTIVE.add(key)
        return keys


@app.post('/api/servers/{server_id}/diagnostics/uninstall', tags=["Servers"])
async def api_diag_uninstall(request: Request, server_id: int):
    """Remove only the recognized diagnostics add-on and re-probe the host."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    body = await _diag_body(request)
    app_name = str(body.get('app') or '')
    return await _diag_uninstall(server_id, server, app_name)


async def _diag_uninstall(server_id, server, app_name, log=None):
    if app_name not in ('speedtest', 'loss'):
        return _diag_failure('invalid_app', 'Unknown add-on', 400)
    uid = _diag_uid(server, server_id)
    _install_ops_load()
    state = diag_store.read(uid)
    apps = state.get('apps') if isinstance(state.get('apps'), dict) else {}
    record = apps.get(app_name) if isinstance(apps.get(app_name), dict) else {}
    if record:
        if app_name == 'speedtest':
            rec_path = str(record.get('path') or '')
            if rec_path and rec_path not in (
                    DIAG_SPEEDTEST_BIN, '/usr/bin/speedtest', '/bin/speedtest'):
                return _diag_failure('foreign_install',
                                     'Existing installation is not recognized', 409)
            if not record.get('installed'):
                return _diag_failure('not_installed',
                                     'Add-on is not installed', 409)
        else:
            if not record.get('installed') and not record.get('mtr'):
                return _diag_failure('not_installed',
                                     'Add-on is not installed', 409)
    token = _aux_reserve(server_id, 'diag_uninstall')
    if not token:
        if _diag_install_running_uid(uid):
            message = 'An add-on install is already running'
        else:
            message = 'The server is busy with another operation'
        return _diag_failure('busy', message, 409)
    keys = None
    try:
        keys = _diag_begin_uninstall(uid, app_name)
        if keys is None:
            return _diag_failure('busy', 'Diagnostics is already running', 409)
        script = (diag_speedtest_uninstall_command()
                  if app_name == 'speedtest'
                  else diag_loss_uninstall_command())
        timeout = 180 if app_name == 'speedtest' else 300
        try:
            out, err, code = await asyncio.to_thread(
                _diag_sudo_ssh, server, script, timeout)
        except Exception as exc:
            logger.exception('Diagnostics uninstall failed')
            return _diag_failure(
                'ssh_failed', diag_error_text(exc, 'SSH failed', 300), 502)
        combined = (out or '') + '\n' + (err or '')
        if log is not None:
            log.extend(diag_error_text(line, '', 2000) for line in combined.splitlines() if line.strip())
        if (DIAG_UNINSTALL_MISSING_MARKER in combined) or code == 21:
            return _diag_failure('not_installed',
                                 'Add-on is not installed', 409)
        if (DIAG_UNINSTALL_FOREIGN_MARKER in combined) or code == 22:
            return _diag_failure('foreign_install',
                                 'Existing installation is not recognized', 409)
        if (DIAG_UNINSTALL_DEPENDENCY_MARKER in combined) or code == 25:
            return _diag_failure(
                'dependent_packages',
                'Package removal would affect other packages', 409)
        if (DIAG_UNINSTALL_BACKUP_MARKER in combined) or code == 23:
            return _diag_failure(
                'backup_failed',
                'Verified backup failed; the add-on was not removed', 502)
        if code != 0:
            return _diag_failure(
                'uninstall_failed',
                diag_error_tail(combined, 'Uninstall failed', 1500), 502)
        try:
            probe_out, probe_err, probe_code = await asyncio.to_thread(
                _diag_ssh, server, DIAG_PROBE_COMMAND, 20)
        except Exception as exc:
            logger.exception('Diagnostics uninstall post-probe failed')
            return _diag_failure(
                'ssh_failed', diag_error_text(exc, 'SSH failed', 300), 502)
        if probe_code != 0:
            return _diag_failure(
                'uninstall_failed',
                diag_error_tail((probe_out or '') + '\n' + (probe_err or ''),
                                'Probe failed', 1500) or 'Probe failed', 502)
        fresh_apps = diag_parse_probe(probe_out)
        at = int(time.time())
        for app in fresh_apps.values():
            app['at'] = at

        def apply(store_record):
            store_record['apps'] = fresh_apps
            return diag_state_view(store_record)

        result = diag_store.update(uid, apply)
        info = fresh_apps.get(app_name) or {}
        if app_name == 'speedtest':
            still_present = bool(info.get('installed'))
        else:
            still_present = bool(info.get('installed') or info.get('mtr'))
        if still_present:
            return _diag_failure(
                'uninstall_failed',
                'Add-on is still present after uninstall', 502)
        return result
    finally:
        try:
            if keys:
                for key in reversed(keys):
                    _diag_end(key)
        finally:
            _aux_release(server_id, token)


@app.post('/api/servers/{server_id}/diagnostics/targets', tags=["Servers"])
async def api_diag_targets(request: Request, server_id: int):
    """Append a validated ping target: ``{"target": "example.com"}``."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    body = await _diag_body(request)
    uid = _diag_uid(server, server_id)
    raw = body.get('target')

    # The read-add-write runs inside one mutate() so two parallel POSTs cannot
    # drop each other's target.
    def apply(record):
        targets, error = diag_add_target(record.get('targets'), raw)
        if error:
            return error
        record['targets'] = targets
        return diag_state_view(record)

    result = diag_store.update(uid, apply)
    if isinstance(result, str):
        return _diag_failure(result, result, 400)
    return result


@app.delete('/api/servers/{server_id}/diagnostics/targets', tags=["Servers"])
async def api_diag_targets_delete(request: Request, server_id: int):
    """Remove one ping target, or all of them: ``{"target": ...}`` / ``{"all": true}``."""
    if not _check_admin(request):
        return _diag_failure('forbidden', 'Forbidden', 403)
    server = _diag_server(server_id)
    if server is None:
        return _diag_failure('server_not_found', 'Server not found', 404)
    body = await _diag_body(request)
    uid = _diag_uid(server, server_id)
    raw = body.get('target')
    clear_all = bool(body.get('all'))

    def apply(record):
        if clear_all:
            record['targets'] = []
            return diag_state_view(record)
        targets, error = diag_remove_target(record.get('targets'), raw)
        if error:
            return error
        record['targets'] = targets
        return diag_state_view(record)

    result = diag_store.update(uid, apply)
    if isinstance(result, str):
        return _diag_failure(result, result, 400)
    return result

if __name__ == '__main__':
    # PANEL_STORAGE=s3: restore the data directory from the bucket before anything
    # reads it (the main thread is required for the SIGTERM handler). No-op by default.
    panel_storage.bootstrap(DATA_FILE, app_dir=application_path, panel_version=CURRENT_VERSION)
    data = load_data()
    ssl_conf = data.get('settings', {}).get('ssl', {})
    
    cert_file = ssl_conf.get('cert_path')
    key_file = ssl_conf.get('key_path')
    
    # If text is provided, create temporary files
    temp_dir = os.path.join(os.getcwd(), 'ssl_temp')
    if ssl_conf.get('enabled'):
        if ssl_conf.get('cert_text') or ssl_conf.get('key_text'):
            if not os.path.exists(temp_dir):
                os.makedirs(temp_dir)
            
            if ssl_conf.get('cert_text'):
                cert_file = os.path.join(temp_dir, 'cert.pem')
                with open(cert_file, 'w') as f:
                    f.write(ssl_conf['cert_text'].strip() + '\n')
            
            if ssl_conf.get('key_text'):
                key_file = os.path.join(temp_dir, 'key.pem')
                with open(key_file, 'w') as f:
                    f.write(ssl_conf['key_text'].strip() + '\n')

    public_port = int(ssl_conf.get('panel_port', 5000))
    front_enabled = os.environ.get('PANEL_FRONT') == '1'
    internal_port = int(os.environ.get('PANEL_INTERNAL_PORT', '5001')) if front_enabled else public_port

    uvicorn_kwargs = {
        "app": app,
        "host": '127.0.0.1' if front_enabled else panel_bind_host(ssl_conf),
        "port": internal_port,
        # uvicorn's own "server: uvicorn" header fingerprints the panel; the
        # public front answers like an empty nginx instead.
        "server_header": False,
        # Never let uvicorn's ProxyHeadersMiddleware overwrite scope['client']
        # with a client-supplied X-Forwarded-For before our own early ASGI
        # middleware resolves the address through the front registry.
        "proxy_headers": False,
    }
    # s3 mode bounds uvicorn's graceful shutdown so the final S3 flush fits the pod's grace period.
    uvicorn_kwargs.update(panel_storage.uvicorn_overrides())

    if ssl_conf.get('enabled') and cert_file and key_file:
        if os.path.exists(cert_file) and os.path.exists(key_file):
            logger.info(f"Starting panel with HTTPS enabled on domain: {ssl_conf.get('domain')} at port {internal_port}")
            uvicorn_kwargs["ssl_certfile"] = cert_file
            uvicorn_kwargs["ssl_keyfile"] = key_file
        else:
            logger.error("SSL certificates not found at specified paths. Starting with HTTP.")

    if front_enabled:
        import panel_front
        threading.Thread(target=lambda: uvicorn.run(**uvicorn_kwargs), daemon=True).start()
        logger.info(f"Panel front on 0.0.0.0:{public_port} -> 127.0.0.1:{internal_port}")
        panel_front.serve(host='0.0.0.0', port=public_port,
                          backend=('127.0.0.1', internal_port))
    else:
        uvicorn.run(**uvicorn_kwargs)
