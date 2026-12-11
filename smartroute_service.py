"""Orchestration of the Smart Route app and its per-instance split routing.

The host side (prefix lists + systemd timer) is plain SSH through
SmartRouteManager; the routing side lives in the AWG container netns and
reuses the exit-link plumbing (an instance must be linked to an exit node
before it can be split). Everything is idempotent: enabling an already
split instance re-applies the current lists, disabling twice is a no-op,
and uninstalling the app safely rolls every split instance back to
"everything via the exit node" - never to "everything direct".
"""

import asyncio
import logging
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

from managers.awg_manager import AWG_DEFAULTS
from managers.smartroute_manager import (
    SMARTR_MIN_PREFIXES,
    SmartRouteManager, normalize_cidrs, validate_custom_routes)

logger = logging.getLogger(__name__)

# A host updater/timer check is a couple of SSH round trips; existing hosts
# only need the migration once, so one check per 15 minutes per server is
# plenty and keeps the periodic reconcile cheap.
UPDATER_CHECK_INTERVAL_SECONDS = 15 * 60
# A repair that did not make the instance healthy is retried on a slower
# cadence: without it the 5-minute reconcile re-applied an empty table and
# flushed conntrack over and over (canary flapping).
REPAIR_BACKOFF_SECONDS = 30 * 60

# data.panel_migrations key for the one-shot host timer rewrite.
SMARTR_TIMER_MIGRATION_KEY = 'smartroute_timer_v1'

# How long one host's prefix-list reading stays usable when a later
# probe fails. The hourly timer refreshes the list, so a quarter of an
# hour cannot hide a real outage for long.
SMARTR_PREFIX_CACHE_TTL = 15 * 60

class SmartRouteError(Exception):
    """User-facing failure with a stable code for the UI/i18n."""

    def __init__(self, code, message, status_code=400):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def split_instances(data, server_id):
    """(protocol, exit_link) pairs of this server that use Smart Route."""
    servers = data.get('servers', [])
    if not isinstance(server_id, int) or server_id < 0 or server_id >= len(servers):
        return []
    out = []
    for proto, rec in (servers[server_id].get('protocols') or {}).items():
        link = (rec or {}).get('exit_link') or {}
        if link.get('smart_route'):
            out.append((proto, link))
    return out


class SmartRouteService:
    def __init__(self, *, load_data, save_data, data_lock, get_ssh,
                 awg_manager_factory, protocol_base, awg_protocols,
                 apply_dns_via_exit=None, time_fn=None):
        self.load_data = load_data
        self.save_data = save_data
        self.data_lock = data_lock
        self.get_ssh = get_ssh
        self.awg_manager_factory = awg_manager_factory
        self.protocol_base = protocol_base
        self.awg_protocols = awg_protocols
        # set_dns_via_exit(server_id, protocol, enabled) -> result; wired to
        # ExitLinkService in app.py so DNS stays a single mechanism.
        self.apply_dns_via_exit = apply_dns_via_exit
        # Injectable clock: the updater cache and the repair backoff are time
        # based and must be testable without sleeping.
        self._time = time_fn or time.time
        self._locks = defaultdict(asyncio.Lock)
        # Per-server serialization of the mutations that touch the containers:
        # a pause (set_enabled) and a per-instance toggle (set_split) used to
        # interleave their SSH calls, and a refresh could re-apply a stale
        # snapshot of the link flags. Nested order is always server lock, then
        # the per-protocol lock above.
        self._server_locks = defaultdict(asyncio.Lock)
        # uid -> timestamp of the last ensure_updater() attempt (successful or
        # not: a failing host is retried on the same 15-minute cadence, not on
        # every reconcile pass).
        self._updater_checked = {}
        # (uid, protocol) -> timestamp before which a failed repair is not
        # retried. In-memory is enough: a panel restart re-checks once and the
        # report still keeps the lost badge.
        self._repair_backoff = {}
        # uid -> (monotonic_ts, error, v4_count); see _prefix_list_health.
        self._prefix_cache = {}
        # Per-server serialization of the mutations that touch the containers:
        # a pause (set_enabled) and a per-instance toggle (set_split) used to
        # interleave their SSH calls, and a refresh could re-apply a stale
        # snapshot of the link flags. Nested order is always server lock, then
        # the per-protocol lock above.
    # ----- helpers -----

    def _server(self, data, server_id):
        servers = data.get('servers', [])
        if not isinstance(server_id, int) or server_id < 0 or server_id >= len(servers):
            raise SmartRouteError('server_not_found', 'Server not found', 404)
        return servers[server_id]

    # A mutation spans several SSH calls; the inventory can be reordered or
    # edited meanwhile. Persisting by the positional server_id then writes the
    # result to whichever server now sits at that index. Capture the stable
    # identity at request time and resolve the final write by it instead.
    _IDENTITY_KEYS = ('uid', 'host', 'ssh_port', 'username')

    @classmethod
    def _identity(cls, server):
        return {key: server.get(key) for key in cls._IDENTITY_KEYS}

    @staticmethod
    def _server_key(server, server_id):
        """Stable key for the per-server mutation lock (uid beats index)."""
        return str(server.get('uid') or f'#{server_id}')

    def _resolve_identity(self, data, identity):
        """Server with this uid whose endpoint still matches, or a stable error.

        Never falls back to a positional index: a legacy record without a uid,
        a duplicate uid, or an endpoint change fails closed (409) rather than
        writing the result to the wrong server."""
        uid = identity.get('uid')
        if not uid:
            raise SmartRouteError('server_not_found', 'Server has no stable id', 404)
        matches = [srv for srv in data.get('servers', []) if srv.get('uid') == uid]
        if len(matches) != 1:
            raise SmartRouteError('server_changed',
                                  'Server identity changed; refresh the inventory', 409)
        server = matches[0]
        if any(server.get(key) != identity.get(key) for key in self._IDENTITY_KEYS):
            raise SmartRouteError('server_changed',
                                  'Server identity changed; refresh the inventory', 409)
        return server

    @staticmethod
    def _split_instances_of(server):
        out = []
        for proto, rec in (server.get('protocols') or {}).items():
            link = (rec or {}).get('exit_link') or {}
            if link.get('smart_route'):
                out.append((proto, link))
        return out

    @staticmethod
    def _known_count(mapping, key):
        """(int value, known) for a count that may be absent or unreadable.

        The host reports None (or omits the key) when the file could not be
        read. That is *not* zero: a real 0 means an empty list. Collapsing
        both into 0 made a read error look like "the split routes are gone"
        and let an empty host list pass for a healthy expectation.
        """
        if not isinstance(mapping, dict) or key not in mapping:
            return None, False
        value = mapping.get(key)
        if value is None or isinstance(value, bool):
            return None, False
        try:
            return int(value), True
        except (TypeError, ValueError):
            return None, False

    @staticmethod
    def _not_covered(failures):
        """Canary addresses missing from the merged RU list (and not forced).

        The manager reports them as ``not_covered:<ip>``; re-applying routes
        cannot fix a missing prefix, so this is treated apart from route
        failures.
        """
        return [str(item) for item in (failures or [])
                if str(item).startswith('not_covered:')]

    def _settings(self, server):
        sm = server.setdefault('smartroute', {})
        sm.setdefault('own_subnets', [])
        sm.setdefault('exit_subnets', [])
        sm.setdefault('dns_via_exit', False)
        # Global on/off switch (the server-page card toggle). Pausing only
        # rolls the split routing out of the containers; the prefix lists,
        # timer and per-instance preferences all stay in place.
        sm.setdefault('enabled', True)
        # Resolver pair written into split-instance client configs: the
        # direct resolver is expected to be a RU IP (routed directly by the
        # throw table), the exit resolver a foreign one (routed through the
        # exit node). Routing, not the client, decides which path a query
        # takes.
        sm.setdefault('direct_dns', '77.88.8.8')
        sm.setdefault('exit_dns', '1.1.1.1')
        return sm

    @staticmethod
    def _validate_dns(ip, field):
        import ipaddress
        try:
            return str(ipaddress.IPv4Address(str(ip).strip()))
        except Exception:
            raise SmartRouteError('invalid_dns', f'{field} must be an IPv4 address')

    def _dns_pair(self, server):
        """Для split-инстанса — только RU-резолвер.

        Зарубежный fallback может вернуть для российского домена зарубежный
        CDN-IP, после чего IP-маршрутизация закономерно отправит его в exit0.
        """
        sm = (server.get('smartroute') or {})
        return (sm.get('direct_dns') or '77.88.8.8').strip()

    async def _route_path_for_ip(self, smartr, ip):
        """'direct' | 'exit' | 'unknown' for a host address, fail closed.

        The manager decides: forced-exit wins over the merged RU list, and an
        address outside merged is 'unknown'. A read error is never folded into
        'direct' - a resolver that is not routed directly would send RU
        domains to a foreign resolver and break the split clients.
        """
        try:
            path = await asyncio.to_thread(smartr.route_path_for_ip, ip)
        except Exception as err:
            raise SmartRouteError(
                'dns_route_unknown',
                f'Could not verify how {ip} is routed: {err}', 400)
        path = str(path or '').strip().lower()
        if path not in ('direct', 'exit', 'unknown'):
            raise SmartRouteError(
                'dns_route_unknown',
                f'Could not verify how {ip} is routed: unexpected answer {path!r}', 400)
        return path

    async def _require_direct_resolver(self, smartr, direct):
        """Raise a user-facing 4xx unless ``direct`` is routed directly."""
        path = await self._route_path_for_ip(smartr, direct)
        if path == 'direct':
            return
        if path == 'exit':
            raise SmartRouteError(
                'invalid_dns',
                f'{direct} is routed through the exit node; a direct DNS resolver '
                'must be a RU address covered by the merged list', 400)
        raise SmartRouteError(
            'dns_route_unknown',
            f'{direct} is not covered by the merged RU list; the direct DNS '
            'resolver must be routed directly', 400)

    async def _apply_dns_for_split(self, identity, protocol, enabled):
        """Point a split instance's client configs at the resolver pair, or
        restore what the instance had before its first split.

        Returns True on success. The routing still works without it, so the
        split toggle is not aborted mid-way, but the caller MUST surface the
        failure: a split instance whose clients resolve through a foreign
        resolver silently leaks RU domains, which is exactly the bug that used
        to be swallowed as a healthy success.
        """
        try:
            server = self._resolve_identity(self.load_data(), identity)
            rec = (server.get('protocols') or {}).get(protocol) or {}
            link = rec.get('exit_link') or {}
            awg = await self._awg(server)
            if enabled:
                if 'smart_route_prev_dns' not in link:
                    current = await asyncio.to_thread(awg._read_config_key, protocol, 'DNS')

                    def remember(lk):
                        lk.setdefault('smart_route_prev_dns', current)
                    await self._update_link(identity, protocol, remember)
                pair = self._dns_pair(server)
                await asyncio.to_thread(awg.update_awg_settings, protocol, dns=pair)
            elif 'smart_route_prev_dns' in link:
                prev = link.get('smart_route_prev_dns')

                def forget(lk):
                    lk.pop('smart_route_prev_dns', None)
                await asyncio.to_thread(awg.update_awg_settings, protocol,
                                        dns=prev if prev else '')
                await self._update_link(identity, protocol, forget)
        except Exception as err:
            logger.warning("smartroute DNS %s of %s failed: %s",
                           'apply' if enabled else 'restore', protocol, err)
            return False
        return True

    def _entry(self, data, server_id, protocol):
        server = self._server(data, server_id)
        if self.protocol_base(protocol) not in self.awg_protocols:
            raise SmartRouteError('protocol_not_awg', 'Only AmneziaWG instances support Smart Route')
        rec = (server.get('protocols') or {}).get(protocol) or {}
        link = rec.get('exit_link') or {}
        if not link.get('exit_uid'):
            raise SmartRouteError('not_linked', 'Link this instance to an exit node first')
        return server, rec, link

    async def _awg(self, server):
        return self.awg_manager_factory(await asyncio.to_thread(self.get_ssh, server))

    async def _smartr(self, server):
        return SmartRouteManager(await asyncio.to_thread(self.get_ssh, server))

    @staticmethod
    def _subnet_default():
        return f"{AWG_DEFAULTS['subnet_ip']}/{AWG_DEFAULTS['subnet_cidr']}"

    async def _container_ctx(self, awg, protocol):
        return (awg._container_name(protocol),
                awg._resolve_config_path(protocol),
                SmartRouteService._subnet_default())

    async def _update_link(self, identity, protocol, mutate):
        async with self.data_lock:
            data = self.load_data()
            server = self._resolve_identity(data, identity)
            rec = ((server.get('protocols') or {}).get(protocol)) or {}
            link = rec.get('exit_link')
            if link is None:
                return None
            mutate(link)
            self.save_data(data)
            return link

    def is_enabled_in_data(self, data, server_id):
        """Panel-side mirror of "app installed", for cheap UI gating. The
        host binary remains the source of truth; this only hides the flag."""
        try:
            return bool((self._server(data, server_id).get('smartroute') or {}).get('installed'))
        except SmartRouteError:
            return False

    # ----- app lifecycle -----

    # Each phase is its own short SSH call so the progress bar advances live.
    INSTALL_PHASES = ('prepare', 'script', 'units', 'activate', 'download',
                      'verify')

    async def install(self, server_id, progress=None):
        """Install the host side phase by phase.

        ``progress(stage, line)`` is called from the event loop for every
        output line of every phase (after the phase's SSH thread finished, so
        no file or asyncio IO ever runs on that thread).
        """
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        label = server.get('uid') or server_id
        smartr = await self._smartr(server)
        logs = []
        for phase in self.INSTALL_PHASES:
            lines = []
            lock = threading.Lock()

            def collect(text, _lines=lines, _lock=lock):
                with _lock:
                    _lines.append(text)

            logger.info("smartroute install %s: phase %s started", label, phase)
            try:
                out = await asyncio.to_thread(smartr.install, phase, collect)
            except SmartRouteError as err:
                logger.warning("smartroute install %s: phase %s failed: %s",
                               label, phase, err)
                if progress is not None:
                    for line in list(lines):
                        progress(phase, line)
                    progress(phase, f"ERROR: {err}")
                raise
            with lock:
                drained = list(lines)
                del lines[:]
            if progress is not None:
                for line in drained:
                    progress(phase, line)
            logs.append(out or '')
            logger.info("smartroute install %s: phase %s finished", label, phase)

        # uninstall удаляет /etc/smartroute; ручные списки восстанавливаем из
        # data.json, иначе UI показывал бы их, а хост применял пустые файлы.
        settings = self._settings(server)
        if settings.get('own_subnets') or settings.get('exit_subnets'):
            await asyncio.to_thread(
                smartr.set_custom_routes,
                settings.get('own_subnets') or [], settings.get('exit_subnets') or [])

        async with self.data_lock:
            data = self.load_data()
            server = self._resolve_identity(data, identity)
            self._settings(server)['installed'] = True
            self._settings(server)['enabled'] = True
            self.save_data(data)
        return {'status': 'success', 'log': '\n'.join(logs)}

    async def uninstall(self, server_id):
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        splits = self._split_instances_of(server)

        # 1) Per-container rollback FIRST (containers still exist and are
        #    marked): throw routes out, accounting down, conntrack flushed.
        #    After this the clients are back on "everything via exit0".
        rollback_failed = []
        for proto, _link in splits:
            try:
                awg = await self._awg(server)
                container, config_path, subnet_default = await self._container_ctx(awg, proto)
                smartr = await self._smartr(server)
                await asyncio.to_thread(smartr.disable_instance, container, config_path, subnet_default)
                await self._apply_dns_for_split(identity, proto, False)
            except Exception as err:
                logger.warning("smartroute rollback of %s failed: %s", proto, err)
                rollback_failed.append({'protocol': proto, 'error': str(err)})

        if rollback_failed:
            # Fail-stop (review hardening): host cleanup would delete the
            # markers and timer, stranding throw routes nobody manages and
            # making the failure irreversible. Keep everything in place so
            # the uninstall can be retried; nothing is recorded as removed.
            details = '; '.join(f"{f['protocol']}: {f['error']}"
                                for f in rollback_failed)
            raise SmartRouteError(
                'rollback_incomplete',
                f"Rollback failed for {len(rollback_failed)} instance(s) "
                f"({details}). The app is left intact - retry the uninstall.",
                409)

        # 2) Host cleanup (files, timer, leftover markers). Its own container
        #    loop is a no-op now - the markers are already gone.
        smartr = await self._smartr(server)
        log = await asyncio.to_thread(smartr.uninstall)

        # 3) Record the rollback so the UI badges every affected instance.
        async with self.data_lock:
            data = self.load_data()
            server = self._resolve_identity(data, identity)
            sm = server.get('smartroute') or {}
            sm['installed'] = False
            sm['enabled'] = False
            server['smartroute'] = sm
            for proto, link in self._split_instances_of(server):
                link['smart_route'] = False
                link['smart_route_lost'] = True
            self.save_data(data)

        # 4) Normalize the link state (conntrack flush via x_exit_sync).
        for proto, _ in splits:
            try:
                awg = await self._awg(server)
                await asyncio.to_thread(awg._exit_apply, proto)
            except Exception as err:
                logger.warning("exit re-sync after smartroute uninstall of %s failed: %s", proto, err)

        return {'status': 'success', 'log': log, 'rolled_back': [p for p, _ in splits]}

    # ----- status / lists -----

    async def status(self, server_id):
        data = self.load_data()
        server = self._server(data, server_id)
        sm = server.get('smartroute') or {}
        # Cheap path: without the data.json flag the top-level answer is
        # already "not installed", and the UI never reads `host` in that state.
        # Avoid constructing the manager and its SSH probe entirely.
        if sm.get('installed'):
            smartr = await self._smartr(server)
            host = await asyncio.to_thread(smartr.host_status)
            host['installed'] = host['installed'] and sm.get('installed', host['installed'])
        else:
            host = {}
        return {
            'status': 'success',
            'installed': bool(sm.get('installed')) and host['installed'],
            'enabled': bool(sm.get('enabled', True)),
            'host': host,
            'own_subnets': sm.get('own_subnets', []),
            'exit_subnets': sm.get('exit_subnets', []),
            'dns_via_exit': bool(sm.get('dns_via_exit', False)),
            'direct_dns': (sm.get('direct_dns') or '77.88.8.8'),
            'exit_dns': (sm.get('exit_dns') or '1.1.1.1'),
            'split_instances': [p for p, _ in split_instances(data, server_id)],
        }

    async def set_enabled(self, server_id, enabled):
        """Global pause/resume. Pausing rolls the split routing out of every
        split container (traffic falls back to the exit node); resuming
        re-applies it. Per-instance preferences (smart_route flags) are kept,
        so a resume restores exactly what was paused."""
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        sm = server.get('smartroute') or {}
        if not sm.get('installed'):
            raise SmartRouteError('app_not_installed',
                                  'Install Smart Route from the marketplace first', 409)
        enabled = bool(enabled)
        async with self._server_locks[self._server_key(server, server_id)]:
            # Re-read under the lock: a concurrent toggle may have changed the
            # flag while this request waited, and applying a stale snapshot is
            # how a pause used to undo a fresh per-instance toggle.
            data = self.load_data()
            server = self._resolve_identity(data, identity)
            sm = server.get('smartroute') or {}
            if bool(sm.get('enabled', True)) == enabled:
                return {'status': 'success', 'enabled': enabled, 'unchanged': True}

            awg = await self._awg(server)
            smartr = await self._smartr(server)
            applied, failed = [], []
            for proto, _link in self._split_instances_of(server):
                try:
                    container, config_path, subnet_default = await self._container_ctx(awg, proto)
                    if enabled:
                        await asyncio.to_thread(smartr.enable_instance, container, config_path, subnet_default)
                    else:
                        await asyncio.to_thread(smartr.disable_instance, container, config_path, subnet_default)
                    applied.append(proto)
                    if not await self._apply_dns_for_split(identity, proto, enabled):
                        # Never report a healthy resume whose clients still
                        # resolve through the wrong resolver: treat it as a
                        # failed instance and let the rollback below run.
                        raise SmartRouteError(
                            'dns_apply_failed',
                            f'DNS {"apply" if enabled else "restore"} for {proto} did not complete')
                except Exception as err:
                    logger.warning("smartroute %s of %s failed: %s",
                                   'resume' if enabled else 'pause', proto, err)
                    failed.append({'protocol': proto, 'error': str(err)})

            if failed:
                # Roll back in the opposite direction whatever was already
                # applied. A pause that stopped halfway would otherwise leave one
                # container split while the global switch still says "enabled";
                # a resume that stopped halfway would leave one container on
                # "everything via the exit" with the flag still "paused".
                rollback_failed = []
                for proto in reversed(applied):
                    try:
                        container, config_path, subnet_default = await self._container_ctx(awg, proto)
                        if enabled:
                            await asyncio.to_thread(
                                smartr.disable_instance, container, config_path, subnet_default)
                        else:
                            await asyncio.to_thread(
                                smartr.enable_instance, container, config_path, subnet_default)
                        await self._apply_dns_for_split(identity, proto, not enabled)
                    except Exception as err:
                        logger.warning("smartroute rollback of %s failed: %s", proto, err)
                        rollback_failed.append({'protocol': proto, 'error': str(err)})
                # The failure is visible to the UI even though the routing was
                # rolled back: the actual path on these instances is unknown.
                for entry in failed + rollback_failed:
                    await self._set_lost(identity, entry['protocol'], True)
                details = '; '.join(f"{f['protocol']}: {f['error']}" for f in failed)
                message = (f"{'Resume' if enabled else 'Pause'} did not complete for "
                           f"{len(failed)} instance(s) ({details}).")
                if applied:
                    message += (f" Rolled back {len(applied) - len(rollback_failed)}"
                                f" of {len(applied)} already-applied instance(s).")
                if rollback_failed:
                    message += (' Rollback also failed for '
                                + '; '.join(f"{f['protocol']}: {f['error']}"
                                            for f in rollback_failed) + '.')
                # The stored flag keeps its previous value, so the operation is
                # fully retryable once the cause is fixed.
                raise SmartRouteError('partial_failure',
                                      message + ' No state was recorded - fix the cause and retry.',
                                      409)

            async with self.data_lock:
                data = self.load_data()
                self._settings(self._resolve_identity(data, identity))['enabled'] = enabled
                self.save_data(data)

            for proto in applied:
                self._repair_backoff.pop((server.get('uid') or f'#{server_id}', proto), None)

            return {'status': 'success', 'enabled': enabled,
                    'applied': applied, 'failed': failed}

    async def set_dns_servers(self, server_id, direct, exit_):
        """Store the resolver pair and push the direct resolver into every
        split instance.

        A split instance's client config gets only `DNS = direct` (the RU
        resolver, routed directly by the throw table). `exit_` is saved as the
        server setting but is never written as the client's fallback: a foreign
        resolver can answer a RU domain with a foreign CDN IP, which the
        IP-based split then correctly sends out of the exit. Previously
        remembered per-instance DNS is left untouched."""
        direct = self._validate_dns(direct, 'direct_dns')
        exit_ = self._validate_dns(exit_, 'exit_dns')
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        if not (server.get('smartroute') or {}).get('installed'):
            raise SmartRouteError('app_not_installed',
                                  'Install Smart Route from the marketplace first', 409)
        # A direct resolver outside the merged RU list (1.1.1.1 is the classic
        # case) is routed through the exit node, so RU domains would resolve to
        # foreign CDN IPs and be split out of the exit. Verify BEFORE saving or
        # rewriting any client config: a rejected save must change nothing.
        smartr = await self._smartr(server)
        await self._require_direct_resolver(smartr, direct)
        async with self.data_lock:
            data = self.load_data()
            sm = self._settings(self._resolve_identity(data, identity))
            sm['direct_dns'] = direct
            sm['exit_dns'] = exit_
            self.save_data(data)
        # В split-конфиг уходит только RU-резолвер; exit_ сохраняется как
        # настройка для не-split режима, но не становится fallback клиента.
        pair = direct
        applied, failed = [], []
        for proto, _link in self._split_instances_of(server):
            try:
                awg = await self._awg(server)
                await asyncio.to_thread(awg.update_awg_settings, proto, dns=pair)
                applied.append(proto)
            except Exception as err:
                logger.warning("smartroute DNS pair apply to %s failed: %s", proto, err)
                failed.append({'protocol': proto, 'error': str(err)})
        return {'status': 'success', 'direct_dns': direct, 'exit_dns': exit_,
                'applied': applied, 'failed': failed}

    async def run_update(self, server_id):
        server = self._server(self.load_data(), server_id)
        smartr = await self._smartr(server)
        log = await asyncio.to_thread(smartr.run_update)
        return {'status': 'success', 'log': log}

    async def set_own_subnets(self, server_id, cidrs, exit_cidrs=None):
        server = self._server(self.load_data(), server_id)
        identity = self._identity(server)
        async with self._server_locks[self._server_key(server, server_id)]:
            server = self._resolve_identity(self.load_data(), identity)
            current = self._settings(server)
            forced_input = (current.get('exit_subnets') or []) if exit_cidrs is None else exit_cidrs
            try:
                direct, forced = validate_custom_routes(cidrs or [], forced_input)
            except ValueError as exc:
                code = 'route_conflict' if 'конфликт' in str(exc) else 'invalid_cidr'
                raise SmartRouteError(code, str(exc))
            smartr = await self._smartr(server)
            await asyncio.to_thread(smartr.set_custom_routes, direct, forced)
            async with self.data_lock:
                data = self.load_data()
                settings = self._settings(self._resolve_identity(data, identity))
                settings['own_subnets'] = direct
                settings['exit_subnets'] = forced
                self.save_data(data)
            # Refresh every split instance so the new subnets take effect now.
            for proto, _link in self._split_instances_of(server):
                try:
                    awg = await self._awg(server)
                    container, config_path, subnet_default = await self._container_ctx(awg, proto)
                    await asyncio.to_thread(
                        smartr.refresh_instance, container, config_path, subnet_default)
                except Exception as err:
                    logger.warning("smartroute refresh of %s after route-list change failed: %s", proto, err)
                    await self._set_lost(identity, proto, True)
            return {'status': 'success', 'own_subnets': direct, 'exit_subnets': forced}

    # ----- per-instance split toggle -----

    async def set_split(self, server_id, protocol, enabled):
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        if not (server.get('smartroute') or {}).get('installed'):
            raise SmartRouteError('app_not_installed',
                                  'Install Smart Route from the marketplace first', 409)
        _server, _rec, link = self._entry(data, server_id, protocol)
        enabled = bool(enabled)
        if enabled and not (server.get('smartroute') or {}).get('enabled', True):
            raise SmartRouteError('smartroute_paused',
                                  'Smart Route is paused server-wide; enable it from the Smart Route card first', 409)
        if enabled and (server.get('smartroute') or {}).get('dns_via_exit'):
            raise SmartRouteError(
                'dns_via_exit_conflicts_split',
                'Disable DNS via the exit node before enabling Smart Route', 409)
        # The server-level flag is not the only way into the conflict: the
        # per-link flag drives the same dnsmasq/exit DNS mechanism, so a split
        # instance with it still on would send client DNS through the exit
        # while its traffic is split.
        if enabled and link.get('dns_via_exit'):
            raise SmartRouteError(
                'dns_via_exit_conflicts_split',
                'Disable DNS via the exit node for this instance before enabling Smart Route', 409)
        if bool(link.get('smart_route')) == enabled and not link.get('smart_route_lost'):
            return {'status': 'success', 'smart_route': enabled, 'unchanged': True}

        async with self._server_locks[self._server_key(server, server_id)]:
            async with self._locks[(server.get('uid', server_id), protocol)]:
                # Re-read under both locks: a refresh or a global pause may have
                # rewritten the link while this toggle waited for the server.
                data = self.load_data()
                _server, _rec, link = self._entry(data, server_id, protocol)
                if bool(link.get('smart_route')) == enabled and not link.get('smart_route_lost'):
                    return {'status': 'success', 'smart_route': enabled, 'unchanged': True}
                awg = await self._awg(server)
                container, config_path, subnet_default = await self._container_ctx(awg, protocol)
                smartr = await self._smartr(server)
                if enabled:
                    ready = await asyncio.to_thread(smartr.list_ready)
                    if not ready:
                        raise SmartRouteError(
                            'list_not_ready',
                            'The RU prefix list is not ready; run the Smart Route update first', 409)
                    # A split instance's clients must use a resolver that is
                    # routed directly. With an exit/unknown resolver RU domains
                    # resolve to foreign CDN IPs and the split sends them out of
                    # the exit - refuse to enable instead of shipping that.
                    await self._require_direct_resolver(smartr, self._dns_pair(server))
                    log = await asyncio.to_thread(smartr.enable_instance, container, config_path, subnet_default)
                else:
                    log = await asyncio.to_thread(smartr.disable_instance, container, config_path, subnet_default)

                def mutate(lk):
                    lk['smart_route'] = enabled
                    if enabled:
                        lk['smart_route_lost'] = False
                await self._update_link(identity, protocol, mutate)
                if not await self._apply_dns_for_split(identity, protocol, enabled):
                    # The routes were applied, but the client resolver was not:
                    # never answer a healthy success, and keep the lost badge.
                    await self._set_lost(identity, protocol, True)
                    raise SmartRouteError(
                        'dns_apply_failed',
                        f'Smart Route was {"enabled" if enabled else "disabled"} for '
                        f'{protocol}, but rewriting its DNS config failed. '
                        'Fix the instance DNS and retry.', 409)
                # A manual toggle is a successful apply: it must not stay blocked
                # by a repair backoff recorded for the previous broken state.
                self._repair_backoff.pop((server.get('uid') or f'#{server_id}', protocol), None)

                # Apply the server-level DNS choice to the freshly split instance.
                if enabled and self.apply_dns_via_exit is not None:
                    dns_via_exit = bool((server.get('smartroute') or {}).get('dns_via_exit', False))
                    if bool(link.get('dns_via_exit')) != dns_via_exit:
                        try:
                            await self.apply_dns_via_exit(server_id, protocol, dns_via_exit)
                        except Exception as err:
                            logger.warning("dns_via_exit apply after split enable failed: %s", err)
        return {'status': 'success', 'smart_route': enabled, 'log': log}

    # ----- DNS choice for split instances -----

    async def set_dns_via_exit(self, server_id, enabled):
        data = self.load_data()
        server = self._server(data, server_id)
        identity = self._identity(server)
        async with self._server_locks[self._server_key(server, server_id)]:
            server = self._resolve_identity(self.load_data(), identity)
            if enabled and self._split_instances_of(server):
                raise SmartRouteError(
                    'dns_via_exit_conflicts_split',
                    'DNS via the exit node is incompatible with active Smart Route split instances', 409)
            self._settings(server)  # ensure shape (save below under lock)
            async with self.data_lock:
                data = self.load_data()
                self._settings(self._resolve_identity(data, identity))['dns_via_exit'] = bool(enabled)
                self.save_data(data)
            results = []
            if self.apply_dns_via_exit is not None:
                for proto, _link in self._split_instances_of(server):
                    try:
                        await self.apply_dns_via_exit(server_id, proto, bool(enabled))
                        results.append({'protocol': proto, 'status': 'success'})
                    except Exception as err:
                        logger.warning("dns_via_exit for %s failed: %s", proto, err)
                        results.append({'protocol': proto, 'status': 'error', 'error': str(err)})
            failed = [r for r in results if r.get('status') != 'success']
            out = {'status': 'partial_failure' if failed else 'success',
                   'dns_via_exit': bool(enabled), 'results': results}
            if failed:
                # The server-level flag is already stored (that part worked),
                # but the per-instance DNS switch did not: the UI must show the
                # failures instead of a full success.
                out['failed'] = failed
            return out

    # ----- self-healing after container restarts -----

    async def migrate_timer(self, server_id=None):
        """Re-install the host timer with an absolute schedule, once per host.

        Panels up to v1.8.14 wrote ``OnUnitActiveSec=1h``: a monotonic timer
        that silently stops arming when the service's activation stamp goes
        stale (host-a and host-b, 2026-11-19: "active" but no next run for days).
        The unit is rewritten only on install, so existing installations would
        keep the broken timer forever without this pass.

        Skips servers that do not run Smart Route, hosts without systemd, and
        units the panel does not own. Never raises for one host: the report
        says what happened and a failing host stays pending for the next start.

        Review A5: a repeated panel start re-enters only hosts whose record is
        still pending; a host this very record marks done (or unsupported) is
        not contacted again. An explicit server_id is a manual repair: it is
        always checked, record notwithstanding.
        """
        data = self.load_data()
        servers = data.get('servers') or []
        if server_id is None:
            targets = list(enumerate(servers))
        else:
            targets = [(server_id, self._server(data, server_id))]
        known = self._timer_migration_hosts(data) if server_id is None else {}
        report = []
        for idx, server in targets:
            if not (server.get('smartroute') or {}).get('installed'):
                continue
            if server_id is None:
                done = known.get(server.get('uid'))
                if isinstance(done, dict) and done.get('pending') != True:
                    continue
            label = server.get('name') or server.get('uid') or idx
            entry = {'server': label, 'uid': server.get('uid')}
            report.append(entry)
            try:
                smartr = await self._smartr(server)
                if not await asyncio.to_thread(smartr.is_installed):
                    entry['state'] = 'not-installed'
                    continue
                result = await asyncio.to_thread(smartr.migrate_timer)
                entry.update(result)
                if result['state'] == 'migrated':
                    logger.warning(
                        "smartroute: timer unit of %s was legacy (OnUnitActiveSec) "
                        "and has been rewritten to an absolute schedule (%s)",
                        label, result.get('detail') or 'no backup')
                elif result['state'].startswith('failed'):
                    logger.warning("smartroute: timer migration failed on %s: %s",
                                   label, result.get('detail') or result['state'])
                # An unrecognised answer (no marker in the script output) is
                # not proof of success: keep the host pending instead of
                # closing the one-shot migration on an empty read.
                await self._set_timer_migration(
                    entry['uid'],
                    ok=not (result['state'].startswith('failed')
                            or result['state'] == 'unknown'),
                    state=result['state'])
            except Exception as err:
                logger.warning("smartroute timer migration on %s failed: %s", label, err)
                entry['state'] = 'failed-exception'
                entry['detail'] = str(err)
        return report

    async def _set_timer_migration(self, uid, *, ok, state):
        """Record the per-host outcome in data.json (best effort)."""
        if not uid:
            return
        try:
            async with self.data_lock:
                data = self.load_data()
                rec = (data.setdefault('panel_migrations', {})
                       .setdefault(SMARTR_TIMER_MIGRATION_KEY, {}))
                hosts = rec.setdefault('hosts', {})
                hosts[uid] = {'state': state,
                              'at': datetime.now(timezone.utc).isoformat(timespec='seconds')}
                if ok:
                    hosts[uid].pop('pending', None)
                else:
                    hosts[uid]['pending'] = True
                self.save_data(data)
        except Exception as err:
            logger.warning("smartroute: could not record timer migration of %s: %s",
                           uid, err)

    @staticmethod
    def _timer_migration_hosts(data):
        """Per-host timer migration bookkeeping from data.json (read-only)."""
        migrations = data.get('panel_migrations') or {}
        rec = migrations.get(SMARTR_TIMER_MIGRATION_KEY) or {}
        hosts = rec.get('hosts') or {}
        return hosts if isinstance(hosts, dict) else {}

    def _remember_prefix_list(self, uid, error, count):
        """Remember the last prefix-list reading for one host (in memory).

        A later pass reuses it when the host is briefly unreachable instead of
        returning "0 prefixes" and standing down for the whole fleet. The panel
        does not persist this anywhere: a restart re-reads the host, so a stale
        cache cannot outlive the process.
        """
        if uid:
            self._prefix_cache[uid] = (time.monotonic(), error, int(count))

    def _cached_prefix_list(self, uid):
        """(error, count) from the cache, or None when absent/expired."""
        entry = self._prefix_cache.get(uid or '')
        if not entry:
            return None
        stored_at, error, count = entry
        if time.monotonic() - stored_at > SMARTR_PREFIX_CACHE_TTL:
            return None
        return (error, count)

    async def _prefix_list_health(self, server):
        """(error, v4_count) of this host's prefix list, best effort.

        The list lives on the panel-managed host, and every host has its own:
        a broken download on one server must not stop the self-heal of the
        others, and an unreachable host must not decide the fate of a pass that
        was started for a different one. The reading is cached per uid for a
        short while so repeated passes do not re-probe every host.
        """
        uid = server.get('uid')
        cached = self._cached_prefix_list(uid)
        if cached is not None:
            return cached
        try:
            smartr = await self._smartr(server)
            status = await asyncio.to_thread(smartr.host_status)
        except Exception as err:
            return str(err), 0
        # host_status merges status.json both flat and under 'status';
        # accept either shape so the guard never depends on the manager
        # version that produced it.
        counts = status.get('status') if isinstance(status.get('status'), dict) else status
        try:
            error = status.get('error')
            count = int(counts.get('prefixes_v4') or 0)
        except (TypeError, ValueError):
            return 'invalid prefix count', 0
        self._remember_prefix_list(uid, error, count)
        return error, count

    async def reconcile(self, server_id=None):
        """Re-apply split routing to instances whose in-container state is gone.

        Every path that recreates an AWG container (kernel/plugin upgrade,
        ``docker restart``, host reboot, image change) wipes table 200 and the
        mangle accounting chains, while the panel still records the instance
        as split. Until now only the hourly host timer put the throw routes
        back - and if that timer was stuck, RU traffic silently went through
        the exit node with no error anywhere (host-a, 2026-11-19).

        This pass asks the container for its throw count and re-applies the
        host-side enable when it is zero. Idempotent: a healthy instance is
        only read. Never raises for a single container - the report says what
        failed, and the next round retries.

        Healthy means *known* counts: the host's merged/forced prefix files
        and the instance counters must be readable and equal, plus the canary.
        An unknown count is never treated as healthy and never clears the lost
        badge. Servers with split instances also get a versioned updater/timer
        ensure at most once per 15 minutes; a failure there degrades the server
        but does not stop the pass. A repair that does not restore the routes
        backs off for 30 minutes per (uid, protocol) so the 5-minute pass does
        not keep flushing conntrack.
        """
        data = self.load_data()
        servers = data.get('servers') or []
        if server_id is None:
            targets = list(enumerate(servers))
        else:
            targets = [(server_id, self._server(data, server_id))]
        report = []
        for idx, server in targets:
            sm = server.get('smartroute') or {}
            if not sm.get('installed') or not sm.get('enabled', True):
                continue
            splits = self._split_instances_of(server)
            # No split instance: nothing to reconcile and no reason to spend
            # two SSH round trips on host_status/updater for this server.
            if not splits:
                continue
            identity = self._identity(server)
            label = server.get('name') or server.get('uid') or idx
            uid = server.get('uid') or f'#{idx}'
            cached_prefix = self._cached_prefix_list(uid)
            if cached_prefix is not None and cached_prefix[1] < SMARTR_MIN_PREFIXES:
                list_error, list_count = cached_prefix
                logger.warning(
                    "smartroute: reconcile of %s skipped - prefix list is not "
                    "usable (v4=%s error=%s)", label, list_count, list_error or 'none')
                report.append({'server': label, 'protocol': '-',
                               'skipped': 'prefix-list',
                               'prefixes_v4': list_count, 'error': list_error})
                continue
            try:
                smartr = await self._smartr(server)
            except Exception as err:
                # A broken SSH target must not stop the pass for the park.
                logger.warning("smartroute reconcile of %s: manager unavailable: %s",
                               label, err)
                for proto, _link in splits:
                    report.append({'server': label, 'protocol': proto,
                                   'error': f'manager unavailable: {err}'})
                    await self._set_lost(identity, proto, True)
                continue

            updater_error = None
            if self._updater_due(uid):
                self._updater_checked[uid] = self._time()
                try:
                    await asyncio.to_thread(smartr.ensure_updater)
                except Exception as err:
                    logger.warning("smartroute updater ensure of %s failed: %s",
                                   label, err)
                    updater_error = f'updater/timer migration failed: {err}'

            host, host_error = {}, None
            try:
                host = await asyncio.to_thread(smartr.host_status)
            except Exception as err:
                logger.warning("smartroute host status of %s failed: %s", label, err)
                host_error = f'host status unreadable: {err}'
            if not isinstance(host, dict):
                host = {}

            if not host_error:
                prefix_status = (host.get('status')
                                 if isinstance(host.get('status'), dict) else host)
                # Консервативная проверка: пропускаем только хост, который сам
                # прислал счётчик в легаси-поле prefixes_v4, и только когда он
                # заведомо мал. Пустой/неизвестный счёт (включая хосты без этого
                # поля — сейчас это норма для агрегатора) не доказательство
                # сломанной базы, поэтому такой хост не пропускается и self-heal
                # для него работает как прежде.
                raw_count = prefix_status.get('prefixes_v4')
                list_error = host.get('error')
                try:
                    list_count = int(raw_count)
                    countable = True
                except (TypeError, ValueError):
                    list_count, countable = 0, False
                if countable:
                    self._remember_prefix_list(uid, list_error, list_count)
                if countable and 0 < list_count < SMARTR_MIN_PREFIXES:
                    logger.warning(
                        "smartroute: reconcile of %s skipped - prefix list is not "
                        "usable (v4=%s error=%s)", label, list_count, list_error or 'none')
                    report.append({'server': label, 'protocol': '-',
                                   'skipped': 'prefix-list',
                                   'prefixes_v4': list_count, 'error': list_error})
                    continue

            expected, expected_known = self._known_count(host, 'merged_v4')
            expected_exit, expected_exit_known = self._known_count(host, 'forced_exit_v4')
            if host_error:
                unknown_reason = host_error
            elif not expected_known:
                unknown_reason = 'merged RU prefix count is unknown'
            elif expected <= 0:
                unknown_reason = 'merged RU prefix list is not ready (0 prefixes)'
            elif not expected_exit_known:
                unknown_reason = 'forced-exit prefix count is unknown'
            else:
                unknown_reason = None

            for proto, _link in splits:
                entry = {'server': label, 'protocol': proto}
                report.append(entry)
                if updater_error:
                    entry['error'] = updater_error
                if unknown_reason:
                    # A real 0 or a read error is not "healthy": the expected
                    # route set cannot be verified. Repair is not attempted
                    # either - applying an empty/unread expectation is exactly
                    # how an empty table used to look like a success - and a
                    # lost badge is never cleared on a guess.
                    entry['error'] = (f'{entry["error"]}; {unknown_reason}'
                                      if entry.get('error') else unknown_reason)
                    entry['repaired'] = False
                    await self._set_lost(identity, proto, True)
                    continue
                attempted_repair = False
                try:
                    awg = await self._awg(server)
                    container, config_path, subnet_default = await self._container_ctx(awg, proto)
                    before = await asyncio.to_thread(
                        smartr.instance_counters, container, config_path, subnet_default)
                    throws, throws_known = self._known_count(before, 'throw_routes')
                    forced, forced_known = self._known_count(before, 'forced_exit_routes')
                    canary = []
                    if throws:
                        canary = await asyncio.to_thread(
                            smartr.instance_route_check, container, config_path, subnet_default)
                    entry.update({'throw_routes': throws, 'forced_exit_routes': forced,
                                  'canary_failed': canary})
                    key = (uid, proto)
                    not_covered = self._not_covered(canary)
                    if not_covered:
                        # The canary address is absent from merged_v4.cidr (and
                        # not forced-exit): the list itself is incomplete, so a
                        # re-apply cannot fix it and would only flush
                        # conntrack. Read-only until the list is updated; the
                        # healthy branch above clears the backoff as soon as
                        # the canary is covered again.
                        now = self._time()
                        until = self._repair_backoff.get(key)
                        if until is None or now >= until:
                            until = now + REPAIR_BACKOFF_SECONDS
                            self._repair_backoff[key] = until
                        entry['repaired'] = False
                        entry['not_covered'] = not_covered
                        entry['repair_backoff_until'] = int(until)
                        reason = ('canary not covered by merged RU list: '
                                  + ', '.join(not_covered))
                        entry['error'] = (f'{entry["error"]}; {reason}'
                                          if entry.get('error') else reason)
                        await self._set_lost(identity, proto, True)
                        continue
                    routes_ok = (throws_known and throws > 0
                                 and throws == expected
                                 and forced_known and forced == expected_exit
                                 and not canary)
                    if routes_ok:
                        # A healthy read is proof the instance recovered (or a
                        # route-list change fixed it): clear the backoff.
                        self._repair_backoff.pop(key, None)
                        if updater_error:
                            entry['repaired'] = False
                            await self._set_lost(identity, proto, True)
                            continue
                        await self._set_lost(identity, proto, False)
                        continue

                    now = self._time()
                    until = self._repair_backoff.get(key)
                    if until is not None and now < until:
                        entry['repaired'] = False
                        entry['repair_backoff_until'] = int(until)
                        entry['error'] = ('repair postponed after a failed attempt'
                                          + (f'; {entry["error"]}' if entry.get('error') else ''))
                        await self._set_lost(identity, proto, True)
                        continue

                    # enable_instance restores both route types and accounting.
                    attempted_repair = True
                    await asyncio.to_thread(smartr.enable_instance, container,
                                            config_path, subnet_default)
                    after = await asyncio.to_thread(
                        smartr.instance_counters, container, config_path, subnet_default)
                    restored, restored_known = self._known_count(after, 'throw_routes')
                    restored_exit, restored_exit_known = self._known_count(after, 'forced_exit_routes')
                    canary_after = await asyncio.to_thread(
                        smartr.instance_route_check, container, config_path, subnet_default)
                    ok = (restored_known and restored > 0
                          and restored == expected
                          and restored_exit_known and restored_exit == expected_exit
                          and not canary_after
                          and updater_error is None)
                    entry.update({'repaired': True, 'throw_routes_after': restored,
                                  'forced_exit_routes_after': restored_exit,
                                  'canary_failed': canary_after})
                    logger.warning(
                        "smartroute: %s/%s split routes degraded; re-applied, "
                        "direct=%s forced_exit=%s canary_failed=%s",
                        label, proto, restored, restored_exit, canary_after)
                    if not ok:
                        self._repair_backoff[key] = now + REPAIR_BACKOFF_SECONDS
                        entry['repair_backoff_until'] = int(now + REPAIR_BACKOFF_SECONDS)
                        problems = []
                        if not restored_known:
                            problems.append('route counters unreadable after re-apply')
                        elif restored != expected:
                            problems.append(f'direct={restored} expected={expected}')
                        if not restored_exit_known:
                            problems.append('forced-exit counters unreadable after re-apply')
                        elif restored_exit != expected_exit:
                            problems.append(
                                f'forced_exit={restored_exit} expected={expected_exit}')
                        if canary_after:
                            problems.append(f'canary: {canary_after}')
                        not_covered_after = self._not_covered(canary_after)
                        if not_covered_after:
                            entry['not_covered'] = not_covered_after
                            problems.append('canary not covered by merged RU list: '
                                            + ', '.join(not_covered_after))
                        if updater_error:
                            problems.append(updater_error)
                        entry['error'] = ('split routes are still degraded after re-apply'
                                          + (': ' + '; '.join(problems) if problems else ''))
                    else:
                        self._repair_backoff.pop(key, None)
                    await self._set_lost(identity, proto, not ok)
                except Exception as err:
                    if attempted_repair:
                        # Do not hammer a broken instance every reconcile pass:
                        # a failed re-apply (or an unreadable result) is
                        # retried after the backoff, while `lost` stays on.
                        until = self._time() + REPAIR_BACKOFF_SECONDS
                        self._repair_backoff[(uid, proto)] = until
                        entry['repair_backoff_until'] = int(until)
                    logger.warning("smartroute reconcile of %s/%s failed: %s",
                                   label, proto, err)
                    entry['error'] = str(err)
                    # Никакого молчаливого «зелёного» split: при неудаче UI
                    # обязан показать, что фактический путь не подтверждён.
                    await self._set_lost(identity, proto, True)
        return report

    def _updater_due(self, uid):
        last = self._updater_checked.get(uid)
        return last is None or (self._time() - last) >= UPDATER_CHECK_INTERVAL_SECONDS

    async def _set_lost(self, identity, protocol, lost):
        """Persist the UI badge flag; never fail the reconcile pass for it."""
        try:
            async with self.data_lock:
                data = self.load_data()
                server = self._resolve_identity(data, identity)
                rec = (server.get('protocols') or {}).get(protocol) or {}
                link = rec.get('exit_link')
                if link is None or bool(link.get('smart_route_lost')) == bool(lost):
                    return
                link['smart_route_lost'] = bool(lost)
                self.save_data(data)
        except Exception as err:
            logger.warning("smartroute: could not record smart_route_lost for %s: %s",
                           protocol, err)

    # ----- counters (merged into the exit-link status payload) -----


    async def counters(self, server_id, protocol):
        data = self.load_data()
        server, _rec, link = self._entry(data, server_id, protocol)
        if not link.get('smart_route'):
            return {'enabled': False}
        awg = await self._awg(server)
        container, config_path, subnet_default = await self._container_ctx(awg, protocol)
        smartr = await self._smartr(server)
        out = await asyncio.to_thread(smartr.instance_counters, container, config_path, subnet_default)
        return {'enabled': True, **out}
