"""Background WARP jobs for the per-instance egress contour (issue #277).

The HTTP layer validates identity/ToS/XOR and starts a job, the job mutates
the authoritative state file and (for link/unlink) regenerates the container
start script with a warp context.

S4a adds the real wgcf install/repair/uninstall path: pinned wgcf delivery,
sanitized warp0.conf and the start.sh hand-off. Dataplane preparation,
verification and rollback belong to the follow-up stages. Everything here is
deliberately sequential and idempotent.
"""

import asyncio
import contextlib
import hashlib
import logging
import shlex
import threading
import time
import uuid

import warp_service as ws

logger = logging.getLogger(__name__)

# One lock per server uid. The quota check, the real wgcf registration and the
# timestamp write must be one critical section: an import registers on its
# source server while target jobs are serialized on another uid.
_REGISTER_LOCKS = {}
_REGISTER_LOCKS_GUARD = threading.Lock()


def _register_lock(uid):
    key = str(uid or '')
    with _REGISTER_LOCKS_GUARD:
        lock = _REGISTER_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _REGISTER_LOCKS[key] = lock
        return lock


# One lock per profile digest. Taken while a remote profile is read and
# proved on the target, it closes the window between the second activity
# check and the temporary handshake: two targets cannot wire one identity
# at the same time.
_IDENTITY_LOCKS = {}
_IDENTITY_LOCKS_GUARD = threading.Lock()


def _identity_lock(conf_hash):
    key = str(conf_hash or '')
    with _IDENTITY_LOCKS_GUARD:
        lock = _IDENTITY_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _IDENTITY_LOCKS[key] = lock
        return lock


@contextlib.asynccontextmanager
async def _identity_guard(conf_hash):
    """Hold the identity lock without blocking the event loop.

    Two jobs on different uids run in one event loop: a blocking acquire would
    stall every coroutine, so the wait happens in a worker thread.
    """
    lock = _identity_lock(conf_hash)
    await asyncio.to_thread(lock.acquire)
    try:
        yield
    finally:
        lock.release()


# Bounded cascade (see docs/warp-cascade-install.md, section 7).
CASCADE_REMOTE_SERVER_LIMIT = 16
CASCADE_PROBE_CONCURRENCY = 4
CASCADE_SOURCE_PROBE_TIMEOUT = 20
CASCADE_DISCOVERY_DEADLINE = 90
CASCADE_GATEWAY_ATTEMPTS = 2
CASCADE_TARGET_SOFT_DEADLINE = 600
CASCADE_JOB_SOFT_DEADLINE = 1800


class _ProbeDeadline(Exception):
    """The probe ran out of its own budget: stop, do not start another call."""


def _left(deadline, cap):
    """Seconds left before an absolute deadline, capped, never negative.

    Raises ``_ProbeDeadline`` instead of returning a fresh minimum: a probe
    that has outlived its window must not get another SSH call.
    """
    if deadline is None:
        return cap
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _ProbeDeadline()
    return min(cap, max(0.5, remaining))

# awg_legacy is rejected by the warp contour (srv_warp_protocol_unsupported).
WARP_AWG_BASES = ('awg', 'awg2', 'awg3')
# Everything the contour may link. An AmneziaWG instance runs warp0 inside
# its container; Xray and NaiveProxy carry the tunnel as a core outbound.
WARP_CONSUMER_BASES = WARP_AWG_BASES + ('xray', 'naive')
WARP_CORE_BASES = ('xray', 'naive')

# wgcf is pinned. The sha256 map stays empty until PoC-0 records the hashes of
# the exact release binaries; sha256 verification is mandatory before release
# (see the TZ, wgcf: pin+sha256). When a hash is present _ensure_wgcf enforces it.
WGCF_VERSION = '2.2.22'
WGCF_URLS = {
    'amd64': 'https://github.com/ViRb3/wgcf/releases/download/v2.2.22/wgcf_2.2.22_linux_amd64',
    'arm64': 'https://github.com/ViRb3/wgcf/releases/download/v2.2.22/wgcf_2.2.22_linux_arm64',
}
WGCF_SHA256 = {}

WARP_DIR_TMPL = '/opt/amnezia/awg/warp/%s'


def _protocol_base(protocol):
    return str(protocol or '').split('__', 1)[0]


def _is_core(protocol):
    return _protocol_base(protocol) in WARP_CORE_BASES


# Kept for callers that used the original Xray-only predicate.
def _is_xray(protocol):
    return _protocol_base(protocol) == 'xray'


def _warp_dir(protocol):
    return WARP_DIR_TMPL % protocol


def _xray_link(uid, protocol, egress_ip):
    """The link record of an Xray instance, confirmed the moment it is
    written: the live core carried a request right before."""
    return {
        'active': True,
        # Names are resolved inside the tunnel, by the core's own stack:
        # nothing of the host's resolver is in the path.
        'dns_via_warp': True,
        'applied_at': ws.now_ts(),
        'stale': None,
        'server_uid': ws._norm_uid(uid),
        'entry_uid': ws._norm_uid(uid),
        'protocol': protocol,
        'dataplane_ok': True,
        'dataplane_ok_at': ws.now_ts(),
        'egress_ip': egress_ip,
    }


class WarpRuntime:
    """Run one warp job at a time per server uid.

    ``job_end`` is injected by app.py (its in-memory registry lives there) so
    this module never imports the application module.
    """

    # Protocol bases the warp contour may manage (awg_legacy is excluded).
    awg_protocols = WARP_AWG_BASES
    # Bases that may be linked to WARP: AmneziaWG instances and Xray.
    consumer_protocols = WARP_CONSUMER_BASES

    def __init__(self, load_data, save_data, data_lock, get_ssh,
                 awg_manager_factory, state_store, job_end=None,
                 xray_manager_factory=None):
        self.load_data = load_data
        self.save_data = save_data
        self.data_lock = data_lock
        self.get_ssh = get_ssh
        self.awg_manager_factory = awg_manager_factory
        self.state_store = state_store
        self.job_end = job_end
        self.xray_manager_factory = xray_manager_factory

    # ----- helpers ----------------------------------------------------------

    @staticmethod
    def _server(data, server_id, uid=None):
        servers = data.get('servers') or []
        if uid:
            for idx, server in enumerate(servers):
                if server.get('uid') == uid:
                    return idx, server
            return None, None
        if isinstance(server_id, int) and 0 <= server_id < len(servers):
            return server_id, servers[server_id]
        return None, None

    def _awg_protocols(self, server):
        out = []
        for proto in (server.get('protocols') or {}):
            if _protocol_base(proto) in self.awg_protocols:
                out.append(proto)
        return out

    async def _awg(self, server):
        # get_ssh() blocks on ensure_connected; never call it on the loop.
        ssh = await asyncio.to_thread(self.get_ssh, server)
        return self.awg_manager_factory(ssh)

    def _consumer_protocols(self, server):
        """Every instance of this server the contour may link."""
        return [proto for proto in (server.get('protocols') or {})
                if _protocol_base(proto) in self.consumer_protocols]

    async def _manager(self, server, protocol):
        """The manager of one instance a job works on: a single AmneziaWG
        manager serves every AmneziaWG instance, an Xray manager serves one."""
        if _is_core(protocol):
            if self.xray_manager_factory is None:
                raise ws.SrvWarpError('srv_warp_protocol_unsupported', 409)
            ssh = await asyncio.to_thread(self.get_ssh, server)
            return self.xray_manager_factory(ssh, protocol)
        return await self._awg(server)

    def _dir(self, manager, protocol):
        """Where an instance keeps account.toml and warp0.conf. For Xray
        that is its own config directory, which a protocol backup leaves out."""
        if _is_core(protocol):
            return manager.warp_dir()
        return _warp_dir(protocol)

    @staticmethod
    def _require_awg(protocol):
        """Refuse a job that only makes sense for an AmneziaWG instance."""
        if _protocol_base(protocol) not in WARP_AWG_BASES:
            raise ws.SrvWarpError('srv_warp_protocol_unsupported', 409)

    async def _mutate_data(self, mutate):
        """Reload under DATA_LOCK after SSH and persist only what changed.

        Never write a whole pre-SSH snapshot: another panel writer may have
        updated data.json while the job was talking to the server.
        """
        async with self.data_lock:
            data = self.load_data()
            result = mutate(data)
            self.save_data(data)
            return result

    def _finish(self, uid, job_id):
        if not self.job_end:
            return
        try:
            self.job_end(uid, job_id)
        except Exception:
            logger.exception("Failed to release warp job %s for %s", job_id, uid)

    @staticmethod
    def _overhead(manager, protocol):
        """Transport bytes added per packet, from the live AWG parameters."""
        params = {}
        try:
            params = manager._get_awg_params_from_config(protocol) or {}
        except Exception:
            params = {}
        method = getattr(manager, 'transport_overhead', None)
        if callable(method):
            try:
                return int(method(params))
            except Exception:
                pass
        try:
            from managers.awg_manager import transport_overhead
            return int(transport_overhead(params))
        except Exception:
            return ws.WARP_TRANSPORT_OVERHEAD

    @staticmethod
    def _custom_config_mtu(text):
        """MTU from a saved customConfig, or None when there is no MTU line."""
        for line in str(text or '').splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith('#') or '=' not in stripped:
                continue
            name, _, value = stripped.partition('=')
            if name.strip().upper() != 'MTU':
                continue
            try:
                return int(value.strip())
            except (TypeError, ValueError):
                return None
        return None

    def _clients_over_budget(self, manager, protocol, budget):
        """Client names whose saved config exceeds the new warp MTU."""
        getter = getattr(manager, '_get_clients_table', None)
        if not callable(getter):
            return []
        try:
            clients = getter(protocol) or []
        except Exception:
            # Unreadable table is not proof of a conflict; reissue enforces
            # the budget again on the next client-config save.
            logger.exception("warp budget: clientsTable read failed for %s",
                             protocol)
            return []
        over = []
        for client in clients:
            user_data = client.get('userData') or {}
            mtu = self._custom_config_mtu(user_data.get('customConfig'))
            if mtu is not None and mtu > int(budget):
                over.append(str(user_data.get('clientName')
                                or client.get('clientId') or '?'))
        return over

    def _server_warp_installed(self, data, uid, installed):
        idx, server = self._server(data, None, uid)
        if idx is None:
            return False
        warp = server.setdefault('warp', {})
        warp['installed'] = bool(installed)
        return True

    async def _recount_installed(self, uid, protocols):
        state = self.state_store.load()
        installed = False
        for proto in protocols:
            rec = ws.proto_record(state, uid, proto)
            if (rec.get('warp') or {}).get('registered') or ws.warp_link(rec):
                installed = True
                break
        await self._mutate_data(
            lambda data: self._server_warp_installed(data, uid, installed))

    # ----- container-side helpers (wgcf, warp0.conf, start.sh) --------------

    def _targets(self, server, protocol=None):
        known = server.get('protocols') or {}
        if protocol:
            if _protocol_base(protocol) not in self.consumer_protocols:
                raise ws.SrvWarpError('srv_warp_protocol_unsupported', 409)
            if protocol not in known:
                # The instance was deleted after the request was queued (or
                # the record never existed): an empty target list used to be
                # a silent no-op that still reported success.
                raise ws.SrvWarpError('srv_warp_no_targets', 409)
            return [protocol]
        return self._consumer_protocols(server)

    @staticmethod
    def _config_path(manager, protocol):
        fn = getattr(manager, '_config_path', None)
        if not callable(fn):
            return None
        try:
            return fn(protocol)
        except Exception:
            return None

    @staticmethod
    def _container_running(manager, protocol):
        ssh = getattr(manager, 'ssh', None)
        state = None
        fn = getattr(ssh, 'docker_container_state', None)
        if callable(fn):
            try:
                state = fn(manager._container_name(protocol))
            except Exception:
                state = None
        if isinstance(state, (tuple, list)) and len(state) >= 2:
            return bool(state[1])
        if isinstance(state, str):
            return state.strip().lower() == 'running'
        if isinstance(state, bool):
            return state
        check = getattr(manager, 'check_container_running', None)
        if callable(check):
            try:
                return bool(check(protocol))
            except TypeError:
                # An Xray manager serves one instance: its check takes no
                # protocol. (One raised inside the check ends as False below.)
                try:
                    return bool(check())
                except Exception:
                    return False
            except Exception:
                return False
        # A failed snapshot must not silently turn install into a no-op.
        return True

    def _sh(self, manager, protocol, script, timeout=60):
        """Run a shell snippet inside the instance container as root."""
        container = manager._container_name(protocol)
        quoted = str(script).replace("'", "'\\''")
        command = "docker exec -i %s sh -c '%s'" % (container, quoted)
        return manager.ssh.run_sudo_command(command, timeout=timeout)

    def _ensure_wgcf(self, manager, protocol):
        out, _err, code = self._sh(manager, protocol, 'command -v wgcf')
        if code == 0 and (out or '').strip():
            return

        out, _err, code = self._sh(manager, protocol, 'uname -m')
        machine = (out or '').strip().lower()
        arch = {
            'x86_64': 'amd64',
            'amd64': 'amd64',
            'aarch64': 'arm64',
            'arm64': 'arm64',
        }.get(machine)
        if not arch:
            raise ws.SrvWarpError('srv_warp_arch_unsupported', 409)

        url = WGCF_URLS.get(arch)
        if not url:
            raise ws.SrvWarpError('srv_warp_arch_unsupported', 409)
        _out, err, code = self._sh(
            manager, protocol,
            'curl -fsSL %s -o /usr/local/bin/wgcf && chmod 755 /usr/local/bin/wgcf'
            % url,
            timeout=120,
        )
        if code != 0:
            logger.warning("wgcf download failed for %s/%s: %s",
                           protocol, arch, err)
            raise ws.SrvWarpError('srv_warp_register_failed', 502)

        expected = WGCF_SHA256.get(arch)
        if expected:
            out, _err, code = self._sh(
                manager, protocol, 'sha256sum /usr/local/bin/wgcf')
            actual = (out or '').split()[0] if (out or '').split() else ''
            if code != 0 or actual.lower() != expected.lower():
                logger.warning("wgcf sha256 mismatch for %s/%s", protocol, arch)
                raise ws.SrvWarpError('srv_warp_register_failed', 502)

        out, _err, code = self._sh(manager, protocol, 'command -v wgcf')
        if code != 0 or not (out or '').strip():
            raise ws.SrvWarpError('srv_warp_register_failed', 502)

    @staticmethod
    def _warp_probe_script(protocol):
        """Shell snippet that reports the live facts of the WARP dataplane.

        Mirrors the fatal checks of ``x_warp_up`` in start.sh: a link that is
        only half applied leaves client traffic in a table that holds nothing
        but a blackhole.
        """
        table = int(ws.WARP_TABLE)
        return (
            "if ip link show warp0 >/dev/null 2>&1; then echo WARP_IF=up;"
            " else echo WARP_IF=down; fi\n"
            "if ip -4 route show table %d 2>/dev/null"
            " | grep -q '^default dev warp0'; then echo WARP_ROUTE=ok;"
            " else echo WARP_ROUTE=missing; fi\n"
            "if ip -4 rule show 2>/dev/null | grep -q '^%d:';"
            " then echo WARP_RULE=ok; else echo WARP_RULE=missing; fi\n"
            "if [ -f %s ]; then echo WARP_MARKER=ok;"
            " else echo WARP_MARKER=missing; fi\n"
        ) % (table, table, ws.marker_path(protocol))

    def _warp_dataplane(self, manager, protocol, timeout=60):
        """Read the WARP dataplane facts of one instance container.

        ``known`` says whether the probe actually ran: a failed command or an
        unparseable answer must not be read as "no tunnel" (that would let a
        cascade copy an identity that may be live).
        """
        try:
            out, err, code = self._sh(
                manager, protocol, self._warp_probe_script(protocol),
                timeout=timeout)
        except Exception as exc:
            return {'up': False, 'known': False, 'facts': {},
                    'detail': str(exc)[:200]}
        facts = {}
        for line in (out or '').splitlines():
            key, _, value = line.strip().partition('=')
            if key.startswith('WARP_'):
                facts[key] = value
        known = (code == 0 and facts.get('WARP_IF') in ('up', 'down')
                 and all(facts.get(key) in ('ok', 'missing')
                         for key in ('WARP_ROUTE', 'WARP_RULE', 'WARP_MARKER')))
        up = (known and facts.get('WARP_IF') == 'up'
              and all(facts.get(key) == 'ok'
                      for key in ('WARP_ROUTE', 'WARP_RULE', 'WARP_MARKER')))
        return {'up': up, 'known': known, 'facts': facts,
                'detail': (err or '').strip()[:200]}

    async def _wait_warp_dataplane(self, manager, protocol, attempts=5,
                                   delay=2.0):
        """Give start.sh a moment to raise warp0, then decide on the facts."""
        last = {'up': False, 'facts': {}, 'detail': 'not probed'}
        for attempt in range(max(1, attempts)):
            last = await asyncio.to_thread(
                self._warp_dataplane, manager, protocol)
            if last['up']:
                return last
            if attempt + 1 < attempts:
                await asyncio.sleep(delay)
        return last

    async def _sibling_warp_source(self, manager, server, uid, protocol):
        """Find a live WARP profile on another instance of the same server.

        A neighbour qualifies only when its state says registered and linked,
        it holds a complete credential pair, and its dataplane is really up.
        Copying a dead or incomplete profile would either give the new
        instance a tunnel that never handshakes or make _source_profile fall
        back to registration inside the healthy neighbour's container,
        replacing its identity. Both are failures this helper avoids.
        """
        state = self.state_store.load()
        for sibling in self._awg_protocols(server):
            if sibling == protocol:
                continue
            rec = ws.proto_record(state, uid, sibling)
            if not (rec.get('warp') or {}).get('registered'):
                continue
            if not ws.warp_link(rec):
                continue
            # A live warp0 with no readable credentials would make
            # _source_profile fall back to wgcf register *in the sibling's
            # container*, replacing the identity of a healthy neighbour.
            # Never mutate the source: skip incomplete profiles.
            if not await asyncio.to_thread(self._has_profile, manager, sibling):
                logger.info("warp source %s/%s has no complete profile",
                            uid, sibling)
                continue
            probe = await asyncio.to_thread(
                self._warp_dataplane, manager, sibling)
            if probe['up']:
                return sibling
            logger.info("warp source %s/%s dataplane is down: %s",
                        uid, sibling, probe.get('facts') or probe.get('detail'))
        return None

    # ----- cascade: existing -> sibling -> remote -> local -> gateway --------

    def _strict_container_state(self, manager, protocol):
        """True: running, False: stopped, None: the state cannot be read."""
        ssh = getattr(manager, 'ssh', None)
        fn = getattr(ssh, 'docker_container_state', None)
        state = None
        if callable(fn):
            try:
                state = fn(manager._container_name(protocol))
            except Exception:
                state = None
        if isinstance(state, (tuple, list)) and len(state) >= 2:
            return bool(state[1])
        if isinstance(state, str):
            return state.strip().lower() == 'running'
        if isinstance(state, bool):
            return state
        if not callable(fn):
            # A transport without the container snapshot (a test double or a
            # legacy connection) keeps the old best-effort answer; a real SSH
            # session whose snapshot failed is reported as unknown instead.
            return True if self._container_running(manager, protocol) else False
        return None

    def _test_flag(self, manager, protocol, flag, path, timeout=60):
        """Three-valued ``test -<flag>``: True, False, or an error.

        A transport/docker failure is not "file absent": it must stop the
        operation before a reservation or a new registration.
        """
        _out, err, code = self._sh(
            manager, protocol, 'test -%s %s' % (flag, path), timeout=timeout)
        if code == 0:
            return True
        if code == 1:
            return False
        raise RuntimeError('test -%s %s failed: %s' % (flag, path, err))

    def _account_present(self, manager, protocol, timeout=60):
        """Whether account.toml exists at all, even without warp0.conf.

        A gateway must have no identity: an orphan account with no generated
        profile is not empty and must not be reused for a new registration.
        """
        warp_dir = self._dir(manager, protocol)
        return self._test_flag(manager, protocol, 'f',
                               '%s/account.toml' % warp_dir, timeout)

    def _snapshot_target(self, manager, protocol):
        """Current identity files of a target, byte for byte, before a write.

        ``None`` means the file was absent, ``''`` a present empty file. A read
        error raises before the candidate is written: a failed restore must
        never delete an identity it could not read.
        """
        snapshot = {}
        warp_dir = self._dir(manager, protocol)
        for name in ('account.toml', 'warp0.conf', 'client_id'):
            path = '%s/%s' % (warp_dir, name)
            _out, err, code = self._sh(
                manager, protocol, 'test -f %s' % path)
            if code == 1:
                snapshot[name] = None
                continue
            if code != 0:
                raise RuntimeError(
                    'cannot snapshot %s/%s: test -f failed: %s'
                    % (protocol, name, err))
            out, err, code = self._sh(
                manager, protocol, 'cat %s' % path)
            if code != 0:
                raise RuntimeError(
                    'cannot snapshot %s/%s: %s' % (protocol, name, err))
            snapshot[name] = out or ''
        return snapshot

    def _restore_target(self, manager, protocol, snapshot):
        """Put the target back: present files are rewritten, absent removed.

        Returns True only when the target reads back exactly as the snapshot:
        a half-restored identity must stop the cascade instead of passing as a
        working target.
        """
        warp_dir = self._dir(manager, protocol)
        ok = True
        for name, text in (snapshot or {}).items():
            if text is not None:
                _out, err, code = self._write_identity_file(
                    manager, protocol, name, text)
            else:
                _out, err, code = self._sh(
                    manager, protocol, 'rm -f %s/%s' % (warp_dir, name))
            if code != 0:
                logger.warning("warp rollback of %s/%s failed: %s",
                               protocol, name, err)
                ok = False
        for name, text in (snapshot or {}).items():
            path = '%s/%s' % (warp_dir, name)
            _out, _err, exists = self._sh(
                manager, protocol, 'test -f %s' % path)
            if exists not in (0, 1):
                logger.warning("warp rollback of %s/%s cannot be verified",
                               protocol, name)
                ok = False
                continue
            if text is None:
                if exists == 0:
                    logger.warning("warp rollback of %s/%s left a file",
                                   protocol, name)
                    ok = False
                continue
            if exists != 0:
                logger.warning("warp rollback of %s/%s lost the file",
                               protocol, name)
                ok = False
                continue
            current = self._read_warp_file(manager, protocol, name)
            if (current or '') != text:
                logger.warning("warp rollback of %s/%s did not stick",
                               protocol, name)
                ok = False
        return ok

    def _run_private_script(self, manager, script):
        """Run a secret-bearing script from a private SFTP staging file.

        ``run_sudo_script`` sends the script body through ``run_command`` for
        a root connection, which puts the heredoc on the remote command line.
        Uploading the script and passing only its path keeps every secret out
        of argv on both root and non-root paths.
        """
        ssh = manager.ssh
        make = getattr(ssh, '_make_private_temp_dir', None)
        upload = getattr(ssh, 'upload_file', None)
        run = getattr(ssh, 'run_sudo_command', None)
        remove = getattr(ssh, 'run_command', None)
        if not (callable(make) and callable(upload) and callable(run)):
            return ssh.run_sudo_script(script)
        tmp_dir = make()
        try:
            tmp_script = tmp_dir + '/script.sh'
            upload(script, tmp_script)
            return run('bash ' + shlex.quote(tmp_script))
        finally:
            if callable(remove):
                try:
                    remove('rm -rf -- ' + shlex.quote(tmp_dir))
                except Exception:
                    logger.warning("warp staging cleanup failed", exc_info=True)

    def _read_identity_bundle(self, manager, protocol, uid='', timeout=60,
                              deadline=None):
        """A complete, sanitized identity read without touching the source.

        Only stored files are read: no ``wgcf`` call happens here, so a donor
        is never registered or repaired as a side effect of being used.
        """
        try:
            account, profile = self._source_profile(
                manager, protocol, True, uid, 'cascade', False, timeout,
                deadline)
        except ws.SrvWarpError:
            return None
        if not account or not (profile or '').strip():
            return None
        if 'PrivateKey' not in profile or 'PublicKey' not in profile:
            return None
        if _is_core(protocol):
            try:
                ws.warp_outbound(profile, account, '')
            except ws.SrvWarpError:
                return None
        return {
            'account': account,
            'profile': profile,
            'client_id': self._read_warp_file(
                manager, protocol, 'client_id',
                _left(deadline, timeout)) or '',
            'conf_hash': self._identity_hash(profile),
            'source_uid': '',
            'source_protocol': protocol,
            'kind': '',
        }

    def _donor_live_state(self, server_uid, protocol, manager, timeout=60,
                          deadline=None):
        """'active', 'inactive' or 'unknown' for a donation candidate.

        A recorded link is active even when marked stale, and a live tunnel
        counts even without a record: the panel must not copy an identity that
        is in use, and must not guess when it cannot tell.
        """
        state = self.state_store.load()
        record = ws.proto_record(state, server_uid, protocol)
        if ws.warp_link(record):
            return 'active'
        try:
            if _is_core(protocol):
                bound, _stale = manager.warp_stale(
                    _left(deadline, timeout))
                return 'active' if bound else 'inactive'
            probe = self._warp_dataplane(
                manager, protocol, _left(deadline, timeout))
            if probe.get('known') is False:
                return 'unknown'
            return 'active' if probe.get('up') else 'inactive'
        except _ProbeDeadline:
            # The probe is out of time, not uncertain about the donor: the
            # caller must report the deadline, not "in_use".
            raise
        except Exception as exc:
            logger.warning("warp source %s/%s state is unknown: %s",
                           server_uid, protocol, exc)
            return 'unknown'

    async def _sibling_candidates(self, server, uid, protocol):
        """Other instances of this server, best first, read-only.

        Rank: an active tunnel with a confirmed dataplane, then an inactive
        full pair (host install lets a later target reuse the first one), then
        everything else. No candidate is ever registered here.
        """
        target_hash = ''
        target_manager = await self._manager(server, protocol)
        if await asyncio.to_thread(self._conf_present, target_manager, protocol):
            target_bundle = await asyncio.to_thread(
                self._read_identity_bundle, target_manager, protocol)
            target_hash = (target_bundle or {}).get('conf_hash') or ''
        ranked = []
        for candidate in self._consumer_protocols(server):
            if candidate == protocol:
                continue
            try:
                manager = await self._manager(server, candidate)
                if self._strict_container_state(manager, candidate) is not True:
                    continue
                bundle = await asyncio.to_thread(
                    self._read_identity_bundle, manager, candidate)
                if not bundle:
                    continue
                live = await asyncio.to_thread(
                    self._donor_live_state, uid, candidate, manager)
                if live == 'unknown':
                    continue
                rank = 0 if live == 'active' else (
                    1 if target_hash and bundle['conf_hash'] == target_hash
                    else 2)
                ranked.append((rank, candidate, manager, bundle))
            except Exception as exc:
                logger.warning("warp sibling %s/%s is not usable: %s",
                               uid, candidate, exc)
        ranked.sort(key=lambda item: item[0])
        return [(candidate, manager, bundle)
                for _rank, candidate, manager, bundle in ranked]

    def _gateway_state(self, uid, protocol):
        """Why an instance cannot be a registration gateway, or ''.

        ТЗ §6.4: a gateway is a running instance with no identity, no active
        link and no registered state. A link is active even when marked stale;
        an instance whose profile files were deleted but whose link record
        survived must not receive a second account:
        """
        record = ws.proto_record(self.state_store.load(), uid, protocol)
        if ws.warp_link(record):
            return 'in_use'
        if (record.get('warp') or {}).get('registered'):
            return 'registered'
        return ''

    async def _probe_source_row(self, source, protocols, budget=None):
        """One candidate server, read-only: what it can offer and why not."""
        src_uid = ws._norm_uid(source.get('uid') or '')
        row = {
            'uid': src_uid,
            'name': source.get('name') or source.get('host') or src_uid,
            'host': source.get('host') or '',
            'protocols': protocols,
            'usable_protocols': [],
            'status': 'unreachable',
            'protocol': None,
            'conf_hash': '',
            'reason': 'unreachable',
        }
        try:
            # Each server gets its own absolute budget: every nested SSH call
            # asks how much is left, and the probe stops instead of starting
            # one more when the window is gone.
            budget = CASCADE_SOURCE_PROBE_TIMEOUT if budget is None else budget
            deadline = time.monotonic() + max(0.5, float(budget))

            managers = await self._bounded_call(
                self._managers_for, source, protocols,
                timeout=_left(deadline, budget), is_async=True)
            running = []
            for proto in protocols:
                state = await self._bounded_call(
                    self._strict_container_state, managers[proto], proto,
                    timeout=_left(deadline, budget))
                if state is True:
                    running.append(proto)
            if not running:
                row.update(status='no_instance', reason='container_stopped')
                return row
            bundles = {}
            for proto in running:
                bundle = await asyncio.to_thread(
                    self._read_identity_bundle, managers[proto], proto, '',
                    budget, deadline)
                if bundle:
                    bundles[proto] = bundle
            inactive = []
            for proto, bundle in bundles.items():
                live = await asyncio.to_thread(
                    self._donor_live_state, src_uid, proto, managers[proto],
                    budget, deadline)
                if live == 'inactive':
                    inactive.append((proto, bundle))
                    row['usable_protocols'].append(proto)
                elif live == 'active':
                    row['reason'] = 'in_use'
            if inactive:
                proto, bundle = inactive[0]
                row.update(status='ready', protocol=proto,
                           conf_hash=bundle['conf_hash'], reason='')
                return row
            if bundles:
                row.update(status='in_use', protocol=next(iter(bundles)),
                           reason='in_use')
                return row
            proto = running[0]
            if self._account_present(managers[proto], proto,
                                     _left(deadline, 60)):
                # An orphan account without a generated profile is not an
                # empty gateway: generate would reuse it with no registration.
                row.update(status='in_use', protocol=proto,
                           reason='not_empty')
                return row
            blocked = self._gateway_state(src_uid, proto)
            if blocked:
                row.update(status='in_use', protocol=proto, reason=blocked)
                return row
            reachable = await asyncio.to_thread(
                self._registration_api_reachable, managers[proto], proto,
                _left(deadline, 25))
            if reachable is False:
                row.update(status='blocked', protocol=proto, reason='blocked')
                return row
            if reachable is None:
                row.update(status='unknown', protocol=proto, reason='unknown')
                return row
            if self._quota_gate(src_uid):
                row.update(status='quota_exhausted', protocol=proto,
                           reason='quota_exhausted')
                return row
            row.update(status='can_register', protocol=proto, reason='')
        except _ProbeDeadline:
            logger.info("warp source %s probe hit its deadline", src_uid)
            row.update(status='deadline', protocol=None, reason='deadline')
        except asyncio.TimeoutError:
            logger.info("warp source %s probe timed out", src_uid)
            row.update(status='deadline', protocol=None, reason='deadline')
        except Exception as exc:
            logger.warning("warp source probe failed for %s: %s", src_uid, exc)
            row.update(status='unreachable', protocol=None,
                       reason='unreachable')
        return row

    async def _managers_for(self, source, protocols):
        return {proto: await self._manager(source, proto)
                for proto in protocols}

    async def _bounded_call(self, func, *args, timeout, is_async=False):
        """Run a blocking or async probe step under a deadline.

        On timeout the physical worker is still awaited before returning: the
        discovery semaphore is released by the caller only after this returns,
        so a timed-out thread cannot push the real number of SSH connections
        above the limit.
        """
        if is_async:
            task = asyncio.create_task(func(*args))
        else:
            task = asyncio.create_task(asyncio.to_thread(func, *args))
        try:
            return await asyncio.wait_for(asyncio.shield(task), timeout)
        except asyncio.TimeoutError:
            raise _ProbeDeadline()
        finally:
            if not task.done():
                try:
                    await task
                except Exception:
                    pass

    async def _discover_remote(self, target_uid, deadline=None):
        """Probe other panel servers, bounded, never raising per candidate."""
        data = self.load_data()
        candidates = []
        for source in data.get('servers') or []:
            src_uid = ws._norm_uid(source.get('uid') or '')
            if not src_uid or src_uid == target_uid:
                continue
            protocols = self._consumer_protocols(source)
            if protocols:
                candidates.append((source, protocols))
        limited = candidates[:CASCADE_REMOTE_SERVER_LIMIT]
        gate = asyncio.Semaphore(CASCADE_PROBE_CONCURRENCY)

        async def one(source, protocols):
            async with gate:
                if deadline and time.monotonic() > deadline:
                    return {'uid': source.get('uid') or '',
                            'status': 'deadline', 'reason': 'deadline',
                            'protocols': protocols, 'usable_protocols': [],
                            'protocol': None, 'conf_hash': ''}
                try:
                    # The probe carries its own SSH timeouts. Wrapping it in
                    # wait_for would free the concurrency slot while the
                    # worker thread still runs, allowing more than four live
                    # connections.
                    remaining = (deadline - time.monotonic()
                                 if deadline else CASCADE_SOURCE_PROBE_TIMEOUT)
                    if remaining <= 0:
                        return {'uid': source.get('uid') or '',
                                'status': 'deadline', 'reason': 'deadline',
                                'protocols': protocols, 'usable_protocols': [],
                                'protocol': None, 'conf_hash': ''}
                    budget = min(CASCADE_SOURCE_PROBE_TIMEOUT, remaining)
                    return await self._probe_gateway_row(
                        source, protocols, budget)
                except Exception as exc:
                    logger.warning("warp source %s probe failed: %s",
                                   source.get('uid'), exc)
                    return {'uid': source.get('uid') or '',
                            'status': 'unreachable', 'reason': 'unreachable',
                            'protocols': protocols, 'usable_protocols': [],
                            'protocol': None, 'conf_hash': ''}

        rows = list(await asyncio.gather(
            *[one(source, protocols) for source, protocols in limited]))
        if len(candidates) > len(limited):
            rows.append({'uid': '', 'status': 'source_limit',
                         'reason': 'source_limit', 'protocols': [],
                         'usable_protocols': [], 'protocol': None,
                         'conf_hash': ''})
        return rows

    def _legacy_registers(self, server):
        warp = (server or {}).get('warp') or {}
        out = []
        for key in ('registers_ts', 'registers'):
            value = warp.get(key)
            if isinstance(value, list):
                out.extend(value)
        return out

    def _reserve_attempt(self, uid, protocol, source, source_uid=None,
                         target_uid='', target_protocol=''):
        """Write a pending reservation; refuses when the window is full."""
        attempt_id = uuid.uuid4().hex
        entry = {
            'ts': ws.now_ts(),
            'source': source,
            'protocol': protocol,
            'source_uid': ws._norm_uid(source_uid or uid),
            'target_uid': ws._norm_uid(target_uid),
            'target_protocol': target_protocol or '',
            'status': 'pending',
            'attempt_id': attempt_id,
        }
        data = self.load_data()
        _idx, server = self._server(data, None, uid)
        legacy = self._legacy_registers(server)

        def reserve(state):
            ws.reserve_registration(state, uid, legacy, entry)

        self.state_store.mutate(reserve)
        return attempt_id

    def _settle_attempt(self, uid, attempt_id, status):
        def settle(state):
            return ws.settle_registration(state, uid, attempt_id, status)
        try:
            self.state_store.mutate(settle)
        except Exception:
            logger.exception("warp: could not settle registration %s",
                             attempt_id)

    def _commit_identity(self, uid, protocol, bundle, conf_hash, stamp,
                         kind):
        """Record a proved identity; the only place ``registered`` turns on."""
        origin = {
            'kind': kind,
            'source_uid': bundle.get('source_uid') or '',
            'source_protocol': bundle.get('source_protocol') or protocol,
            'acquired_at': ws.now_ts(),
        }

        def mark(state):
            record = ws.proto_record(state, uid, protocol)
            record['warp'].update(
                conf_hash=conf_hash,
                registered=True,
                quarantine=False,
                handshake_fails=0,
                last_handshake_fail_at=None,
            )
            if stamp:
                record['warp']['last_handshake_at'] = stamp
            if kind == 'existing':
                # A proved existing identity keeps the origin it had; an
                # origin is never synthesized for it.
                pass
            else:
                record['warp']['profile_origin'] = origin
            # A link that was proven again is no longer stale.
            link = ws.warp_link(record)
            if link:
                link['stale'] = None

        self.state_store.mutate(mark)

    def _apply_and_prove(self, manager, protocol, bundle, report=None):
        """Write a candidate, prove it on the target, keep the hash on success.

        Returns ``(conf_hash, handshake_stamp)`` or ``(None, None)``. A failed
        proof leaves the files for the caller's rollback; it must not touch
        the store.
        """
        client_id = bundle.get('client_id') or ''
        try:
            if client_id:
                conf_hash = self._write_imported_profile(
                    manager, protocol, bundle['account'], bundle['profile'],
                    client_id)
            else:
                conf_hash = self._write_imported_profile(
                    manager, protocol, bundle['account'], bundle['profile'])
        except Exception:
            logger.warning("warp profile write failed for %s",
                           protocol, exc_info=True)
            return None, None
        if not conf_hash or conf_hash != self._profile_hash(manager, protocol):
            # A patched or replaced file must not be trusted by its writer's
            # word alone: the hash the store records comes from the target.
            conf_hash = self._profile_hash(manager, protocol)
        if not conf_hash:
            return None, None
        bundle['conf_hash'] = conf_hash
        if report:
            report('handshake', 'verifying the WARP handshake on %s' % protocol)
        stamp = self._profile_proof(manager, protocol)
        if stamp is None:
            return None, None
        return conf_hash, stamp

    async def _try_bundle(self, manager, protocol, uid, bundle, snapshot,
                          kind, source_uid='', source_protocol='', report=None):
        """Apply and prove one bundle; roll the target back on failure."""
        bundle = dict(bundle)
        bundle['source_uid'] = source_uid
        bundle['source_protocol'] = source_protocol or protocol
        bundle['kind'] = kind
        conf_hash, stamp = await asyncio.to_thread(
            self._apply_and_prove, manager, protocol, bundle, report)
        if not conf_hash:
            restored = await asyncio.to_thread(
                self._restore_target, manager, protocol, snapshot)
            if not restored:
                raise ws.SrvWarpError('srv_warp_install_failed', 502)
            return None
        await asyncio.to_thread(
            self._commit_identity, uid, protocol, bundle, conf_hash, stamp,
            kind)
        return stamp

    async def _register_on_gateway(self, row, target_uid, target_protocol,
                                   report):
        """Register a new account through a donor server's connection.

        The registration runs with ``wgcf`` in a temporary directory inside
        any running consumer container on the donor. The instance's own
        identity directory is never touched and nothing is committed on the
        donor: it only lends its network path to the registration API. The
        bundle is transferred to the target and the temp directory removed.

        Returns ``{'bundle', 'error', 'reason', 'created'}``: a structured
        result lets the caller keep the real reason instead of masking it as
        an exhausted cascade.
        """
        data = self.load_data()
        _idx, server = self._server(data, None, row['uid'])
        if server is None:
            return {'bundle': None, 'error': None, 'reason': 'not_found',
                    'created': 'no'}
        protocol = row.get('protocol') or (row.get('protocols') or [None])[0]
        if not protocol:
            return {'bundle': None, 'error': None, 'reason': 'no_instance',
                    'created': 'no'}
        manager = await self._manager(server, protocol)
        if self._strict_container_state(manager, protocol) is not True:
            return {'bundle': None, 'error': None, 'reason': 'not_running',
                    'created': 'no'}
        reachable = await asyncio.to_thread(
            self._registration_api_reachable, manager, protocol)
        if reachable is not True:
            return {'bundle': None, 'error': None, 'reason': 'api_unreachable',
                    'created': 'no'}
        if self._quota_gate(row['uid']):
            return {'bundle': None, 'error': 'srv_warp_quota_exhausted',
                    'reason': 'quota_exhausted', 'created': 'no'}
        await asyncio.to_thread(self._ensure_wgcf, manager, protocol)
        report('gateway', 'registering a WARP profile through gateway %s/%s'
               % (row['uid'], protocol))
        tmp_out, _err, tmp_code = await asyncio.to_thread(
            self._sh, manager, protocol,
            'mktemp -d /tmp/warp-gateway.XXXXXX', 60)
        tmpdir = (tmp_out or '').strip().splitlines()[0] if tmp_code == 0 and tmp_out else ''
        if not tmpdir:
            return {'bundle': None, 'error': 'srv_warp_register_failed',
                    'reason': 'unknown', 'created': 'no'}
        attempt_id = None
        try:
            attempt_id = self._reserve_attempt(
                row['uid'], protocol, 'gateway', row['uid'],
                target_uid, target_protocol)
            _out, err, code = await asyncio.to_thread(
                self._sh, manager, protocol,
                'cd %s && wgcf register --accept-tos --config account.toml'
                % shlex.quote(tmpdir), 120)
            if code != 0:
                logger.warning("warp gateway %s/%s registration failed: %s",
                               row['uid'], protocol, (err or '')[-200:])
                if await asyncio.to_thread(
                        self._registration_api_reachable, manager,
                        protocol) is False:
                    self._settle_attempt(row['uid'], attempt_id, 'failed')
                    return {'bundle': None,
                            'error': 'srv_warp_register_api_unreachable',
                            'reason': 'api_unreachable', 'created': 'no'}
                self._settle_attempt(row['uid'], attempt_id, 'unknown')
                return {'bundle': None, 'error': 'srv_warp_register_failed',
                        'reason': 'unknown', 'created': 'unknown'}
            _out, err, code = await asyncio.to_thread(
                self._sh, manager, protocol,
                'cd %s && wgcf generate --profile warp0.conf --config account.toml'
                % shlex.quote(tmpdir), 120)
            if code != 0:
                self._settle_attempt(row['uid'], attempt_id, 'unknown')
                return {'bundle': None, 'error': 'srv_warp_register_failed',
                        'reason': 'unknown', 'created': 'yes'}
            account_out, _e, acc_code = await asyncio.to_thread(
                self._sh, manager, protocol,
                'cat %s/account.toml' % shlex.quote(tmpdir), 60)
            profile_out, _e, prof_code = await asyncio.to_thread(
                self._sh, manager, protocol,
                'cat %s/warp0.conf' % shlex.quote(tmpdir), 60)
            if acc_code != 0 or prof_code != 0 or not (account_out or '').strip() \
                    or not (profile_out or '').strip():
                self._settle_attempt(row['uid'], attempt_id, 'unknown')
                return {'bundle': None, 'error': 'srv_warp_register_failed',
                        'reason': 'unknown', 'created': 'yes'}
            self._settle_attempt(row['uid'], attempt_id, 'registered')
            profile = ws.sanitize_warp_profile(profile_out)
            client_id = ''
            for line in (account_out or '').splitlines():
                key, sep, value = line.partition('=')
                if sep and key.strip().lower() == 'client_id':
                    client_id = value.strip().strip('\'"')
                    break
            bundle = {
                'account': account_out,
                'profile': profile,
                'conf_hash': self._identity_hash(profile),
                'client_id': client_id,
                'source_uid': row['uid'],
                'source_protocol': protocol,
            }
            return {'bundle': bundle, 'error': None, 'reason': '',
                    'created': 'yes'}
        finally:
            if attempt_id is not None:
                settled = any(
                    entry.get('attempt_id') == attempt_id
                    and entry.get('status') not in (None, 'pending')
                    for entry in self._registers_for(server, row['uid']))
                if not settled:
                    self._settle_attempt(row['uid'], attempt_id, 'unknown')
            await asyncio.to_thread(
                self._sh, manager, protocol,
                'rm -rf -- %s' % shlex.quote(tmpdir), 60)

    def _ask_client_id(self, manager, protocol):
        """Read the registration client id of the gateway's identity.

        The Xray sidecar needs the three words Cloudflare issued to this
        device. The query script lives in the Xray manager; run it inside
        whichever container holds the account, so an AmneziaWG gateway can
        serve an Xray target too.
        """
        try:
            from managers.xray_manager import XrayManager
        except Exception:
            return ''
        getter = getattr(manager, 'warp_client_id', None)
        if callable(getter) and _is_core(protocol):
            try:
                getter()
            except Exception:
                logger.warning("warp gateway client id lookup failed",
                               exc_info=True)
            # The sidecar is the contract: device, client id, ``required``.
            # The getter may leave only the raw id, which the target's own
            # reader would ignore.
            side = self._read_warp_file(manager, protocol, 'client_id')
            words = (side or '').split()
            if len(words) >= 3:
                return side if side.endswith('\n') else side + '\n'
            if len(words) == 2:
                return side.rstrip('\n') + '\nrequired\n'
            if len(words) == 1:
                account = self._read_warp_file(
                    manager, protocol, 'account.toml')
                device = ''
                for line in (account or '').splitlines():
                    key, _, value = line.partition('=')
                    if key.strip() == 'device_id':
                        device = value.strip().strip('\'"')
                        break
                if device:
                    return '%s\n%s\nrequired\n' % (device, words[0])
            return ''
        script = (XrayManager._WARP_CLIENT_ID
                  .replace('__DIR__', shlex.quote(
                      self._dir(manager, protocol)))
                  .replace('__MODE__', 'ask'))
        out, _err, code = self._sh(manager, protocol, script, timeout=60)
        if code != 0 or not (out or '').strip():
            return ''
        device = client = ''
        for line in out.splitlines():
            key, _, value = line.strip().partition('=')
            if key == 'device':
                device = value
            elif key == 'client_id':
                client = value
        if not (device and client):
            return ''
        return '%s\n%s\nrequired\n' % (device, client)

    def _acquire_deadline(self):
        return time.monotonic() + CASCADE_TARGET_SOFT_DEADLINE

    async def _acquire_profile(self, manager, server, uid, protocol, report,
                               source='install', gateway_uid='', fresh=False):
        """Give a target a proved identity: existing -> sibling -> local
        registration -> registration through a gateway. A ready profile
        stored on another server is never borrowed for this target.

        ``fresh`` skips existing and sibling profiles and registers a new
        Cloudflare account: used when this instance is about to be linked
        while its current identity is already carrying another active WARP
        tunnel, so every simultaneous WARP EXIT gets its own account.
        """
        deadline = self._acquire_deadline()
        snapshot = await asyncio.to_thread(
            self._snapshot_target, manager, protocol)

        # 1. The target's own profile.
        if not fresh and self._has_profile(manager, protocol):
            bundle = await asyncio.to_thread(
                self._read_identity_bundle, manager, protocol)
            if bundle:
                report('reuse', 'profile_path target=%s kind=existing'
                       % protocol)
                stamp = await self._try_bundle(
                    manager, protocol, uid, bundle, snapshot, 'existing',
                    uid, protocol, report)
                if stamp:
                    return {'kind': 'existing', 'source_uid': '',
                            'source_protocol': ''}
                snapshot = await asyncio.to_thread(
                    self._snapshot_target, manager, protocol)

        # 2. A neighbour on the same server, unless its identity is already
        # carrying an active tunnel: a live copy cannot be activated twice.
        if not fresh:
            for candidate, sibling_manager, bundle in await self._sibling_candidates(
                    server, uid, protocol):
                if time.monotonic() > deadline:
                    break
                if ws.find_active_identity_conflict(
                        self.state_store.load(), bundle.get('conf_hash') or '',
                        uid, protocol):
                    report('skip', 'profile_path target=%s kind=sibling '
                           'skip source_protocol=%s: identity is active'
                           % (protocol, candidate))
                    continue
                report('sibling', 'profile_path target=%s kind=sibling '
                       'source_uid=%s source_protocol=%s'
                       % (protocol, uid, candidate))
                stamp = await self._try_bundle(
                    manager, protocol, uid, bundle, snapshot, 'sibling',
                    uid, candidate, report)
                if stamp:
                    return {'kind': 'sibling', 'source_uid': uid,
                            'source_protocol': candidate}

        # Other servers are probed only as possible registration gateways
        # below. A ready profile stored on another server is never borrowed
        # for this target: the account must be created for this server.
        rows = await self._discover_remote(
            uid, time.monotonic() + CASCADE_DISCOVERY_DEADLINE)

        # 3. A new account registered on the target itself.
        if time.monotonic() > deadline:
            raise ws.SrvWarpError('srv_warp_cascade_exhausted', 502)
        report('download', 'downloading the wgcf client')
        local_error = None
        try:
            await asyncio.to_thread(self._ensure_wgcf, manager, protocol)
            report('register', 'registering with Cloudflare')
            await asyncio.to_thread(
                self._register_and_write_conf, manager, protocol, uid,
                source, fresh=fresh)
            bundle = await asyncio.to_thread(
                self._read_identity_bundle, manager, protocol)
            if not bundle:
                raise ws.SrvWarpError('srv_warp_register_failed', 502)
            report('profile', 'profile_path target=%s kind=local' % protocol)
            conf_hash, stamp = await asyncio.to_thread(
                self._apply_and_prove, manager, protocol, bundle, report)
            if not stamp:
                # An account was created: keep the profile for a retry, do not
                # spend another one on a gateway for the same dataplane.
                raise ws.SrvWarpError('srv_warp_handshake_failed', 502)
            self._commit_identity(uid, protocol, bundle, conf_hash, stamp,
                                  'local')
            return {'kind': 'local', 'source_uid': '', 'source_protocol': ''}
        except ws.SrvWarpError as exc:
            local_error = exc
            if exc.code not in ('srv_warp_quota_exhausted',
                                'srv_warp_register_api_unreachable'):
                raise

        # 4. Other panel servers as registration gateways: they lend only
        # the connection to the registration API. A new account is created
        # there for this target and only its bundle is transferred.
        gateways = [row for row in rows if row.get('status') == 'can_register']
        chosen = ws._norm_uid(gateway_uid or '')
        if chosen:
            # The operator picked this gateway in the UI: only it may lend
            # the connection. A stale pick that can no longer register is a
            # clear error, not a silent fallback to another server.
            gateways = [row for row in gateways
                        if ws._norm_uid(row.get('uid') or '') == chosen]
            if not gateways:
                raise ws.SrvWarpError('srv_warp_gateway_unavailable', 409)
        attempted = 0
        results = []
        for row in gateways:
            if attempted >= CASCADE_GATEWAY_ATTEMPTS:
                break
            if time.monotonic() > deadline:
                break
            attempted += 1
            result = await self._register_on_gateway(
                row, uid, protocol, report)
            results.append(result)
            bundle = result.get('bundle')
            if not bundle:
                if result.get('created') in ('yes', 'unknown'):
                    # An account was created or may have been: another gateway
                    # must not spend a second quota for the same dataplane.
                    raise ws.SrvWarpError(
                        result.get('error') or 'srv_warp_cascade_exhausted',
                        502)
                continue
            digest = bundle['conf_hash']
            report('gateway', 'profile_path target=%s kind=gateway '
                   'source_uid=%s source_protocol=%s'
                   % (protocol, row['uid'], bundle['source_protocol']))
            async with _identity_guard(digest):
                if ws.find_active_identity_conflict(
                        self.state_store.load(), digest, uid, protocol):
                    raise ws.SrvWarpError('srv_warp_identity_in_use', 409)
                stamp = await self._try_bundle(
                    manager, protocol, uid, bundle, snapshot, 'gateway',
                    row['uid'], bundle['source_protocol'], report)
            if stamp:
                return {'kind': 'gateway', 'source_uid': row['uid'],
                        'source_protocol': bundle['source_protocol']}
            # A new account exists but the target did not prove it: another
            # gateway would only spend one more quota for the same dataplane.
            raise ws.SrvWarpError('srv_warp_handshake_failed', 502)

        reasons = [item.get('reason') for item in results]
        errors = [item.get('error') for item in results if item.get('error')]
        local_quota = (local_error is not None
                       and local_error.code == 'srv_warp_quota_exhausted')
        local_api = (local_error is not None
                     and local_error.code ==
                     'srv_warp_register_api_unreachable')
        # A concrete gateway failure outranks the local quota: it is the real
        # reason no registration path worked.
        concrete = [code for code in errors
                    if code not in ('srv_warp_quota_exhausted',
                                    'srv_warp_register_api_unreachable')]
        if concrete:
            if len(set(concrete)) == 1:
                raise ws.SrvWarpError(concrete[0], 502)
            raise ws.SrvWarpError('srv_warp_cascade_exhausted', 502)
        # The quota code means every registration path, local included, was
        # closed by the limit; a local API block is not a quota.
        if local_quota and all(reason == 'quota_exhausted'
                               for reason in reasons):
            raise ws.SrvWarpError('srv_warp_quota_exhausted', 409)
        if local_api:
            raise local_error
        raise ws.SrvWarpError('srv_warp_cascade_exhausted', 502)

    async def _ensure_identity(self, server, uid, protocol, kind='link',
                               gateway_uid='', fresh=False):
        """Give an instance an identity before a link/repair, via the cascade."""
        manager = await self._manager(server, protocol)
        if not fresh and self._conf_present(manager, protocol):
            return manager

        def report(stage, message):
            logger.info("warp %s %s/%s: %s %s",
                        kind, uid, protocol, stage, message)

        snapshot = None
        if fresh:
            # Replacing a sibling identity is provisional until the new
            # account is proved; an exhausted cascade must put the old files
            # back exactly as they were.
            snapshot = await asyncio.to_thread(
                self._snapshot_target, manager, protocol)
        try:
            await self._acquire_profile(manager, server, uid, protocol,
                                        report, kind,
                                        gateway_uid=gateway_uid, fresh=fresh)
        except Exception:
            if snapshot is not None:
                await asyncio.to_thread(
                    self._restore_target, manager, protocol, snapshot)
            raise
        return manager

    def _write_warp_profile(self, manager, protocol, text):
        """Write warp0.conf without leaking the private key into the SSH log.

        ``run_sudo_script`` uploads the heredoc through SFTP, so the profile
        never becomes part of the docker exec command line.
        """
        container = manager._container_name(protocol)
        target = '%s/warp0.conf' % self._dir(manager, protocol)
        payload = str(text or '').rstrip('\n')
        script = (
            "docker exec -i %s sh -c 'cat > %s && chmod 600 %s'"
            " <<'__WARP_PROFILE_EOF__'\n%s\n__WARP_PROFILE_EOF__\n"
            % (container, target, target, payload)
        )
        return self._run_private_script(manager, script)

    def _write_identity_file(self, manager, protocol, name, text):
        """Write one identity file (0600) via the SFTP heredoc.

        The payload never becomes part of the ``docker exec`` command line:
        the file name is the only thing that reaches it.
        """
        container = manager._container_name(protocol)
        target = '%s/%s' % (self._dir(manager, protocol), name)
        payload = str(text or '').rstrip('\n')
        if not payload:
            # A present empty file must stay empty; a heredoc would add a
            # newline and break the byte-for-byte rollback.
            script = ("docker exec -i %s sh -c ': > %s && chmod 600 %s'"
                      % (container, target, target))
            return manager.ssh.run_sudo_script(script, timeout=60)
        script = (
            "docker exec -i %s sh -c 'cat > %s && chmod 600 %s'"
            " <<'__WARP_IDENTITY_EOF__'\n%s\n__WARP_IDENTITY_EOF__\n"
            % (container, target, target, payload)
        )
        return self._run_private_script(manager, script)

    def _identity_hash(self, profile):
        """sha256 of the file ``_write_warp_profile`` would create."""
        text = str(profile or '').rstrip('\n')
        return hashlib.sha256((text + '\n').encode('utf-8')).hexdigest()

    def _identity_digest(self, manager, protocol):
        """Hash of the identity actually on disk, '' when it is unusable."""
        if _is_core(protocol):
            account, profile = manager.warp_identity()
        else:
            account = self._read_warp_file(manager, protocol, 'account.toml')
            profile = self._read_warp_file(manager, protocol, 'warp0.conf')
        if not account or not (profile or '').strip():
            return ''
        profile = ws.sanitize_warp_profile(profile)
        if 'PrivateKey' not in profile or 'PublicKey' not in profile:
            return ''
        return self._identity_hash(profile)

    def _write_warp_creds(self, manager, protocol, text):
        """Write account.toml the same way as the profile: SFTP heredoc, 0600.

        The wgcf account carries the WARP private key, so it must never be
        part of a docker exec command line (those are logged by name).
        """
        container = manager._container_name(protocol)
        target = '%s/account.toml' % self._dir(manager, protocol)
        payload = str(text or '').rstrip('\n')
        script = (
            "docker exec -i %s sh -c 'cat > %s && chmod 600 %s'"
            " <<'__WARP_ACCOUNT_EOF__'\n%s\n__WARP_ACCOUNT_EOF__\n"
            % (container, target, target, payload)
        )
        return self._run_private_script(manager, script)

    def _read_warp_file(self, manager, protocol, name, timeout=60):
        """Read a credential file out of the container.

        The file name (not its content) is the only thing that reaches the
        command line; the payload comes back over the SSH channel.
        """
        path = '%s/%s' % (self._dir(manager, protocol), name)
        out, _err, code = self._sh(manager, protocol, 'cat %s' % path,
                                  timeout=timeout)
        if code != 0 or not (out or '').strip():
            return ''
        return out

    # One polling pass per second inside the container; the probe itself runs
    # in a single docker exec, so a stalled handshake costs one SSH round-trip.
    HANDSHAKE_TIMEOUT = 25

    _HANDSHAKE_PROBE = """IF=warp0
CONF=__CONF_DIR__/warp0.conf
[ -f "$CONF" ] || { echo NO_PROFILE; exit 0; }
# Guarantee the probe interface and its temp file are gone on every exit path,
# including a kill-switch SIGKILL of the SSH command: a leftover warp0 would
# otherwise survive until the next probe.
trap 'ip link del "$IF" 2>/dev/null; rm -f "${TMP:-}"' EXIT
ip link del "$IF" 2>/dev/null || true
if command -v amneziawg-go >/dev/null 2>&1 && [ ! -d /sys/module/amneziawg ]; then
  amneziawg-go "$IF" >/dev/null 2>&1 || { echo NO_LINK; exit 0; }
else
  ip link add dev "$IF" type amneziawg >/dev/null 2>&1 \\
    || ip link add dev "$IF" type wireguard >/dev/null 2>&1 \\
    || { echo NO_LINK; exit 0; }
fi
MTU=$(sed -n "s/^MTU *= *//p" "$CONF" | head -1)
[ -n "$MTU" ] || MTU=1280
ip link set dev "$IF" mtu "$MTU" up >/dev/null 2>&1
ADDR=$(sed -n "s/^Address *= *//p" "$CONF" | head -1 | cut -d, -f1 | tr -d " ")
[ -n "$ADDR" ] && ip -4 addr add "$ADDR" dev "$IF" >/dev/null 2>&1
QUICK=awg-quick; command -v awg-quick >/dev/null 2>&1 || QUICK=wg-quick
WG=awg; command -v awg >/dev/null 2>&1 || WG=wg
TMP=$(mktemp /tmp/_warp_probe.XXXXXX)
$QUICK strip "$CONF" > "$TMP" 2>/dev/null || cp "$CONF" "$TMP"
if ! $WG setconf "$IF" "$TMP" >/dev/null 2>&1; then
  rm -f "$TMP"; ip link del "$IF" 2>/dev/null || true; echo SETCONF_FAILED; exit 0
fi
rm -f "$TMP"
HS=0; i=0
while [ "$i" -lt __TRIES__ ]; do
  HS=$($WG show "$IF" latest-handshakes 2>/dev/null | awk "{print \\$2; exit}")
  [ -n "$HS" ] && [ "$HS" != "0" ] && break
  sleep 1; i=$((i+1))
done
ip link del "$IF" 2>/dev/null || true
if [ -n "$HS" ] && [ "$HS" != "0" ]; then echo "HANDSHAKE $HS"; else echo NO_HANDSHAKE; fi
"""

    def _handshake_probe(self, manager, protocol, timeout=None):
        """Bring warp0 up without any routes, wait for a handshake, tear it down.

        The probe adds no routes, NAT or kill-switch rules: it only proves the
        imported profile can complete a Cloudflare handshake before the panel
        records the instance as installed.
        """
        tries = int(timeout or self.HANDSHAKE_TIMEOUT)
        script = (self._HANDSHAKE_PROBE
                  .replace('__CONF_DIR__', _warp_dir(protocol))
                  .replace('__TRIES__', str(max(1, tries))))
        out, err, code = self._sh(manager, protocol, script,
                                  timeout=max(60, tries + 45))
        text = (out or '').strip()
        if code != 0:
            logger.warning("warp handshake probe failed for %s: %s",
                           protocol, (err or '')[-200:])
            return None
        if 'HANDSHAKE' in text and 'NO_HANDSHAKE' not in text:
            parts = text.split('HANDSHAKE', 1)[1].split()
            return parts[0] if parts else '0'
        if 'NO_HANDSHAKE' not in text:
            logger.warning("warp handshake probe: unexpected output %r for %s",
                           text[-120:], protocol)
        return None

    def _source_target(self, source_server, source_protocol=None):
        """Instance of the source server that supplies the profile."""
        known = source_server.get('protocols') or {}
        if source_protocol:
            if _protocol_base(source_protocol) not in self.consumer_protocols:
                raise ws.SrvWarpError('srv_warp_protocol_unsupported', 409)
            if source_protocol not in known:
                raise ws.SrvWarpError('srv_warp_source_no_targets', 409)
            return source_protocol
        candidates = self._consumer_protocols(source_server)
        if not candidates:
            raise ws.SrvWarpError('srv_warp_source_no_targets', 409)
        return candidates[0]

    def _conf_present(self, manager, protocol, timeout=60, deadline=None):
        warp_dir = self._dir(manager, protocol)
        cred = self._test_flag(
            manager, protocol, 'f', '%s/account.toml' % warp_dir,
            _left(deadline, timeout))
        conf = self._test_flag(
            manager, protocol, 'f', '%s/warp0.conf' % warp_dir,
            _left(deadline, timeout))
        return cred and conf

    def _has_profile(self, manager, protocol, timeout=60):
        """True when the instance holds both credential files, non-empty."""
        warp_dir = self._dir(manager, protocol)
        cred = self._test_flag(
            manager, protocol, 's', '%s/account.toml' % warp_dir, timeout)
        conf = self._test_flag(
            manager, protocol, 's', '%s/warp0.conf' % warp_dir, timeout)
        return cred and conf

    def _registration_api_reachable(self, manager, protocol, timeout=25):
        """Can this instance's host still reach the WARP registration API?

        ``wgcf`` calls ``api.cloudflareclient.com``; a provider that filters
        TLS by SNI breaks exactly that call while the WARP dataplane keeps
        working. The image already carries curl (it downloads wgcf), so the
        probe walks the same path registration does. Any HTTP status --
        including a 4xx -- proves the TLS handshake to the real API finished.

        True/False, or None when the probe itself could not run.
        """
        out, _err, _code = self._sh(
            manager, protocol,
            "curl -s -o /dev/null -w '%{http_code}' --max-time 8 "
            "https://api.cloudflareclient.com/v0a2158/reg || true",
            timeout=timeout)
        status = (out or '').strip()
        if not status.isdigit():
            return None
        return status != '000'

    async def _probe_source(self, source, protocols):
        """Capability row for one candidate source server (never raises)."""
        return await self._probe_source_row(source, protocols)

    async def probe_sources(self, server_id, uid, source_protocol=None,
                            concurrency=4):
        """Which other panel servers can actually donate a WARP profile.

        A ``ready`` source holds an inactive stored profile; an active one is
        reported as ``in_use``. A source that can still reach the registration
        API is ``can_register`` (or ``quota_exhausted``). The UI runs this
        before offering an import, so a user whose own host is SNI-filtered
        learns which server to register on instead of guessing.
        """
        data = self.load_data()
        idx, _server = self._server(data, server_id, uid)
        if idx is None:
            raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)

        candidates = []
        for index, source in enumerate(data.get('servers') or []):
            if index == idx:
                continue
            if not ws._norm_uid(source.get('uid') or ''):
                continue
            protocols = self._consumer_protocols(source)
            if not protocols:
                continue
            candidates.append((source, protocols))

        gate = asyncio.Semaphore(max(1, int(concurrency)))

        async def one(source, protocols):
            async with gate:
                return await self._probe_source_row(source, protocols)

        return list(await asyncio.gather(
            *[one(source, protocols) for source, protocols in candidates]))

    async def _probe_gateway_row(self, source, protocols, budget=None):
        """Can this server register a NEW account through an empty instance?

        Unlike ``_probe_source_row`` (which stops at the first stored profile),
        this scans every running consumer instance for one that is actually
        empty and eligible as a gateway. A server with an active or stored
        profile on one instance can still lend another empty instance.
        """
        src_uid = ws._norm_uid(source.get('uid') or '')
        row = {
            'uid': src_uid,
            'name': source.get('name') or source.get('host') or src_uid,
            'host': source.get('host') or '',
            'protocols': protocols,
            'status': 'unreachable',
            'protocol': None,
            'reason': 'unreachable',
        }
        try:
            budget = CASCADE_SOURCE_PROBE_TIMEOUT if budget is None else budget
            deadline = time.monotonic() + max(0.5, float(budget))
            managers = await self._bounded_call(
                self._managers_for, source, protocols,
                timeout=_left(deadline, budget), is_async=True)
            running = []
            for proto in protocols:
                state = await self._bounded_call(
                    self._strict_container_state, managers[proto], proto,
                    timeout=_left(deadline, budget))
                if state is True:
                    running.append(proto)
            if not running:
                row.update(status='no_instance', reason='container_stopped')
                return row
            free = []
            for proto in running:
                bundle = await asyncio.to_thread(
                    self._read_identity_bundle, managers[proto], proto, '',
                    budget, deadline)
                if bundle:
                    continue
                if self._account_present(managers[proto], proto,
                                         _left(deadline, 60)):
                    continue
                if self._gateway_state(src_uid, proto):
                    continue
                free.append(proto)
            # A server whose instances all carry profiles can still lend its
            # connection: registration happens in a temporary directory in a
            # running container and never touches the instance identity.
            # Prefer an actually empty instance when one exists.
            proto = free[0] if free else running[0]
            reachable = await asyncio.to_thread(
                self._registration_api_reachable, managers[proto], proto,
                _left(deadline, 25))
            if reachable is False:
                row.update(status='blocked', protocol=proto, reason='blocked')
                return row
            if reachable is None:
                row.update(status='unknown', protocol=proto, reason='unknown')
                return row
            if self._quota_gate(src_uid):
                row.update(status='quota_exhausted', protocol=proto,
                           reason='quota_exhausted')
                return row
            row.update(status='can_register', protocol=proto, reason='')
        except _ProbeDeadline:
            logger.info("warp gateway %s probe hit its deadline", src_uid)
            row.update(status='deadline', protocol=None, reason='deadline')
        except asyncio.TimeoutError:
            logger.info("warp gateway %s probe timed out", src_uid)
            row.update(status='deadline', protocol=None, reason='deadline')
        except Exception as exc:
            logger.warning("warp gateway probe failed for %s: %s", src_uid, exc)
            row.update(status='unreachable', protocol=None, reason='unreachable')
        return row

    async def probe_registration_gateways(self, server_id, uid,
                                          concurrency=4):
        """Which other panel servers can register a new account for target."""
        data = self.load_data()
        idx, _server = self._server(data, server_id, uid)
        if idx is None:
            raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
        candidates = []
        for index, source in enumerate(data.get('servers') or []):
            if index == idx:
                continue
            if not ws._norm_uid(source.get('uid') or ''):
                continue
            protocols = self._consumer_protocols(source)
            if protocols:
                candidates.append((source, protocols))
        gate = asyncio.Semaphore(max(1, int(concurrency)))

        async def one(source, protocols):
            async with gate:
                return await self._probe_gateway_row(source, protocols)

        return list(await asyncio.gather(
            *[one(source, protocols) for source, protocols in candidates]))

    async def verify_gateway(self, server_id, uid, gateway_uid,
                             protocol=None):
        """Register a new account through the chosen gateway and prove the
        temporary WARP tunnel on the target before the install starts.

        On success the target profile is committed, so the following install
        reuses it without registering a second account. Any failure is a
        connection error the UI shows inside the gateway picker so another
        server can be chosen.
        """
        self._require_supported_state()
        data = self.load_data()
        idx, server = self._server(data, server_id, uid)
        if idx is None:
            raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
        gateway_uid = ws._norm_uid(gateway_uid or '')
        if not gateway_uid:
            raise ws.SrvWarpError('srv_warp_source_required', 409)
        if gateway_uid == ws._norm_uid(uid):
            raise ws.SrvWarpError('srv_warp_source_is_self', 409)
        targets = self._targets(server, protocol)
        state = self.state_store.load()
        target_proto = None
        target_manager = None
        for proto in targets:
            try:
                manager = await self._manager(server, proto)
            except Exception:
                continue
            if await asyncio.to_thread(
                    self._strict_container_state, manager, proto) is not True:
                continue
            if ws.warp_link(ws.proto_record(state, uid, proto)):
                continue
            if not await asyncio.to_thread(self._conf_present, manager, proto):
                target_proto, target_manager = proto, manager
                break
            if target_proto is None:
                target_proto, target_manager = proto, manager
        if target_proto is None:
            raise ws.SrvWarpError('srv_warp_no_targets', 409)

        # Already-proved target profiles need no gateway registration; let
        # install reuse them, just confirm they still work.
        manager = target_manager
        if await asyncio.to_thread(self._conf_present, manager, target_proto):
            stamp = await asyncio.to_thread(
                self._profile_proof, manager, target_proto)
            if stamp is None:
                raise ws.SrvWarpError('srv_warp_gateway_connect_failed', 502)
            return {'status': 'success', 'protocol': target_proto,
                    'gateway_uid': '', 'reused': True}

        source = next(
            (item for item in data.get('servers') or []
             if ws._norm_uid(item.get('uid') or '') == gateway_uid), None)
        if source is None:
            raise ws.SrvWarpError('srv_warp_source_not_found', 409)
        gateway_protocols = self._consumer_protocols(source)
        if not gateway_protocols:
            raise ws.SrvWarpError('srv_warp_gateway_connect_failed', 502)
        row = await self._probe_gateway_row(source, gateway_protocols)
        if row.get('status') != 'can_register':
            raise ws.SrvWarpError(
                'srv_warp_gateway_connect_failed', 502,
                message='gateway cannot register a WARP account: %s'
                        % (row.get('reason') or row.get('status')))

        def report(stage, message):
            logger.info('warp gateway check %s/%s %s: %s',
                        uid, target_proto, stage, message)

        snapshot = await asyncio.to_thread(
            self._snapshot_target, manager, target_proto)
        result = await self._register_on_gateway(
            row, uid, target_proto, report)
        bundle = result.get('bundle')
        if not bundle:
            raise ws.SrvWarpError(
                'srv_warp_gateway_connect_failed', 502,
                message='gateway registration failed: %s'
                        % (result.get('reason') or result.get('error') or ''))
        digest = bundle['conf_hash']
        async with _identity_guard(digest):
            if ws.find_active_identity_conflict(
                    self.state_store.load(), digest, uid, target_proto):
                raise ws.SrvWarpError('srv_warp_identity_in_use', 409)
            stamp = await self._try_bundle(
                manager, target_proto, uid, bundle, snapshot, 'gateway',
                row['uid'], bundle['source_protocol'], report)
        if not stamp:
            raise ws.SrvWarpError(
                'srv_warp_gateway_connect_failed', 502,
                message='the temporary WARP tunnel on the target did not establish')
        return {'status': 'success', 'protocol': target_proto,
                'gateway_uid': row['uid'], 'reused': False}

    async def target_registration_reachable(self, server):
        """True/False/None: can this server itself reach the registration API?

        The first running consumer instance answers for the host: containers
        on one host share its egress path to api.cloudflareclient.com.
        """
        for proto in self._consumer_protocols(server):
            try:
                manager = await self._manager(server, proto)
            except Exception:
                continue
            if await asyncio.to_thread(
                    self._strict_container_state, manager, proto) is not True:
                continue
            return await asyncio.to_thread(
                self._registration_api_reachable, manager, proto)
        return None

    def _require_supported_state(self):
        """Refuse a mutating job before any SSH when the file is newer."""
        state = self.state_store.load()
        if isinstance(state, dict) and ws.STATE_VERSION_MARKER in state:
            raise ws.WarpStateUnsupportedVersion(
                state.get(ws.STATE_VERSION_MARKER))

    def _quota_gate(self, uid):
        """True when this server has spent its registration budget."""
        data = self.load_data()
        _idx, server = self._server(data, None, uid)
        if server is None:
            return False
        return ws.quota_exhausted(self._registers_for(server, uid))

    def _remember_registration(self, uid, protocol, source, source_uid=None):
        """Record one real ``wgcf register`` in the state store."""
        entry = {'ts': ws.now_ts(), 'source': source, 'protocol': protocol}
        if source_uid:
            entry['source_uid'] = ws._norm_uid(source_uid)

        def remember(state):
            record = ws.server_record(state, uid)
            registers = list(record.get('registers_ts') or [])
            registers.append(dict(entry))
            record['registers_ts'] = ws.registers_prune(registers)

        try:
            self.state_store.mutate(remember)
        except ws.WarpStateUnsupportedVersion:
            # Accounting must never hide the reason a write is refused.
            raise
        except Exception:
            logger.exception("warp: could not record registration for %s/%s",
                             uid, protocol)

    def _register_and_write_conf(self, manager, protocol, uid,
                                 source='install', source_uid=None,
                                 target_uid='', target_protocol='',
                                 fresh=False):
        """Register (if needed), generate and sanitize warp0.conf.

        Returns the sha256 of the profile. A new Cloudflare registration is
        reserved under the server's rolling quota *before* ``wgcf`` runs and
        settled after it: an attempt with an unknown outcome still counts, so
        a retry cannot exceed the provider's limit. The store is not told the
        instance is registered here -- only a proved identity gets that.

        ``fresh`` discards an existing sibling account first and registers a
        new Cloudflare identity for this instance.
        """
        uid = ws._norm_uid(uid)
        if not uid:
            raise ValueError('warp registration needs a server uid')
        warp_dir = self._dir(manager, protocol)
        _out, _err, code = self._sh(
            manager, protocol,
            'mkdir -p %s && chmod 700 %s' % (warp_dir, warp_dir))
        if fresh:
            # A copied account.toml is a ready identity: without removing it
            # wgcf would only regenerate the same device instead of creating
            # the separate account a second simultaneous WARP EXIT needs.
            self._sh(
                manager, protocol,
                'rm -f %s/account.toml %s/warp0.conf'
                % (warp_dir, warp_dir))

        if fresh or not self._account_present(manager, protocol):
            with _register_lock(uid):
                # Another thread may have registered while we waited.
                if fresh or not self._account_present(manager, protocol):
                    attempt_id = self._reserve_attempt(
                        uid, protocol, source, source_uid or uid,
                        target_uid, target_protocol)
                    # wgcf defaults to wgcf-account.toml/wgcf-profile.conf;
                    # pin the panel artifact names explicitly.
                    _out, err, code = self._sh(
                        manager, protocol,
                        'cd %s && wgcf register --accept-tos --config account.toml'
                        % warp_dir,
                        timeout=120,
                    )
                    if code != 0:
                        logger.warning("wgcf register failed for %s: %s",
                                       protocol, err)
                        # A provider TLS/SNI block proves no account was
                        # created: the reservation is released. Any other
                        # failure might still have created one, so it stays as
                        # an unknown attempt and keeps counting.
                        if self._registration_api_reachable(
                                manager, protocol) is False:
                            self._settle_attempt(uid, attempt_id, 'failed')
                            raise ws.SrvWarpError(
                                'srv_warp_register_api_unreachable', 502)
                        self._settle_attempt(uid, attempt_id, 'unknown')
                        raise ws.SrvWarpError('srv_warp_register_failed', 502)
                    self._settle_attempt(uid, attempt_id, 'registered')

        _out, err, code = self._sh(
            manager, protocol,
            'cd %s && wgcf generate --profile warp0.conf --config account.toml'
            % warp_dir,
            timeout=120)
        if code != 0:
            logger.warning("wgcf generate failed for %s: %s", protocol, err)
            raise ws.SrvWarpError('srv_warp_register_failed', 502)

        out, err, code = self._sh(
            manager, protocol, 'cat %s/warp0.conf' % warp_dir)
        if code != 0 or not (out or '').strip():
            logger.warning("warp0.conf missing for %s: %s", protocol, err)
            raise ws.SrvWarpError('srv_warp_register_failed', 502)

        profile = ws.sanitize_warp_profile(out)
        _out, err, code = self._write_warp_profile(manager, protocol, profile)
        if code != 0:
            logger.warning("warp0.conf write failed for %s: %s", protocol, err)
            raise ws.SrvWarpError('srv_warp_register_failed', 502)

        out, err, code = self._sh(
            manager, protocol, 'sha256sum %s/warp0.conf' % warp_dir)
        parts = (out or '').split()
        conf_hash = parts[0] if parts else ''
        if code != 0 or not conf_hash:
            logger.warning("warp0.conf sha256 failed for %s: %s",
                           protocol, err)
            raise ws.SrvWarpError('srv_warp_register_failed', 502)
        return conf_hash

    # ----- jobs -------------------------------------------------------------

    async def install(self, server_id, uid, protocol=None, job_id=None,
                      progress=None, gateway_uid=''):
        def report(stage, message):
            if progress is not None:
                try:
                    progress(stage, message)
                except Exception:
                    logger.warning("warp install progress callback failed",
                                   exc_info=True)

        try:
            self._require_supported_state()
            report('start', 'starting Cloudflare WARP installation')
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            protocols = self._targets(server, protocol)
            if not protocols:
                # WARP has no host-level binary: wgcf and the profile live
                # inside an instance, an AmneziaWG container or the config
                # directory an Xray container mounts. A host with neither (an
                # exit-only node, for example) has nothing to install into,
                # and reporting success there left the marketplace on
                # "Install" with no explanation.
                raise ws.SrvWarpError('srv_warp_no_targets', 409)

            succeeded, skipped, failed = [], [], []
            job_deadline = time.monotonic() + CASCADE_JOB_SOFT_DEADLINE
            for proto in protocols:
                if time.monotonic() > job_deadline:
                    skipped.append({'protocol': proto, 'reason': 'deadline'})
                    logger.info("warp install: %s/%s skipped: deadline",
                                uid, proto)
                    report('skip', 'skip target=%s reason=deadline' % proto)
                    continue
                try:
                    manager = await self._manager(server, proto)
                    running = self._strict_container_state(manager, proto)
                    if running is not True:
                        reason = 'container_stopped' if running is False \
                            else 'container_unknown'
                        skipped.append({'protocol': proto, 'reason': reason})
                        logger.info("warp install: %s/%s skipped: %s",
                                    uid, proto, reason)
                        report('skip', 'skip target=%s reason=%s'
                               % (proto, reason))
                        continue
                    record = ws.proto_record(
                        self.state_store.load(), uid, proto)
                    if ws.warp_link(record):
                        if protocol:
                            raise ws.SrvWarpError(
                                'srv_warp_registered_unlink_first', 409)
                        skipped.append({'protocol': proto,
                                        'reason': 'already_linked'})
                        report('skip', 'skip target=%s reason=already_linked'
                               % proto)
                        continue
                    acquired = await self._acquire_profile(
                        manager, server, uid, proto, report,
                        gateway_uid=gateway_uid)
                    if not _is_core(proto):
                        # No restart on install: the running container keeps
                        # its current dataplane until the operator links WARP.
                        config_path = self._config_path(manager, proto)
                        await asyncio.to_thread(
                            manager._write_start_script, proto, config_path,
                            None)
                    succeeded.append({
                        'protocol': proto,
                        'kind': acquired['kind'],
                        'source_uid': acquired['source_uid'],
                        'source_protocol': acquired['source_protocol'],
                    })
                except ws.SrvWarpError as exc:
                    logger.warning("warp install failed for %s/%s: %s",
                                   uid, proto, exc.code)
                    failed.append({'protocol': proto, 'error': exc.code})
                    report('failed', 'failed %s: %s' % (proto, exc.code))
                    continue
                except Exception as exc:
                    logger.exception("warp install failed for %s/%s",
                                     uid, proto)
                    # A stable code: the per-instance isolation below needs a
                    # reason it can raise, and a class name would not be a code
                    # the UI could translate.
                    failed.append({'protocol': proto,
                                   'error': 'srv_warp_install_failed'})
                    report('failed', 'failed %s: %s'
                           % (proto, exc.__class__.__name__))
                    continue

            if not succeeded:
                # Nothing was proved: report the first concrete reason instead
                # of a generic "no targets", so a partial failure is not
                # disguised as an empty target list.
                if failed:
                    raise ws.SrvWarpError(failed[0]['error'], 502)
                if protocol:
                    raise ws.SrvWarpError('srv_warp_no_targets', 409)
                # Every target was skipped (stopped or already linked): no
                # profile was proved, so this is not an install.
                raise ws.SrvWarpError('srv_warp_no_targets', 409)

            await self._recount_installed(uid, protocols)
            report('done', 'Cloudflare WARP is installed')
            return {'succeeded': succeeded, 'skipped': skipped,
                    'failed': failed}
        except ws.SrvWarpError as exc:
            logger.warning("warp install rejected for %s: %s", uid, exc.code)
            raise
        except Exception:
            logger.exception("warp install failed for %s", uid)
            raise
        finally:
            self._finish(uid, job_id)

    def _profile_hash(self, manager, protocol):
        out, err, code = self._sh(
            manager, protocol, 'sha256sum %s/warp0.conf'
            % self._dir(manager, protocol))
        parts = (out or '').split()
        if code != 0 or not parts:
            logger.warning("warp0.conf sha256 failed for %s: %s",
                           protocol, err)
            return ''
        return parts[0]

    def _source_profile(self, manager, protocol, reuse=True, uid=None,
                        source='import_source', allow_register=False,
                        timeout=60, deadline=None):
        """(account_toml, sanitized_profile) read from the source instance.

        A donor used by the cascade is read-only: ``allow_register=False``
        returns ``(None, None)`` instead of registering on the source. The
        manual import path may still register on a source that has no profile.
        """
        account = profile = ''
        if reuse and self._conf_present(manager, protocol, timeout, deadline):
            account = self._read_warp_file(
                manager, protocol, 'account.toml', _left(deadline, timeout))
            profile = self._read_warp_file(
                manager, protocol, 'warp0.conf', _left(deadline, timeout))
        if not account or not (profile or '').strip():
            if not allow_register:
                return None, None
            try:
                self._ensure_wgcf(manager, protocol)
                self._register_and_write_conf(manager, protocol, uid, source)
            except ws.SrvWarpError as exc:
                if exc.code == 'srv_warp_quota_exhausted':
                    raise
                # The source may be behind the same SNI filter as the target:
                # report that instead of a generic registration failure.
                logger.warning("warp import: source register failed for %s: %s",
                               protocol, exc.code)
                raise ws.SrvWarpError('srv_warp_source_register_failed', 502)
            account = self._read_warp_file(
                manager, protocol, 'account.toml', _left(deadline, timeout))
            profile = self._read_warp_file(
                manager, protocol, 'warp0.conf', _left(deadline, timeout))
        if not account or not (profile or '').strip():
            raise ws.SrvWarpError('srv_warp_source_register_failed', 502)
        sanitized = ws.sanitize_warp_profile(profile)
        if 'PrivateKey' not in sanitized or 'PublicKey' not in sanitized:
            raise ws.SrvWarpError('srv_warp_source_register_failed', 502)
        return account, sanitized

    def _write_imported_profile(self, manager, protocol, account, profile,
                                client_id=''):
        """Persist both credential files on the target (0600, via heredoc)."""
        self._sh(manager, protocol,
                 'mkdir -p %s && chmod 700 %s'
                 % (self._dir(manager, protocol), self._dir(manager, protocol)))
        try:
            _out, err, code = self._write_warp_creds(manager, protocol, account)
            if code != 0:
                logger.warning("account.toml write failed for %s: %s",
                               protocol, err)
                raise ws.SrvWarpError('srv_warp_register_failed', 502)
            _out, err, code = self._write_warp_profile(
                manager, protocol, profile)
            if code != 0:
                logger.warning("warp0.conf write failed for %s: %s",
                               protocol, err)
                raise ws.SrvWarpError('srv_warp_register_failed', 502)
            if _is_core(protocol) and client_id:
                self._write_identity_file(manager, protocol, 'client_id',
                                          client_id)
            conf_hash = self._profile_hash(manager, protocol)
            if not conf_hash:
                raise ws.SrvWarpError('srv_warp_register_failed', 502)
        except Exception:
            raise
        return conf_hash

    def _remove_imported_profile(self, manager, protocol):
        """Undo _write_imported_profile after a failed handshake probe.

        The install path adopts an existing account.toml without running
        ``wgcf register`` and without a handshake check, so a profile that
        never handshook must not stay behind: a later install would silently
        mark the instance registered on a dead account.
        """
        warp_dir = self._dir(manager, protocol)
        _out, err, code = self._sh(
            manager, protocol,
            'rm -f %s/account.toml %s/warp0.conf' % (warp_dir, warp_dir))
        if code != 0:
            logger.warning("imported profile cleanup failed for %s: %s",
                           protocol, err)

    def _profile_proof(self, manager, protocol):
        """Whether the profile an instance was just given completes a
        Cloudflare handshake: the time it did, or None when it did not.

        An AmneziaWG instance raises warp0 for a moment and reads the
        handshake counter. An Xray instance has no warp0: a throwaway core
        with that one profile is asked to carry a request through it.
        """
        if not _is_core(protocol):
            return self._handshake_probe(manager, protocol)
        try:
            proof = manager.warp_prove_identity(manager.warp_outbound())
        except Exception:
            logger.exception("warp identity probe failed for %s", protocol)
            return None
        if not proof['ok']:
            logger.warning("warp identity probe: no handshake on %s: %s",
                           protocol, proof['detail'])
            return None
        return ws.now_ts()

    async def import_profile(self, server_id, uid, source_uid, protocol=None,
                             source_protocol=None, job_id=None,
                             progress=None):
        """Copy a registered WARP profile from another panel server.

        Some hosts cannot reach ``api.cloudflareclient.com`` (the provider
        filters TLS by SNI) while the WARP dataplane itself works, so the
        account is registered elsewhere and imported here. The profile is
        only recorded after a live handshake proves it works.
        """
        def report(stage, message):
            if progress is not None:
                try:
                    progress(stage, message)
                except Exception:
                    logger.warning("warp import progress callback failed",
                                   exc_info=True)

        try:
            self._require_supported_state()
            report('start', 'starting Cloudflare WARP profile import')
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            target_uid = ws._norm_uid(uid)
            src_uid = ws._norm_uid(source_uid)
            if not src_uid:
                raise ws.SrvWarpError('srv_warp_source_not_found', 409)
            if src_uid == target_uid:
                raise ws.SrvWarpError('srv_warp_source_is_self', 409)
            src_idx, source_server = self._server(data, None, src_uid)
            if src_idx is None:
                raise ws.SrvWarpError('srv_warp_source_not_found', 409)

            protocols = self._targets(server, protocol)
            if not protocols:
                raise ws.SrvWarpError('srv_warp_no_targets', 409)
            source_proto = self._source_target(source_server, source_protocol)

            report('source', 'reading the WARP profile from the source server')
            try:
                source_manager = await self._manager(
                    source_server, source_proto)
            except Exception as exc:
                logger.warning("warp import: source ssh failed: %s", exc)
                raise ws.SrvWarpError('srv_warp_source_unreachable', 502)
            if not await asyncio.to_thread(
                    self._container_running, source_manager, source_proto):
                raise ws.SrvWarpError('srv_warp_source_unreachable', 502)
            live = await asyncio.to_thread(
                self._donor_live_state, src_uid, source_proto, source_manager)
            if live == 'active':
                # One Cloudflare device cannot serve two live tunnels; the
                # manual import follows the same rule as the cascade.
                raise ws.SrvWarpError('srv_warp_source_in_use', 409)
            if live == 'unknown':
                raise ws.SrvWarpError('srv_warp_source_unreachable', 502)
            try:
                account, profile = await asyncio.to_thread(
                    self._source_profile, source_manager, source_proto, True,
                    src_uid, 'import_source', True)
                client_id = await asyncio.to_thread(
                    self._read_warp_file, source_manager, source_proto,
                    'client_id')
            except ws.SrvWarpError:
                raise
            except Exception as exc:
                logger.warning("warp import: source profile failed: %s", exc)
                raise ws.SrvWarpError('srv_warp_source_unreachable', 502)

            imported, failed, scripts = [], [], []
            skipped = []
            for proto in protocols:
                manager = await self._manager(server, proto)
                target_record = ws.proto_record(
                    self.state_store.load(), target_uid, proto)
                if ws.warp_link(target_record) or target_record['warp'].get(
                        'needs_rebind'):
                    # Rewriting the identity of a linked (or cut-off) instance
                    # would break the tunnel it currently carries; the manual
                    # import follows the same rule as the automatic install.
                    if protocol:
                        raise ws.SrvWarpError(
                            'srv_warp_registered_unlink_first', 409)
                    logger.info("warp import: %s/%s is linked, skipped",
                                target_uid, proto)
                    report('skip', 'skip %s: already_linked' % proto)
                    skipped.append(proto)
                    continue
                if not self._container_running(manager, proto):
                    logger.info("warp import: %s/%s container is not running",
                                target_uid, proto)
                    report('skip', 'skipped %s: container is not running'
                           % proto)
                    skipped.append(proto)
                    continue
                report('profile', 'writing the WARP profile to %s' % proto)
                digest = self._identity_hash(profile)
                async with _identity_guard(digest):
                    # The donor may have been linked, or its live state may
                    # have become unreadable, after the first check; the
                    # identity may already be active on a third server.
                    live = await asyncio.to_thread(
                        self._donor_live_state, src_uid, source_proto,
                        source_manager)
                    if live == 'active':
                        raise ws.SrvWarpError('srv_warp_source_in_use', 409)
                    if live == 'unknown':
                        raise ws.SrvWarpError(
                            'srv_warp_source_unreachable', 502)
                    if ws.find_active_identity_conflict(
                            self.state_store.load(), digest, target_uid,
                            proto):
                        raise ws.SrvWarpError(
                            'srv_warp_identity_in_use', 409)
                    # Taken only after both checks: a failed snapshot must not
                    # trigger a restore of files that were never written.
                    snapshot = await asyncio.to_thread(
                        self._snapshot_target, manager, proto)
                    try:
                        conf_hash = await asyncio.to_thread(
                            self._write_imported_profile, manager, proto,
                            account, profile, client_id)
                        report('handshake',
                               'verifying the WARP handshake on %s' % proto)
                        stamp = await asyncio.to_thread(
                            self._profile_proof, manager, proto)
                    except Exception:
                        if not await asyncio.to_thread(
                                self._restore_target, manager, proto, snapshot):
                            raise ws.SrvWarpError(
                                'srv_warp_install_failed', 502)
                        raise
                if stamp is None:
                    # A rejected candidate must leave the target as it was,
                    # including an identity it had before the import.
                    if not await asyncio.to_thread(
                            self._restore_target, manager, proto, snapshot):
                        raise ws.SrvWarpError('srv_warp_install_failed', 502)
                    failed.append(proto)
                    continue

                def mark(state, proto=proto, conf_hash=conf_hash):
                    record = ws.proto_record(state, target_uid, proto)
                    record['warp']['conf_hash'] = conf_hash
                    record['warp']['registered'] = True
                    record['warp']['quarantine'] = False
                    record['warp']['handshake_fails'] = 0
                    record['warp']['last_handshake_fail_at'] = None
                    record['warp']['profile_origin'] = {
                        'kind': 'import',
                        'source_uid': src_uid,
                        'source_protocol': source_proto,
                        'acquired_at': ws.now_ts(),
                    }

                self.state_store.mutate(mark)
                imported.append(proto)
                if not _is_core(proto):
                    scripts.append((manager, proto))

            if not imported:
                if failed:
                    raise ws.SrvWarpError(
                        'srv_warp_handshake_failed', 502,
                        message='no WARP handshake on %s'
                                % ', '.join(failed))
                raise ws.SrvWarpError('srv_warp_no_targets', 409)

            if scripts:
                # An Xray instance has no start script: its tunnel is an
                # outbound of the core, written when it is linked.
                report('startsh', 'updating the container start script')
                for manager, proto in scripts:
                    await asyncio.to_thread(
                        manager._write_start_script, proto,
                        self._config_path(manager, proto), None)

            def remember(current):
                _idx, current_server = self._server(current, None, target_uid)
                if current_server is None:
                    return False
                # ``installed`` stays in data.json: the server card reads it
                # from there, and a moved registration entry must not drop it.
                current_server.setdefault('warp', {})['installed'] = True
                return True

            installed = await self._mutate_data(remember)
            report('done', 'Cloudflare WARP profile imported')
            if failed:
                # Partial success: the imported instances are live, the rest
                # must be visible in the operation log instead of silently
                # looking installed.
                logger.warning("warp import: no handshake on %s for %s",
                               ', '.join(failed), target_uid)
                report('skip', 'no WARP handshake on %s' % ', '.join(failed))
        except ws.SrvWarpError as exc:
            logger.warning("warp import rejected for %s: %s", uid, exc.code)
            raise
        except Exception:
            logger.exception("warp import failed for %s", uid)
            raise
        finally:
            self._finish(uid, job_id)

    def _registers_for(self, server, uid):
        """Registration timestamps from data.json and the store, merged."""
        return ws.merged_registers(server, self.state_store.load(), uid)

    async def uninstall(self, server_id, uid, protocol=None, job_id=None):
        try:
            self._require_supported_state()
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            protocols = self._targets(server, protocol)
            present = set(protocols)
            if protocol is None:
                # A record can outlive its instance (deleted as a protocol while
                # unlinked). Uninstall must still be able to clear it, or the
                # card keeps showing a phantom "installed" instance forever.
                stored = ((self.state_store.load().get('servers') or {})
                          .get(str(uid)) or {}).get('protocols') or {}
                for proto in stored:
                    if (_protocol_base(proto) in self.consumer_protocols
                            and proto not in protocols):
                        protocols.append(proto)

            state = self.state_store.load()
            active = {
                proto: bool(ws.warp_link(ws.proto_record(state, uid, proto)))
                for proto in protocols
            }
            # An Xray instance a restored backup left inside a dead tunnel has
            # no link; its configuration carries the tunnel all the same.
            cut_off = {
                proto: bool(ws.proto_record(state, uid, proto)['warp'].get('needs_rebind'))
                for proto in protocols
            }
            # Keep the registration if a live consumer could not release WARP.
            kept = []

            # A live link must be dropped from state before the warp-less
            # start.sh is rendered, otherwise it would re-add the warp block.
            # An Xray link goes the other way round, configuration first (see
            # _clear_link), and is dropped with the rest of the record below.
            amnezia = [proto for proto in protocols if not _is_core(proto)]
            if any(active.get(proto) for proto in amnezia):
                self.state_store.mutate(
                    lambda current: self._clear_link_fields(
                        current, uid, amnezia))

            for proto in protocols:
                # One missing container must not abort the state cleanup below:
                # the record is what keeps the card stuck, not the container.
                try:
                    manager = await self._manager(server, proto)
                    if _is_core(proto):
                        # The endpoint refuses this while an instance is
                        # linked; a link that appeared after that check is
                        # still taken back here.
                        if await self._xray_unbind(
                                manager, proto in present,
                                active.get(proto) or cut_off.get(proto)):
                            # The configuration still carries the tunnel: the
                            # identity stays with it, and so does the record.
                            kept.append(proto)
                            continue
                        # Removed on the host, which needs no running
                        # container, and inside one that keeps its own copy.
                        await asyncio.to_thread(manager.warp_forget_identity)
                        continue
                    removed_atomic = False
                    if (not active.get(proto) and (server.get('smartroute') or {}).get('warp')
                            and await asyncio.to_thread(self._container_running, manager, proto)):
                        from managers.smartroute_warp import SmartRouteWarpManager

                        try:
                            if not await asyncio.to_thread(
                                    SmartRouteWarpManager(manager).remove_profile, proto):
                                raise RuntimeError('Smart Route WARP cleanup could not be verified')
                            removed_atomic = True
                        except Exception:
                            kept.append(proto)
                            raise
                    if not removed_atomic:
                        await asyncio.to_thread(
                            self._sh, manager, proto,
                            'rm -rf %s' % self._dir(manager, proto))
                        await asyncio.to_thread(
                            self._sh, manager, proto,
                            'rm -f %s' % ws.marker_path(proto))
                    config_path = self._config_path(manager, proto)
                    await asyncio.to_thread(
                        manager._write_start_script, proto, config_path, None)
                    if active.get(proto):
                        await asyncio.to_thread(
                            manager._upload_start_script, proto, warp_ctx=None)
                except Exception:
                    logger.exception(
                        "warp uninstall: container cleanup failed for %s/%s",
                        uid, proto)

            def clear(state):
                for proto in protocols:
                    if proto in kept:
                        continue
                    rec = ws.proto_record(state, uid, proto)
                    rec['warp']['registered'] = False
                    rec['warp']['conf_hash'] = None
                    rec['warp']['needs_rebind'] = False
                    rec['warp_link'] = None
                    rec['client_mtu_warp'] = None
                    rec['warp_egress_regen'] = {}

            self.state_store.mutate(clear)
            await self._recount_installed(uid, self._consumer_protocols(server))
        except ws.SrvWarpError as exc:
            logger.warning("warp uninstall rejected for %s: %s", uid, exc.code)
        except Exception:
            logger.exception("warp uninstall failed for %s", uid)
        finally:
            self._finish(uid, job_id)

    async def _xray_unbind(self, manager, present, recorded):
        """Take the panel's tunnel out of the Xray configuration ``manager``
        serves before its identity goes. True when the tunnel stayed in it.

        What counts as the panel's: a link or a cut-off instance on record,
        or -- a record can be lost -- the marks its binding leaves, which a
        tunnel of the operator's own under the same tag never has. That one
        is left alone. An instance that is gone has no configuration left to
        take anything out of, whatever its record says.
        """
        live = None
        if present:
            try:
                live = await asyncio.to_thread(manager.live_config)
            except Exception:
                logger.warning("warp uninstall: the live configuration of %s "
                               "cannot be read", manager.protocol)
        mine = bool(recorded) or (live is not None and ws.config_warp_bound(live)
                                  and ws.config_warp_managed(live))
        if not mine or (live is None and not present):
            return False
        try:
            await asyncio.to_thread(manager.warp_unbind)
        except Exception:
            # To clear the record now would be to say WARP is gone from an
            # instance its tunnel still has.
            logger.exception("warp uninstall: the tunnel stayed in the "
                             "configuration of %s", manager.protocol)
            return True
        return False

    @staticmethod
    def _clear_link_fields(state, uid, protocols):
        for proto in protocols:
            rec = ws.proto_record(state, uid, proto)
            rec['warp_link'] = None
            rec['client_mtu_warp'] = None

    async def repair(self, server_id, uid, protocol=None, job_id=None,
                     gateway_uid=''):
        try:
            self._require_supported_state()
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            protocols = self._targets(server, protocol)
            state = self.state_store.load()
            targets = []
            for proto in protocols:
                rec = ws.proto_record(state, uid, proto)
                if (rec['warp'].get('registered') or ws.warp_link(rec)
                        # An instance cut off by a tunnel it has no identity
                        # for is repaired by being bound again.
                        or (_is_core(proto) and rec['warp'].get('needs_rebind'))):
                    targets.append(proto)

            repaired, failed, confirmed = [], {}, set()
            amnezia = []

            def note_xray(current, proto, error):
                rec = ws.proto_record(current, uid, proto)
                rec['warp']['repair_state'] = {
                    'state': 'error' if error else 'ok',
                    'last_error': error,
                    'queue_reason': None,
                }
                if error and ws.warp_link(rec):
                    # An active link whose repair failed is not carrying
                    # traffic as far as the panel could tell.
                    ws.mark_warp_links_stale(
                        current, uid, [proto], ws.STALE_DATAPLANE_DOWN)

            for proto in targets:
                if not _is_core(proto):
                    amnezia.append(proto)
                    continue
                # The same idea as below, identity, configuration, proof,
                # with none of the AmneziaWG machinery; it records its own
                # outcome, and one instance cannot cancel the rest either.
                try:
                    await self._repair_xray(server, uid, proto)
                except ws.SrvWarpError as exc:
                    logger.warning("warp repair failed for %s/%s: %s",
                                   uid, proto, exc.code)
                    failed[proto] = exc.code
                except Exception:
                    logger.exception("warp repair failed for %s/%s", uid, proto)
                    failed[proto] = 'srv_warp_repair_failed'
                self.state_store.mutate(
                    lambda current, proto=proto: note_xray(
                        current, proto, failed.get(proto)))
                if proto in failed:
                    continue
                confirmed.add(proto)
                repaired.append(proto)
            targets = amnezia
            manager = await self._awg(server) if targets else None

            # Repair order from the TZ: (1) creds, (2) start.sh, (3) restart.
            # Подтверждённые датаплейном линки: только им можно выставлять
            # dataplane_ok (успех без активного линка проверки не делал).
            # confirmed holds them, Xray instances included.
            # Активные линки, у которых проба dataplane закончилась провалом.
            dataplane_down = set()
            digests = {}
            for proto in targets:
                # Host-level repair covers every registered instance: isolate
                # each one, so a broken instance cannot cancel the rest.
                try:
                    if not await asyncio.to_thread(
                            self._conf_present, manager, proto):
                        await self._ensure_identity(server, uid, proto,
                                                    'repair',
                                                    gateway_uid=gateway_uid)
                    current = self.state_store.load()
                    if ws.warp_link(ws.proto_record(current, uid, proto)):
                        # A legacy record may carry no hash: the identity that
                        # is about to be raised again must be the one the guard
                        # compares with every other active server.
                        digest = await asyncio.to_thread(
                            self._identity_digest, manager, proto)
                        if not digest:
                            raise ws.SrvWarpError(
                                'srv_warp_profile_invalid', 409)
                        digests[proto] = digest
                        async with _identity_guard(digest):
                            if ws.find_active_identity_conflict(
                                    self.state_store.load(), digest, uid,
                                    proto):
                                raise ws.SrvWarpError(
                                    'srv_warp_identity_in_use', 409)

                            def persist(current):
                                ws.proto_record(current, uid, proto)['warp'][
                                    'conf_hash'] = digest
                            # Persist inside the lock: a competing server then
                            # sees the real hash before this dataplane rises,
                            # and the store guard refuses it.
                            self.state_store.mutate(persist)
                            ctx = ws.warp_ctx_for(current, uid, proto)
                            config_path = self._config_path(manager, proto)
                            await asyncio.to_thread(
                                manager._write_start_script, proto,
                                config_path, ctx)
                            await asyncio.to_thread(
                                manager._upload_start_script, proto,
                                warp_ctx=ctx)
                            # start.sh only *tries* to raise warp0; the link
                            # counts as repaired when the dataplane is really
                            # in place.
                            probe = await self._wait_warp_dataplane(
                                manager, proto)
                            if not probe['up']:
                                logger.warning(
                                    "warp repair: %s/%s dataplane is down: %s",
                                    uid, proto, probe.get('facts'))
                                # Причина запоминается до mark: ошибка не
                                # должна оставлять мёртвый линк подтверждённым.
                                dataplane_down.add(proto)
                                raise ws.SrvWarpError(
                                    'srv_warp_link_failed', 502)
                            confirmed.add(proto)
                except ws.SrvWarpError as exc:
                    logger.warning("warp repair failed for %s/%s: %s",
                                   uid, proto, exc.code)
                    failed[proto] = exc.code
                    continue
                except Exception:
                    logger.exception("warp repair failed for %s/%s", uid, proto)
                    failed[proto] = 'srv_warp_repair_failed'
                    continue
                repaired.append(proto)

            if repaired or failed:
                def mark(current):
                    for proto in targets:
                        rec = ws.proto_record(current, uid, proto)
                        error = failed.get(proto)
                        if proto in digests:
                            # The hash is the identity on disk, whether the
                            # probe succeeded or not.
                            rec['warp']['conf_hash'] = digests[proto]
                        rec['warp']['repair_state'] = {
                            'state': 'error' if error else 'ok',
                            'last_error': error,
                            'queue_reason': None,
                        }
                        if error and proto in dataplane_down:
                            # Проба активного линка провалилась: снимаем
                            # подтверждение датаплейна и помечаем причину.
                            ws.mark_warp_links_stale(
                                current, uid, [proto], ws.STALE_DATAPLANE_DOWN)
                        elif not error:
                            rec['warp']['quarantine'] = False
                            ws.clear_warp_links_stale(current, uid, [proto])
                            # Сохраняем факт подтверждённого датаплейна, не
                            # затирая остальные поля существующего линка.
                            if proto in confirmed:
                                link = ws.warp_link(rec)
                                if link:
                                    link['dataplane_ok'] = True
                                    link['dataplane_ok_at'] = ws.now_ts()

                self.state_store.mutate(mark)

            if failed:
                raise ws.SrvWarpError(
                    failed[sorted(failed)[0]], 502,
                    message='warp repair failed: %s'
                            % ', '.join('%s=%s' % item
                                        for item in sorted(failed.items())))
        except ws.SrvWarpError as exc:
            logger.warning("warp repair rejected for %s: %s", uid, exc.code)
        except Exception:
            logger.exception("warp repair failed for %s", uid)
        finally:
            self._finish(uid, job_id)

    async def link(self, server_id, uid, protocol, dns_via_warp=False,
                   job_id=None, gateway_uid=''):
        applied = False
        try:
            self._require_supported_state()
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            if _is_core(protocol):
                await self._link_xray(server, uid, protocol,
                                      gateway_uid=gateway_uid)
                return
            manager = await self._awg(server)

            raw_mtu = await asyncio.to_thread(
                manager._read_config_key_live, protocol, 'MTU')
            overhead = self._overhead(manager, protocol)
            mtu, reason = ws.warp_client_mtu(raw_mtu, overhead)
            if mtu is None:
                raise ws.SrvWarpError(reason or 'srv_warp_budget_mismatch', 409)

            over_budget = await asyncio.to_thread(
                self._clients_over_budget, manager, protocol, mtu)
            if over_budget:
                raise ws.SrvWarpError(
                    'srv_warp_budget_mismatch', 409,
                    message='client MTU above warp budget: %s'
                            % ', '.join(over_budget))

            # The start.sh of a linked instance is fail-closed: it blackholes
            # client traffic until warp0 is up. A missing profile therefore
            # used to leave clients with no internet while the panel claimed
            # the link was active. Prepare the profile first, announce the
            # link second. A working neighbour on this server is preferred:
            # Cloudflare registration is often blocked by SNI filtering while
            # the WARP dataplane itself works fine (host-d, 2026-11-24).
            conf_present = await asyncio.to_thread(
                self._conf_present, manager, protocol)
            fresh = False
            if conf_present:
                current_digest = await asyncio.to_thread(
                    self._identity_digest, manager, protocol)
                if current_digest and ws.find_active_identity_conflict(
                        self.state_store.load(), current_digest, uid,
                        protocol):
                    # WARP EXIT is meant to run on several instances at once:
                    # the copied sibling profile cannot be raised twice, so
                    # this instance gets its own new Cloudflare account.
                    fresh = True
            if not conf_present or fresh:
                # No implicit single-path registration here: the link uses the
                # same cascade as an install, so an SNI-blocked host borrows a
                # stored profile or registers through a gateway instead of
                # failing with a raw wgcf error.
                await self._ensure_identity(server, uid, protocol, 'link',
                                            gateway_uid=gateway_uid,
                                            fresh=fresh)

            # The hash the guard compares comes from the profile on disk, not
            # from a legacy record that may be empty or stale: an unhashed
            # link must never slip past the one-identity rule.
            digest = await asyncio.to_thread(
                self._identity_digest, manager, protocol)
            if not digest:
                raise ws.SrvWarpError('srv_warp_profile_invalid', 409)
            now = ws.now_ts()

            async with _identity_guard(digest):
                if ws.find_active_identity_conflict(
                        self.state_store.load(), digest, uid, protocol):
                    raise ws.SrvWarpError('srv_warp_identity_in_use', 409)

                def apply(state):
                    rec = ws.proto_record(state, uid, protocol)
                    if ws.warp_link(rec):
                        raise ws.SrvWarpError('srv_warp_xor_conflict', 409)
                    rec['warp']['conf_hash'] = digest
                    rec['warp_link'] = {
                        'active': True,
                        'dns_via_warp': bool(dns_via_warp),
                        'applied_at': now,
                        'stale': None,
                        'server_uid': ws._norm_uid(uid),
                        'entry_uid': ws._norm_uid(uid),
                        'protocol': protocol,
                    }
                    rec['client_mtu_warp'] = int(mtu)

                self.state_store.mutate(apply)
                applied = True
            ctx = ws.warp_ctx_for(self.state_store.load(), uid, protocol)
            config_path = manager._config_path(protocol)
            await asyncio.to_thread(
                manager._write_start_script, protocol, config_path, ctx)
            await asyncio.to_thread(
                manager._upload_start_script, protocol, warp_ctx=ctx)

            probe = await self._wait_warp_dataplane(manager, protocol)
            if not probe['up']:
                raise ws.SrvWarpError(
                    'srv_warp_link_failed', 502,
                    message='warp0 is not carrying traffic: %s'
                            % (probe.get('facts') or probe.get('detail') or ''))

            def mark_ok(state):
                rec = ws.proto_record(state, uid, protocol)
                rec['warp']['repair_state'] = {
                    'state': 'ok',
                    'last_error': None,
                    'queue_reason': None,
                }
                rec['warp']['quarantine'] = False
                # Dataplane уже подтверждён пробой: фиксируем это в линке,
                # чтобы /warp/status мог отличить успех от «подключения».
                ws.clear_warp_links_stale(state, uid, [protocol])
                link = ws.warp_link(rec)
                if link:
                    link['dataplane_ok'] = True
                    link['dataplane_ok_at'] = ws.now_ts()

            self.state_store.mutate(mark_ok)
            # Existing client configs must move onto the new budget. A failure
            # here is logged only: the link itself is already applied.
            try:
                await self.reissue(server_id, uid, protocol)
            except Exception:
                logger.exception(
                    "warp reissue after link failed for %s/%s", uid, protocol)
        except ws.SrvWarpError as exc:
            logger.warning("warp link rejected for %s/%s: %s %s",
                           uid, protocol, exc.code, str(exc))
            if applied:
                await self._undo_link(server_id, uid, protocol, exc.code)
        except Exception:
            logger.exception("warp link failed for %s/%s", uid, protocol)
            if applied:
                await self._undo_link(server_id, uid, protocol,
                                      'srv_warp_link_failed')
        finally:
            self._finish(uid, job_id)

    async def _undo_link(self, server_id, uid, protocol, error_code):
        """Drop a link that could not be brought up and restore direct egress.

        Leaving the kill-switch start.sh behind is worse than the original
        problem: clients would keep a tunnel to a server that cannot forward
        their traffic at all.
        """
        def clear(state):
            rec = ws.proto_record(state, uid, protocol)
            rec['warp_link'] = None
            rec['client_mtu_warp'] = None
            rec['warp']['repair_state'] = {
                'state': 'error',
                'last_error': error_code,
                'queue_reason': None,
            }

        try:
            self.state_store.mutate(clear)
        except Exception:
            logger.exception("warp link rollback state failed for %s/%s",
                             uid, protocol)
        try:
            data = self.load_data()
            idx, _server = self._server(data, server_id, uid)
            if idx is None:
                return
            manager = await self._awg(_server)
            config_path = manager._config_path(protocol)
            await asyncio.to_thread(
                manager._write_start_script, protocol, config_path, None)
            await asyncio.to_thread(
                manager._upload_start_script, protocol, warp_ctx=None)
        except Exception:
            logger.exception("warp link rollback failed for %s/%s",
                             uid, protocol)

    # ----- Xray consumer (issue #398, v1) -------------------------------------
    #
    # An Xray instance has no warp0 and no start script to render: its core
    # egresses through a WireGuard outbound built from the instance's own
    # identity. One identity per consumer, so nothing is copied from a
    # neighbour. The identity is proved before the live configuration
    # changes, because a dead one would cut the instance off until undone;
    # and the live core is asked to carry a request before the link counts.

    async def _xray_ready(self, server, uid, protocol, source, gateway_uid=''):
        """The manager of a running Xray instance that holds an identity."""
        manager = await self._manager(server, protocol)
        if not await asyncio.to_thread(
                self._container_running, manager, protocol):
            raise ws.SrvWarpError('srv_warp_link_failed', 502,
                                  message='the container is not running')
        conf_present = await asyncio.to_thread(
            self._conf_present, manager, protocol)
        fresh = False
        if conf_present:
            digest = await asyncio.to_thread(
                self._identity_digest, manager, protocol)
            if digest and ws.find_active_identity_conflict(
                    self.state_store.load(), digest, uid, protocol):
                fresh = True
        if not conf_present or fresh:
            await self._ensure_identity(server, uid, protocol, source,
                                        gateway_uid=gateway_uid, fresh=fresh)
        return manager

    async def _bind_xray(self, manager, protocol, bound, stale, on_write=None):
        """Put the live core on the identity on disk and prove it carries
        traffic. ``bound`` and ``stale`` are what ``warp_stale`` said;
        ``on_write`` is called right before the live configuration changes."""
        if not bound or stale:
            outbound = await asyncio.to_thread(manager.warp_outbound)
            proof = await asyncio.to_thread(manager.warp_prove_identity, outbound)
            if not proof['ok']:
                raise ws.SrvWarpError(
                    'srv_warp_handshake_failed', 502,
                    message='the WARP profile did not come up: %s'
                            % proof['detail'])
            if on_write:
                on_write()
            await asyncio.to_thread(manager.warp_bind)
        probe = await asyncio.to_thread(manager.warp_probe)
        if not probe['ok']:
            raise ws.SrvWarpError(
                'srv_warp_link_failed', 502,
                message='the tunnel carries no traffic: %s' % probe['detail'])
        return probe

    async def _link_xray(self, server, uid, protocol, gateway_uid=''):
        state = self.state_store.load()
        record = ws.proto_record(state, uid, protocol)
        if ws.warp_link(record):
            raise ws.SrvWarpError('srv_warp_xor_conflict', 409)
        # What the card said of the instance before the link touched anything:
        # a link that comes to nothing leaves a cut-off instance cut off.
        was_cut_off = bool(record['warp'].get('needs_rebind'))
        # Everything that can fail goes through the same undo, a stopped
        # container or an exhausted registration quota included: the reason
        # ends up on the card instead of in the log alone.
        before, written, stale = None, [], None

        def about_to_write():
            written.append(True)
            # From here to the record below, the configuration may carry the
            # tunnel with no link recorded. Should the panel stop in between,
            # the card has to find the instance cut off, not free to link.
            def bound_uncommitted(state):
                warp = ws.proto_record(state, uid, protocol)['warp']
                warp['needs_rebind'] = True
                warp['repair_state'] = {
                    'state': 'error', 'last_error': 'srv_warp_needs_rebind',
                    'queue_reason': None,
                }
            self.state_store.mutate(bound_uncommitted)

        try:
            manager = await self._xray_ready(server, uid, protocol, 'link',
                                             gateway_uid=gateway_uid)
            digest = await asyncio.to_thread(
                self._identity_digest, manager, protocol)
            if not digest:
                raise ws.SrvWarpError('srv_warp_profile_invalid', 409)
            async with _identity_guard(digest):
                if ws.find_active_identity_conflict(
                        self.state_store.load(), digest, uid, protocol):
                    raise ws.SrvWarpError('srv_warp_identity_in_use', 409)
                before = await asyncio.to_thread(manager.live_config)
                bound, stale = await asyncio.to_thread(manager.warp_stale)
                probe = await self._bind_xray(manager, protocol, bound, stale,
                                              about_to_write)

                def mark(state):
                    rec = ws.proto_record(state, uid, protocol)
                    rec['warp'].update(
                        registered=True, needs_rebind=False, quarantine=False,
                        conf_hash=digest,
                        repair_state={'state': 'ok', 'last_error': None,
                                      'queue_reason': None})
                    rec['warp_link'] = _xray_link(uid, protocol, probe['ip'])

                self.state_store.mutate(mark)
        except ws.SrvWarpError as exc:
            await self._undo_xray_link(
                server, uid, protocol, exc.code, before=before,
                written=written, stale=stale, was_cut_off=was_cut_off)
            raise
        except Exception as exc:
            logger.exception("warp link failed for %s/%s", uid, protocol)
            await self._undo_xray_link(
                server, uid, protocol, 'srv_warp_link_failed',
                before=before, written=written, stale=stale,
                was_cut_off=was_cut_off)
            raise ws.SrvWarpError('srv_warp_link_failed', 502,
                                  message=str(exc)[:200]) from exc

    async def _undo_xray_link(self, server, uid, protocol, error_code,
                              before=None, written=(), stale=None,
                              was_cut_off=False):
        """Take back an Xray link that did not hold: the live configuration
        as it was first, then the record.

        Only a link that got as far as changing the configuration has
        anything to take back. What it was is put back as it was, a tunnel
        of the instance's own included: the first servers had one, and a
        refused link used to strip it for sharing the outbound's tag.

        What the record says afterwards follows from what the configuration
        is left carrying, not from how far the link got. The panel's tunnel
        that could not be taken back cuts the instance off, and so does the
        one that was there before in two cases: the card already said so, or
        -- nothing having been written -- it was the identity's own tunnel
        and the live core would not carry a request through it. That is what
        a link interrupted after the configuration changed looks like when
        it is tried again, and the record used to clear it as an instance
        free to link.
        """
        cut_off = True
        if written:
            try:
                manager = await self._manager(server, protocol)
                await asyncio.to_thread(manager.warp_restore, before)
            except Exception:
                # Nothing to hide: the configuration still carries the tunnel,
                # so the instance stays cut off and the card has to say so.
                logger.exception("warp link rollback failed for %s/%s",
                                 uid, protocol)
            else:
                cut_off = was_cut_off
        else:
            # A tunnel that was there and is the identity's own: nothing was
            # proved or written, so it was the live probe that refused.
            cut_off = was_cut_off or (
                stale is False and ws.config_warp_bound(before))

        def clear(state):
            rec = ws.proto_record(state, uid, protocol)
            rec['warp_link'] = None
            rec['warp']['needs_rebind'] = cut_off
            rec['warp']['repair_state'] = {
                'state': 'error',
                # The instance being cut off outranks why the link failed.
                'last_error': 'srv_warp_needs_rebind' if cut_off else error_code,
                'queue_reason': None,
            }

        try:
            self.state_store.mutate(clear)
        except Exception:
            logger.exception("warp link rollback state failed for %s/%s",
                             uid, protocol)

    async def _repair_xray(self, server, uid, protocol):
        """Make an Xray instance's tunnel, its configuration and its record
        agree again: a new identity if the old one is gone, the outbound
        rewritten if the configuration lost or changed it, and the live
        core asked to carry a request."""
        state = self.state_store.load()
        rec = ws.proto_record(state, uid, protocol)
        linked = bool(ws.warp_link(rec))
        # One look at the live configuration decides whether there is a
        # tunnel to bring back at all: a registered instance that is not
        # linked asks nothing of its identity until it is, and must not
        # cost a registration.
        bound, stale = await asyncio.to_thread(
            (await self._manager(server, protocol)).warp_stale)
        if not (linked or bound):
            if rec['warp'].get('needs_rebind'):
                def settled(current):
                    ws.proto_record(current, uid, protocol)['warp']['needs_rebind'] = False
                self.state_store.mutate(settled)
            return
        manager = await self._xray_ready(server, uid, protocol, 'repair')
        digest = await asyncio.to_thread(
            self._identity_digest, manager, protocol)
        if not digest:
            raise ws.SrvWarpError('srv_warp_profile_invalid', 409)
        was_cut_off = bool(rec['warp'].get('needs_rebind'))
        before, written = None, []

        def about_to_write():
            written.append(True)
            def bound_uncommitted(current):
                warp = ws.proto_record(current, uid, protocol)['warp']
                warp['needs_rebind'] = True
                warp['repair_state'] = {
                    'state': 'error', 'last_error': 'srv_warp_needs_rebind',
                    'queue_reason': None,
                }
            self.state_store.mutate(bound_uncommitted)

        async with _identity_guard(digest):
            if ws.find_active_identity_conflict(
                    self.state_store.load(), digest, uid, protocol):
                raise ws.SrvWarpError('srv_warp_identity_in_use', 409)
            try:
                before = await asyncio.to_thread(manager.live_config)
                probe = await self._bind_xray(manager, protocol, bound, stale,
                                              about_to_write)

                def mark(state):
                    rec = ws.proto_record(state, uid, protocol)
                    rec['warp']['registered'] = True
                    rec['warp']['needs_rebind'] = False
                    rec['warp']['conf_hash'] = digest
                    link = rec.get('warp_link')
                    if not (link and link.get('active')):
                        # The core was egressing through the tunnel with no
                        # record of it: a link interrupted after the
                        # configuration changed, or a restored backup. Now that
                        # the tunnel is proven, the record says so too.
                        link = rec['warp_link'] = _xray_link(uid, protocol, '')
                    link.update(dataplane_ok=True,
                                dataplane_ok_at=ws.now_ts(),
                                stale=None, egress_ip=probe['ip'])

                self.state_store.mutate(mark)
            except ws.SrvWarpError as exc:
                # A refused record (another server already holds this
                # identity) must not leave the live configuration changed.
                # A failed proof keeps the existing "link stale" semantics and
                # is recorded by the outer repair loop.
                if written and exc.code == 'srv_warp_identity_in_use':
                    await self._undo_xray_link(
                        server, uid, protocol, exc.code, before=before,
                        written=written, stale=stale,
                        was_cut_off=was_cut_off)
                raise
            except Exception as exc:
                logger.exception("warp repair failed for %s/%s", uid, protocol)
                if written:
                    await self._undo_xray_link(
                        server, uid, protocol, 'srv_warp_repair_failed',
                        before=before, written=written, stale=stale,
                        was_cut_off=was_cut_off)
                raise ws.SrvWarpError('srv_warp_repair_failed', 502,
                                      message=str(exc)[:200]) from exc

    async def unlink(self, server_id, uid, protocol, job_id=None):
        await self._clear_link(server_id, uid, protocol, job_id=job_id)

    async def force_unlink(self, server_id, uid, protocol, job_id=None):
        # S3a has no backup to preserve, so force is the same safe path.
        await self._clear_link(server_id, uid, protocol, job_id=job_id)

    async def _clear_link(self, server_id, uid, protocol, job_id=None):
        try:
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            if _is_core(protocol):
                # Nothing recorded and nothing of the panel's left in the
                # configuration: the instance is not linked by the panel,
                # and a tunnel of its own that shares the outbound's tag is
                # no reason to touch it.
                record = ws.proto_record(self.state_store.load(), uid, protocol)
                if not (ws.warp_link(record)
                        or record['warp'].get('needs_rebind')):
                    return
                # Direct egress first, the record after: the other way round
                # would show an instance as unlinked while its core still
                # sends everything through the tunnel.
                manager = await self._manager(server, protocol)
                try:
                    await asyncio.to_thread(manager.warp_unbind)
                except Exception as exc:
                    raise ws.SrvWarpError('srv_warp_unlink_failed', 409) from exc

                def forget(state):
                    rec = ws.proto_record(state, uid, protocol)
                    rec['warp_link'] = None
                    rec['warp']['needs_rebind'] = False

                self.state_store.mutate(forget)
                return
            manager = await self._awg(server)

            def clear(state):
                rec = ws.proto_record(state, uid, protocol)
                rec['warp_link'] = None
                rec['client_mtu_warp'] = None

            self.state_store.mutate(clear)
            config_path = manager._config_path(protocol)
            try:
                await asyncio.to_thread(
                    manager._write_start_script, protocol, config_path, None)
                await asyncio.to_thread(
                    manager._upload_start_script, protocol, warp_ctx=None)
                # A full-WARP unlink rewrites start.sh inside the container;
                # the marker file survives docker restart and must not block
                # a later selective WARP policy.
                try:
                    await asyncio.to_thread(
                        self._sh, manager, protocol,
                        'rm -f %s' % ws.marker_path(protocol))
                except Exception:
                    logger.warning("warp unlink: marker cleanup failed for %s", protocol)
            except Exception as exc:
                raise ws.SrvWarpError('srv_warp_unlink_failed', 409) from exc
            # TODO(S4): remove warp0/routes/rules, verify direct egress, reissue.
        except ws.SrvWarpError as exc:
            logger.warning("warp unlink rejected for %s/%s: %s",
                           uid, protocol, exc.code)
        except Exception:
            logger.exception("warp unlink failed for %s/%s", uid, protocol)
        finally:
            self._finish(uid, job_id)

    async def switch_egress(self, server_id, uid, protocol, job_id=None):
        try:
            # The job moves AmneziaWG routing; an Xray instance has none of
            # it, its tunnel is an outbound of the core.
            self._require_awg(protocol)
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            now = ws.now_ts()

            def mark(state):
                rec = ws.proto_record(state, uid, protocol)
                link = rec.get('warp_link') or {}
                if not link.get('active'):
                    raise ws.SrvWarpError('srv_warp_xor_conflict', 409)
                link['applied_at'] = now
                # S4: сама смена маршрутизации ещё не реализована и пробы
                # dataplane здесь нет, поэтому старое подтверждение снимаем.
                link['stale'] = ws.STALE_EGRESS_SWITCH
                link['dataplane_ok'] = False
                rec['warp_link'] = link

            self.state_store.mutate(mark)
            # TODO(S4): exit<->warp ordered switch, rollback and reissue.
        except ws.SrvWarpError as exc:
            logger.warning("warp switch rejected for %s/%s: %s",
                           uid, protocol, exc.code)
        except Exception:
            logger.exception("warp switch failed for %s/%s", uid, protocol)
        finally:
            self._finish(uid, job_id)

    async def set_dns(self, server_id, uid, protocol, dns_on=False, job_id=None):
        try:
            # For an Xray instance there is nothing to choose: names are
            # resolved inside the tunnel by the core itself.
            self._require_awg(protocol)
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)

            def mark(state):
                rec = ws.proto_record(state, uid, protocol)
                link = rec.get('warp_link') or {}
                if not link.get('active'):
                    if dns_on:
                        raise ws.SrvWarpError('srv_warp_xor_conflict', 409)
                    return
                link['dns_via_warp'] = bool(dns_on)
                rec['warp_link'] = link

            self.state_store.mutate(mark)
            # TODO(S4): rewrite 182/183..189 rules, live apply, reissue.
        except ws.SrvWarpError as exc:
            logger.warning("warp dns rejected for %s/%s: %s",
                           uid, protocol, exc.code)
        except Exception:
            logger.exception("warp dns failed for %s/%s", uid, protocol)
        finally:
            self._finish(uid, job_id)

    async def reissue(self, server_id, uid, protocol, job_id=None):
        """Regenerate every client config for the current warp context.

        A saved customConfig may carry an MTU above the warp budget and its
        per-client mtu/dns overrides would otherwise win over the context, so
        all three are dropped before the config is rebuilt from scratch.
        """
        try:
            # It rewrites client configs for an AmneziaWG budget; an Xray
            # instance has no client MTU to move.
            self._require_awg(protocol)
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)
            manager = await self._awg(server)
            ctx = ws.warp_ctx_for(self.state_store.load(), uid, protocol)

            table = await asyncio.to_thread(
                manager._get_clients_table, protocol)
            table = table or []
            for client in table:
                user_data = client.get('userData')
                if not isinstance(user_data, dict):
                    continue
                user_data.pop('customConfig', None)
                user_data.pop('mtu', None)
                user_data.pop('dns', None)
            await asyncio.to_thread(
                manager._save_clients_table, protocol, table)

            port = None
            try:
                params = await asyncio.to_thread(
                    manager._get_awg_params_from_config, protocol) or {}
                port = params.get('port')
            except Exception:
                port = None
            if not port:
                port = ((server.get('protocols') or {}).get(protocol)
                        or {}).get('port') or '55424'
            host = server.get('host') or ''

            for client in table:
                client_id = client.get('clientId')
                if not client_id:
                    continue
                text = await asyncio.to_thread(
                    manager.get_client_config, protocol, client_id, host, port,
                    warp_ctx=ctx)
                await asyncio.to_thread(
                    manager.save_client_config, protocol, client_id, text,
                    warp_ctx=ctx)

            def mark(state):
                rec = ws.proto_record(state, uid, protocol)
                rec['warp']['quarantine'] = False
                rec['warp']['handshake_fails'] = 0
                rec['warp']['last_handshake_fail_at'] = None
                rec['warp']['last_reissue_at'] = ws.now_ts()

            self.state_store.mutate(mark)
        except ws.SrvWarpError as exc:
            logger.warning("warp reissue rejected for %s/%s: %s",
                           uid, protocol, exc.code)
        except Exception:
            logger.exception("warp reissue failed for %s/%s", uid, protocol)
        finally:
            self._finish(uid, job_id)

    async def exit_egress(self, server_id, uid, enable=False, job_id=None):
        try:
            data = self.load_data()
            idx, server = self._server(data, server_id, uid)
            if idx is None:
                raise ws.SrvWarpError('srv_warp_identity_mismatch', 409)

            def mark(state):
                ws.exit_record(state, uid)['warp_egress'] = bool(enable)

            self.state_store.mutate(mark)
            # TODO(S4): per-entry B-side rules, regen-keep, budget per entry.
        except ws.SrvWarpError as exc:
            logger.warning("warp exit-egress rejected for %s: %s", uid, exc.code)
        except Exception:
            logger.exception("warp exit-egress failed for %s", uid)
        finally:
            self._finish(uid, job_id)
