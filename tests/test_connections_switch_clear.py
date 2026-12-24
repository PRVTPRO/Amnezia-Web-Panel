"""Switching the connections instance must clear stale peers synchronously.

Regression: after clicking "Connections" on another instance card the
previous instance's rows stayed visible (and clickable) until the fresh
/connections response arrived, because loadConnections only rebuilt
#entityListInner after the await. These tests run the real extracted
loadConnections/setActiveList code in Node with a controllable apiCall.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_template():
    with open(os.path.join(ROOT, 'templates', 'server.html'), encoding='utf-8') as f:
        return f.read()


PAGE = read_template()


def chunk(start_marker, end_marker):
    start = PAGE.index(start_marker)
    return PAGE[start:PAGE.index(end_marker, start)]


class ConnectionsSwitchStructureTests(unittest.TestCase):
    def test_switch_clears_before_the_inflight_check(self):
        body = chunk('async function loadConnections(', '// Deep link from the users page')
        clear_at = body.index("connRenderedProto !== proto")
        loading_at = body.index('if (window.connLoading)')
        self.assertLess(clear_at, loading_at)
        self.assertIn("if (!isPoll && switching)", body)
        self.assertIn("listEl.innerHTML = '';", body)
        self.assertIn("loading.classList.remove('hidden');", body)
        # A reload of an already rendered instance stays silent (no spinner
        # flash over on-screen rows when a queued refresh lands later).
        self.assertIn("if (!isPoll && (switching || !listEl.querySelector('.client-item')))", body)
        # tracker is set once, after the monitor status render, before the
        # empty/non-empty branch
        self.assertIn('renderConnMonitorStatus(data.conn_monitor, proto);\n            connRenderedProto = proto;', body)

    def test_stale_error_toast_is_suppressed(self):
        body = chunk('async function loadConnections(', '// Deep link from the users page')
        self.assertIn("const staleError = proto !== document.getElementById('connProtoSelect').value", body)
        self.assertIn("if (!staleError) {", body)

    def test_pending_rerun_precedes_deep_link_highlight(self):
        body = chunk('async function loadConnections(', '// Deep link from the users page')
        finally_at = body.index('} finally {')
        tail = body[finally_at:]
        self.assertLess(tail.index('if (window.connPending)'), tail.index('highlightPeerFromQuery();'))

    def test_kind_switch_clears_the_shared_container(self):
        body = chunk('function setActiveList(', '// Единая точка входа')
        self.assertIn('const prevKind = entityListKind;', body)
        self.assertIn('if (prevKind !== next) {', body)
        self.assertIn("listEl.innerHTML = '';", body)
        self.assertIn('connRenderedProto = null;', body)

    def test_scroll_to_entity_list_is_instant_and_flush_top(self):
        body = chunk('function pinConnectionsListToTop()', 'function setActiveList(')
        # Clicking "Connections" must land the SECTION HEADER at the very top
        # edge immediately (title/filter/add-button block, list right below
        # it): no smooth animation, sticky header accounted for. The click
        # also records a pin so the post-render finally can repeat the jump
        # (the click-time document is short and gets clamped).
        self.assertIn("behavior: 'instant'", body)
        self.assertIn("connScrollPinProto = entityListKind === 'proxy'", body)
        self.assertIn('pinConnectionsListToTop();', body)
        self.assertIn("getComputedStyle(header).position === 'sticky'", body)
        self.assertIn("section.getBoundingClientRect().top", body)
        self.assertNotIn("behavior: 'smooth'", body)
        self.assertNotIn('scrollIntoView', body)
        # Post-render re-pin in loadConnections finally + proxy render.
        load = chunk('async function loadConnections(', '// Deep link from the users page')
        self.assertIn("if (connScrollPinProto !== null && connScrollPinProto === proto)", load)
        self.assertIn("listEl.style.minHeight = window.innerHeight + 'px';", load)
        proxy = chunk('function renderProxyAccounts()', 'function proxyAccountRow(')
        self.assertIn("connScrollPinProto === 'proxy'", proxy)

    def test_background_probes_hold_and_pinlock_follow_above_layout(self):
        # While a user-initiated connections load holds the pin, other
        # background probes must not start (their above-section repaints
        # would shift the pinned section mid-load).
        pump = chunk('        pump() {', '        refresh(key, task, timeoutMs) {')
        self.assertIn("typeof connScrollPinProto !== 'undefined' && connScrollPinProto !== null && this.queue.length", pump)
        self.assertIn("this.queue[0].key !== 'connections'", pump)
        # A ResizeObserver re-pins the section when content above it changes
        # height, and user input (wheel/touch/key) releases the pin.
        lock = chunk('    function stopPinLock() {', '    function setActiveList(')
        self.assertIn('new ResizeObserver', lock)
        self.assertIn("['.srv-header', '#protocols-grid']", lock)
        self.assertIn("['wheel', 'touchstart', 'keydown']", lock)
        self.assertIn('setTimeout(stopPinLock, 30000)', lock)
        # Smart Route skeleton reserves its info rows while pending.
        sr = chunk('    function renderSmartRouteCard() {', '    async function toggleSmartRoute(')
        self.assertIn("info.classList.remove('hidden')", sr)
        self.assertIn('smartroute_prefixes_v4', sr)


@unittest.skipUnless(shutil.which('node'), 'node is not installed')
class ConnectionsSwitchBehaviourTests(unittest.TestCase):
    def test_switch_clears_stale_peers_before_response(self):
        header = chunk('let entityListKind', '// Единая точка входа')
        monitor = chunk('let connMonitorRenderedProto = null;', '// == CONN MONITOR STATUS END ==')
        load = chunk('async function loadConnections(', '// Deep link from the users page')
        source = '\n'.join((
            "'use strict';",
            """
const assert = require('node:assert/strict');
function makeEl(id, classes) {
    const set = new Set(classes || []);
    return {
        id, value: '', textContent: '', innerHTML: '', style: {},
        classList: {
            add: (...c) => c.forEach(x => set.add(x)),
            remove: (...c) => c.forEach(x => set.delete(x)),
            toggle: (c, force) => { if (force === undefined) { set.has(c) ? set.delete(c) : set.add(c); } else if (force) { set.add(c); } else { set.delete(c); } },
            contains: c => set.has(c),
        },
        setAttribute() {}, appendChild() {}, scrollIntoView() {},
        getBoundingClientRect() { return { top: this._rectTop || 0, height: 0 }; },
        querySelector(sel) { return sel.includes('client-item') && this.innerHTML.includes('client-item') ? {} : null; },
        querySelectorAll: () => [],
    };
}
const elements = {
    connProtoSelect: makeEl('connProtoSelect'),
    entityListLoading: makeEl('entityListLoading', ['hidden']),
    entityListEmpty: makeEl('entityListEmpty', ['hidden']),
    entityListInner: makeEl('entityListInner'),
    entityListSection: makeEl('entityListSection'),
    entityListTitle: makeEl('entityListTitle'),
    entityListIcon: makeEl('entityListIcon'),
    entityListCount: makeEl('entityListCount'),
    entityListAddBtn: makeEl('entityListAddBtn'),
    entityListAddText: makeEl('entityListAddText'),
    entityListEmptyTitle: makeEl('entityListEmptyTitle'),
    entityListEmptyDesc: makeEl('entityListEmptyDesc'),
    connMonitorStatus: makeEl('connMonitorStatus', ['hidden']),
};
const document = {
    getElementById: id => elements[id] || null,
    querySelector: () => null,
    querySelectorAll: () => [],
};
const window = globalThis;
const SERVER_ID = 0;
const PEER_POLL_INTERVAL = 0;
const toasts = [];
const pending = [];
const _ = key => key;
const showToast = (message, kind) => toasts.push([message, kind]);
const apiCall = url => new Promise((resolve, reject) => pending.push({ url, resolve, reject }));
const updateConnectionSortOptions = () => {};
const markActiveProtocolCard = () => {};
const applyConnectionSort = () => {};
const applyEntitySearch = () => {};
const highlightPeerFromQuery = () => {};
const peerQueueIdle = () => true;
const formatDate = () => '';
const parseHandshakeAgo = () => null;
const isoAgeSeconds = () => null;
const formatHandshakeCompact = () => '';
const formatAgoCompact = () => '';
const formatBytes = () => '0';
const computeRates = () => null;
const escapeHtml = value => String(value);
const escapeJs = value => String(value);
const protoBase = value => String(value).split('__')[0];
const proxyIcon = () => '';
const ICON_TRASH = 'x';
const ICON_PENCIL = 'p';
const PeerQueue = { reapplyRowStates() {} };
const ProbeQueue = { background: () => Promise.resolve() };
const scrollCalls = [];
globalThis.scrollY = 0;
globalThis.innerHeight = 627;
window.scrollTo = opts => { scrollCalls.push(opts); globalThis.scrollY = opts.top; };
const getComputedStyle = () => ({ position: 'static' });
""",
            header,
            monitor,
            load,
            r"""
(async () => {
    const flush = () => new Promise(resolve => setTimeout(resolve, 0));
    const clients = name => [{ clientId: 'id-' + name, enabled: true,
        userData: { clientName: name, clientIp: '10.8.1.2', allowedIps: '10.8.1.2/32' } }];
    const select = elements.connProtoSelect;
    const list = elements.entityListInner;
    const loading = elements.entityListLoading;
    const ok = name => ({ clients: clients(name), conn_monitor: { status: 'ok' } });

    setActiveList('vpn');
    select.value = 'awg3';
    let p = loadConnections();
    assert.equal(pending.length, 1);
    pending.shift().resolve(ok('Alice'));
    await p;
    assert.ok(list.innerHTML.includes('Alice'), 'first render: ' + JSON.stringify(toasts) + ' html=' + list.innerHTML.slice(0, 200));
    assert.equal(connRenderedProto, 'awg3');

    // Switch instance: stale rows must be gone synchronously, spinner shown,
    // before the fresh response arrives.
    select.value = 'awg3__2';
    p = loadConnections();
    assert.equal(list.innerHTML, '', 'stale peers cleared synchronously on switch');
    assert.equal(list.style.minHeight, '627px', 'list keeps viewport height while loading so the scroll is not clamped');
    assert.equal(loading.classList.contains('hidden'), false, 'spinner visible during switch load');
    assert.equal(connRenderedProto, null);
    pending.shift().resolve(ok('Bob'));
    await p;
    assert.ok(list.innerHTML.includes('Bob'));
    assert.equal(connRenderedProto, 'awg3__2');

    // Poll of the same instance keeps the rows while in flight.
    p = loadConnections(true);
    assert.ok(list.innerHTML.includes('Bob'), 'poll must not clear rows');
    pending.shift().resolve(ok('Bob2'));
    await p;
    assert.ok(list.innerHTML.includes('Bob2'));

    // A second non-poll reload of the already rendered instance (e.g. the
    // boot check's queued connections refresh landing after a manual click)
    // must stay silent: no spinner over the rows that are already on screen.
    p = loadConnections();
    assert.equal(loading.classList.contains('hidden'), true, 'reload of rendered instance shows no spinner');
    assert.ok(list.innerHTML.includes('Bob2'), 'rows stay during silent reload');
    pending.shift().resolve(ok('Bob2'));
    await p;

    // Rapid A -> B: B's late error must not toast over the new selection,
    // and the pending rerun loads the latest protocol.
    select.value = 'awg3';
    const pOld = loadConnections();
    assert.equal(list.innerHTML, '');
    select.value = 'awg3__2';
    const pTrigger = loadConnections();
    pending.shift().reject(new Error('boom-old'));
    await flush(); await flush(); await flush();
    assert.equal(pending.length, 1, 'pending rerun issued for the latest protocol');
    assert.equal(list.innerHTML, '');
    assert.deepEqual(toasts.filter(t => t[1] === 'error' && String(t[0]).includes('boom-old')), [],
        'stale error toast suppressed');
    pending.shift().resolve(ok('Bob3'));
    await pOld; await pTrigger; await flush(); await flush();
    assert.ok(list.innerHTML.includes('Bob3'));

    // Click-style scroll pins the section header to the top; the post-render
    // finally pins again because the click-time document was short and the
    // browser clamped the first jump.
    elements.entityListSection._rectTop = 400;
    scrollCalls.length = 0;
    globalThis.scrollY = 0;
    scrollToEntityList();
    assert.equal(connScrollPinProto, 'awg3__2');
    assert.equal(scrollCalls.length, 1);
    assert.equal(scrollCalls[0].top, 400, 'immediate scroll targets the section top');
    elements.entityListSection._rectTop = 0; // relative top once scrolled by 400
    p = loadConnections();
    pending.shift().resolve(ok('Bob4'));
    await p;
    assert.equal(connScrollPinProto, null);
    assert.equal(scrollCalls[scrollCalls.length - 1].top, 400, 'post-render re-pin targets the section top');
    assert.equal(list.style.minHeight, '');
    assert.ok(list.innerHTML.includes('Bob4'));

    // Kind switch clears the shared container and shows the proxy spinner.
    setActiveList('proxy');
    assert.equal(list.innerHTML, '');
    assert.equal(connRenderedProto, null);
    assert.equal(loading.classList.contains('hidden'), false, 'spinner shown on proxy switch');

    console.log('CONNECTIONS_SWITCH_OK');
    process.exit(0);
})().catch(error => { console.error(error && error.stack || error); process.exit(1); });
""",
            '',
        ))
        with tempfile.NamedTemporaryFile('w', suffix='.js', encoding='utf-8', delete=False) as f:
            f.write(source)
            path = f.name
        try:
            result = subprocess.run(['node', path], capture_output=True, text=True,
                                    timeout=30, check=False)
        finally:
            os.unlink(path)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('CONNECTIONS_SWITCH_OK', result.stdout)


if __name__ == '__main__':
    unittest.main()
