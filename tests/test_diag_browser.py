"""Exercise the rendered server page with isolated HTTP responses."""
import copy
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from threading import Event

from starlette.testclient import TestClient
from playwright.sync_api import sync_playwright

import app
from diagnostics_service import DiagnosticsStore

SERVER_HOST = '192.0.2.1'


def _panel_data():
    return {
        'servers': [{'name': 'test', 'uid': 'test', 'host': SERVER_HOST,
                     'protocols': {}}],
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'password_hash': app.hash_password('admin'), 'enabled': True}],
        'user_connections': [], 'settings': {}, 'api_tokens': [],
    }


def _isolate_panel(tmp_path, monkeypatch, apps=None):
    data = tmp_path / 'data.json'
    data.write_text(json.dumps(_panel_data()), encoding='utf-8')
    monkeypatch.setattr(app, 'DATA_FILE', str(data))
    for key, value in (('_INSTALL_OPS', {}), ('_INSTALL_ACTIVE', {}),
                       ('_INSTALL_OPS_LOADED', {'done': False}), ('_DIAG_ACTIVE', set()),
                       ('_DIAG_STARTED', {})):
        monkeypatch.setattr(app, key, value)
    store = DiagnosticsStore(str(tmp_path / 'diag.json'))
    monkeypatch.setattr(app, 'diag_store', store)
    if apps is not None:
        seeded = copy.deepcopy(apps)
        store.update('test', lambda rec: rec.update(targets=['example.com'], apps=seeded))
    return store


def _route_panel(client):
    def handle(route):
        req = route.request
        url = urlsplit(req.url)
        if (url.path == '/server/0' or url.path.startswith('/static/')
                or url.path.startswith('/api/servers/0/diagnostics/')):
            resp = client.request(req.method, url.path + '?' + url.query,
                                  content=req.post_data,
                                  headers={'content-type': 'application/json'})
            return route.fulfill(status=resp.status_code, body=resp.content,
                                 content_type=resp.headers.get('content-type', 'text/plain'))
        return route.fulfill(json={})
    return handle


def _diagnostics_button_state(page):
    return page.evaluate("""() => {
        const btn = document.getElementById('diagnosticsBtn');
        const actions = document.querySelector('.srv-header__actions');
        const market = document.getElementById('marketplaceBtn');
        const rect = btn.getBoundingClientRect();
        const actionRect = actions ? actions.getBoundingClientRect() : null;
        const marketRect = market ? market.getBoundingClientRect() : null;
        return {
            hidden: btn.hidden,
            display: getComputedStyle(btn).display,
            width: rect.width,
            height: rect.height,
            leadingGap: actionRect && marketRect ? marketRect.left - actionRect.left : null,
        };
    }""")


def _assert_button_state(page, visible):
    state = _diagnostics_button_state(page)
    if visible:
        assert not state['hidden'], state
        assert state['display'] != 'none', state
        assert state['width'] > 0 and state['height'] > 0, state
    else:
        assert state['hidden'], state
        assert state['display'] == 'none', state
        assert state['width'] == 0 and state['height'] == 0, state
        assert abs(state['leadingGap']) < 1, state


def _fake_diag_ssh(present):
    def ssh(server, command, timeout, on_line=None):
        if command == app.DIAG_PROBE_COMMAND:
            speedtest = ('SPEEDTEST=/usr/local/bin/speedtest\n'
                         'SPEEDTEST_VERSION=Speedtest by Ookla 1.2.0.84 Linux\n'
                         if 'speedtest' in present else
                         'SPEEDTEST=none\nSPEEDTEST_VERSION=\n')
            mtr = '/usr/bin/mtr' if 'loss' in present else 'none'
            return speedtest + 'MTR=%s\nPING=/usr/bin/ping\n' % mtr, '', 0
        if 'UNINSTALLED=speedtest' in command:
            present.discard('speedtest')
            return 'UNINSTALLED=speedtest\n', '', 0
        if 'UNINSTALLED=loss' in command:
            present.discard('loss')
            return 'UNINSTALLED=loss\n', '', 0
        if 'AWP_SPEEDTEST_EXISTS=' in command:
            return '', '', 0
        if 'mtr -j' in command:
            return json.dumps({'report': {'hubs': [
                {'count': 1, 'host': '192.0.2.1', 'Loss%': 0, 'Snt': 5,
                 'Avg': 5, 'Best': 4, 'Wrst': 6}]}}), '', 0
        if 'ping -n' in command:
            return '20 packets transmitted, 0 received, 100% packet loss', '', 1
        if 'install -m 0755' in command and '/usr/local/bin/speedtest' in command:
            present.add('speedtest')
            return 'installed', '', 0
        if 'apt-get' in command and ' install ' in command:
            present.add('loss')
            return 'packages installed', '', 0
        if ('mkdir -m 700' in command or 'curl -fsSL' in command
                or 'tar xzf' in command or 'apt-get' in command
                or 'command -v ping' in command):
            return 'ok', '', 0
        if 'speedtest --version' in command:
            return 'Speedtest by Ookla 1.2.0', '', 0
        if 'rmdir --' in command or 'find ' in command:
            return '', '', 0
        raise AssertionError('unexpected command: ' + command)
    return ssh


def assert_diag_setup_restored_design(page, percent=40,
                                      app_label='Ookla Speedtest'):
    data = page.evaluate("""() => {
        const resolveColor = (name) => {
            const probe = document.createElement('span');
            probe.style.color = `var(${name})`;
            document.body.appendChild(probe);
            const color = getComputedStyle(probe).color;
            probe.remove();
            return color;
        };
        const ids = ['diagSetupStage', 'diagSetupBar', 'diagSetupTime',
                     'diagSetupDetails'];
        const nodes = ids.map((id) => document.getElementById(id));
        const orderOk = nodes.every(Boolean) && nodes.every((node, index) =>
            index === 0 || !!(nodes[index - 1].compareDocumentPosition(node) &
                Node.DOCUMENT_POSITION_FOLLOWING));
        const track = document.getElementById('diagSetupBar');
        const fill = document.getElementById('diagSetupFill');
        const log = document.getElementById('diagSetupLog');
        const details = document.getElementById('diagSetupDetails');
        const stage = document.getElementById('diagSetupStage');
        const close = document.getElementById('diagSetupClose');
        const trackStyle = getComputedStyle(track);
        const fillStyle = getComputedStyle(fill);
        const rootStyle = getComputedStyle(document.documentElement);
        return {
            height: trackStyle.height,
            borderRadius: trackStyle.borderRadius,
            radiusFull: rootStyle.getPropertyValue('--radius-full').trim(),
            fillBg: fillStyle.backgroundImage,
            expectedFillBg: `linear-gradient(90deg, ${resolveColor('--accent')}, ${resolveColor('--success')})`,
            orderOk,
            fillWidth: fill.style.width,
            aria: track.getAttribute('aria-valuenow'),
            timeText: document.getElementById('diagSetupTime').textContent,
            title: document.getElementById('diagSetupTitle').textContent,
            installLabel: _('install'),
            logTag: log ? log.tagName : '',
            logClass: log ? log.className : '',
            detailsClass: details ? details.className : '',
            trackClass: track ? track.className : '',
            stageClass: stage ? stage.className : '',
            closeClass: close ? close.className : '',
            awgCount: document.querySelectorAll(
                '#diagSetupModal .awg-progress, #diagSetupModal .awg-plugin-details, '
                + '#diagSetupModal .awg-plugin-log, #diagSetupModal .awg-plugin-stage, '
                + '#diagSetupModal .awg-progress-track, #diagSetupModal .awg-progress-fill, '
                + '#diagSetupModal .awg-plugin-updated').length,
        };
    }""")
    assert data['height'] == '4px', data
    assert data['borderRadius'] == data['radiusFull'], data
    assert data['fillBg'] == data['expectedFillBg'], data
    assert data['orderOk'], data
    assert data['fillWidth'] == f'{percent}%', data
    assert data['aria'] == str(percent), data
    time_prefix, elapsed = data['timeText'].split(' · ', 1)
    minutes, seconds = elapsed.split(':', 1)
    assert time_prefix == f'{percent}%', data
    assert minutes.isdigit() and len(seconds) == 2 and seconds.isdigit(), data
    assert data['title'] == f"{data['installLabel']} · {app_label}", data
    assert data['logTag'] == 'PRE', data
    assert 'diag-setup-log' in data['logClass'].split(), data
    assert 'diag-setup-details' in data['detailsClass'].split(), data
    assert 'diag-setup-track' in data['trackClass'].split(), data
    assert 'diag-setup-stage' in data['stageClass'].split(), data
    assert 'btn-secondary' in data['closeClass'].split(), data
    assert 'btn-primary' not in data['closeClass'].split(), data
    assert not any(token.startswith('awg-') for token in data['logClass'].split()), data
    assert not any(token.startswith('awg-') for token in data['detailsClass'].split()), data
    assert data['awgCount'] == 0, data


def test_diagnostics_browser(tmp_path, monkeypatch):
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            exercise_page(page, tmp_path, monkeypatch)
        finally:
            browser.close()


def exercise_page(page, tmp_path, monkeypatch):
    data = tmp_path / 'data.json'
    data.write_text(json.dumps({
        'servers': [{'name': 'test', 'host': '192.0.2.1', 'protocols': {}}],
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'password_hash': app.hash_password('admin'), 'enabled': True}],
        'user_connections': [], 'settings': {}, 'api_tokens': [],
    }), encoding='utf-8')
    monkeypatch.setattr(app, 'DATA_FILE', str(data))
    monkeypatch.setattr(app, 'diag_store', DiagnosticsStore(str(tmp_path / 'diag.json')))
    with TestClient(app.app) as client:
        assert client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).is_success
        response = client.get('/server/0')
        assert response.is_success
        html = response.text

    errors = []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
    page.set_default_timeout(5000)
    status = {'apps': {key: {'installed': False} for key in ('speedtest', 'loss')},
              'targets': ['example.com', '192.0.2.2']}
    op = {}
    polls = []
    starts = []
    removed = []
    outage = False

    def handle(route):
        url = urlsplit(route.request.url)
        if url.path == '/server/0':
            return route.fulfill(content_type='text/html', body=html)
        if url.path.startswith('/static/'):
            file = Path(__file__).resolve().parents[1] / url.path[1:]
            if file.is_file():
                return route.fulfill(path=file)
        path = url.path.partition('/diagnostics/')[2]
        if path in ('status', 'probe'):
            return route.fulfill(json=status)
        if path == 'uninstall':
            app_name = route.request.post_data_json['app']
            removed.append(app_name)
            status['apps'][app_name] = {'installed': False}
            return route.fulfill(json=status)
        if path == 'install/current':
            return route.fulfill(json=op)
        if path == 'install/start':
            key = route.request.post_data_json['app']
            starts.append(key)
            op.clear()
            op.update(operation_id='test', app=key, state='running', stage='install',
                      percent=40, lines=[{'text': '<b>test</b>'}], next_offset=1)
            return route.fulfill(json={'operation_id': 'test'})
        if path == 'install/test/cancel':
            op.update(state='cancelled')
            return route.fulfill(json={'status': 'cancelling'})
        if path == 'install/test':
            polls.append(url.query)
            if outage:
                return route.fulfill(content_type='text/html', body='<p>test</p>')
            if op['state'] == 'success':
                status['apps'][op['app']]['installed'] = True
            return route.fulfill(json={**op, 'lines': [] if url.query == 'offset=1' else op['lines']})
        if path == 'loss':
            return route.fulfill(json={**status, 'loss': {
                'example.com': {'loss_pct': 100}, '192.0.2.2': {'error': 'ping_failed'}}})
        if path == 'mtr':
            target = route.request.post_data_json['target']
            return route.fulfill(json={'target': target, 'hops': [
                {'hop': 1, 'host': '<b>test</b>', 'sent': 5, 'loss_pct': 0,
                 'rtt_min': 0, 'rtt_avg': 1, 'rtt_max': 2}]})
        if path == 'speedtest/progress':
            return route.fulfill(json={'state': 'done', 'result': {
                'download_mbps': 0, 'upload_mbps': 1, 'ping_ms': None, 'jitter_ms': 0}})
        return route.fulfill(json={})

    page.route('**/*', handle)
    page.goto('https://example.com/server/0')
    page.click('#marketplaceBtn')
    page.click('button[onclick*="diagInstall"][onclick*="speedtest"]:visible')
    page.wait_for_selector('#diagSetupBar[aria-valuenow="40"]')
    assert_diag_setup_restored_design(page)
    assert page.text_content('#diagSetupLog') == '<b>test</b>'
    assert not page.locator('#diagSetupLog b').count()
    page.click('#diagSetupModal .modal-close')
    assert page.is_hidden('#diagnosticsBtn')
    page.evaluate('openDiagnostics()')
    page.wait_for_selector('#diagSetupModal.active')
    assert page.is_disabled('[data-diag-install="speedtest"]')
    op.update(state='failed', error={'message': 'test'})
    page.wait_for_selector('#diagSetupRetry:visible')
    assert page.locator('#diagSetupDetails').evaluate('el => el.open')
    assert 'offset=1' in polls
    page.click('#diagSetupRetry')
    page.wait_for_selector('#diagSetupBar[aria-valuenow="40"]')
    op.update(state='success', percent=100)
    page.wait_for_selector('#diagSetupBar[aria-valuenow="100"]')
    assert_diag_setup_restored_design(page, percent=100)
    page.click('#diagSetupModal .modal-close')
    page.click('#diagRunSpeed')
    page.wait_for_function("document.querySelector('#diagUpload').textContent.startsWith('1 ')")
    assert page.inner_text('#diagPing') == '—'
    assert page.inner_text('#diagJitter').startswith('0')
    page.click('.diag-tab[data-tab="loss"]')
    page.click('[data-diag-install="loss"]')
    page.click('#diagSetupCancel')
    page.wait_for_selector('#diagSetupRetry:visible')
    page.click('#diagSetupRetry')
    page.wait_for_selector('#diagSetupBar[aria-valuenow="40"]')
    assert_diag_setup_restored_design(page, percent=40, app_label='Ping / MTR')
    op.update(state='success', percent=100)
    page.wait_for_selector('#diagSetupBar[aria-valuenow="100"]')
    assert page.locator('.diag-resume:visible').count() == 0
    page.click('#diagSetupModal .modal-close')
    page.evaluate('diagResumeSetup()')
    assert page.locator('.diag-resume:visible').count() == 0
    page.click('#diagRunLoss')
    page.wait_for_selector('.diag-failure')
    assert 'ping_failed' in page.inner_text('.diag-failure')
    assert '100%' in page.inner_text('#diagLossRows')
    assert page.locator('.toast-warning').count()
    page.set_viewport_size({'width': 375, 'height': 850})
    page.locator('#diagLossRows button[aria-label^="MTR"]').first.click()
    page.wait_for_selector('#diagTrace table')
    assert '<b>test</b>' in page.inner_text('#diagTrace')
    assert not page.locator('#diagTrace b').count()
    overflow = page.locator('.diag-modal').evaluate("""el => {
        const right = el.getBoundingClientRect().right;
        if (el.scrollWidth <= el.clientWidth + 1) return [];
        return [['width', el.scrollWidth, el.clientWidth], ...Array.from(el.querySelectorAll('*')).filter(e => e.getBoundingClientRect().right > right + 1)
            .map(e => [e.id || e.className || e.tagName, e.getBoundingClientRect().right])];
    }""")
    assert not overflow, overflow
    assert starts == ['speedtest', 'speedtest', 'loss', 'loss']
    assert page.locator('#diagnosticsModal [data-diag-remove]').count() == 0
    assert page.locator('#diagnosticsModal button[onclick*="diagUninstall"]').count() == 0
    page.click('#diagnosticsModal .modal-close')
    page.click('#marketplaceBtn')
    page.once('dialog', lambda d: d.dismiss())
    page.click('#marketplaceContent [onclick*="diagUninstall"][onclick*="loss"]')
    assert not removed
    page.on('dialog', lambda d: d.accept())
    page.click('#marketplaceContent [onclick*="diagUninstall"][onclick*="loss"]')
    page.wait_for_selector('#marketplaceContent [onclick*="diagInstall"][onclick*="loss"]')
    assert removed == ['loss']
    assert page.is_visible('#diagnosticsBtn')
    page.click('#marketplaceModal .modal-close')
    page.click('#diagnosticsBtn')
    page.click('.diag-tab[data-tab="loss"]')
    page.wait_for_selector('#diagLossInstall:visible')
    assert page.is_hidden('#diagTrace')
    assert page.inner_text('#diagLossRows').find('example.com') >= 0
    page.click('#diagnosticsModal .modal-close')
    page.click('#marketplaceBtn')
    page.click('#marketplaceContent [onclick*="diagUninstall"][onclick*="speedtest"]')
    page.wait_for_selector('#marketplaceContent [onclick*="diagInstall"][onclick*="speedtest"]')
    assert removed == ['loss', 'speedtest']
    assert page.is_hidden('#diagnosticsBtn')
    page.click('#marketplaceModal .modal-close')
    op.update(state='failed', error={'code': 'interrupted', 'message': 'test'})
    page.evaluate('openDiagnostics()')
    page.wait_for_function("diagSetup.error?.code === 'interrupted'")
    page.click('#diagnosticsModal .diag-resume')
    assert page.inner_text('#diagSetupStage') == page.evaluate("_('diag_interrupted')")
    page.click('#diagSetupModal .modal-close')
    page.click('#diagnosticsModal .modal-close')
    op.update(state='running', error=None)
    polls.clear()
    page.evaluate("""() => {
        const timer = window.setTimeout;
        window.setTimeout = (fn, ms, ...args) =>
            timer(fn, String(fn).includes('pollInstallOperation') ? 10 : ms, ...args);
    }""")
    outage = True
    page.evaluate('openDiagnostics()')
    page.wait_for_function("document.querySelector('#diagSetupStage').textContent === _('diag_poll_failed')")
    assert len(polls) == 10
    assert not errors, errors


def test_diagnostics_browser_with_panel(tmp_path, monkeypatch):
    """Keep the live UI, HTTP handlers, store and worker; replace only remote I/O."""
    data = tmp_path / 'data.json'
    data.write_text(json.dumps({
        'servers': [{'name': 'test', 'uid': 'test', 'host': '192.0.2.1', 'protocols': {}}],
        'users': [{'id': 'admin-id', 'username': 'admin', 'role': 'admin',
                   'password_hash': app.hash_password('admin'), 'enabled': True}],
        'user_connections': [], 'settings': {}, 'api_tokens': [],
    }), encoding='utf-8')
    monkeypatch.setattr(app, 'DATA_FILE', str(data))
    for key, value in (('_INSTALL_OPS', {}), ('_INSTALL_ACTIVE', {}),
                       ('_INSTALL_OPS_LOADED', {'done': False}), ('_DIAG_ACTIVE', set()),
                       ('_DIAG_STARTED', {})):
        monkeypatch.setattr(app, key, value)
    store = DiagnosticsStore(str(tmp_path / 'diag.json'))
    monkeypatch.setattr(app, 'diag_store', store)
    store.update('test', lambda rec: rec.update(
        targets=['example.com'],
        apps={'speedtest': {'installed': True, 'version': '1.2.0',
                            'path': '/usr/local/bin/speedtest'},
              'loss': {'installed': False, 'mtr': ''}}))
    installed = Event()
    release = Event()

    def ssh(server, command, timeout, on_line=None):
        if command == app.DIAG_PROBE_COMMAND:
            return 'PING=/usr/bin/ping\nMTR=/usr/bin/mtr\nSPEEDTEST=none', '', 0
        if 'apt-get' in command:
            installed.set()
            assert release.wait(10)
            return 'test\n<b>test</b>', '', 0
        if 'command -v ping' in command:
            return '/usr/bin/ping\n/usr/bin/mtr', '', 0
        if 'mtr -j' in command:
            return json.dumps({'report': {'hubs': [
                {'count': 1, 'host': '192.0.2.1', 'Loss%': 0, 'Snt': 5,
                 'Avg': 5, 'Best': 4, 'Wrst': 6}]}}), '', 0
        if 'ping -n' in command:
            return '20 packets transmitted, 0 received, 100% packet loss', '', 1
        raise AssertionError('unexpected command')

    monkeypatch.setattr(app, '_diag_ssh', ssh)
    monkeypatch.setattr(app, '_diag_sudo_ssh', ssh)
    with TestClient(app.app) as client, sync_playwright() as pw:
        assert client.post('/api/auth/login', json={'username': 'admin', 'password': 'admin'}).is_success
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            exercise_panel(page, client, installed, release)
        finally:
            release.set()
            browser.close()


def exercise_panel(page, client, installed, release):
    errors = []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)

    def handle(route):
        req = route.request
        url = urlsplit(req.url)
        if (url.path == '/server/0' or url.path.startswith('/static/')
                or url.path.startswith('/api/servers/0/diagnostics/')):
            resp = client.request(req.method, url.path + '?' + url.query,
                                  content=req.post_data, headers={'content-type': 'application/json'})
            return route.fulfill(status=resp.status_code, body=resp.content,
                                 content_type=resp.headers.get('content-type', 'text/plain'))
        return route.fulfill(json={})

    page.route('**/*', handle)
    page.set_default_timeout(6000)
    page.goto('https://example.com/server/0')
    page.click('#diagnosticsBtn')
    page.click('.diag-tab[data-tab="loss"]')
    page.click('[data-diag-install="loss"]')
    page.wait_for_function("Number(document.querySelector('#diagSetupBar').getAttribute('aria-valuenow')) > 0")
    assert installed.is_set()
    assert page.is_disabled('#diagRunLoss')
    release.set()
    page.wait_for_function("diagSetup.state === 'success'")
    assert page.locator('.diag-resume:visible').count() == 0
    assert '<b>test</b>' in page.text_content('#diagSetupLog')
    assert not page.locator('#diagSetupLog b').count()
    page.click('#diagSetupModal .modal-close')
    page.wait_for_selector('#diagLossInstall', state='hidden')
    page.click('#diagRunLoss')
    page.wait_for_function("document.querySelector('.diag-pct').textContent === '100%'")
    page.click('#diagLossRows button[aria-label^="MTR"]')
    page.wait_for_selector('#diagTrace table')
    assert '4 / 5 / 6' in page.inner_text('#diagTrace')
    assert not errors, errors


def test_install_poller_is_shared_with_diagnostics_static():
    source = (Path(__file__).resolve().parents[1] / 'templates' / 'server.html').read_text(
        encoding='utf-8')
    assert source.count('async function pollInstallOperation') == 1
    assert 'diagPollSetup' not in source
    assert 'diagSetupTimer' not in source
    assert 'diagPoll' not in source
    diagnostics_start = source.index('    // ===== Network diagnostics:')
    assert 'setInterval' not in source[diagnostics_start:]

    diag_start = source.index('function diagStartPolling()')
    diag_end = source.index('function diagShowAdd()', diag_start)
    diag_body = source[diag_start:diag_end]
    assert 'createInstallOpPoller(' in diag_body
    assert 'setInterval' not in diag_body
    assert 'setTimeout' not in diag_body

    progress_start = source.index('function renderInstallOpProgress(')
    progress_end = source.index('function setInstallOpProgress(', progress_start)
    progress_body = source[progress_start:progress_end]
    assert 'createInstallOpPoller(' in progress_body


BUTTON_STATES = [
    (None, False),
    ({'speedtest': {'installed': False}, 'loss': {'installed': False, 'mtr': ''}}, False),
    ({'loss': {'installed': False, 'mtr': '', 'ping': '/usr/bin/ping'}}, False),
    ({'speedtest': {'installed': True, 'version': '1.2.0'}, 'loss': {'installed': False}}, True),
    ({'speedtest': {'installed': False}, 'loss': {'installed': True, 'mtr': '/usr/bin/mtr'}}, True),
    ({'speedtest': {'installed': True, 'version': '1.2.0'},
      'loss': {'installed': True, 'mtr': '/usr/bin/mtr'}}, True),
]


def test_diagnostics_button_visibility_from_stored_state(tmp_path, monkeypatch):
    store = _isolate_panel(tmp_path, monkeypatch)
    with TestClient(app.app) as client, sync_playwright() as pw:
        assert client.post('/api/auth/login',
                           json={'username': 'admin', 'password': 'admin'}).is_success
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            errors = []
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
            page.route('**/*', _route_panel(client))
            for apps, visible in BUTTON_STATES:
                if apps is not None:
                    store.update('test', lambda rec: rec.update(apps=copy.deepcopy(apps)))
                html = client.get('/server/0').text
                tag = re.search(r'<button[^>]*id="diagnosticsBtn"[^>]*>', html).group(0)
                assert (' hidden' in tag) == (not visible), (apps, tag)
                page.goto('https://example.com/server/0')
                _assert_button_state(page, visible)
                assert not errors, errors
        finally:
            browser.close()


def test_diagnostics_button_appears_after_first_marketplace_install(tmp_path, monkeypatch):
    store = _isolate_panel(tmp_path, monkeypatch)
    present = set()
    ssh = _fake_diag_ssh(present)
    monkeypatch.setattr(app, '_diag_ssh', ssh)
    monkeypatch.setattr(app, '_diag_sudo_ssh', ssh)
    with TestClient(app.app) as client, sync_playwright() as pw:
        assert client.post('/api/auth/login',
                           json={'username': 'admin', 'password': 'admin'}).is_success
        html = client.get('/server/0').text
        tag = re.search(r'<button[^>]*id="diagnosticsBtn"[^>]*>', html).group(0)
        assert ' hidden' in tag, tag
        assert store.read('test')['apps'] == {}
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            errors = []
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
            page.route('**/*', _route_panel(client))
            page.set_default_timeout(8000)
            page.goto('https://example.com/server/0')
            _assert_button_state(page, False)
            page.click('#marketplaceBtn')
            page.wait_for_selector('#marketplaceModal.active')
            page.click('button[onclick*="diagInstall"][onclick*="speedtest"]:visible')
            page.wait_for_selector('#diagSetupModal.active')
            page.wait_for_function("diagSetup.state === 'success'")
            page.wait_for_selector('#diagnosticsBtn', state='visible')
            _assert_button_state(page, True)
            assert store.read('test')['apps']['speedtest']['installed'] is True
            page.click('#diagSetupModal .modal-close')
            page.click('#diagnosticsBtn')
            page.wait_for_selector('#diagnosticsModal.active')
            assert not errors, errors
        finally:
            browser.close()


def test_diagnostics_button_hides_after_last_addon_uninstall(tmp_path, monkeypatch):
    store = _isolate_panel(tmp_path, monkeypatch, {
        'speedtest': {'installed': True, 'version': '1.2.0',
                      'path': '/usr/local/bin/speedtest'},
        'loss': {'installed': True, 'mtr': '/usr/bin/mtr'},
    })
    present = {'speedtest', 'loss'}
    ssh = _fake_diag_ssh(present)
    monkeypatch.setattr(app, '_diag_ssh', ssh)
    monkeypatch.setattr(app, '_diag_sudo_ssh', ssh)
    with TestClient(app.app) as client, sync_playwright() as pw:
        assert client.post('/api/auth/login',
                           json={'username': 'admin', 'password': 'admin'}).is_success
        html = client.get('/server/0').text
        tag = re.search(r'<button[^>]*id="diagnosticsBtn"[^>]*>', html).group(0)
        assert ' hidden' not in tag, tag
        browser = pw.chromium.launch()
        try:
            page = browser.new_page(service_workers='block')
            errors = []
            page.on('pageerror', lambda exc: errors.append(str(exc)))
            page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
            page.route('**/*', _route_panel(client))
            page.on('dialog', lambda d: d.accept())
            page.set_default_timeout(8000)
            page.goto('https://example.com/server/0')
            _assert_button_state(page, True)
            page.click('#marketplaceBtn')
            page.wait_for_selector('#marketplaceModal.active')
            page.click('#marketplaceContent [onclick*="diagUninstall"][onclick*="loss"]')
            page.wait_for_selector('#marketplaceContent [onclick*="diagInstall"][onclick*="loss"]')
            assert present == {'speedtest'}
            _assert_button_state(page, True)
            page.click('#marketplaceContent [onclick*="diagUninstall"][onclick*="speedtest"]')
            page.wait_for_selector('#marketplaceContent [onclick*="diagInstall"][onclick*="speedtest"]')
            assert present == set()
            assert page.is_visible(
                '#marketplaceContent [onclick*="diagInstall"][onclick*="speedtest"]')
            assert page.is_enabled(
                '#marketplaceContent [onclick*="diagInstall"][onclick*="speedtest"]')
            stored = store.read('test')['apps']
            assert not stored.get('speedtest', {}).get('installed')
            assert not stored.get('loss', {}).get('installed')
            assert not stored.get('loss', {}).get('mtr')
            page.click('#marketplaceModal .modal-close')
            _assert_button_state(page, False)
            assert not errors, errors
        finally:
            browser.close()
