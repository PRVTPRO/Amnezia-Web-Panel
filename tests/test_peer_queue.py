"""Peer action queue: one request at a time, dedup, delete cancel, toast."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JS = ROOT / 'static' / 'js' / 'peer-queue.js'
CSS = ROOT / 'static' / 'css' / 'style.css'

STUBS = """
window._ = k => k;
window.requests = [];
window.apiError = (code, message, extra) => {
    const e = new Error(message || code);
    e.payload = Object.assign({ code: code }, extra || {});
    return e;
};
window.apiCall = (url, method, body) => new Promise((resolve, reject) => {
    window.requests.push({ url, method, body, resolve, reject, at: performance.now() });
});
"""

ROWS = """
<div id="toastContainer"></div>
<div class="client-item" data-server-id="1" data-protocol="awg"
     data-client-id="p1" data-peer-name="Peer One"><div class="client-meta"></div></div>
<div class="client-item" data-server-id="1" data-protocol="awg"
     data-client-id="p2" data-peer-name="Peer Two"><div class="client-meta"></div></div>
"""

# Shorten only the queue's network timeout (130000 ms) so a timeout can be
# exercised without changing production code or waiting two minutes.
FAST_TIMEOUT = """
window.__nativeSetTimeout = window.setTimeout;
window.setTimeout = (fn, ms, ...args) =>
    window.__nativeSetTimeout(fn, ms === 130000 ? 15 : ms, ...args);
"""


class PeerQueueBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from playwright.sync_api import sync_playwright
        cls.pw = sync_playwright().start()
        cls.browser = cls.pw.chromium.launch(headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()

    def page(self, extra_stubs=''):
        page = self.browser.new_page()
        page.set_content(ROWS)
        page.add_style_tag(path=str(CSS))
        page.add_script_tag(content=STUBS + extra_stubs)
        page.add_script_tag(path=str(JS))
        return page

    def test_one_request_at_a_time_fifo(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', peerName:'Peer Two', action:'enable'});
        """)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertEqual(page.evaluate('requests[0].body.client_id'), 'p1')
        page.evaluate('requests[0].resolve({status:"success"})')
        page.wait_for_function('window.requests.length === 2', timeout=4000)
        self.assertEqual(page.evaluate('requests[1].body.client_id'), 'p2')
        page.close()

    def test_duplicate_pending_action_is_ignored(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
        """)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertEqual(page.locator('.peer-queue-toast').count(), 1)
        page.close()

    def test_batch_collects_waiting_peers_and_reports_each_result(self):
        page = self.page()
        page.evaluate("""
            window.outcomes = [];
            for (const [serverId, protocol, clientId, action] of [
                [1, 'awg', 'p1', 'disable'], [1, 'awg', 'p2', 'disable'],
                [1, 'awg', 'p3', 'disable'], [1, 'awg2', 'p4', 'disable'],
                [1, 'awg', 'p5', 'disable'],
            ]) {
                PeerQueue.enqueue({serverId, protocol, clientId, action,
                    onResult: () => outcomes.push([clientId, 'success']),
                    onError: (err, t) => outcomes.push([clientId, t.status]),
                });
            }
        """)
        self.assertEqual(page.evaluate('requests.map(r => r.body.client_id)'), ['p1'])
        page.evaluate('requests[0].resolve({status:"success"})')
        page.wait_for_function('requests.length === 2')
        self.assertTrue(page.evaluate("requests[1].url.endsWith('/connections/batch')"))
        self.assertEqual(page.evaluate('requests[1].body'), {
            'protocol': 'awg', 'action': 'disable', 'client_ids': ['p2', 'p3'],
        })
        page.evaluate("""requests[1].resolve({results: [
            {client_id:'p2', status:'success'},
            {client_id:'p3', status:'uncertain', code:'peer_lifecycle_uncertain'},
        ]})""")
        page.wait_for_function('requests.length === 3')
        self.assertEqual(page.evaluate('outcomes'), [
            ['p1', 'success'], ['p2', 'success'], ['p3', 'uncertain'],
        ])
        self.assertEqual(page.evaluate('requests[2].body.client_id'), 'p4')
        page.evaluate('requests[2].resolve({status:"success"})')
        page.wait_for_function('requests.length === 4')
        self.assertEqual(page.evaluate('requests[3].body.client_id'), 'p5')
        page.close()

    def test_incomplete_batch_response_does_not_retry_pending_delete(self):
        page = self.page()
        page.evaluate("""
            window.outcomes = [];
            for (const clientId of ['p1', 'p2', 'p3']) {
                PeerQueue.enqueue({serverId:1, protocol:'awg', clientId, action:'disable',
                    onError: (err, t) => outcomes.push([clientId, t.status]),
                });
            }
            requests[0].resolve({status:'success'});
        """)
        page.wait_for_function('requests.length === 2')
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'delete'});
            requests[1].resolve({results:[{client_id:'p2', status:'success'}]});
        """)
        page.wait_for_function('PeerQueue.isIdle()')
        self.assertEqual(page.evaluate('requests.length'), 2)
        self.assertEqual(page.evaluate('outcomes'), [['p2', 'uncertain'], ['p3', 'uncertain']])
        page.close()

    def test_batch_force_confirmation_retries_only_the_unverified_peer(self):
        page = self.page('window.confirm = () => true;')
        page.evaluate("""
            for (const clientId of ['p1', 'p2', 'p3']) {
                PeerQueue.enqueue({serverId:1, protocol:'awg', clientId, action:'delete'});
            }
            requests[0].resolve({status:'success'});
        """)
        page.wait_for_function('requests.length === 2')
        page.evaluate("""requests[1].resolve({results: [
            {client_id:'p2', status:'success'},
            {client_id:'p3', status:'failed', code:'final_counter_read_failed', can_force:true},
        ]})""")
        page.wait_for_function('requests.length === 3')
        self.assertTrue(page.evaluate("requests[2].url.endsWith('/connections/remove')"))
        self.assertEqual(page.evaluate('requests[2].body'), {
            'protocol': 'awg', 'client_id': 'p3', 'allow_unverified': True,
        })
        page.evaluate('requests[2].resolve({status:"success"})')
        page.wait_for_function('PeerQueue.isIdle()')
        self.assertEqual(page.evaluate('requests.length'), 3)
        page.close()

    def test_delete_cancels_queued_toggle_for_same_peer(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', peerName:'Peer Two', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'delete'});
        """)
        page.evaluate('requests[0].resolve({status:"success"})')
        page.wait_for_function('window.requests.length === 2', timeout=4000)
        self.assertEqual(page.evaluate('requests[1].body.client_id'), 'p2')
        page.evaluate('requests[1].resolve({status:"success"})')
        page.wait_for_function('window.requests.length === 3', timeout=4000)
        self.assertIn('/connections/remove', page.evaluate('requests[2].url'))
        self.assertEqual(page.evaluate('requests[2].body.client_id'), 'p1')
        page.close()

    def test_toggle_after_delete_is_not_queued(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'delete'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
        """)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertIn('/connections/remove', page.evaluate('requests[0].url'))
        self.assertEqual(page.locator('.peer-queue-toast').count(), 1)
        page.close()

    def test_toast_shows_indeterminate_progress_then_hides_without_delay(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'disable'});
        """)
        toast = page.locator('.peer-queue-toast')
        self.assertEqual(toast.count(), 1)
        text = toast.inner_text()
        self.assertIn('Peer One', text)
        self.assertIn('disable_connection_progress', text)
        self.assertIn('peer_queue_state_running', text)
        self.assertNotRegex(text, r'\d+%')
        info = page.evaluate("""(() => {
            const track = document.querySelector('.peer-queue-track');
            return {
                hasPercent: !!document.querySelector('.peer-queue-percent'),
                hasValueNow: track.hasAttribute('aria-valuenow'),
                valueText: track.getAttribute('aria-valuetext'),
                fillWidth: document.querySelector('.peer-queue-fill').style.width,
            };
        })()""")
        self.assertFalse(info['hasPercent'])
        self.assertFalse(info['hasValueNow'])
        self.assertEqual(info['valueText'], 'peer_queue_state_running')
        self.assertEqual(info['fillWidth'], '100%')
        started = page.evaluate('performance.now()')
        page.evaluate('requests[0].resolve({status:"success"})')
        page.wait_for_selector('.peer-queue-toast', state='detached', timeout=1500)
        self.assertLess(page.evaluate('performance.now()') - started, 500)
        page.close()

    def test_toast_layout_is_4px_track_with_gradient(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
        """)
        style = page.evaluate("""(() => {
            const track = document.querySelector('.peer-queue-track');
            const fill = document.querySelector('.peer-queue-fill');
            const t = getComputedStyle(track);
            const f = getComputedStyle(fill);
            return {
                height: t.height,
                border: t.borderTopWidth + ' ' + t.borderTopStyle,
                background: t.backgroundColor,
                gradient: f.backgroundImage,
                transition: f.transitionDuration,
                stateLabel: document.querySelector('.peer-queue-head .peer-queue-state') !== null,
                hasPercent: !!document.querySelector('.peer-queue-percent'),
                hasValueNow: track.hasAttribute('aria-valuenow'),
            };
        })()""")
        self.assertEqual(style['height'], '4px')
        self.assertEqual(style['border'], '1px solid')
        self.assertIn('rgb', style['background'])
        self.assertIn('linear-gradient', style['gradient'])
        self.assertIn('rgb', style['gradient'])
        self.assertEqual(style['transition'], '0.5s')
        self.assertTrue(style['stateLabel'])
        self.assertFalse(style['hasPercent'])
        self.assertFalse(style['hasValueNow'])
        page.close()

    def test_toast_has_only_peer_action_bar_and_state(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
        """)
        self.assertEqual(page.locator('.peer-queue-toast .peer-queue-peer').count(), 1)
        self.assertEqual(page.locator('.peer-queue-toast .peer-queue-action').count(), 1)
        self.assertEqual(page.locator('.peer-queue-toast .peer-queue-state').count(), 1)
        self.assertEqual(page.locator('.peer-queue-toast .peer-queue-percent').count(), 0)
        self.assertEqual(page.locator('.peer-queue-toast img, .peer-queue-toast .client-avatar').count(), 0)
        self.assertTrue(page.locator('.peer-queue-error').is_hidden())
        self.assertTrue(page.locator('.peer-queue-close').is_hidden())
        text = page.locator('.peer-queue-toast').inner_text()
        self.assertIn('Peer One', text)
        self.assertIn('enable_connection_progress', text)
        self.assertIn('peer_queue_state_running', text)
        self.assertNotIn('10.8.0.', text)
        page.close()

    def test_failed_toast_stays_and_next_task_runs(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', peerName:'Peer Two', action:'enable'});
        """)
        page.evaluate('requests[0].reject(new Error("boom"))')
        page.wait_for_function('window.requests.length === 2', timeout=4000)
        failed = page.locator('.peer-queue-toast.peer-queue-failed')
        self.assertEqual(failed.count(), 1)
        self.assertIn('boom', failed.inner_text())
        self.assertEqual(failed.locator('.peer-queue-state').inner_text(),
                         'peer_queue_state_failed')
        page.wait_for_timeout(1000)
        self.assertEqual(failed.count(), 1)
        failed.locator('.peer-queue-close').click()
        self.assertEqual(failed.count(), 0)
        page.close()

    def test_rename_posts_new_name_and_max_speed(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One',
                               action:'rename', newName:'New Name', maxSpeed:123});
        """)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertIn('/connections/rename', page.evaluate('requests[0].url'))
        self.assertEqual(page.evaluate('requests[0].method'), 'POST')
        self.assertEqual(page.evaluate('requests[0].body'), {
            'protocol': 'awg', 'client_id': 'p1', 'new_name': 'New Name', 'max_speed': 123,
        })
        self.assertIn('rename', page.locator('.peer-queue-toast').inner_text())
        page.close()

    def test_rename_does_not_interleave_and_delete_cancels_it(self):
        page = self.page()
        result = page.evaluate("""(() => {
            const enqueue = (action) => PeerQueue.enqueue({
                serverId:1, protocol:'awg', clientId:'p1', peerName:'Peer One', action:action});
            return {
                rename: enqueue('rename'),
                toggle: enqueue('enable'),
                del: enqueue('delete'),
                toasts: document.querySelectorAll('.peer-queue-toast').length,
            };
        })()""")
        self.assertEqual(result, {'rename': True, 'toggle': False, 'del': True, 'toasts': 2})
        self.assertIn('/connections/rename', page.evaluate('requests[0].url'))
        self.assertEqual(page.evaluate('requests.length'), 1)
        page.close()

    def test_on_result_runs_before_next_task_without_success_delay(self):
        page = self.page()
        page.evaluate("""
            window.marks = [];
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onResult: (result, t) => window.marks.push({
                    what:'onResult', clientId:t.clientId, status:result.status})});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
        """)
        page.evaluate("window.resolvedAt = performance.now(); requests[0].resolve({status:'success'});")
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        self.assertEqual(page.evaluate('window.marks'), [
            {'what': 'onResult', 'clientId': 'p1', 'status': 'success'},
        ])
        self.assertLess(page.evaluate('window.requests[1].at - window.resolvedAt'), 400)
        page.close()

    def test_on_error_hook_runs_before_next_task(self):
        page = self.page()
        page.evaluate("""
            window.marks = [];
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onError: (err, t) => window.marks.push({
                    what:'onError', clientId:t.clientId, message:err.message})});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
            requests[0].reject(new Error('boom'));
        """)
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        self.assertEqual(page.evaluate('window.marks'), [
            {'what': 'onError', 'clientId': 'p1', 'message': 'boom'},
        ])
        page.close()

    def test_async_on_result_is_awaited_before_next_task(self):
        page = self.page()
        page.evaluate("""
            window.release = null;
            window.marks = [];
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onResult: (result, t) => new Promise(resolve => {
                    window.release = () => { window.marks.push('onResult-done'); resolve(); };
                })});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
            requests[0].resolve({status:'success'});
        """)
        page.wait_for_function('window.release !== null', timeout=2000)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertEqual(page.evaluate('window.marks'), [])
        page.evaluate('window.release()')
        page.wait_for_function('window.requests.length === 2', timeout=2000)
        self.assertEqual(page.evaluate('window.marks'), ['onResult-done'])
        page.close()

    def test_async_on_result_keeps_toast_and_running_row_until_done(self):
        page = self.page()
        page.evaluate("""
            window.release = null;
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onResult: () => new Promise(resolve => { window.release = resolve; })});
            requests[0].resolve({status:'success'});
        """)
        page.wait_for_function('window.release !== null', timeout=2000)
        self.assertEqual(page.locator('.peer-queue-toast').count(), 1)
        row = page.locator('.client-item[data-client-id="p1"]')
        self.assertIn('peer-queue-running', row.get_attribute('class'))
        self.assertNotIn('peer-queue-done', row.get_attribute('class'))
        page.evaluate('window.release()')
        page.wait_for_selector('.peer-queue-toast', state='detached', timeout=2000)
        self.assertIn('peer-queue-done', row.get_attribute('class'))
        page.close()

    def test_async_on_error_is_awaited_before_next_task(self):
        page = self.page()
        page.evaluate("""
            window.release = null;
            window.marks = [];
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onError: (err, t) => new Promise(resolve => {
                    window.release = () => { window.marks.push('onError-done'); resolve(); };
                })});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
            requests[0].reject(new Error('boom'));
        """)
        page.wait_for_function('window.release !== null', timeout=2000)
        self.assertEqual(page.evaluate('requests.length'), 1)
        self.assertEqual(page.evaluate('window.marks'), [])
        page.evaluate('window.release()')
        page.wait_for_function('window.requests.length === 2', timeout=2000)
        self.assertEqual(page.evaluate('window.marks'), ['onError-done'])
        page.close()

    def test_on_result_exception_keeps_success_row_and_unblocks_queue(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onResult: () => { throw new Error('hook boom'); }});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
            requests[0].resolve({status:'success'});
        """)
        page.wait_for_function('window.requests.length === 2', timeout=2000)
        row = page.locator('.client-item[data-client-id="p1"]')
        classes = row.get_attribute('class')
        self.assertIn('peer-queue-done', classes)
        self.assertNotIn('peer-queue-failed', classes)
        self.assertNotIn('peer-queue-uncertain', classes)
        page.close()

    def test_no_fake_progress_interval_or_success_sleeps_in_source(self):
        source = JS.read_text(encoding='utf-8')
        for token in ('TICK_MS', 'MAX_TICK', 'startProgress', 'renderToast',
                      'setInterval(', 'peer-queue-percent', 'sleep(500)', 'sleep(300)'):
            self.assertNotIn(token, source)
        self.assertIn('peer_lifecycle_still_running', source)
        self.assertIn("action === 'rename'", source)
        self.assertIn("peer_queue_state_' + state", source)
        self.assertIn('err.code = TIMEOUT_CODE', source)
        self.assertIn('await t.onResult', source)
        self.assertIn('await t.onError', source)
        self.assertIn("if (state === 'done')", source)
        self.assertLess(source.index('await t.onResult'),
                        source.index('if (t.toast) t.toast.remove();'),
                        'the toast must stay visible while onResult runs')
        self.assertLess(source.index('await t.onResult'),
                        source.index("setState(t, 'done');"),
                        'the row must stay running while onResult runs')

    def test_busy_retry_uses_retry_after_and_stops_after_two(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable'});
            window.busy = window.apiError('peer_lifecycle_busy', 'busy', {retryAfter: 5});
            window.busy.retryAfter = 5;
            window.t0 = performance.now();
            requests[0].reject(window.busy);
        """)
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        self.assertLess(page.evaluate('window.requests[1].at - window.t0'), 1000)
        self.assertEqual(page.evaluate('requests[1].body.enable'), True)
        page.evaluate("""
            window.busy2 = window.apiError('peer_lifecycle_busy', 'busy', {retryAfter: 5});
            window.busy2.retryAfter = 5;
            requests[1].reject(window.busy2);
        """)
        page.wait_for_function('window.requests.length === 3', timeout=1500)
        page.evaluate("requests[2].reject(window.apiError('peer_lifecycle_busy', 'busy'))")
        page.wait_for_timeout(200)
        self.assertEqual(page.evaluate('requests.length'), 3)
        self.assertEqual(page.locator('.peer-queue-toast.peer-queue-failed').count(), 1)
        self.assertIn('peer_lifecycle_busy',
                      page.locator('.peer-queue-toast.peer-queue-failed').inner_text())
        self.assertEqual(page.locator(
            '.peer-queue-toast.peer-queue-failed .peer-queue-state').inner_text(),
            'peer_queue_state_failed')
        page.close()

    def test_busy_retry_uses_payload_retry_after_in_milliseconds(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable'});
            window.t0 = performance.now();
            // The payload value is already milliseconds (parsed from the header
            // by the page); the fallback in the source is 10000 ms.
            requests[0].reject(window.apiError('peer_lifecycle_busy', 'busy', {retryAfter: 20}));
        """)
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        self.assertLess(page.evaluate('window.requests[1].at - window.t0'), 500)
        page.close()

    def test_still_running_is_terminal_no_retry_and_row_stays_locked(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2', action:'enable'});
            requests[0].reject(window.apiError(
                'peer_lifecycle_still_running', 'worker already accepted the operation'));
        """)
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        page.evaluate('requests[1].resolve({status:"success"})')
        page.wait_for_timeout(150)
        self.assertEqual(page.evaluate('requests.length'), 2)
        failed = page.locator('.peer-queue-toast.peer-queue-failed')
        self.assertEqual(failed.count(), 1)
        self.assertIn('peer_lifecycle_still_running', failed.inner_text())
        self.assertEqual(page.evaluate(
            "document.querySelector('.peer-queue-toast.peer-queue-failed .peer-queue-state').textContent"),
            'peer_queue_state_uncertain')
        row = page.locator('.client-item[data-client-id="p1"]')
        classes = row.get_attribute('class')
        self.assertIn('peer-queue-uncertain', classes)
        self.assertNotIn('peer-queue-done', classes)
        self.assertFalse(page.evaluate("""PeerQueue.enqueue({
            serverId:1, protocol:'awg', clientId:'p1', action:'enable'})"""))
        failed.locator('.peer-queue-close').click()
        self.assertIn('peer-queue-uncertain', row.get_attribute('class'))
        self.assertIn('peer_queue_state_uncertain', row.inner_text())
        self.assertNotIn('peer_queue_state_failed', row.inner_text())
        page.close()

    def test_uncertain_is_terminal_no_retry(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'delete'});
            requests[0].reject(window.apiError('peer_lifecycle_uncertain', 'SSH result unknown'));
        """)
        page.wait_for_timeout(250)
        self.assertEqual(page.evaluate('requests.length'), 1)
        failed = page.locator('.peer-queue-toast.peer-queue-failed')
        self.assertEqual(failed.count(), 1)
        self.assertIn('peer_lifecycle_uncertain', failed.inner_text())
        self.assertEqual(page.evaluate(
            "document.querySelector('.peer-queue-toast.peer-queue-failed .peer-queue-state').textContent"),
            'peer_queue_state_uncertain')
        row = page.locator('.client-item[data-client-id="p1"]')
        self.assertIn('peer-queue-uncertain', row.get_attribute('class'))
        self.assertIn('peer_queue_state_uncertain', row.inner_text())
        self.assertNotIn('peer_queue_state_failed', row.inner_text())
        self.assertFalse(page.evaluate("""PeerQueue.enqueue({
            serverId:1, protocol:'awg', clientId:'p1', action:'delete'})"""))
        page.close()

    def test_queued_toast_shows_queued_then_running(self):
        page = self.page()
        page.evaluate("""
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1',
                               peerName:'Peer One', action:'enable'});
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p2',
                               peerName:'Peer Two', action:'disable'});
        """)
        toasts = page.locator('.peer-queue-toast')
        self.assertEqual(toasts.count(), 2)
        self.assertEqual(toasts.nth(0).locator('.peer-queue-state').inner_text(),
                         'peer_queue_state_running')
        self.assertEqual(toasts.nth(1).locator('.peer-queue-state').inner_text(),
                         'peer_queue_state_queued')
        row = page.locator('.client-item[data-client-id="p2"]')
        self.assertIn('peer-queue-queued', row.get_attribute('class'))
        self.assertIn('peer_queue_state_queued', row.inner_text())
        page.evaluate('requests[0].resolve({status:"success"})')
        page.wait_for_function("""document.querySelector(
            '.client-item[data-client-id="p2"]').classList.contains('peer-queue-running')""",
            timeout=2000)
        remaining = page.locator('.peer-queue-toast')
        self.assertEqual(remaining.count(), 1)
        self.assertEqual(remaining.locator('.peer-queue-state').inner_text(),
                         'peer_queue_state_running')
        page.close()

    def test_timeout_is_terminal_uncertain_without_retry_and_blocks_enqueue(self):
        page = self.page(FAST_TIMEOUT)
        page.evaluate("""
            window.seen = null;
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'enable',
                onError: (err, t) => {
                    window.seen = {code: err.code, uncertain: t.uncertain};
                }});
        """)
        page.wait_for_function("""document.querySelector(
            '.client-item[data-client-id="p1"]').classList.contains('peer-queue-uncertain')""",
            timeout=2000)
        self.assertEqual(page.evaluate('window.seen'),
                         {'code': 'peer_queue_timeout', 'uncertain': True})
        page.wait_for_timeout(150)
        self.assertEqual(page.evaluate('requests.length'), 1)
        toast = page.locator('.peer-queue-toast.peer-queue-failed')
        self.assertEqual(toast.count(), 1)
        self.assertEqual(toast.locator('.peer-queue-state').inner_text(),
                         'peer_queue_state_uncertain')
        self.assertFalse(page.evaluate("""PeerQueue.enqueue({
            serverId:1, protocol:'awg', clientId:'p1', action:'enable'})"""))
        toast.locator('.peer-queue-close').click()
        row = page.locator('.client-item[data-client-id="p1"]')
        self.assertIn('peer-queue-uncertain', row.get_attribute('class'))
        self.assertIn('peer_queue_state_uncertain', row.inner_text())
        page.close()

    def test_delete_final_counter_confirm_reposts_with_allow_unverified(self):
        page = self.page()
        page.evaluate("""
            window.confirm = () => true;
            PeerQueue.enqueue({serverId:1, protocol:'awg', clientId:'p1', action:'delete'});
            requests[0].reject(window.apiError(
                'final_counter_read_failed', 'counter read failed', {can_force: true}));
        """)
        page.wait_for_function('window.requests.length === 2', timeout=1500)
        self.assertIn('/connections/remove', page.evaluate('requests[1].url'))
        self.assertTrue(page.evaluate('requests[1].body.allow_unverified'))
        page.close()


if __name__ == '__main__':
    unittest.main()
