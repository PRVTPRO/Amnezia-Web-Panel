"""The Smart Route card of the server page, in a browser.

The card is shown with a skeleton badge while the first probe is in flight,
so that a server which has Smart Route does not see it pop in. On a server
which has none that skeleton was a phantom: the card stood in the grid for as
long as the probe took, with a highlighted "Disable" button, and then left.

The functions and the card are taken from the page as it is; the probe is
answered by hand, as the page's queue would.
"""
import json
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

NOT_INSTALLED = {'status': 'success', 'installed': False, 'enabled': True, 'host': {},
                 'split_instances': []}
INSTALLED = {'status': 'success', 'installed': True, 'enabled': True,
             'host': {'timer_stale': False, 'prefixes_v4': 60000}, 'split_instances': []}

HTML = '''<style>
.installed-app-hidden { display: none !important; }
.protocol-card.installed-app-visible { display: block !important; }
</style>
<div class="protocol-cards" id="protocols-grid">
<div class="card protocol-card protocol-xray" id="proto-xray"></div>
%s
</div>
<div id="installedAppsEmpty" class="hidden"></div><div id="installedAppsLoading" class="hidden"></div>
'''

# What the page declares around the three functions. SMARTROUTE_RECORDED is
# what the page is rendered with from data.json; the probe is the page's
# apiCall, kept in hand.
PRELUDE = '''
const SERVER_ID = 0, pending = [];
const SMARTROUTE_RECORDED = %s;
let smartRouteStatus = null, smartRoutePending = false, currentProtocolStatus = {}, installedAppsLoading = false;
let rknBlockStatus = null;
const MARKETPLACE_APPS = [{proto: 'xray', category: 'vpn', title: 'Xray', descKey: 'description', icon: ''},
    {proto: 'smartroute', category: 'vpn', title: 'Smart Route', descKey: 'description', icon: ''}];
function warpIsInstalled() { return false; }
function protoDomKey(value) { return value; }
function protoBase(value) { return value; }
function protoInstance() { return 1; }
function orderedProtocolEntries() { return []; }
function isAppInstalled(info) { return !!(info && info.installed); }
const applyCustomTitles = () => {}, renderRknBlockCard = () => {}, renderMarketplace = () => {};
const refreshExitMarks = () => {};
function _(key) { return key; }
const escapeHtml = value => String(value), formatSmartRouteTime = () => '', getProtoTitle = proto => proto;
function apiCall(url) {
    return new Promise((resolve, reject) => pending.push({url, resolve, reject}));
}
'''


class SmartRouteCardBrowserTests(unittest.TestCase):
    def setUp(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest('playwright is required')
        self.pw = sync_playwright().start()
        self.addCleanup(self.pw.stop)
        options = ({'executable_path': os.environ['PANEL_BROWSER_EXECUTABLE']}
                   if os.environ.get('PANEL_BROWSER_EXECUTABLE') else {})
        try:
            self.browser = self.pw.chromium.launch(headless=True, **options)
        except Exception as exc:
            self.skipTest('Chromium is not installed: %s' % type(exc).__name__)
        self.addCleanup(self.browser.close)

    def from_page(self, pattern, what):
        source = (ROOT / 'templates/server.html').read_text(encoding='utf-8')
        match = re.search(pattern, source, re.S)
        self.assertIsNotNone(match, 'the server page lacks ' + what)
        return match[0]

    def open(self, recorded):
        """The page as it starts on a server data.json records (or does not
        record) as having Smart Route: the card is marked pending before the
        first paint, and the probe goes to the queue behind /check."""
        card = self.from_page(
            r'    <!-- Smart Route Card -->\n    <div [^\n]*id="proto-smartroute">.*?\n    </div>\n',
            'the Smart Route card')
        functions = '\n'.join(
            self.from_page(r'    (?:async )?function ' + name + r'\([^)]*\) \{.*?\n    \}',
                           'function ' + name)
            for name in ('applyInstalledAppsVisibility', 'renderSmartRouteCard',
                         'loadSmartRouteStatus'))
        page = self.browser.new_page()
        self.addCleanup(page.close)
        page.set_content(HTML % card)
        page.add_script_tag(content=(PRELUDE % json.dumps(recorded)) + '\n' + functions)
        page.evaluate('() => { smartRoutePending = true; applyInstalledAppsVisibility(); }')
        return page

    def probe(self, page):
        """Start the status probe, as the page's queue does once /check has answered."""
        page.evaluate('() => { loadSmartRouteStatus().catch(() => {}); }')
        page.wait_for_function('pending.length === 1')
        self.assertIn('/smartroute/status', page.evaluate('pending[0].url'))

    def settle(self, page):
        page.wait_for_function('smartRouteStatus !== null || !smartRoutePending')
        return self.state(page)

    @staticmethod
    def state(page):
        """(the card is visible, the class of the badge it shows)."""
        if not page.locator('#proto-smartroute').is_visible():
            return False, None
        return True, page.locator('#smartroute-status .badge').get_attribute('class')

    def play(self, recorded, answer):
        """The card at three moments: first paint, probe in flight, after its answer."""
        page = self.open(recorded)
        first = self.state(page)
        self.probe(page)
        in_flight = self.state(page)
        page.evaluate('answer => pending[0].resolve(answer)', answer)
        return [first, in_flight, self.settle(page)]

    def test_a_server_data_json_does_not_record_never_sees_the_card(self):
        # The report: Smart Route is not installed, the card is there on
        # every visit, and it is gone a couple of seconds later.
        self.assertEqual(self.play(False, NOT_INSTALLED),
                         [(False, None), (False, None), (False, None)])

    def test_a_recorded_server_keeps_its_skeleton_until_the_answer(self):
        self.assertEqual(self.play(True, INSTALLED),
                         [(True, 'badge is-skeleton'), (True, 'badge is-skeleton'),
                          (True, 'badge badge-success')])

    def test_a_record_that_is_no_longer_true_takes_the_card_back(self):
        first, in_flight, after = self.play(True, NOT_INSTALLED)
        self.assertEqual([first, in_flight], [(True, 'badge is-skeleton')] * 2)
        self.assertEqual(after, (False, None))

    def test_the_probe_can_still_bring_the_card(self):
        # Installed since the page was rendered: its record is older than
        # the server, and the answer has the last word.
        first, in_flight, after = self.play(False, INSTALLED)
        self.assertEqual([first, in_flight], [(False, None)] * 2)
        self.assertEqual(after, (True, 'badge badge-success'))

    def test_a_failed_probe_leaves_no_skeleton_on_a_server_without_the_record(self):
        page = self.open(False)
        self.probe(page)
        page.evaluate("() => pending[0].reject(new Error('SSH down'))")
        self.assertEqual(self.settle(page), (False, None))

    def test_a_failed_probe_clears_the_skeleton_on_a_recorded_server(self):
        page = self.open(True)
        self.probe(page)
        page.evaluate("() => pending[0].reject(new Error('SSH down'))")
        # No skeleton forever: nothing is known, and the card is out until
        # a probe answers, as it was before the skeleton.
        self.assertEqual(self.settle(page), (False, None))

    def test_installed_card_shows_host_versions_and_unknown_without_data(self):
        answer = {'status': 'success', 'installed': True, 'enabled': True,
                  'host': {'timer_stale': False, 'prefixes_v4': 60000,
                           'script_version': 10, 'aggregator_version': 4},
                  'split_instances': []}
        page = self.open(True)
        self.probe(page)
        skeleton = page.locator('#smartroute-info-grid').inner_text()
        page.evaluate('answer => pending[0].resolve(answer)', answer)
        self.settle(page)
        shown = page.locator('#smartroute-info-grid').inner_text()

        legacy_page = self.open(True)
        self.probe(legacy_page)
        legacy_page.evaluate('answer => pending[0].resolve(answer)', {
            'status': 'success', 'installed': True, 'enabled': True,
            'host': {'timer_stale': False, 'prefixes_v4': 60000},
            'split_instances': []})
        self.settle(legacy_page)
        legacy = legacy_page.locator('#smartroute-info-grid').inner_text()

        self.assertIn('smartroute_card_version', skeleton)
        self.assertIn('smartroute_card_version_updater 10', shown)
        self.assertIn('smartroute_card_version_aggregator 4', shown)
        self.assertIn('smartroute_card_version: smartroute_version_unknown', legacy)
        self.assertNotIn('smartroute_card_version_updater', legacy)

    def test_warp_candidate_needs_an_explicit_save(self):
        from jinja2 import Environment

        modal = self.from_page(
            r'<div class="modal-backdrop" id="smartRouteModal">.*?(?=\n<!-- ===== SOCKS5 Settings Modal)',
            'the Smart Route settings modal')
        base = (ROOT / 'templates/base.html').read_text(encoding='utf-8')
        modal_helpers = base[base.index('        function openModal(id)'):
                             base.index('        /* Close modal on backdrop click')]
        functions = '\n'.join(
            self.from_page(r'    (?:async )?function ' + name + r'\([^)]*\) \{.*?\n    \}',
                           'function ' + name)
            for name in ('formatSmartRouteTime', 'renderSmartRouteModal',
                         'openSmartRouteModal', 'renderSmartRouteWarp', 'saveSmartRouteWarp'))
        locale = json.loads((ROOT / 'translations/ru.json').read_text(encoding='utf-8'))
        html = Environment(autoescape=True).from_string(modal).render(
            _=lambda key: locale.get(key, key))
        css = (ROOT / 'static/css/style.css').read_text(encoding='utf-8')
        prelude = """
            const SERVER_ID = 0, requests = [];
            let smartRouteStatus = null;
            let response = {installed: true, warp: {available: false}};
            async function loadSmartRouteStatus() { return smartRouteStatus = response; }
            function apiCall(url, method, body) {
                requests.push({url, method, body});
                return Promise.resolve({warp: {...response.warp, cidrs: body.cidrs, candidates: []}});
            }
            const escapeHtml = String, showToast = () => {}, getProtoTitle = String;
        """
        for width, theme in ((375, 'dark'), (1440, 'light')):
            with self.subTest(width=width, theme=theme):
                page = self.browser.new_page(viewport={'width': width, 'height': 850})
                self.addCleanup(page.close)
                exceptions = []
                page.on('pageerror', lambda error: exceptions.append(str(error)))
                page.set_content(
                    f'<html data-theme="{theme}"><body data-server-uid="entry"><style>{css}</style>'
                    '<button id="open" onclick="openSmartRouteModal()">Settings</button>'
                    f'{html}</body></html>')
                page.add_script_tag(content=prelude + '\n' + modal_helpers + '\n' + functions
                                    + '\nconst labels = ' + json.dumps(locale)
                                    + ';\nconst _ = key => labels[key] ?? key;')
                page.locator('#open').click()
                self.assertFalse(page.locator('#smartRouteWarpGroup').is_visible())
                page.locator('#smartRouteModal .modal-close').click()
                page.evaluate('() => {response.warp = {available: true, warp_available: true, '
                              'exit_nodes: [{uid: "exit-uid-1", name: "EXIT", protocol_version: "3.1"}], '
                              'exit_uid: "exit-uid-1", collect: true, '
                              'domains: ["shop.example.com"], candidates: [{cidr: "198.51.100.0/24", '
                              'sites: {"shop.example.com": "198.51.100.5"}, '
                              'last_seen: "2026-01-01T12:00:00+00:00"}]};}')
                page.locator('#open').click()
                self.assertIn('shop.example.com', page.locator('#smartRouteWarpCandidates').inner_text())
                self.assertEqual(page.locator('#smartRouteWarpExit').input_value(), 'exit-uid-1')
                self.assertIn('EXIT', page.locator('#smartRouteWarpExit').inner_text())
                page.locator('#smartRouteWarpCandidates button').click()
                self.assertEqual(page.locator('#smartRouteWarpCidrs').input_value(), '198.51.100.0/24')
                self.assertEqual(page.evaluate('requests.length'), 0)
                page.locator('#smartRouteWarpSave').click()
                self.assertEqual(page.evaluate('requests[0]'), {
                    'url': '/api/servers/0/smartroute/warp', 'method': 'POST',
                    'body': {'server_uid': 'entry', 'cidrs': ['198.51.100.0/24'],
                             'domains': ['shop.example.com'], 'collect': True,
                             'exit_uid': 'exit-uid-1'},
                })
                self.assertEqual(exceptions, [])


if __name__ == '__main__':
    unittest.main()
