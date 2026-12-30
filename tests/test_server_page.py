import json
import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as f:
        return f.read()


class ClientConfigEditorTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_save_visibility_and_read_only_state_after_loading_config(self):
        page = read('templates', 'server.html')
        protocols = re.search(r'const AWG_PROTOCOLS = .*?;', page).group()
        proto_base = re.search(r'function protoBase\(.*?\n    \}', page, re.S).group()
        editor = re.search(r'async function showConnectionConfig\(.*?\n    \}', page, re.S).group()
        filename = re.search(r'function configDownloadStem\(.*?\n    \}', page, re.S).group()
        script = protocols + proto_base + filename + editor + '''
const SERVER_ID = 1;
let currentConfigClientId, currentConfig, currentConfigName, currentVpnLink;
let configLoads = 0;
const fields = new Map();
const document = {
  getElementById(id) {
    if (!fields.has(id)) fields.set(id, {style: {}});
    return fields.get(id);
  },
  querySelectorAll() { return [{style: {}}, {style: {}}, {style: {}}]; },
};
const _ = key => key;
const apiCall = async () => { configLoads++; return {config: 'test config'}; };
const generateQR = () => {};
const switchConfigTab = () => {};
const openModal = () => {};
const showToast = (message, kind) => { if (kind === 'error') throw new Error(message); };

(async () => {
  const states = [];
  for (const [proto, hasKey] of [
    ['awg3', true], ['awg3__2', true], ['awg3', false],
    ['wireguard', true], ['xray', true],
  ]) {
    document.getElementById('connProtoSelect').value = proto;
    const before = configLoads;
    await showConnectionConfig('test-peer', 'Test peer', hasKey);
    states.push([
      document.getElementById('saveConnConfigBtn').style.display,
      document.getElementById('configText').readOnly,
      configLoads - before,
    ]);
  }
  console.log(JSON.stringify(states));
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            ['', False, 1], ['', False, 1], ['none', True, 0],
            ['', False, 1], ['none', True, 1],
        ])


class PublicEndpointPortCheckTests(unittest.TestCase):
    """The public-endpoint modal gates Save behind a port check: the checker
    button and result element must exist, the JS must call the port-check API
    and disable Save until a verdict, and every public_endpoint_* key must
    exist in all locales."""

    def setUp(self):
        self.page = read('templates', 'server.html')

    def test_checker_controls_present(self):
        for el in ('publicEndpointCheckBtn', 'publicEndpointPortResult'):
            self.assertIn(f'id="{el}"', self.page)
        self.assertIn("onclick=\"checkPublicEndpointPort()\"", self.page)
        self.assertIn("/protocol/port-check?port=", self.page)

    def test_docker_holder_flow_warns_but_keeps_save(self):
        # When only docker-proxy/dockerd hold the port, Save stays enabled
        # (publicEndpointPortVerified = true) but a warning from the API is
        # rendered in the result area with warning styling.
        self.assertIn('data.warning', self.page)
        self.assertIn("res.style.color = 'var(--warning, #fbbf24)'", self.page)
        # the docker-only branch keeps verification true (Save enabled) and
        # the text surfaces the holder list
        idx = self.page.index('!foreign.length')
        docker_section = self.page[idx:idx + 300]
        self.assertIn('publicEndpointPortVerified = true', docker_section)
        self.assertIn('warnText', docker_section)

    def test_save_is_gated_by_the_check(self):
        self.assertIn('publicEndpointPortVerified', self.page)
        self.assertIn("btn.disabled = !!port && port !== publicEndpointSavedPort && !publicEndpointPortVerified",
                      self.page)
        self.assertIn("e.target.id === 'publicEndpointPort'", self.page)

    def test_translations_in_all_languages(self):
        keys = {'public_endpoint_check', 'public_endpoint_checking',
                'public_endpoint_port_free', 'public_endpoint_port_docker',
                'public_endpoint_port_busy', 'public_endpoint_port_invalid'}
        for lang in ('en', 'ru', 'fr', 'fa', 'zh'):
            data = json.loads(read('translations', f'{lang}.json'))
            missing = sorted(k for k in keys if k not in data)
            self.assertEqual(missing, [], f'{lang}: {missing}')


class ExitNodeUiWiringTests(unittest.TestCase):
    """Text-level checks of the wiring that makes the exit-node UI appear at
    all (a card that is not in MARKETPLACE_APPS is never shown, an install
    branch that is missing falls through to the AWG form)."""

    def setUp(self):
        self.page = read('templates', 'server.html')

    def test_marketplace_and_static_card(self):
        self.assertRegex(self.page, r"\{ proto: 'exit', category: 'services'")
        self.assertIn('id="proto-exit"', self.page)
        for el in ('exit-ctrl', 'exit-status', 'exit-info-grid', 'exit-actions', 'exit-install-btn'):
            self.assertIn(f'id="{el}"', self.page)

    def test_protocol_sets(self):
        self.assertRegex(self.page, r"const SERVICE_PROTOS = \[.*'exit'.*\];")
        self.assertRegex(self.page, r"const UDP_INSTALL_PROTOS = new Set\(\[.*'exit'.*\]\);")
        from protocol_names import protocol_display_name
        self.assertEqual(protocol_display_name('exit'), 'Exit Node')
        self.assertIn('DEFAULT_PROTOCOL_LABELS[base]', self.page)
        # never a client protocol
        self.assertNotRegex(self.page, r"const isVPN = \[[^\]]*'exit'")

    def test_install_modal_has_an_exit_branch_and_options(self):
        self.assertIn('id="exitOptions"', self.page)
        self.assertIn('id="installExitSubnet"', self.page)
        self.assertIn('id="installExitObfuscation"', self.page)
        self.assertIn("} else if (base === 'exit') {", self.page)
        self.assertIn("params.exit_subnet = ", self.page)
        self.assertIn("params.exit_obfuscation = ", self.page)
        # the exit branch must come before the trailing AWG form fallback
        self.assertLess(self.page.index("} else if (base === 'exit') {"),
                        self.page.index("awgOpts.style.display = 'block';"))

    def test_link_controls_only_on_awg_cards(self):
        idx = self.page.index("const exitBtn = AWG_PROTOCOLS.includes(protoBase(proto))")
        self.assertIn("openExitLinkModal('${proto}')", self.page[idx:idx + 400])
        for fn in ('openExitLinkModal', 'saveExitLink', 'removeExitLink', 'repairExitLink', 'showExitPeers',
                   'removeExitPeer', 'exitStatusBadge'):
            self.assertRegex(self.page, rf"function {fn}\(")
        self.assertIn('id="exitLinkModal"', self.page)
        self.assertIn('id="exitPeersModal"', self.page)
        self.assertIn("if (err.message !== 'exit_in_use') throw err;", self.page)
        # server-provided strings never reach innerHTML unescaped
        peers_table = self.page[self.page.index('function showExitPeers'):self.page.index('function removeExitPeer')]
        self.assertNotRegex(peers_table, r'\$\{p\.[a-z_]+( \|\| [^}]*)?\}')
        self.assertIn("document.body.dataset.serverUid = {{ (server.uid or '') | tojson }};", self.page)
        self.assertIn("{ protocol: proto, force: true }", self.page)

    def test_egress_check_is_wired_to_a_linked_instance_only(self):
        self.assertIn('id="exitEgressBtn"', self.page)
        self.assertIn('id="exitLinkEgress"', self.page)
        self.assertRegex(self.page, r"function checkExitEgress\(")
        self.assertIn("exit-link/check-egress", self.page)
        # the button appears only when the instance actually has a link
        self.assertIn("document.getElementById('exitEgressBtn').classList.toggle('hidden', !link);", self.page)
        # the probed address comes from the server, so it is escaped
        body = self.page[self.page.index('function checkExitEgress'):self.page.index('async function repairExitLink')]
        self.assertNotRegex(body, r'\$\{r\.[a-z_]+( \|\| [^}]*)?\}')
    def test_dns_via_exit_toggle_and_mtu_hint(self):
        self.assertIn('id="exitDnsGroup"', self.page)
        self.assertIn('id="exitDnsViaExit"', self.page)
        self.assertRegex(self.page, r"function saveExitDns\(")
        self.assertIn("exit-link/dns", self.page)
        # the toggle belongs to a linked instance only
        self.assertIn("document.getElementById('exitDnsGroup').classList.toggle('hidden', !link);", self.page)
        # AWG settings warn about the link ceiling
        self.assertIn('id="awgSetMtuExitHint"', self.page)
        self.assertIn("_('awg_mtu_exit_hint').replace('{exit_mtu}', data.exit_mtu)", self.page)

    def test_failover_controls_only_when_linked(self):
        self.assertIn('id="exitFailoverGroup"', self.page)
        self.assertIn('id="exitFailoverEnabled"', self.page)
        self.assertIn('id="exitFailoverBackups"', self.page)
        self.assertIn('id="exitFailoverEvents"', self.page)
        self.assertIn("exit-link/failover", self.page)
        self.assertIn("exit-link/failover/check", self.page)
        self.assertIn("document.getElementById('exitFailoverGroup').classList.toggle('hidden', !link);", self.page)
        for fn in ('saveExitFailover', 'runExitFailoverCheck', 'addExitFailoverBackup',
                   'renderExitFailover', 'renderExitFailoverEvents'):
            self.assertRegex(self.page, rf"function {fn}\(")
        events = self.page[self.page.index('function renderExitFailoverEvents'):self.page.index('async function saveExitFailover')]
        self.assertIn('escapeHtml', events)
        self.assertNotRegex(events, r'\$\{ev\.[a-z_]+\}')

    def test_restore_reports_the_exit_link_outcome(self):
        body = self.page[self.page.index('backups/restore'):][:1600]
        for key in ('exit_entries_relinked', 'exit_link_restored'):
            self.assertIn(key, body, f'restore handler ignores {key}')
        for state in ('relinked', 'stale', 'removed', 'orphan'):
            self.assertIn(f"_('exit_restore_{state}')", body)

    def test_translations_carry_every_ui_key_in_all_languages(self):
        keys = set(re.findall(r"_\('(exit_[a-z0-9_]+)'\)", self.page))
        keys |= set(re.findall(r"\{\{ _\('(exit_[a-z0-9_]+)'\) \}\}", self.page))
        keys |= {'exit_dns_disabled_no_dns',
                 'dns_via_exit_disabled_for_smart_route'}  # rendered through _(w) from the API warnings
        self.assertGreater(len(keys), 20)
        for lang in ('en', 'ru', 'fr', 'fa', 'zh'):
            data = json.loads(read('translations', f'{lang}.json'))
            missing = sorted(k for k in keys if k not in data)
            self.assertEqual(missing, [], f'{lang}: {missing}')


class RknBlockUiWiringTests(unittest.TestCase):
    """RKN Block is a host-level marketplace app: its card must bypass the
    protocol installer and every rknblock_* key must exist in all locales."""

    def setUp(self):
        self.page = read('templates', 'server.html')

    def test_marketplace_card_and_modal(self):
        self.assertRegex(self.page, r"\{ proto: 'rknblock', category: 'services'")
        # host-level app installs directly, never through the AWG installer
        self.assertNotIn("installFromMarketplace('rknblock'", self.page)
        self.assertIn("installRknBlock()", self.page)

    def test_rknblock_card_as_marketplace_app(self):
        self.assertIn('id="proto-rknblock"', self.page)
        self.assertIn('rknblock/install', self.page)
        self.assertIn('rknblock/uninstall', self.page)
        self.assertIn('rknblock/enable', self.page)
        # renderRknBlockCard must use the global escapeHtml, not the local
        # esc helpers defined inside other functions (ReferenceError at runtime)
        self.assertNotIn('esc(d.', self.page)
        self.assertIn('escapeHtml(d.agent_state)', self.page)
        self.assertIn('function renderRknBlockCard(', self.page)
        self.assertIn('function installRknBlock(', self.page)
        self.assertIn('function uninstallRknBlock(', self.page)
        self.assertIn('rknblock-toggle-btn', self.page)
        # scan count must be rendered straight into the badge row
        self.assertIn('rkn_scan_alert', self.page)
        # the legacy toggle card and endpoint are gone
        self.assertNotIn('id="rknBlockCard"', self.page)
        self.assertNotIn('/rkn_block`', self.page)
        self.assertNotIn('function toggleRknBlock(', self.page)

    def test_rknblock_options_ui(self):
        # options button + modal + API wiring
        self.assertIn('rknblock-options-btn', self.page)
        self.assertIn('id="rknOptionsModal"', self.page)
        self.assertIn('function openRknOptionsModal(', self.page)
        self.assertIn('function saveRknOptions(', self.page)
        self.assertIn('/rknblock/options', self.page)
        for flag in ('BlockIn', 'BlockOut', 'LogIn', 'LogOut'):
            self.assertIn(f'id="rknOpt{flag}"', self.page)
        # RKN Block uses the same local logo in the installed card and the
        # dynamic marketplace data.
        self.assertIn('/static/img/protocols/rkn-block.svg', self.page)
        self.assertIn("logo: 'rkn'", self.page)

    def test_rknblock_translations_in_all_languages(self):
        keys = set(re.findall(r"_\('(rknblock_[a-z0-9_]+)'\)", self.page))
        keys |= set(re.findall(r"\{\{ _\('(rknblock_[a-z0-9_]+)'\) \}\}", self.page))
        self.assertGreaterEqual(len(keys), 10)
        for lang in ('en', 'ru', 'fr', 'fa', 'zh'):
            data = json.loads(read('translations', f'{lang}.json'))
            missing = sorted(k for k in keys if k not in data)
            self.assertEqual(missing, [], f'{lang}: {missing}')

    def test_card_not_shown_via_container_status(self):
        self.assertIn("if (app.proto === 'rknblock') return;", self.page)

    def test_rknblock_and_torrent_guard_tiles_match_exit_node(self):
        # Обе плитки получают тот же квадратный фон, что у Exit Node.
        css = read('static', 'css', 'style.css')
        gradient = ('linear-gradient(135deg, rgb(145 0 255 / 31%), '
                    'rgba(234, 179, 8, 0.1))')
        start = css.index('.protocol-rknblock .protocol-icon,')
        block = css[start:css.index('}', start)]
        self.assertIn('.tp-grid-card .protocol-icon', block)
        self.assertIn(gradient, block)
        # Форма — общая для всех иконок: квадрат 56x56 со скруглением.
        self.assertIn('.protocol-icon {\n'
                      '    width: 56px;\n'
                      '    height: 56px;\n'
                      '    border-radius: var(--radius-md);', css)
        # Exit Node — эталон, его правило не тронуто.
        self.assertIn('.protocol-exit .protocol-icon {\n'
                      '    background: linear-gradient(135deg, rgba(249, 115, 22, 0.2), '
                      'rgba(234, 179, 8, 0.1));', css)



class ProtocolUninstallAccountingUiTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_blocking_records_offer_verified_archive_retry(self):
        page = read('templates', 'server.html')
        match = re.search(r'async function uninstallProtocol\(.*?\n    \}', page, re.S)
        self.assertIsNotNone(match)
        script = '''
const calls = [], confirmations = [], toasts = [];
const SERVER_ID = 7;
const _ = key => key === 'uninstall_archive_confirm' ? 'Archive {name}: {ids}?' : key;
const getProtoTitle = () => 'Xray';
const protoBase = proto => proto.split('__')[0];
const showToast = (message, kind) => toasts.push([message, kind]);
const setTimeout = () => {};
const window = {};
const confirm = message => { confirmations.push(message); return true; };
const apiCall = async (url, method, body) => {
  calls.push(url);
  if (calls.length === 1) {
    const error = new Error('blocked');
    error.payload = {code: 'traffic_finalization_required', blocking: [
      {connection_id: 'xray-link-0', client_id: 'peer-0'}
    ]};
    throw error;
  }
  return {status: 'success', archived: 1};
};
''' + match.group() + '''
uninstallProtocol('xray').then(() => {
  console.log(JSON.stringify({calls, confirmations, toasts}));
}).catch(error => { console.error(error); process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output['calls'], [
            '/api/servers/7/uninstall',
            '/api/servers/7/uninstall?archive_blocking=true',
        ])
        self.assertEqual(len(output['confirmations']), 2)
        self.assertIn('xray-link-0', output['confirmations'][1])
        self.assertIn('peer-0', output['confirmations'][1])
        self.assertIn(['uninstall_archived', 'success'], output['toasts'])


class SmartRouteUiWiringTests(unittest.TestCase):
    """Smart Route is a host-level marketplace app: its card must bypass the
    protocol installer, the split toggle lives in the exit-link modal, and
    every smartroute_* key must exist in all locales."""

    def setUp(self):
        self.page = read('templates', 'server.html')

    def test_marketplace_card_and_modal(self):
        self.assertRegex(self.page, r"\{ proto: 'smartroute', category: 'services'")
        self.assertIn('id="smartRouteModal"', self.page)
        self.assertIn("onclick=\"openSmartRouteModal()\"", self.page)
        # the card button must not fall through to the protocol installer
        self.assertNotIn("installFromMarketplace('smartroute'", self.page)

    def test_exit_link_modal_wires_the_split_toggle(self):
        self.assertIn('id="smartRouteToggle"', self.page)
        self.assertIn('id="smartRouteCounters"', self.page)
        self.assertIn('smartroute/split', self.page)
        self.assertIn('smartroute/status', self.page)
        self.assertIn('smart_route_lost', self.page)

    def test_exit_node_button_shows_the_split_mark(self):
        # The mode has to be readable next to the node name without opening
        # the modal, so the mark is rendered inside the exit-node button.
        idx = self.page.index("const exitBtn = AWG_PROTOCOLS.includes(protoBase(proto))")
        button = self.page[idx:idx + 600]
        self.assertIn('exit-link-btn', button)
        self.assertIn('smartRouteMark(info.exit_link)', button)
        self.assertIn('function smartRouteMark(', self.page)
        self.assertIn('function smartRouteMarkState(', self.page)
        # The probe must never be a gate for the grid: its answer is applied
        # in its own task, and the marks are repainted there.
        self.assertNotIn('smartRouteStatus = await smartRouteProbe;', self.page)
        self.assertIn("ProbeQueue.background('smartroute'", self.page)
        self.assertIn('refreshExitMarks();', self.page)
        self.assertIn('refreshExitMark(currentExitLinkProto, state);', self.page)
        self.assertIn('smart_route_lost = true;', self.page)

    def test_lost_mark_wins_over_off(self):
        # Uninstall writes smart_route=false + smart_route_lost=true; the
        # warning must still appear, not disappear with the "off" state.
        fn = self.page[self.page.index('function smartRouteMarkState('):]
        fn = fn[:fn.index('\n    }')]
        self.assertLess(fn.index('smart_route_lost'), fn.index('!link.smart_route'))

    def test_split_mark_translations_in_all_languages(self):
        # The hint key is built dynamically, so the generic scanner cannot see
        # it: verify the exact keys and their placeholder here.
        keys = {f'smartroute_mark_{state}{suffix}'
                for state in ('on', 'paused', 'lost') for suffix in ('', '_hint')}
        self.assertIn('smartroute_mark_${state}_hint', self.page)
        for lang in ('en', 'ru', 'fr', 'fa', 'zh'):
            data = json.loads(read('translations', f'{lang}.json'))
            missing = sorted(k for k in keys if k not in data)
            self.assertEqual(missing, [], f'{lang}: {missing}')
            for state in ('on', 'paused', 'lost'):
                self.assertIn('{name}', data[f'smartroute_mark_{state}_hint'], f'{lang}: {state}')

    def test_split_mark_styles_defined(self):
        css = read('static', 'css', 'style.css')
        for cls in ('.sr-mark {', '.sr-mark--on', '.sr-mark--paused', '.sr-mark--lost'):
            self.assertIn(cls, css)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_split_mark_state_matrix(self):
        state_fn = re.search(r'    function smartRouteMarkState\(link\) \{.*?\n    \}', self.page, re.S).group()
        mark_fn = re.search(r'    function smartRouteMark\(link\) \{.*?\n    \}', self.page, re.S).group()
        script = '''
const _ = key => 'hint:' + key + ':{name}';
const escapeHtml = value => String(value).replace(/&/g, '&amp;').replace(/"/g, '&quot;');
let smartRouteStatus = null;
''' + state_fn + mark_fn + '''
const out = [];
const push = (link, status) => {
  smartRouteStatus = status;
  const state = smartRouteMarkState(link);
  out.push([state, smartRouteMark(link)]);
};
const installed = {installed: true, enabled: true};
push({}, installed);
push({smart_route: false}, installed);
push({smart_route: true, exit_name: 'GARAGE'}, installed);
push({smart_route: true, exit_name: 'GARAGE'}, {installed: true, enabled: false});
push({smart_route: true, exit_name: 'GARAGE'}, null);
push({smart_route: true, smart_route_lost: true, exit_name: 'GARAGE'}, installed);
push({smart_route: false, smart_route_lost: true, exit_name: 'GARAGE'}, installed);
console.log(JSON.stringify(out));
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual([row[0] for row in out],
                         [None, None, 'on', 'paused', 'lost', 'lost', 'lost'])
        self.assertEqual(out[0][1], '')
        self.assertEqual(out[1][1], '')
        self.assertIn('sr-mark--on', out[2][1])
        self.assertIn('title="hint:smartroute_mark_on_hint:GARAGE"', out[2][1])
        self.assertIn('sr-mark--paused', out[3][1])
        self.assertIn('sr-mark--lost', out[4][1])
        self.assertIn('sr-mark--lost', out[5][1])
        self.assertIn('sr-mark--lost', out[6][1])

    def test_translations_carry_smartroute_keys_in_all_languages(self):
        keys = set(re.findall(r"_\('(smartroute_[a-z0-9_]+)'\)", self.page))
        keys |= set(re.findall(r"\{\{ _\('(smartroute_[a-z0-9_]+)'\) \}\}", self.page))
        keys |= {'app_not_installed', 'protocol_not_awg', 'invalid_cidr', 'invalid_dns',
                 'smartroute_paused', 'server_not_found'}
        self.assertGreater(len(keys), 25)
        for lang in ('en', 'ru', 'fr', 'fa', 'zh'):
            data = json.loads(read('translations', f'{lang}.json'))
            missing = sorted(k for k in keys if k not in data)
            self.assertEqual(missing, [], f'{lang}: {missing}')

    def test_server_page_card_with_global_toggle(self):
        self.assertIn('id="proto-smartroute"', self.page)
        self.assertIn('smartroute/enable', self.page)
        self.assertIn('function toggleSmartRoute(', self.page)
        self.assertIn('function renderSmartRouteCard(', self.page)
        self.assertIn('smartroute-toggle-btn', self.page)
        # the card must not be shown via the container-status path
        self.assertIn("if (app.proto === 'smartroute') return;", self.page)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_smartroute_updated_time_is_compact_and_on_a_new_line(self):
        match = re.search(r'function formatSmartRouteTime\(ts\) \{.*?\n    \}', self.page, re.S)
        self.assertIsNotNone(match, 'Smart Route timestamp formatter is missing')
        script = match.group() + '''
console.log(JSON.stringify([
  formatSmartRouteTime('2026-11-10T14:00:18'),
  formatSmartRouteTime('2026-11-10 14:00:18'),
  formatSmartRouteTime('unknown'),
  formatSmartRouteTime('')
]));
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            '10-11-2026 14:00:18', '10-11-2026 14:00:18', 'unknown', ''])
        # Card: the <br> keeps "Updated" on its own line (f26e816 regression
        # pin); whitespace around it is layout detail, so match it loosely.
        self.assertRegex(
            self.page,
            r"\$\{_\('smartroute_updated'\)\}:\s*<br>\$\{escapeHtml\(formatSmartRouteTime\(host\.updated_at\)\)\}")
        # Modal: raw ISO next_update is formatted with the same helper, so the
        # dialog never shows two different date formats at once.
        self.assertIn(
            "${_('smartroute_next_update')}: ${escapeHtml(formatSmartRouteTime(host.next_update))}",
            self.page)

    def test_card_dns_pair_inputs(self):
        self.assertIn('id="smartroute-direct-dns"', self.page)
        self.assertIn('id="smartroute-exit-dns"', self.page)
        self.assertIn('smartroute/dns-servers', self.page)
        self.assertIn('function saveSmartRouteDnsServers(', self.page)

    def test_exit_modal_respects_global_pause(self):
        self.assertIn('smartroute_paused_hint', self.page)
        self.assertIn('srGloballyOn', self.page)

class SmartRouteReadmeI18nTests(unittest.TestCase):
    """The Smart Route README (ack modal) must be fully translated in every
    panel language and must carry the security warnings raised in PR review."""

    DOC_KEYS = [
        'smartroute_doc_how_title', 'smartroute_doc_how',
        'smartroute_doc_why_title', 'smartroute_doc_why',
        'smartroute_doc_risk_title',
        'smartroute_doc_risk_1', 'smartroute_doc_risk_2',
        'smartroute_doc_risk_3', 'smartroute_doc_risk_4',
        'smartroute_doc_risk_5', 'smartroute_doc_risk_6',
        'smartroute_doc_security_title', 'smartroute_doc_security_intro',
        'smartroute_doc_security_1', 'smartroute_doc_security_2',
        'smartroute_doc_security_3', 'smartroute_doc_security_4',
        'smartroute_doc_fit_title', 'smartroute_doc_fit_ok',
        'smartroute_doc_fit_no',
        'smartroute_doc_fail_title', 'smartroute_doc_fail',
    ]

    def setUp(self):
        self.page = read('templates', 'server.html')
        start = self.page.index('id="smartRouteAckModal"')
        end = self.page.index('id="smartRouteModal"')
        self.modal = self.page[start:end]
        self.locales = {
            lang: json.loads(read('translations', f'{lang}.json'))
            for lang in ('ru', 'en', 'fr', 'zh', 'fa')
        }

    def test_modal_has_no_hardcoded_russian_text(self):
        for key in self.DOC_KEYS:
            self.assertIn("{{ _('%s') }}" % key, self.modal)
        for fragment in ('Как это работает', 'Российские сайты', 'Компромиссы',
                         'выходную ноду', 'Безопасность:'):
            self.assertNotIn(fragment, self.modal)

    def test_every_locale_has_the_doc(self):
        for lang, data in self.locales.items():
            missing = [k for k in self.DOC_KEYS if not data.get(k)]
            self.assertEqual(missing, [], f'{lang}: {missing}')

    def test_readme_label_is_localized(self):
        labels = {lang: data.get('smartroute_ack_readme')
                  for lang, data in self.locales.items()}
        self.assertEqual(len(set(labels.values())), 5, labels)

    def test_ack_controls_are_localized(self):
        en = self.locales['en']
        for lang in ('ru', 'fr', 'zh', 'fa'):
            data = self.locales[lang]
            for key in ('smartroute_ack_title', 'smartroute_ack_accept',
                        'smartroute_ack_close'):
                self.assertNotEqual(data[key], en[key], f'{lang}: {key}')

    def test_security_warnings_are_present(self):
        en = self.locales['en']
        self.assertIn('pure relay', en['smartroute_doc_security_1'])
        self.assertIn('split tunneling', en['smartroute_doc_security_2'])
        self.assertIn('VPN marker', en['smartroute_doc_risk_2'])
        self.assertIn('SORM', en['smartroute_doc_risk_5'])
        self.assertIn('standalone egress', en['smartroute_doc_risk_6'])
        ru = self.locales['ru']
        self.assertIn('СОРМ', ru['smartroute_doc_risk_5'])
        self.assertIn('split-tunneling', ru['smartroute_doc_security_2'])

if __name__ == '__main__':
    unittest.main()
