"""Offline Smart Route UI regressions: template wiring plus real JS in Node."""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'templates' / 'server.html').read_text(encoding='utf-8')


def js_function(name):
    match = re.search(
        r'^    (?:async )?function ' + re.escape(name) + r'\([^)]*\) \{.*?^    \}',
        SOURCE, re.S | re.M)
    if match is None:
        raise AssertionError(f'missing function: {name}')
    return match.group()


def run_node(script):
    result = subprocess.run(['node', '-e', script], capture_output=True,
                            text=True, timeout=20)
    if result.returncode:
        raise AssertionError(f'Node failed:\n{result.stderr}')
    return json.loads(result.stdout)


class SmartRouteTemplateTests(unittest.TestCase):
    def test_expert_section_and_both_cidr_textareas_exist(self):
        modal = SOURCE[SOURCE.index('id="smartRouteModal"'):]
        modal = modal[:modal.index('<!-- ===== SOCKS5 Settings Modal =====')]
        for element_id in ('smartRouteExpertGroup', 'smartRouteOwnGroup',
                           'smartRouteExitGroup', 'smartRouteOwnSubnets',
                           'smartRouteExitSubnets'):
            self.assertIn(f'id="{element_id}"', modal)
        for element_id in ('smartRouteOwnSubnets', 'smartRouteExitSubnets'):
            self.assertRegex(modal, rf'<textarea\b[^>]*\bid="{element_id}"')
        expert = modal[modal.index('id="smartRouteExpertGroup"'):
                       modal.index('id="smartRouteOwnGroup"')]
        self.assertIn("_('smartroute_expert_title')", expert)
        self.assertIn("_('smartroute_expert_hint')", expert)
        self.assertRegex(expert, r'<div class="form-hint">')
        render = js_function('renderSmartRouteModal')
        self.assertIn("getElementById('smartRouteExpertGroup').classList.toggle('hidden', !installed)", render)

    def test_save_posts_both_cidr_lists(self):
        body = js_function('saveSmartRouteOwnSubnets')
        self.assertIn("getElementById('smartRouteOwnSubnets').value", body)
        self.assertIn("getElementById('smartRouteExitSubnets').value", body)
        self.assertIn("const exit_cidrs = rawExit.split('\\n')", body)
        self.assertIn("'POST', { cidrs, exit_cidrs }", body)

    def test_both_disable_paths_confirm_before_mutating_or_calling_api(self):
        warning = "confirm(_('smartroute_disable_ru_exit_warning'))"
        toggle = js_function('toggleSmartRoute')
        split = js_function('saveSmartRouteSplit')
        self.assertIn(f'if (!enable && !{warning}) return;', toggle)
        self.assertLess(toggle.index(warning), toggle.index('btn.disabled = true'))
        self.assertLess(toggle.index(warning), toggle.index('apiCall('))
        self.assertIn(f'if (!enabled && !{warning}) {{', split)
        self.assertIn('box.checked = true;', split)
        self.assertLess(split.index(warning), split.index('box.disabled = true'))
        self.assertLess(split.index(warning), split.index('apiCall('))
        accept = js_function('acceptSmartRouteAck')
        self.assertIn('saveSmartRouteSplit(true);', accept)
        self.assertNotIn('confirm(', accept)

    def test_status_refresh_and_partial_dns_are_handled_separately(self):
        split = js_function('saveSmartRouteSplit')
        self.assertIn('box.checked = enabled;', split)
        self.assertIn("_('server_load_error')", split)
        self.assertLess(split.index('smartroute/split'), split.index('exit-link/status'))
        dns = js_function('saveSmartRouteDns')
        self.assertIn("res.status === 'partial_failure'", dns)
        self.assertIn("result.status === 'error'", dns)
        self.assertIn('loadSmartRouteStatus()', dns)

    def test_error_codes_use_translations_or_specific_backend_text(self):
        body = js_function('smartrouteErrorText')
        self.assertIn("(err.payload && err.payload.error) || err.message", body)
        self.assertIn("code === 'list_not_ready'", body)
        self.assertIn("_('smartroute_list_not_ready')", body)
        self.assertIn("code === 'dns_via_exit_conflicts_split'", body)
        self.assertIn("_('smartroute_dns_conflict')", body)
        self.assertIn("code === 'route_conflict' || code === 'invalid_cidr'", body)
        self.assertIn('(err.payload && err.payload.message) || err.message', body)

    def test_every_smartroute_dom_reference_has_an_element(self):
        block = SOURCE[SOURCE.index('const SMARTR_ERROR_KEYS'):]
        block = block[:block.index('async function openSocks5Settings')]
        used = set(re.findall(r"getElementById\('([^']+)'\)", block))
        missing = sorted(element_id for element_id in used
                         if f'id="{element_id}"' not in SOURCE)
        self.assertEqual(missing, [], f'missing Smart Route elements: {missing}')


    def test_exit_dns_conflict_is_explained_and_confirmed(self):
        self.assertIn('id="exitDnsSmartRouteHint"', SOURCE)
        self.assertIn("_('exit_dns_smartroute_hint')", SOURCE)
        body = js_function('saveExitDns')
        self.assertIn("confirm(_('exit_dns_smartroute_confirm'))", body)
        self.assertIn('link.smart_route', body)
        self.assertIn('smartroute/split', body)
        self.assertIn('exit-link/dns', body)
        self.assertLess(body.index('smartroute/split'), body.index('exit-link/dns'))
        mapper = js_function('exitLinkErrorText')
        self.assertIn("dns_via_exit_conflicts_split", mapper)
        self.assertIn("_('exit_dns_smartroute_hint')", mapper)


class SmartRouteDnsTranslationTests(unittest.TestCase):
    def test_pair_hint_describes_ru_only_split_dns_in_every_locale(self):
        required = {
            'en': ('Only the local RU resolver', 'not included in split configs',
                   'not used as a fallback'),
            'ru': ('только локальный RU-резолвер', 'в сплит-конфиг не попадает',
                   'резервным вариантом не является'),
            'fa': ('فقط ریزالور محلی RU', 'در تنظیمات اسپلیت نوشته نمی‌شود',
                   'به‌عنوان پشتیبان نیز استفاده نمی‌شود'),
            'fr': ('Seul le résolveur RU local',
                   "n'est pas inclus dans les configurations split",
                   'ne sert pas de repli'),
            'zh': ('只会写入本地 RU 解析器', '不会写入分流配置',
                   '也不会作为后备解析器'),
        }
        misleading = {
            'en': ('The pair', 'via the exit node'),
            'ru': ('Пара пишется', 'через выходную ноду'),
            'fa': ('این جفت DNS', 'از طریق نود خروجی'),
            'fr': ('La paire', 'via le nœud de sortie'),
            'zh': ('该 DNS 对', '经由出口节点'),
        }
        for locale, phrases in required.items():
            with self.subTest(locale=locale):
                path = ROOT / 'translations' / f'{locale}.json'
                translations = json.loads(path.read_text(encoding='utf-8'))
                hint = ' '.join(translations['smartroute_dns_pair_hint'].casefold().split())
                for phrase in phrases:
                    self.assertIn(' '.join(phrase.casefold().split()), hint)
                for phrase in misleading[locale]:
                    self.assertNotIn(' '.join(phrase.casefold().split()), hint)
                self.assertTrue(translations['smartroute_dns_conflict'].strip())


class SmartRouteVersionTranslationTests(unittest.TestCase):
    def test_version_keys_exist_in_every_locale(self):
        keys = ('smartroute_card_version', 'smartroute_card_version_updater',
                'smartroute_card_version_aggregator', 'smartroute_version_unknown',
                'smartroute_plugin_params_title', 'smartroute_plugin_sources_title',
                'smartroute_plugin_changelog_title', 'smartroute_plugin_changelog_version')
        english = None
        for locale in ('en', 'ru', 'fa', 'fr', 'zh'):
            with self.subTest(locale=locale):
                path = ROOT / 'translations' / f'{locale}.json'
                data = json.loads(path.read_text(encoding='utf-8'))
                for key in keys:
                    self.assertIsInstance(data.get(key), str, key)
                    self.assertTrue(data[key].strip(), key)
                if english is None:
                    english = data['smartroute_card_version']
                elif locale != 'en':
                    self.assertNotEqual(
                        data['smartroute_card_version'], english,
                        f'{locale} must localize the version label')

    def test_plugin_source_and_changelog_keys_exist_in_every_locale(self):
        from managers.smartroute_manager import (
            SMARTR_PLUGIN_CHANGELOG, SMARTR_PLUGIN_SOURCES)
        keys = {row['note_key'] for row in SMARTR_PLUGIN_SOURCES}
        for row in SMARTR_PLUGIN_CHANGELOG:
            keys.update(row['changes'])
        for locale in ('en', 'ru', 'fa', 'fr', 'zh'):
            path = ROOT / 'translations' / f'{locale}.json'
            data = json.loads(path.read_text(encoding='utf-8'))
            with self.subTest(locale=locale):
                for key in sorted(keys):
                    self.assertIsInstance(data.get(key), str, key)
                    self.assertTrue(data[key].strip(), key)


class SmartRoutePluginParamsTemplateTests(unittest.TestCase):
    def test_modal_contains_plugin_params_elements(self):
        modal = SOURCE[SOURCE.index('id="smartRouteModal"'):]
        modal = modal[:modal.index('<!-- ===== SOCKS5 Settings Modal =====')]
        for element_id in ('smartRoutePluginParams', 'smartRoutePluginVersions',
                           'smartRoutePluginSources', 'smartRoutePluginChangelog'):
            self.assertIn(f'id="{element_id}"', modal)
        self.assertIn("_('smartroute_plugin_params_title')", modal)
        self.assertIn("_('smartroute_plugin_sources_title')", modal)
        self.assertIn("_('smartroute_plugin_changelog_title')", modal)
        render = js_function('renderSmartRouteModal')
        self.assertIn("renderSmartRoutePluginParams(status && status.plugin)", render)

    def test_plugin_params_renderer_escapes_and_skips_unsafe_links(self):
        script = '''
const elements = {
  'smartRoutePluginVersions': {textContent: ''},
  'smartRoutePluginSources': {innerHTML: ''},
  'smartRoutePluginChangelog': {innerHTML: ''},
};
const document = {getElementById: id => elements[id] || null};
const _ = key => key;
const escapeHtml = str => String(str == null ? '' : str)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
''' + js_function('renderSmartRoutePluginParams') + '''
renderSmartRoutePluginParams({
  version: 11,
  aggregator_version: 5,
  sources: [
    {name: 'Davoyan/mihomo-rule-sets', url: 'https://github.com/Davoyan/mihomo-rule-sets', note_key: 'note_d'},
    {name: '<bad>', url: 'javascript:alert(1)', note_key: 'note_x'},
  ],
  changelog: [{version: 11, aggregator_version: 5, date: '2027-01-02', changes: ['chg_1']}],
});
console.log(JSON.stringify({
  versions: elements.smartRoutePluginVersions.textContent,
  sources: elements.smartRoutePluginSources.innerHTML,
  changelog: elements.smartRoutePluginChangelog.innerHTML,
}));
'''
        result = run_node(script)
        self.assertIn('smartroute_card_version_updater 11', result['versions'])
        self.assertIn('smartroute_card_version_aggregator 5', result['versions'])
        self.assertIn('https://github.com/Davoyan/mihomo-rule-sets', result['sources'])
        self.assertIn('note_d', result['sources'])
        self.assertNotIn('javascript:', result['sources'])
        self.assertIn('&lt;bad&gt;', result['sources'])
        self.assertIn('chg_1', result['changelog'])


@unittest.skipUnless(shutil.which('node'), 'Node.js required')
class SmartRouteRuntimeTests(unittest.TestCase):
    def test_error_mapping_preserves_backend_cidr_details(self):
        keys = re.search(r'^    const SMARTR_ERROR_KEYS = .*;$', SOURCE, re.M).group()
        script = "const _ = key => `translated:${key}`;\n" + keys + '\n' + js_function('smartrouteErrorText') + '''
const backendError = (code, message) => {
  const err = new Error(code);
  err.payload = {error: code, message};
  return err;
};
console.log(JSON.stringify([
  smartrouteErrorText(backendError('list_not_ready', 'backend list text')),
  smartrouteErrorText(backendError('dns_via_exit_conflicts_split', 'backend DNS text')),
  smartrouteErrorText(backendError('route_conflict', 'Entry 10.0.0.0/8 overlaps exit 10.1.0.0/16')),
  smartrouteErrorText(backendError('invalid_cidr', 'Invalid CIDR: 10.0.0.0/99')),
  smartrouteErrorText(new Error('app_not_installed')),
  smartrouteErrorText(new Error('SSH timed out'))
]));
'''
        self.assertEqual(run_node(script), [
            'translated:smartroute_list_not_ready',
            'translated:smartroute_dns_conflict',
            'Entry 10.0.0.0/8 overlaps exit 10.1.0.0/16',
            'Invalid CIDR: 10.0.0.0/99',
            'translated:app_not_installed',
            'SSH timed out',
        ])

    def test_exit_dns_on_a_split_instance_disables_split_first(self):
        script = '''
const calls = [], confirmations = [], toasts = [];
let currentExitLinkState = {exit_link: {smart_route: true, dns_via_exit: false}};
const currentExitLinkProto = 'awg2';
const SERVER_ID = 7;
const lastProtocolsInfo = {};
const _ = key => key;
const confirm = message => { confirmations.push(message); return true; };
const apiCall = async (url, method, body) => {
  calls.push({url, method, body});
  return {status: 'success'};
};
const showToast = (message, type) => toasts.push({message, type});
const refreshExitMark = () => {};
const smartrouteErrorText = err => err.message;
const exitLinkErrorText = err => err.message;
const box = {checked: true, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveExitDns') + '''
saveExitDns(true).then(() => {
  console.log(JSON.stringify({calls, confirmations, toasts,
    boxChecked: box.checked, boxDisabled: box.disabled,
    smart: currentExitLinkState.exit_link.smart_route,
    dns: currentExitLinkState.exit_link.dns_via_exit}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [
                {'url': '/api/servers/7/smartroute/split', 'method': 'POST',
                 'body': {'protocol': 'awg2', 'enabled': False}},
                {'url': '/api/servers/7/exit-link/dns', 'method': 'POST',
                 'body': {'protocol': 'awg2', 'enabled': True}},
            ],
            'confirmations': ['exit_dns_smartroute_confirm'],
            'toasts': [
                {'message': 'smartroute_split_off', 'type': 'success'},
                {'message': 'exit_dns_via_exit_on', 'type': 'success'},
            ],
            'boxChecked': True,
            'boxDisabled': False,
            'smart': False,
            'dns': True,
        })

    def test_cancelled_exit_dns_on_a_split_instance_changes_nothing(self):
        script = '''
const calls = [], confirmations = [];
let currentExitLinkState = {exit_link: {smart_route: true, dns_via_exit: false}};
const currentExitLinkProto = 'awg2';
const SERVER_ID = 7;
const lastProtocolsInfo = {};
const _ = key => key;
const confirm = message => { confirmations.push(message); return false; };
const apiCall = async (url, method, body) => { calls.push({url, method, body}); return {}; };
const showToast = () => {};
const refreshExitMark = () => {};
const smartrouteErrorText = err => err.message;
const exitLinkErrorText = err => err.message;
const box = {checked: true, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveExitDns') + '''
saveExitDns(true).then(() => {
  console.log(JSON.stringify({calls, confirmations, boxChecked: box.checked,
    boxDisabled: box.disabled, smart: currentExitLinkState.exit_link.smart_route}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [],
            'confirmations': ['exit_dns_smartroute_confirm'],
            'boxChecked': False,
            'boxDisabled': False,
            'smart': True,
        })

    def test_cancelled_disables_do_not_call_api_and_restore_controls(self):
        script = '''
const calls = [], confirmations = [];
let currentExitLinkState = {exit_link: {smart_route: true}};
let smartRouteStatus = {installed: true, enabled: true};
const SERVER_ID = 7;
const _ = key => key;
const confirm = message => { confirmations.push(message); return false; };
const apiCall = async (...args) => { calls.push(args); return {}; };
const showToast = () => {};
const renderExitLinkState = () => {};
const renderSmartRouteCard = () => {};
const renderMarketplace = () => {};
const loadSmartRouteStatus = async () => smartRouteStatus;
const button = {disabled: false, textContent: 'Disable', onclick: () => {}};
const box = {checked: false, disabled: false};
const originalOnclick = button.onclick;
const document = {getElementById: id => id === 'smartroute-toggle-btn' ? button : box};
''' + js_function('toggleSmartRoute') + '\n' + js_function('saveSmartRouteSplit') + '''
(async () => {
  await toggleSmartRoute(false);
  await saveSmartRouteSplit(false);
  console.log(JSON.stringify({calls, confirmations, buttonDisabled: button.disabled,
    buttonText: button.textContent, onclickIntact: button.onclick === originalOnclick,
    boxChecked: box.checked, boxDisabled: box.disabled}));
})().catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [],
            'confirmations': ['smartroute_disable_ru_exit_warning'] * 2,
            'buttonDisabled': False,
            'buttonText': 'Disable',
            'onclickIntact': True,
            'boxChecked': True,
            'boxDisabled': False,
        })

    def test_enable_flow_has_no_disable_confirmation(self):
        script = '''
const calls = [], confirmations = [];
let currentExitLinkState = {exit_link: {smart_route: false}};
let smartRouteStatus = {installed: true, enabled: true};
const currentExitLinkProto = 'awg2';
const SERVER_ID = 7;
const _ = key => key;
const confirm = message => { confirmations.push(message); return true; };
const apiCall = async (url, method, body) => {
  calls.push({url, body});
  return url.endsWith('/exit-link/status') ? {exit_link: {smart_route: true}} : {};
};
const showToast = () => {};
const renderExitLinkState = () => {};
const lastProtocolsInfo = {};
const refreshExitMark = () => {};
const box = {checked: true, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveSmartRouteSplit') + '''
saveSmartRouteSplit(true).then(() => {
  console.log(JSON.stringify({calls, confirmations, boxChecked: box.checked, boxDisabled: box.disabled}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [
                {'url': '/api/servers/7/smartroute/split',
                 'body': {'protocol': 'awg2', 'enabled': True}},
                {'url': '/api/servers/7/exit-link/status',
                 'body': {'protocol': 'awg2'}},
            ],
            'confirmations': [],
            'boxChecked': True,
            'boxDisabled': False,
        })

    def test_split_status_read_failure_keeps_saved_checkbox_state(self):
        script = '''
const calls = [], toasts = [];
let currentExitLinkState = {exit_link: {smart_route: false}};
let smartRouteStatus = {installed: true, enabled: true};
const currentExitLinkProto = 'awg2';
const SERVER_ID = 7;
const _ = key => key;
const confirm = () => true;
const apiCall = async (url, method, body) => {
  calls.push({url, method, body});
  if (url.endsWith('/exit-link/status')) throw new Error('status unavailable');
  return {status: 'success'};
};
const showToast = (message, type) => toasts.push({message, type});
const renderExitLinkState = () => {};
const smartrouteErrorText = err => err.message;
const box = {checked: true, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveSmartRouteSplit') + '''
saveSmartRouteSplit(true).then(() => {
  console.log(JSON.stringify({calls, toasts, boxChecked: box.checked,
    boxDisabled: box.disabled, savedState: currentExitLinkState.exit_link.smart_route}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [
                {'url': '/api/servers/7/smartroute/split', 'method': 'POST',
                 'body': {'protocol': 'awg2', 'enabled': True}},
                {'url': '/api/servers/7/exit-link/status', 'method': 'POST',
                 'body': {'protocol': 'awg2'}},
            ],
            'toasts': [
                {'message': 'smartroute_split_on', 'type': 'success'},
                {'message': 'server_load_error: status unavailable', 'type': 'error'},
            ],
            'boxChecked': True,
            'boxDisabled': False,
            'savedState': True,
        })

    def test_split_mutation_failure_reverts_checkbox(self):
        script = '''
const calls = [], toasts = [];
let smartRouteStatus = {installed: true, enabled: true};
const currentExitLinkProto = 'awg2';
const SERVER_ID = 7;
const _ = key => key;
const confirm = () => true;
const apiCall = async (url, method, body) => {
  calls.push({url, method, body});
  throw new Error('mutation failed');
};
const showToast = (message, type) => toasts.push({message, type});
const smartrouteErrorText = err => err.message;
const box = {checked: true, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveSmartRouteSplit') + '''
saveSmartRouteSplit(true).then(() => {
  console.log(JSON.stringify({calls, toasts, boxChecked: box.checked, boxDisabled: box.disabled}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [
                {'url': '/api/servers/7/smartroute/split', 'method': 'POST',
                 'body': {'protocol': 'awg2', 'enabled': True}},
            ],
            'toasts': [{'message': 'error: mutation failed', 'type': 'error'}],
            'boxChecked': False,
            'boxDisabled': False,
        })

    def run_dns_case(self, mutation_response, refreshed_status):
        script = '''
const calls = [], toasts = [];
let smartRouteStatus = {installed: true, dns_via_exit: true};
let cardRenders = 0;
const SERVER_ID = 11;
const _ = key => key === 'smartroute_partial_failure' ? 'failed:{n}' : key;
const mutationResponse = ''' + json.dumps(mutation_response) + ''';
const refreshedStatus = ''' + json.dumps(refreshed_status) + ''';
const apiCall = async (url, method, body) => {
  calls.push({url, method, body});
  if (url.endsWith('/smartroute/dns')) return mutationResponse;
  if (url.endsWith('/smartroute/status')) return refreshedStatus;
  throw new Error('unexpected URL: ' + url);
};
const showToast = (message, type) => toasts.push({message, type});
const loadSmartRouteStatus = () => apiCall(`/api/servers/${SERVER_ID}/smartroute/status`);
const renderSmartRouteCard = () => { cardRenders += 1; };
const smartrouteErrorText = err => err.message;
const box = {checked: false, disabled: false};
const document = {getElementById: () => box};
''' + js_function('saveSmartRouteDns') + '''
saveSmartRouteDns(false).then(() => {
  console.log(JSON.stringify({calls, toasts, status: smartRouteStatus,
    boxChecked: box.checked, boxDisabled: box.disabled, cardRenders}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        return run_node(script)

    def test_partial_dns_failure_refreshes_status_without_success_toast(self):
        result = self.run_dns_case({
            'status': 'partial_failure',
            'results': [
                {'protocol': 'awg1', 'status': 'success'},
                {'protocol': 'awg2', 'status': 'error', 'error': 'apply failed'},
                {'protocol': 'awg3', 'status': 'error', 'error': 'apply failed'},
            ],
        }, {'installed': True, 'dns_via_exit': True})
        self.assertEqual(result['calls'], [
            {'url': '/api/servers/11/smartroute/dns', 'method': 'POST',
             'body': {'enabled': False}},
            {'url': '/api/servers/11/smartroute/status'},
        ])
        self.assertEqual(result['toasts'], [{'message': 'failed:2', 'type': 'error'}])
        self.assertEqual(result['status'], {'installed': True, 'dns_via_exit': True})
        self.assertTrue(result['boxChecked'])
        self.assertFalse(result['boxDisabled'])
        self.assertEqual(result['cardRenders'], 1)

    def test_dns_result_errors_do_not_report_full_success(self):
        result = self.run_dns_case({
            'status': 'success',
            'results': [{'protocol': 'awg2', 'status': 'error', 'error': 'apply failed'}],
        }, {'installed': True, 'dns_via_exit': False})
        self.assertEqual(result['calls'], [
            {'url': '/api/servers/11/smartroute/dns', 'method': 'POST',
             'body': {'enabled': False}},
            {'url': '/api/servers/11/smartroute/status'},
        ])
        self.assertEqual(result['toasts'], [{'message': 'failed:1', 'type': 'error'}])
        self.assertEqual(result['status'], {'installed': True, 'dns_via_exit': False})
        self.assertFalse(result['boxChecked'])
        self.assertFalse(result['boxDisabled'])
        self.assertEqual(result['cardRenders'], 1)

    def test_full_dns_success_keeps_existing_toast_and_local_state_flow(self):
        result = self.run_dns_case({
            'status': 'success',
            'results': [{'protocol': 'awg1', 'status': 'success'}],
        }, {'installed': True, 'dns_via_exit': True})
        self.assertEqual(result['calls'], [
            {'url': '/api/servers/11/smartroute/dns', 'method': 'POST',
             'body': {'enabled': False}},
        ])
        self.assertEqual(result['toasts'], [
            {'message': 'smartroute_dns_off', 'type': 'success'},
        ])
        self.assertEqual(result['status'], {'installed': True, 'dns_via_exit': False})
        self.assertFalse(result['boxChecked'])
        self.assertFalse(result['boxDisabled'])
        self.assertEqual(result['cardRenders'], 0)

    def test_dns_save_keeps_checkbox_disabled_while_split_exists(self):
        script = '''
const calls = [];
const box = {checked: true, disabled: true};
const smartRouteStatus = {installed: true, dns_via_exit: true, split_instances: ['awg1']};
const SERVER_ID = 12;
const _ = key => key;
const showToast = () => {};
const document = {getElementById: () => box};
const apiCall = async (url, method, body) => {
  calls.push({url, method, body});
  return {status: 'success'};
};
''' + js_function('saveSmartRouteDns') + '''
saveSmartRouteDns(true).then(() => {
  console.log(JSON.stringify({calls, checked: box.checked, disabled: box.disabled}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [{
                'url': '/api/servers/12/smartroute/dns', 'method': 'POST',
                'body': {'enabled': True},
            }],
            'checked': True,
            'disabled': True,
        })

    def test_save_sends_both_trimmed_lists(self):
        script = '''
const calls = [];
const SERVER_ID = 9;
const _ = key => key;
const showToast = () => {};
const loadSmartRouteStatus = async () => ({});
const renderSmartRouteModal = () => {};
const elements = {
  smartRouteOwnSubnets: {value: ' 10.0.0.0/8 \\n\\n192.0.2.0/24 '},
  smartRouteExitSubnets: {value: ' 1.1.1.1/32 \\n '},
  smartRouteOwnSaveBtn: {disabled: false}
};
const document = {getElementById: id => elements[id]};
const apiCall = async (url, method, body) => { calls.push({url, method, body}); return {}; };
''' + js_function('saveSmartRouteOwnSubnets') + '''
saveSmartRouteOwnSubnets().then(() => {
  console.log(JSON.stringify({calls, saveDisabled: elements.smartRouteOwnSaveBtn.disabled}));
}).catch(err => { console.error(err); process.exitCode = 1; });
'''
        self.assertEqual(run_node(script), {
            'calls': [{
                'url': '/api/servers/9/smartroute/own-subnets',
                'method': 'POST',
                'body': {'cidrs': ['10.0.0.0/8', '192.0.2.0/24'],
                         'exit_cidrs': ['1.1.1.1/32']},
            }],
            'saveDisabled': False,
        })

    def test_render_disables_dns_via_exit_only_while_split_exists(self):
        script = '''
const elements = {};
const element = () => ({innerHTML: '', textContent: '', value: '', checked: false,
  disabled: false, title: '', classList: {toggle(name, force) { this[name] = force; }}});
const document = {getElementById: id => elements[id] || (elements[id] = element())};
const _ = key => key;
const escapeHtml = String;
const formatSmartRouteTime = String;
const getProtoTitle = String;
const renderSmartRoutePluginParams = () => {};
''' + js_function('renderSmartRouteModal') + '''
const snapshot = () => ({
  disabled: elements.smartRouteDnsViaExit.disabled,
  title: elements.smartRouteDnsViaExit.title,
  conflictHidden: elements.smartRouteDnsConflict.classList.hidden,
  conflictText: elements.smartRouteDnsConflict.textContent
});
renderSmartRouteModal({installed: true, dns_via_exit: true, split_instances: ['awg1']});
const withSplit = snapshot();
renderSmartRouteModal({installed: true, dns_via_exit: true, split_instances: []});
const withoutSplit = snapshot();
console.log(JSON.stringify({withSplit, withoutSplit}));
'''
        self.assertEqual(run_node(script), {
            'withSplit': {
                'disabled': True,
                'title': 'smartroute_dns_conflict',
                'conflictHidden': False,
                'conflictText': 'smartroute_dns_conflict',
            },
            'withoutSplit': {
                'disabled': False,
                'title': '',
                'conflictHidden': True,
                'conflictText': '',
            },
        })

    def test_render_shows_new_counts_and_deduplicates_degraded_reasons(self):
        script = '''
const elements = {};
const element = () => ({innerHTML: '', textContent: '', value: '', checked: false,
  classList: {toggle(name, force) { this[name] = force; }}});
const document = {getElementById: id => elements[id] || (elements[id] = element())};
const _ = key => key;
const escapeHtml = String;
const formatSmartRouteTime = String;
const getProtoTitle = String;
const renderSmartRoutePluginParams = () => {};
''' + js_function('renderSmartRouteModal') + '''
renderSmartRouteModal({installed: true, host: {
  prefixes_v4: 100, prefixes_v6: 0, merged_v4: 0, asn_prefixes_v4: 12,
  forced_exit_v4: 3, error: 'list broken',
  degraded_reasons: ['list broken', 'timer stale', 'timer stale']
}, own_subnets: ['10.0.0.0/8'], exit_subnets: ['1.1.1.1/32']});
const current = {
  info: elements.smartRouteListsInfo.innerHTML,
  error: elements.smartRouteListsError.textContent,
  own: elements.smartRouteOwnSubnets.value,
  exit: elements.smartRouteExitSubnets.value,
  expertHidden: elements.smartRouteExpertGroup.classList.hidden
};
renderSmartRouteModal({installed: true, host: {
  prefixes_v4: 100, prefixes_v6: 0, error: 'old error',
  degraded_reasons: ['old error', 'timer stale']
}});
console.log(JSON.stringify({current, legacy: {
  info: elements.smartRouteListsInfo.innerHTML,
  error: elements.smartRouteListsError.textContent
}}));
'''
        result = run_node(script)
        self.assertIn('merged_v4: 0', result['current']['info'])
        self.assertIn('asn_prefixes_v4: 12', result['current']['info'])
        self.assertIn('forced_exit_v4: 3', result['current']['info'])
        self.assertEqual(result['current']['error'], 'list broken; timer stale')
        self.assertEqual(result['current']['own'], '10.0.0.0/8')
        self.assertEqual(result['current']['exit'], '1.1.1.1/32')
        self.assertFalse(result['current']['expertHidden'])
        for field in ('merged_v4', 'asn_prefixes_v4', 'forced_exit_v4'):
            self.assertNotIn(field, result['legacy']['info'])
        self.assertEqual(result['legacy']['error'], 'old error; timer stale')

    def test_render_card_shows_installed_host_versions_without_panel_fallbacks(self):
        script = '''
const elements = {
  'smartroute-status': {innerHTML: ''},
  'smartroute-info': {removed: false, classList: {remove(name) { this.removed = name; }}},
  'smartroute-info-grid': {innerHTML: ''},
};
const document = {getElementById: id => elements[id] || null};
const _ = key => key;
const escapeHtml = String;
const formatSmartRouteTime = String;
const getProtoTitle = String;
let smartRoutePending = false;
let smartRouteStatus = null;
''' + js_function('renderSmartRouteCard') + '''
const render = host => {
  smartRouteStatus = {installed: true, enabled: true, host, split_instances: []};
  renderSmartRouteCard();
  return elements['smartroute-info-grid'].innerHTML;
};
const both = render({prefixes_v4: 10, prefixes_v6: 2, script_version: 10, aggregator_version: 4});
const partial = render({prefixes_v4: 10, script_version: 7});
const legacy = render({prefixes_v4: 10});
const bogus = render({prefixes_v4: 10, script_version: '10', aggregator_version: 0});
smartRouteStatus = null;
smartRoutePending = true;
elements['smartroute-info-grid'].innerHTML = '';
renderSmartRouteCard();
const skeleton = elements['smartroute-info-grid'].innerHTML;
console.log(JSON.stringify({both, partial, legacy, bogus, skeleton}));
'''
        result = run_node(script)
        # ASCII fragments only: node stdout is decoded with the host locale.
        self.assertIn(
            'smartroute_card_version: smartroute_card_version_updater 10',
            result['both'])
        self.assertIn('smartroute_card_version_aggregator 4', result['both'])
        self.assertIn('smartroute_card_version_updater 7', result['partial'])
        self.assertIn('smartroute_card_version_aggregator ', result['partial'])
        self.assertNotIn('smartroute_version_unknown', result['partial'])
        self.assertIn('smartroute_card_version: smartroute_version_unknown',
                      result['legacy'])
        self.assertNotIn('smartroute_card_version_updater', result['legacy'])
        self.assertIn('smartroute_card_version: smartroute_version_unknown',
                      result['bogus'])
        self.assertNotIn('smartroute_card_version_updater', result['bogus'])
        self.assertIn('smartroute_card_version', result['skeleton'])


if __name__ == '__main__':
    unittest.main()
