"""Regression tests for connection-list sorting controls and protocol support."""
import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SORT_KEYS = (
    'sort', 'sort_by', 'sort_direction', 'sort_ascending', 'sort_descending',
    'sort_name', 'sort_created', 'sort_handshake', 'sort_rx', 'sort_tx',
    'sort_max_speed', 'sort_total_traffic', 'sort_ip', 'sort_quota', 'sort_expiry',
)


class ConnectionSortingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'templates', 'server.html'), encoding='utf-8') as f:
            cls.template = f.read()

    def test_sort_menu_and_all_criteria_are_present(self):
        # Список клиентов и учёток теперь один: entityListInner.
        for element in ('connSortField', 'connSortDirection', 'entityListInner'):
            self.assertIn('id="%s"' % element, self.template)
        for field in ('name', 'created', 'handshake', 'rx', 'tx',
                      'maxspeed', 'total', 'ip', 'quota', 'expiry'):
            self.assertIn('<option value="%s">' % field, self.template)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_protocol_availability_is_explicit(self):
        start = self.template.index('function connectionSortAvailable(')
        end = self.template.index('function updateConnectionSortOptions(', start)
        script = """
const assert = require('node:assert/strict');
const protoBase = key => key.split('__')[0];
""" + self.template[start:end] + """
for (const proto of ['telemt', 'xray', 'naive', 'proxy']) {
    assert.equal(connectionSortAvailable('handshake', proto), false, proto);
}
for (const proto of ['awg3', 'wireguard__2']) {
    assert.equal(connectionSortAvailable('handshake', proto), true, proto);
    assert.equal(connectionSortAvailable('maxspeed', proto), true, proto);
}
assert.equal(connectionSortAvailable('created', 'telemt'), false);
assert.equal(connectionSortAvailable('created', 'naive'), true);
assert.equal(connectionSortAvailable('quota', 'naive'), true);
assert.equal(connectionSortAvailable('quota', 'xray'), false);
assert.equal(connectionSortAvailable('expiry', 'telemt'), true);
assert.equal(connectionSortAvailable('expiry', 'naive'), false);
"""
        result = subprocess.run(['node', '-e', script], capture_output=True, timeout=10,
                                encoding='utf-8')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_default_sort_and_refresh_reapplication(self):
        self.assertIn('<option value="name">', self.template)
        self.assertIn('<option value="asc">', self.template)
        start = self.template.index('async function loadConnections(')
        end = self.template.index('// Deep link from the users page', start)
        body = self.template[start:end]
        self.assertIn('updateConnectionSortOptions(proto);', body)
        self.assertIn('applyConnectionSort();', body)

    def test_missing_numeric_values_are_zero_and_name_is_tiebreaker(self):
        start = self.template.index('function applyConnectionSort()')
        end = self.template.index('function escapeHtml(', start)
        body = self.template[start:end]
        self.assertIn('(Number(av) || 0) - (Number(bv) || 0)', body)
        self.assertIn('data-sort-name', self.template)
        self.assertIn('sensitivity: \'base\'', body)
        self.assertNotIn('localStorage', body)

    def test_handshake_generation_marks_missing_separately_from_now(self):
        self.assertIn("handshakeAge === null ? ''", self.template)
        self.assertIn('data-sort-handshake="${handshakeSort}"', self.template)
        self.assertIn('data-sort-handshake=""', self.template)
        self.assertNotIn('data-sort-handshake="0"', self.template)
        self.assertNotIn('handshakeTimestamp', self.template)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_handshake_missing_zone_sorts_last_in_both_directions(self):
        start = self.template.index('function parseHandshakeAgo(')
        end = self.template.index('function formatHandshakeCompact(', start)
        script = 'const sorting = ' + json.dumps(self.template[start:end]) + ';\n' + '''
const assert = require('node:assert/strict');
const vm = require('node:vm');
const field = { value: 'handshake', options: [{ value: 'handshake' }] };
const direction = { value: 'asc' };
let rows = [];
const list = {
    querySelectorAll: () => rows,
    appendChild: row => { rows = rows.filter(item => item !== row).concat(row); },
};
const elements = { connSortField: field, connSortDirection: direction, entityListInner: list };
const document = {
    body: { dataset: {} },
    getElementById: id => elements[id],
    addEventListener() {},
    querySelector() {},
};
const ctx = vm.createContext({ document, window: {}, protoBase: key => key });
vm.runInContext(sorting, ctx);

assert.equal(ctx.parseHandshakeAgo(''), null);
assert.equal(ctx.parseHandshakeAgo('Now'), 0);
assert.equal(ctx.parseHandshakeAgo('0 seconds ago'), 0);
assert.equal(ctx.parseHandshakeAgo('1 minute, 20 seconds ago'), 80);
assert.equal(ctx.parseHandshakeAgo('garbage'), null);

function sortedNames(order) {
    rows = [
        { dataset: { sortName: 'two-hours', sortHandshake: '7200' } },
        { dataset: { sortName: 'peer-10', sortHandshake: '' } },
        { dataset: { sortName: 'now-peer', sortHandshake: '0' } },
        { dataset: { sortName: 'peer-2' } },
        { dataset: { sortName: 'one-minute', sortHandshake: '60' } },
        { dataset: { sortName: 'alpha-missing', sortHandshake: 'garbage' } },
    ];
    direction.value = order;
    ctx.applyConnectionSort();
    return rows.map(row => row.dataset.sortName);
}

assert.deepEqual(sortedNames('asc'),
    ['now-peer', 'one-minute', 'two-hours', 'alpha-missing', 'peer-2', 'peer-10']);
assert.deepEqual(sortedNames('desc'),
    ['two-hours', 'one-minute', 'now-peer', 'alpha-missing', 'peer-2', 'peer-10']);
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_sort_preference_is_restored_per_connection_list(self):
        self.assertEqual(self.template.count('onchange="onConnectionSortChange()"'), 2)
        start = self.template.index('const CONNECTION_SORT_ATTRIBUTES')
        end = self.template.index('function formatHandshakeCompact(', start)
        script = 'const sorting = ' + json.dumps(self.template[start:end]) + ';\n' + '''
const assert = require('node:assert/strict');
const vm = require('node:vm');
const saved = new Map();
const storage = {
    getItem: key => saved.get(key) ?? null,
    setItem: (key, value) => saved.set(key, value),
};

function openPage(serverUid, localStorage = storage) {
    const field = { value: 'name', options: ['name', 'total', 'ip', 'handshake'].map(value => ({ value })) };
    const direction = { value: 'asc' };
    let rows = [
        { dataset: { sortName: 'Alpha', sortTotal: '20' } },
        { dataset: { sortName: 'Beta', sortTotal: '10' } },
    ];
    const list = {
        querySelectorAll: () => rows,
        appendChild: row => { rows = rows.filter(item => item !== row).concat(row); },
    };
    const elements = { connSortField: field, connSortDirection: direction, entityListInner: list };
    const document = {
        body: { dataset: { serverUid } },
        getElementById: id => elements[id],
        addEventListener() {},
        querySelector() {},
    };
    const ctx = vm.createContext({ protoBase: key => key, document, window: { localStorage } });
    vm.runInContext(sorting, ctx);
    return {
        show(proto) { ctx.updateConnectionSortOptions(proto); ctx.applyConnectionSort(); },
        choose(by, order) { field.value = by; direction.value = order; ctx.onConnectionSortChange(); },
        selection: () => [field.value, direction.value],
        first: () => rows[0].dataset.sortName,
    };
}

let page = openPage('server-a');
page.show('awg3');
page.choose('total', 'asc');
assert.equal(page.first(), 'Beta');
page.choose('name', 'desc');
page.choose('total', 'desc');
page = openPage('server-a');
page.show('awg3');
assert.deepEqual(page.selection(), ['total', 'desc']);
assert.equal(page.first(), 'Alpha');
page.show('awg3__2');
assert.deepEqual(page.selection(), ['name', 'asc']);
page.show('proxy');
assert.deepEqual(page.selection(), ['name', 'asc']);
page.choose('ip', 'asc');
page.show('awg3');
assert.deepEqual(page.selection(), ['total', 'desc']);
page.show('awg3');
assert.equal(saved.size, 2);

page = openPage('server-b');
page.show('awg3');
assert.deepEqual(page.selection(), ['name', 'asc']);

for (const value of ['not JSON', JSON.stringify({ field: 'handshake', direction: 'sideways' })]) {
    saved.set('awp.connectionSort:server-a:proxy', value);
    page = openPage('server-a');
    page.show('proxy');
    assert.deepEqual(page.selection(), ['name', 'asc']);
}

const blocked = () => { throw new Error('Storage unavailable'); };
page = openPage('server-a', { getItem: blocked, setItem: blocked });
page.show('awg3');
page.choose('total', 'asc');
page.show('awg3');
assert.equal(page.first(), 'Beta');
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_all_sort_labels_exist_in_every_locale(self):
        for lang in ('ru', 'en', 'fr', 'fa', 'zh'):
            path = os.path.join(ROOT, 'translations', lang + '.json')
            with open(path, encoding='utf-8') as f:
                data = json.load(f)
            missing = [key for key in SORT_KEYS if not data.get(key)]
            self.assertEqual(missing, [], '%s misses %s' % (lang, missing))


if __name__ == '__main__':
    unittest.main()
