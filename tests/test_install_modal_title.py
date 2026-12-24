"""Regression tests for the install modal title of an additional instance.

Opening "install another" used to title the modal with the words for
"new instance" where the instance number belongs (and inherited another
instance's custom name). The backend assigns the next free instance
index, so the modal must preview exactly that title.
"""
import json
import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class InstallModalTitleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'templates', 'server.html'), encoding='utf-8') as f:
            cls.template = f.read()

    def test_modal_title_uses_next_instance_index_not_new_instance_words(self):
        start = self.template.index('function openInstallModal(')
        end = self.template.index("document.getElementById('installPort')", start)
        body = self.template[start:end]
        self.assertIn('nextInstanceIndex(base)', body)
        # The saved label is protocol_display_name(install_protocol) with no
        # version arguments, i.e. the DEFAULT label. PROTOCOL_LABELS[base]
        # would leak an existing awg2 instance's versioned (3.x) label into
        # a fresh 2.0 instance's preview.
        self.assertIn('DEFAULT_PROTOCOL_LABELS[base] || base', body)
        self.assertNotIn('= PROTOCOL_LABELS[base] ||', body)
        self.assertNotIn("_('new_instance')", self.template)

    @unittest.skipUnless(shutil.which('node'), 'Node.js required')
    def test_next_instance_index_mirrors_backend_next_protocol_key(self):
        start = self.template.index('function protoBase(')
        end = self.template.index('function nextSuggestedPort(', start)
        helpers = self.template[start:end]
        script = 'const helpers = ' + json.dumps(helpers) + ';\n' + '''
const assert = require('node:assert/strict');
const vm = require('node:vm');
function nextIdx(keys, base) {
    const ctx = { SERVER_PROTOCOL_KEYS: keys, console };
    vm.createContext(ctx);
    vm.runInContext(helpers + '; this.nextInstanceIndex = nextInstanceIndex;', ctx);
    return ctx.nextInstanceIndex(base);
}
// contiguous 1..7 -> the new instance is #8
assert.equal(nextIdx(['awg3', 'awg3__2', 'awg3__3', 'awg3__4',
                      'awg3__5', 'awg3__6', 'awg3__7'], 'awg3'), 8);
// a gap is filled first, exactly like the backend
assert.equal(nextIdx(['awg3', 'awg3__2', 'awg3__4'], 'awg3'), 3);
// base removed: the new instance takes slot 1 (no numeric suffix)
assert.equal(nextIdx(['awg3__2'], 'awg3'), 1);
// other protocol families do not claim indices
assert.equal(nextIdx(['awg', 'awg__2', 'xray__2'], 'awg3'), 1);
assert.equal(nextIdx(['awg3__2', 'awg3__3'], 'awg'), 1);
// no records at all
assert.equal(nextIdx([], 'awg3'), 1);
console.log('nextInstanceIndex OK');
'''
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('nextInstanceIndex OK', result.stdout)


if __name__ == '__main__':
    unittest.main()
