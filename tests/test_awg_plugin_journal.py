"""The AWG plugin journal must survive parallel saves.

Fail-first on v1.8.21: every save wrote into the same `<journal>.tmp` and then
renamed it, so two parallel updates could replace each other's data.
"""
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

import app as panel


class AwgPluginJournalTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.path = os.path.join(self.directory, 'awg_plugin_ops.json')
        store = mock.patch.object(panel, '_awg_plugin_store_path',
                                  return_value=self.path)
        store.start()
        self.addCleanup(store.stop)
        state = mock.patch.dict(panel._awg_plugin_ops,
                                {'seed': {'id': 'seed', 'state': 'done'}},
                                clear=True)
        state.start()
        self.addCleanup(state.stop)

    def stored(self):
        with open(self.path, encoding='utf-8') as handle:
            return json.load(handle)

    def test_save_uses_a_unique_temp_and_leaves_no_tmp(self):
        with mock.patch.object(panel.tempfile, 'mkstemp',
                               wraps=tempfile.mkstemp) as mkstemp:
            panel._awg_plugin_save()
        mkstemp.assert_called_once()
        self.assertFalse(os.path.exists(self.path + '.tmp'))
        self.assertEqual([op['id'] for op in self.stored()], ['seed'])

    def test_parallel_saves_never_lose_a_record(self):
        def worker(index):
            with panel._awg_plugin_lock:
                panel._awg_plugin_ops[f'op{index}'] = {
                    'id': f'op{index}', 'state': 'done'}
            panel._awg_plugin_save()

        threads = [threading.Thread(target=worker, args=(index,))
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        ids = {op['id'] for op in self.stored()}
        self.assertLessEqual({f'op{index}' for index in range(8)}, ids)
        self.assertIn('seed', ids)


if __name__ == '__main__':
    unittest.main()
