"""T012: ttl_map/status читают стор один раз; битый стор не становится пустым."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import torrent_plugin_service as service
from managers import torrent_events


def srv(uid):
    return {'name': 'Node', 'host': '192.0.2.10', 'uid': uid,
            'protocols': {'awg3': {'installed': True}}}


class TtlSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.data_file = os.path.join(self.tmp, 'data.json')
        self.plugin = service.TorrentPlugin(lambda: self.data_file)
        self.state = {'version': service.STATE_VERSION, 'servers': {}}
        for uid, days in (('srv-a', 7), ('srv-b', 30), ('srv-c', 90)):
            self.state['servers'][uid] = {service.PLUGIN_ID: {
                'installed': True, 'enabled': True,
                'installed_at': 1000,
                'settings': {'marks_ttl_days': days}}}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_state(self):
        self.plugin.save(self.state)

    def _counting_load(self):
        real = self.plugin.load
        calls = []

        def wrapper():
            calls.append(1)
            return real()

        return wrapper, calls

    def test_ttl_map_loads_store_once_for_n_servers(self):
        self._write_state()
        wrapper, calls = self._counting_load()
        servers = [srv('srv-a'), srv('srv-b'), srv('srv-c'), srv('gone')]
        with mock.patch.object(self.plugin, 'load', wrapper):
            mapping = self.plugin.ttl_map(servers)
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(mapping, {'srv-a': 7 * 86400, 'srv-b': 30 * 86400,
                                   'srv-c': 90 * 86400})

    def test_status_loads_once_and_baseline_unchanged(self):
        self._write_state()
        node = srv('srv-a')
        self.plugin.set_health(node, 'awg3', {'error': ''})
        wrapper, calls = self._counting_load()
        with mock.patch.object(self.plugin, 'load', wrapper):
            out = self.plugin.status(node)
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(out['id'], 'torrent_guard')
        self.assertTrue(out['installed'])
        self.assertTrue(out['enabled'])
        self.assertTrue(out['supported'])
        self.assertEqual(out['protocols'], ['awg3'])
        self.assertEqual(out['modes'], {'awg3': 'on'})
        self.assertEqual(out['health']['state'], 'ok')
        self.assertEqual(out['settings']['marks_ttl_days'], 7)
        self.assertEqual(out['events'], 0)
        self.assertIsNone(out['last_at'])
        self.assertEqual(out['state'], 'on')
        self.assertEqual(out['installed_at'], 1000)

    def test_broken_store_aborts_ttl_map_and_prune_without_save(self):
        with open(self.plugin.state_file, 'w', encoding='utf-8') as fh:
            fh.write('{broken json')
        journal = torrent_events.empty()
        torrent_events.record(journal, 'srv-a', 'awg3', '10.0.0.5',
                              [{'ts': 1, 'sig': 'x', 'count': 1}])
        torrent_events.save(self.plugin.events_file, journal)
        with mock.patch.object(torrent_events, 'save') as save_mock:
            with self.assertRaises(service.PluginError) as ctx:
                self.plugin.ttl_map([srv('srv-a')])
            self.assertEqual(ctx.exception.code, 'state_unreadable')
            with self.assertRaises(service.PluginError):
                self.plugin.prune([srv('srv-a')])
            save_mock.assert_not_called()
        # Журнал на диске не тронут.
        saved = torrent_events.load(self.plugin.events_file)
        self.assertIn('srv-a', saved['servers'])

    def test_broken_store_status_signals_prune_suspended(self):
        with open(self.plugin.state_file, 'w', encoding='utf-8') as fh:
            fh.write('{broken json')
        out = self.plugin.status(srv('srv-a'))
        self.assertTrue(out['prune_suspended'])
        self.assertEqual(out['state'], 'degraded')
        self.assertFalse(out['installed'])

    def test_healthy_status_prune_not_suspended(self):
        self._write_state()
        out = self.plugin.status(srv('srv-a'))
        self.assertFalse(out['prune_suspended'])
        self.assertEqual(out['state'], 'on')

    def test_missing_store_status_not_suspended(self):
        out = self.plugin.status(srv('srv-a'))
        self.assertFalse(out['prune_suspended'])
        self.assertEqual(out['state'], 'not_installed')

    def test_missing_store_is_empty_mapping_not_error(self):
        wrapper, calls = self._counting_load()
        with mock.patch.object(self.plugin, 'load', wrapper):
            self.assertEqual(self.plugin.ttl_map([srv('srv-a')]), {})
        self.assertEqual(len(calls), 1)

    def test_snapshot_helpers_do_not_reload(self):
        self._write_state()
        snap = self.plugin.load()
        wrapper, calls = self._counting_load()
        node = srv('srv-b')
        with mock.patch.object(self.plugin, 'load', wrapper):
            self.assertTrue(self.plugin.installed(node, _state=snap))
            self.assertEqual(
                self.plugin.settings(node, _state=snap)['marks_ttl_days'], 30)
            self.assertEqual(self.plugin.capable(node, _state=snap), ['awg3'])
            self.assertEqual(
                self.plugin.health_for(node, _state=snap)['state'], 'unknown')
        self.assertEqual(calls, [])


if __name__ == '__main__':
    unittest.main()
