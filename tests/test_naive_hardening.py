"""Regression tests for NaiveProxy isolation and background quota enforcement."""
import asyncio
import unittest
from unittest.mock import patch

import app as panel
from managers.naive_manager import NaiveManager


class _FakeSSH:
    host = 'server.example'


class NaiveProtocolKeyTests(unittest.TestCase):
    def test_only_the_canonical_naive_key_is_valid(self):
        self.assertTrue(panel.is_valid_protocol('naive'))
        self.assertFalse(panel.is_valid_protocol('naive__1'))
        self.assertFalse(panel.is_valid_protocol('naive__2'))
        self.assertTrue(panel.is_valid_protocol('xray__2'))

    def test_manager_refuses_a_suffixed_naive_key(self):
        with self.assertRaisesRegex(ValueError, 'canonical naive'):
            NaiveManager(_FakeSSH(), 'naive__2')


class BackgroundQuotaTests(unittest.TestCase):
    def test_naive_is_polled_even_without_linked_connections(self):
        data = {
            'servers': [
                {'name': 'naive-only', 'uid': 's0',
                 'protocols': {'naive': {'installed': True}}},
                {'name': 'awg-only', 'uid': 's1',
                 'protocols': {'awg3': {'installed': True}}},
            ],
            'users': [],
            'user_connections': [],
            'settings': {},
        }
        with patch.object(panel, 'load_data', return_value=data), \
                patch.object(panel, 'save_data'), \
                patch.object(panel, '_scrape_server_traffic', return_value=[]) as scrape:
            asyncio.run(panel.sync_user_traffic_and_state())
        self.assertEqual([call.args[1] for call in scrape.call_args_list], [0])


if __name__ == '__main__':
    unittest.main()
