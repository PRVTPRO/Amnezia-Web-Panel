"""TorrentGuard must not claim a state that the fleet refused.

Fail-first on v1.8.21: set_enabled() stored enabled=True/False even when
_apply() returned errors, so the UI could say "off" while blocking rules
were still installed (and "on" with no rules).
"""
import unittest
from unittest import mock

from torrent_plugin_service import TorrentPlugin


class SetEnabledCommitTests(unittest.TestCase):
    def service(self, errors, applied=None):
        service = TorrentPlugin.__new__(TorrentPlugin)
        service.record = lambda server: self.record
        service.settings = lambda server: {
            'include_wireguard': True, 'default_mode': 'on',
            'clear_marks_on_disable': False}
        service.capable = lambda server, include=False: ['awg']
        service.mode_of = lambda server, proto: 'off'
        service._apply = lambda server, wanted, guard: (applied or {}, errors)
        service.status = lambda server: {'status': 'ok'}
        service._save_record = mock.Mock()
        return service

    def setUp(self):
        self.record = {'installed': True, 'enabled': False,
                       'suspended_modes': {}}
        self.server = {'protocols': {'awg': {}}}

    def test_failed_enable_reports_errors_and_keeps_the_existing_contract(self):
        service = self.service(['awg: boom'])
        result = service.set_enabled(self.server, None, True)
        # Enabling with partial errors still reports enabled (product
        # contract), and the errors travel with it.
        self.assertTrue(self.record['enabled'])
        self.assertEqual(result['errors'], ['awg: boom'])

    def test_failed_disable_does_not_claim_disabled(self):
        self.record['enabled'] = True
        service = self.service(['awg: boom'])
        result = service.set_enabled(self.server, None, False)
        self.assertTrue(self.record['enabled'])
        self.assertTrue(result['partial'])

    def test_partial_apply_is_reported_but_not_committed(self):
        self.record['enabled'] = True
        service = self.service(['awg: boom'], applied={'awg': 'off'})
        # The instance currently runs in "count", so a partial disable must
        # remember that mode for a later enable.
        service.mode_of = lambda server, proto: 'count'
        service.set_enabled(self.server, None, False)
        self.assertEqual(self.server['protocols']['awg']['torrent_guard'], 'off')
        self.assertTrue(self.record['enabled'])
        self.assertEqual(self.record['suspended_modes'], {'awg': 'count'})
        service._save_record.assert_called_once()

    def test_clean_apply_commits(self):
        service = self.service([], applied={'awg': 'on'})
        service.set_enabled(self.server, None, True)
        self.assertTrue(self.record['enabled'])
        service._save_record.assert_called_once()


if __name__ == '__main__':
    unittest.main()
