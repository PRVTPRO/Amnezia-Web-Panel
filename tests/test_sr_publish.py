import json
import unittest
from unittest.mock import Mock

from managers.sr_review import node

PREFIX = "192.0.2.0/24"
LEASES = {PREFIX: 1800000000}


class PublishTests(unittest.TestCase):
    def test_publish_guards_updater_runs_sync_and_writes_leases(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [
            ("", "", 0),
            ("smartroute-aggregator: installed backup=none", "", 0),
            ("verified 1", "", 0),
        ]
        node.publish(ssh, LEASES)
        calls = ssh.run_sudo_command.call_args_list
        self.assertEqual(len(calls), 3)
        guard = calls[0].args[0]
        sync = calls[1].args[0]
        lease = calls[2].args[0]
        self.assertIn("Smart Route prefix updater (panel-managed", guard)
        self.assertIn(node.sr.SMARTR_BIN, guard)
        self.assertNotIn("os.replace", guard)
        self.assertIn("SMARTR_AGG_VERSION=", sync)
        self.assertIn("reviewed-v1.json", sync)
        self.assertIn("OnCalendar=", sync)
        self.assertIn("os.replace", lease)
        self.assertIn(PREFIX, lease)
        self.assertIn(json.dumps(LEASES, sort_keys=True), lease)

    def test_sync_runs_even_if_aggregator_marker_already_exists(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [
            ("", "", 0),
            ("smartroute-aggregator: unchanged", "", 0),
            ("verified 0", "", 0),
        ]
        node.publish(ssh, {})
        calls = ssh.run_sudo_command.call_args_list
        self.assertEqual(len(calls), 3)
        sync = calls[1].args[0]
        self.assertIn("OnCalendar=", sync)
        self.assertIn("ExecStart=", sync)
        self.assertIn("reviewed-v1.json", sync)
        self.assertIn("lease verification failed", calls[2].args[0])
        self.assertIn("{}", calls[2].args[0])

    def test_foreign_updater_blocks_sync_and_publish(self):
        for code in (2, 3):
            with self.subTest(code=code):
                ssh = Mock()
                ssh.run_sudo_command.side_effect = [("", "", code)]
                with self.assertRaisesRegex(RuntimeError, "unmanaged updater"):
                    node.publish(ssh, LEASES)
                self.assertEqual(ssh.run_sudo_command.call_count, 1)
                call = ssh.run_sudo_command.call_args.args[0]
                self.assertIn("Smart Route prefix updater (panel-managed", call)
                self.assertNotIn("os.replace", call)

    def test_failed_sync_blocks_lease_write(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [
            ("", "", 0),
            ("smartroute-aggregator: failed backup", "", 1),
        ]
        with self.assertRaisesRegex(RuntimeError, "aggregator migration failed"):
            node.publish(ssh, LEASES)
        self.assertEqual(ssh.run_sudo_command.call_count, 2)
        self.assertNotIn(
            "lease verification failed",
            " ".join(call.args[0] for call in ssh.run_sudo_command.call_args_list),
        )

    def test_invalid_lease_confirmation_is_rejected(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [
            ("", "", 0),
            ("smartroute-aggregator: installed", "", 0),
            ("verified 0", "", 0),
        ]
        with self.assertRaisesRegex(RuntimeError, "lease write failed"):
            node.publish(ssh, LEASES)
        self.assertEqual(ssh.run_sudo_command.call_count, 3)
