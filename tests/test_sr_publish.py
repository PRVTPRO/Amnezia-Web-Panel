import unittest
from unittest.mock import Mock

from managers.sr_review import node


class PublishTests(unittest.TestCase):
    def test_existing_install_migrates_before_first_publish(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [
            ("", "", 4), ("", "", 0), ("verified 0", "", 0)]
        node.publish(ssh, {})
        calls = ssh.run_sudo_command.call_args_list
        self.assertIn("reviewed-v1.json", calls[0].args[0])
        self.assertIn("smartroute-aggregator: installed", calls[1].args[0])
        self.assertIn("os.replace", calls[2].args[0])

    def test_current_install_skips_large_migration_script(self):
        ssh = Mock()
        ssh.run_sudo_command.side_effect = [("", "", 0), ("verified 0", "", 0)]
        node.publish(ssh, {})
        self.assertEqual(ssh.run_sudo_command.call_count, 2)

    def test_foreign_updater_and_failed_migration_prevent_publication(self):
        for codes in ([3], [4, 1]):
            with self.subTest(codes=codes):
                ssh = Mock()
                ssh.run_sudo_command.side_effect = [("", "", rc) for rc in codes]
                with self.assertRaises(RuntimeError):
                    node.publish(ssh, {})
                self.assertEqual(ssh.run_sudo_command.call_count, len(codes))
