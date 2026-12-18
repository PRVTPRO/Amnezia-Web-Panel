"""Remote backup staging must be private and cleaned on every exit."""
import os
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

import app as panel


class BackupDownloadSecurityTests(unittest.TestCase):
    def run_download(self, failure=None):
        ssh = MagicMock()
        ssh.remote_identity.return_value = ('0', '0')
        ssh.run_sudo_command.return_value = ('', '', 0)

        @contextmanager
        def private_staging(sudo_cleanup=False):
            try:
                yield '/tmp/amnezia-private.ABC123def0'
            finally:
                ssh.run_sudo_command('rm -rf -- /tmp/amnezia-private.ABC123def0')
        ssh.private_staging = private_staging
        if failure == 'sftp':
            ssh.sftp_transfer.side_effect = OSError('sftp unavailable')
        with patch.object(panel, '_check_admin', return_value=True), \
             patch.object(panel, 'load_data', return_value={'servers': [{}]}), \
             patch.object(panel, 'get_ssh', return_value=ssh):
            if failure == 'local_temp':
                with patch.object(panel.tempfile, 'mkstemp', side_effect=OSError('disk full')):
                    result = panel.api_protocol_backup_download(None, 0, panel.BackupDownloadRequest(
                        protocol='awg', filename='backup.tar.gz'))
            else:
                result = panel.api_protocol_backup_download(None, 0, panel.BackupDownloadRequest(
                    protocol='awg', filename='backup.tar.gz'))
        return result, ssh

    def test_staging_uses_private_directory(self):
        result, ssh = self.run_download()
        try:
            self.assertEqual(result.status_code, 200)
            sftp = ssh.sftp_transfer.return_value.__enter__.return_value
            self.assertEqual(sftp.get.call_args[0][0],
                             '/tmp/amnezia-private.ABC123def0/backup.tar.gz')
            copy = next(c.args[0] for c in ssh.run_sudo_command.call_args_list
                        if 'cp ' in c.args[0])
            self.assertIn('chown 0:0', copy)
            self.assertIn('chmod 0600', copy)
            self.assertNotIn('0644', copy)
            self.assertIn('rm -rf -- /tmp/amnezia-private.ABC123def0',
                          [c.args[0] for c in ssh.run_sudo_command.call_args_list])
            ssh.disconnect.assert_called_once()
        finally:
            if hasattr(result, 'path') and os.path.exists(result.path):
                os.remove(result.path)

    def test_cleanup_on_local_temp_or_sftp_failure(self):
        for failure in ('local_temp', 'sftp'):
            with self.subTest(failure=failure):
                result, ssh = self.run_download(failure)
                self.assertEqual(result.status_code, 500)
                self.assertIn('rm -rf -- /tmp/amnezia-private.ABC123def0',
                              [c.args[0] for c in ssh.run_sudo_command.call_args_list])
                ssh.disconnect.assert_called_once()


if __name__ == '__main__':
    unittest.main()
