import base64
import hashlib
import unittest
from unittest.mock import Mock, patch
from io import BytesIO

import diagnostics_transfer as transfer


class RelayTests(unittest.TestCase):
    directory = '/tmp/amnezia-diag-install-1234567890abcdef'

    def test_only_verified_archive_can_reach_ssh(self):
        ssh = Mock()
        ssh.run_command.return_value = ('x86_64', '', 0)
        with patch.object(transfer.urllib.request, 'urlopen', return_value=BytesIO(b'test')):
            with self.assertRaises(ValueError):
                transfer.relay_download(ssh, self.directory, 30)
        ssh.upload_file_sudo.assert_not_called()
        checksum = hashlib.sha256(b'test').hexdigest()
        with patch.object(transfer.urllib.request, 'urlopen', return_value=BytesIO(b'test')), \
                patch.object(transfer, '_SHA256', checksum):
            transfer.relay_download(ssh, self.directory, 30)
        ssh.upload_file_sudo.assert_called_once_with(base64.b64encode(b'test').decode(),
                                                     self.directory + '/speedtest.tgz.b64')
        self.assertIn(checksum, ssh.run_sudo_command.call_args.args[0])

    def test_invalid_path_and_unsupported_architecture(self):
        ssh = Mock()
        with self.assertRaises(ValueError):
            transfer.relay_download(ssh, '/tmp', 10)
        ssh.run_command.return_value = ('arm64', '', 0)
        with self.assertRaises(RuntimeError):
            transfer.relay_download(ssh, self.directory, 10)
        ssh.upload_file_sudo.assert_not_called()
