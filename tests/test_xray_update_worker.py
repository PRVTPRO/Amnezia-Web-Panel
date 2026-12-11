"""The Xray update worker must always leave a terminal operation state.

Fail-first on v1.8.21: load_data/index/get_ssh ran before the try, so a
deleted server or an unreachable host left the operation `running` forever.
"""
import unittest
from unittest import mock

import app as panel


class XrayUpdateWorkerTests(unittest.IsolatedAsyncioTestCase):
    async def run_worker(self, data, server_id=0, server_uid=None,
                         get_ssh_error=None):
        op = {'id': 'op1'}
        if server_uid is not None:
            op['server_uid'] = server_uid
        finished = []
        ssh = mock.Mock()
        get_ssh = (mock.Mock(side_effect=get_ssh_error) if get_ssh_error
                   else mock.Mock(return_value=ssh))
        with mock.patch.object(panel, 'load_data', return_value=data), \
                mock.patch.object(panel, 'op_log'), \
                mock.patch.object(panel, 'op_finish',
                                  side_effect=lambda operation, status, **kw:
                                  finished.append((status, kw))), \
                mock.patch.object(panel, 'get_ssh', get_ssh):
            await panel._run_xray_update(op, server_id, 'xray', None)
        return finished, get_ssh, ssh

    async def test_missing_server_finishes_the_operation_as_failed(self):
        finished, get_ssh, ssh = await self.run_worker({'servers': []})
        self.assertEqual(finished[0][0], 'failed')
        get_ssh.assert_not_called()
        ssh.disconnect.assert_not_called()

    async def test_identity_mismatch_does_not_touch_another_server(self):
        finished, get_ssh, ssh = await self.run_worker(
            {'servers': [{'uid': 'other'}]}, server_uid='expected')
        self.assertEqual(finished[0][0], 'failed')
        self.assertIn('identity', finished[0][1]['error']['message'])
        get_ssh.assert_not_called()
        ssh.disconnect.assert_not_called()

    async def test_ssh_failure_still_finishes_the_operation(self):
        finished, _get_ssh, _ssh = await self.run_worker(
            {'servers': [{'uid': 'u1'}]}, server_uid='u1',
            get_ssh_error=RuntimeError('unreachable'))
        self.assertEqual(finished[0][0], 'failed')


if __name__ == '__main__':
    unittest.main()
