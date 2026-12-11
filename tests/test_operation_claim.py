"""One atomic claim per server: the check and the reservation cannot interleave."""
import os
import shutil
import tempfile
import threading
import unittest

import app as panel


class OperationClaimTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._data_file = panel.DATA_FILE
        panel.DATA_FILE = os.path.join(self.tmp, 'data.json')
        self.addCleanup(setattr, panel, 'DATA_FILE', self._data_file)
        panel._INSTALL_OPS.clear()
        panel._INSTALL_ACTIVE.clear()
        panel._INSTALL_OPS_LOADED['done'] = False
        panel._awg_plugin_ops.clear()
        panel._awg_plugin_active.clear()
        panel._awg_plugin_loaded['done'] = True
        for state in (panel._INSTALL_OPS, panel._INSTALL_ACTIVE,
                      panel._awg_plugin_ops, panel._awg_plugin_active):
            self.addCleanup(state.clear)

    def finish(self, op):
        panel.op_finish(op, 'success', result={})

    def drop_awg(self, op):
        with panel._awg_plugin_lock:
            panel._awg_plugin_ops.pop(op['id'], None)
            panel._awg_plugin_active.pop((op['server_id'], op['component']), None)

    def test_only_one_of_many_parallel_claims_wins(self):
        results = []
        barrier = threading.Barrier(8)

        def worker(index):
            barrier.wait()
            results.append(panel._claim_install_operation(
                0, 'protocol', 10, protocol=f'awg{index}'))

        threads = [threading.Thread(target=worker, args=(index,))
                   for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        claimed = [op for op, error in results if op]
        refused = [error for op, error in results if error]
        self.assertEqual(len(claimed), 1)
        self.assertEqual(refused, ['operation_in_progress'] * 7)
        self.finish(claimed[0])

    def test_flows_are_mutually_exclusive(self):
        op, error = panel._claim_install_operation(
            0, 'protocol', 10, protocol='awg')
        self.assertIsNone(error)
        self.assertEqual(
            panel._claim_install_operation(0, 'xray_update', 10,
                                           protocol='xray')[1],
            'operation_in_progress')
        self.assertEqual(
            panel._claim_awg_plugin_operation(0, 'kernel_module', 10)[1],
            'operation_in_progress')
        self.finish(op)

    def test_awg_claim_registers_in_its_own_registry(self):
        op, error = panel._claim_awg_plugin_operation(0, 'kernel_module', 10)
        self.assertIsNone(error)
        self.assertIn(op['id'], panel._awg_plugin_ops)
        self.assertEqual(panel._awg_plugin_active[(0, 'kernel_module')], op['id'])
        self.drop_awg(op)

    def test_different_servers_are_independent(self):
        first, first_error = panel._claim_install_operation(0, 'protocol', 10)
        second, second_error = panel._claim_install_operation(1, 'protocol', 10)
        self.assertIsNone(first_error)
        self.assertIsNone(second_error)
        self.finish(first)
        self.finish(second)

    def test_install_and_awg_claims_do_not_both_win(self):
        results = []
        barrier = threading.Barrier(2)

        def claim_install():
            barrier.wait()
            results.append(('install',) + panel._claim_install_operation(
                0, 'protocol', 10))

        def claim_awg():
            barrier.wait()
            results.append(('awg',) + panel._claim_awg_plugin_operation(
                0, 'kernel_module', 10))

        threads = [threading.Thread(target=claim_install),
                   threading.Thread(target=claim_awg)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        winners = [entry for entry in results if entry[1]]
        self.assertEqual(len(winners), 1)
        kind, op, _error = winners[0]
        if kind == 'awg':
            self.drop_awg(op)
        else:
            self.finish(op)

    def test_finished_operation_frees_the_server(self):
        op, _error = panel._claim_install_operation(0, 'protocol', 10)
        self.finish(op)
        again, error = panel._claim_install_operation(0, 'protocol', 10)
        self.assertIsNone(error)
        self.finish(again)


if __name__ == '__main__':
    unittest.main()
