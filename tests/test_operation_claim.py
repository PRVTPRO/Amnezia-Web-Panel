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
        panel._AUX_OPS.clear()
        for state in (panel._INSTALL_OPS, panel._INSTALL_ACTIVE,
                      panel._awg_plugin_ops, panel._awg_plugin_active,
                      panel._AUX_OPS):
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

    def test_every_flow_claims_the_same_server(self):
        # RKN, WARP, Smart Route and protocol installs share the claim now.
        op, error = panel._claim_install_operation(0, 'rknblock', 9)
        self.assertIsNone(error)
        for flow in ('warp', 'warp_import', 'smartroute', 'protocol', 'xray_update'):
            claimed, refused = panel._claim_install_operation(0, flow, 10)
            self.assertIsNone(claimed, flow)
            self.assertEqual(refused, 'operation_in_progress', flow)
        self.finish(op)

    def test_aux_reservation_is_mutually_exclusive_with_a_claim(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        self.assertTrue(token)
        claimed, refused = panel._claim_install_operation(0, 'rknblock', 9)
        self.assertIsNone(claimed)
        self.assertEqual(refused, 'operation_in_progress')
        panel._aux_release(0, token)
        claimed, refused = panel._claim_install_operation(0, 'rknblock', 9)
        self.assertIsNone(refused)
        self.finish(claimed)

    def test_claim_blocks_a_second_aux_reservation(self):
        op, _error = panel._claim_install_operation(0, 'warp', 7)
        self.assertIsNone(panel._aux_reserve(0, 'ingress_recreate'))
        self.finish(op)
        token = panel._aux_reserve(0, 'ingress_recreate')
        self.assertTrue(token)
        panel._aux_release(0, token)

    def test_aux_reservation_is_visible_to_install_running(self):
        token = panel._aux_reserve(0, 'docker_ipv6')
        self.assertTrue(panel._install_running(0))
        panel._aux_release(0, token)
        self.assertFalse(panel._install_running(0))

    def test_failed_aux_reservation_cannot_release_the_holder(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        self.assertIsNone(panel._aux_reserve(0, 'ipv4_egress'))
        panel._aux_release(0, None)  # a request that did not reserve
        self.assertTrue(panel._install_running(0))
        panel._aux_release(0, token)
        self.assertFalse(panel._install_running(0))

    def test_aux_release_requires_the_owner_token(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        panel._aux_release(0, 'another-requests-token')
        self.assertTrue(panel._install_running(0))
        panel._aux_release(0, token)

    def test_every_op_creating_flow_claims_the_same_lock(self):
        # RKN, WARP, WARP import and Smart Route used to call op_create
        # directly; each pair must now be mutually exclusive.
        flows = ('rknblock', 'warp', 'warp_import', 'smartroute')
        for flow in flows:
            op, error = panel._claim_install_operation(0, flow, 10)
            self.assertIsNone(error, flow)
            for other in flows:
                self.assertEqual(
                    panel._claim_install_operation(0, other, 10)[1],
                    'operation_in_progress', (flow, other))
            self.finish(op)

    def test_aux_operation_blocks_a_claim(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        self.assertTrue(token)
        try:
            op, error = panel._claim_install_operation(0, 'protocol', 10)
            self.assertIsNone(op)
            self.assertEqual(error, 'operation_in_progress')
        finally:
            panel._aux_release(0, token)
        op, error = panel._claim_install_operation(0, 'protocol', 10)
        self.assertIsNone(error)
        self.finish(op)

    def test_claim_blocks_an_aux_operation(self):
        op, _error = panel._claim_install_operation(0, 'rknblock', 10)
        self.assertIsNone(panel._aux_reserve(0, 'ingress_recreate'))
        self.finish(op)
        token = panel._aux_reserve(0, 'ingress_recreate')
        self.assertTrue(token)
        panel._aux_release(0, token)

    def test_instance_ipv6_recreate_claims_the_server(self):
        # api_instance_ipv6 creates a background operation too: without the
        # aux claim an install could start during the container rebuild.
        import ast
        import inspect
        source = inspect.getsource(panel.api_instance_ipv6)
        tree = ast.parse(source)
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertIn('_aux_reserve', calls)
        self.assertIn('_aux_release', calls)

    def test_aux_reservations_are_per_server(self):
        token = panel._aux_reserve(0, 'ipv4_egress')
        self.assertTrue(token)
        other = panel._aux_reserve(1, 'ipv4_egress')
        self.assertTrue(other)
        panel._aux_release(1, other)
        panel._aux_release(0, token)


if __name__ == '__main__':
    unittest.main()
