"""The client MTU has to leave room for what obfuscation adds to every packet.

A WireGuard data packet on the wire is the client payload plus 60 bytes of
IP/UDP/WireGuard headers. AWG adds S4 on top, and AWG 3.x adds a random
ContentPaddingAddition as well. The old fixed default of 1376 predates
ContentPaddingAddition: with it, the largest packets of a 3.x tunnel do not
fit a plain 1500-byte link, which shows up as "connects fine, transfers
stall" rather than as an outage.
"""
import random
import unittest

from managers.awg_manager import (
    AWG_DEFAULTS,
    DEFAULT_LINK_MTU,
    MIN_CLIENT_MTU,
    MTUBudgetError,
    WG_TRANSPORT_OVERHEAD,
    _link_budget,
    _param_max,
    generate_awg_params,
    mtu_or_fail,
    safe_client_mtu,
    transport_overhead,
)


class ParamMaxTests(unittest.TestCase):
    """Obfuscation sizes are either a number or a "min-max" range."""

    def test_plain_number(self):
        self.assertEqual(_param_max('40'), 40)

    def test_range_takes_the_upper_end(self):
        self.assertEqual(_param_max('8-54'), 54)

    def test_blank_and_garbage_cost_nothing(self):
        for value in ('', None, '   ', 'on', 'a-b'):
            self.assertEqual(_param_max(value), 0, value)


class TransportOverheadTests(unittest.TestCase):
    def test_bare_wireguard(self):
        self.assertEqual(transport_overhead({}), WG_TRANSPORT_OVERHEAD)

    def test_s4_counts(self):
        self.assertEqual(transport_overhead({'transport_packet_junk_size': '40'}),
                         WG_TRANSPORT_OVERHEAD + 40)

    def test_padding_counts_at_its_maximum(self):
        # A range that is only sometimes large is exactly the case that makes
        # the failure intermittent, so budget for its top.
        params = {'transport_packet_junk_size': '40', 'content_padding_addition': '8-54'}
        self.assertEqual(transport_overhead(params), WG_TRANSPORT_OVERHEAD + 40 + 54)

    def test_handshake_sizes_do_not_count(self):
        # S1-S3 and the junk packets travel in their own packets.
        params = {'init_packet_junk_size': '43', 'response_packet_junk_size': '45',
                  'cookie_reply_packet_junk_size': '39', 'junk_packet_count': '9'}
        self.assertEqual(transport_overhead(params), WG_TRANSPORT_OVERHEAD)


class LinkBudgetTests(unittest.TestCase):
    """The link MTU is only trusted when it is a positive number.

    ``0``, a negative value, a bool and unparseable junk all mean "the real
    path is unknown": the arithmetic keeps the historical 1500, but the result
    must never be compared against a nonexistent limit.
    """

    def test_none_is_unknown(self):
        self.assertEqual(_link_budget(None), (DEFAULT_LINK_MTU, False))

    def test_zero_is_unknown(self):
        self.assertEqual(_link_budget(0), (DEFAULT_LINK_MTU, False))
        self.assertEqual(_link_budget('0'), (DEFAULT_LINK_MTU, False))

    def test_negative_is_unknown(self):
        self.assertEqual(_link_budget(-1400), (DEFAULT_LINK_MTU, False))
        self.assertEqual(_link_budget('-1'), (DEFAULT_LINK_MTU, False))

    def test_bool_is_unknown(self):
        # bool is an int subclass: True would otherwise pass for a 1-byte link.
        self.assertEqual(_link_budget(False), (DEFAULT_LINK_MTU, False))
        self.assertEqual(_link_budget(True), (DEFAULT_LINK_MTU, False))

    def test_garbage_is_unknown(self):
        for value in ('nonsense', '', '  ', '1456.0', object(), float('inf'),
                      float('-inf'), float('nan')):
            self.assertEqual(_link_budget(value), (DEFAULT_LINK_MTU, False),
                             repr(value))

    def test_jumbo_link_stays_valid(self):
        # Верхний потолок сюда не добавляем: jumbo-линк - законный ввод.
        self.assertEqual(_link_budget(9000), (9000, True))

    def test_valid_link_is_known(self):
        self.assertEqual(_link_budget(1456), (1456, True))
        self.assertEqual(_link_budget('1456'), (1456, True))


class SafeClientMtuTests(unittest.TestCase):
    def test_worst_case_packet_fits_the_link(self):
        params = {'transport_packet_junk_size': '40', 'content_padding_addition': '8-54'}
        mtu = safe_client_mtu(params)['mtu']
        self.assertLessEqual(mtu + transport_overhead(params), DEFAULT_LINK_MTU)

    def test_honours_a_smaller_link(self):
        # Провайдер, туннелирующий клиентский трафик, отдаёт меньше 1500.
        params = {'transport_packet_junk_size': '40'}
        self.assertEqual(safe_client_mtu(params, 1456)['mtu'], 1356)

    def test_never_goes_below_the_ipv6_floor(self):
        params = {'transport_packet_junk_size': '400', 'content_padding_addition': '100-400'}
        self.assertEqual(safe_client_mtu(params)['mtu'], MIN_CLIENT_MTU)

    def test_unparseable_link_falls_back_to_the_default(self):
        self.assertEqual(safe_client_mtu({}, 'nonsense')['mtu'],
                         DEFAULT_LINK_MTU - WG_TRANSPORT_OVERHEAD)


class UnfeasibleClientMtuTests(unittest.TestCase):
    """Известный линк, не несущий пол IPv6, сообщается, а не зажимается.

    Старый ``max(MIN_CLIENT_MTU, ...)`` превращал 1456 - 182 = 1274 в молчаливые
    1280: конфиг писался, и падали только самые крупные пакеты, что выглядит
    как «подключается, объёмная передача встаёт».
    """

    def setUp(self):
        self.params = {'transport_packet_junk_size': '50',
                       'content_padding_addition': '0-72'}

    def test_overhead_is_60_plus_s4_plus_cpa_max(self):
        self.assertEqual(transport_overhead(self.params),
                         WG_TRANSPORT_OVERHEAD + 50 + 72)

    def test_known_link_below_the_floor_is_unfeasible(self):
        budget = safe_client_mtu(self.params, 1456)
        self.assertFalse(budget['feasible'])
        self.assertIsNone(budget['mtu'])
        self.assertEqual(budget['link'], 1456)
        self.assertEqual(budget['overhead'], 182)
        self.assertEqual(budget['deficit'], 6)
        self.assertTrue(budget['suggestions'])

    def test_known_link_that_fits_is_feasible(self):
        budget = safe_client_mtu(self.params, 1462)
        self.assertTrue(budget['feasible'])
        self.assertEqual(budget['mtu'], 1462 - 182)
        self.assertEqual(budget['deficit'], 0)

    def test_unknown_link_is_conservative_not_unfeasible(self):
        # Реальный путь неизвестен, значит установку блокировать нельзя:
        # ответ - консервативный бюджет по умолчанию с полом 1280.
        budget = safe_client_mtu(self.params)
        self.assertTrue(budget['feasible'])
        self.assertEqual(budget['mtu'], DEFAULT_LINK_MTU - 182)
        self.assertFalse(budget['link_known'])

    def test_unknown_link_with_huge_overhead_still_feasible(self):
        params = {'transport_packet_junk_size': '400',
                  'content_padding_addition': '100-400'}
        budget = safe_client_mtu(params)
        self.assertTrue(budget['feasible'])
        self.assertEqual(budget['mtu'], MIN_CLIENT_MTU)


class MtuOrFailTests(unittest.TestCase):
    """The guard every config writer has to go through.

    A budget with ``feasible=False`` or ``mtu=None`` must stop the write with
    a message an operator can act on - never turn into ``MTU = None``.
    """

    def setUp(self):
        self.params = {'transport_packet_junk_size': '50',
                       'content_padding_addition': '0-72'}

    def test_feasible_budget_returns_an_int(self):
        self.assertEqual(mtu_or_fail({'feasible': True, 'mtu': 1356}), 1356)
        self.assertEqual(mtu_or_fail({'feasible': True, 'mtu': '1356'}), 1356)

    def test_unfeasible_budget_raises_with_link_details(self):
        budget = safe_client_mtu(self.params, 1456)
        with self.assertRaises(MTUBudgetError) as ctx:
            mtu_or_fail(budget)
        err = ctx.exception
        self.assertIsInstance(err, RuntimeError)
        self.assertEqual(err.code, 'mtu_unfeasible')
        self.assertIn('link=1456', str(err))
        self.assertIn('overhead=182', str(err))
        self.assertIn('deficit=6', str(err))
        self.assertEqual(err.budget['link'], 1456)
        self.assertEqual(err.budget['deficit'], 6)

    def test_none_mtu_raises_even_when_the_flag_lies(self):
        with self.assertRaises(MTUBudgetError):
            mtu_or_fail({'feasible': True, 'mtu': None, 'link': 1400,
                         'overhead': 200, 'deficit': 80})
        with self.assertRaises(MTUBudgetError):
            mtu_or_fail({'feasible': False, 'mtu': 1400, 'link': 1400,
                         'overhead': 200, 'deficit': 80})

    def test_empty_budget_raises_instead_of_keyerror(self):
        with self.assertRaises(MTUBudgetError):
            mtu_or_fail({})
        with self.assertRaises(MTUBudgetError):
            mtu_or_fail(None)


class InstallMtuGuardTests(unittest.TestCase):
    """install_protocol must stop before touching the host."""

    def test_unfeasible_budget_stops_before_any_ssh(self):
        from unittest import mock

        from managers.awg_manager import AWGManager

        ssh = mock.Mock()
        manager = AWGManager(ssh)
        budget = {'feasible': False, 'mtu': None, 'link': 1456,
                  'link_known': True, 'overhead': 182, 'deficit': 6,
                  'suggestions': []}
        with mock.patch('managers.awg_manager.safe_client_mtu',
                        return_value=budget), \
                mock.patch.object(manager, '_configure_container') as configure, \
                mock.patch.object(manager, 'remove_container') as remove, \
                mock.patch.object(manager, '_backup_container_state') as backup, \
                mock.patch.object(manager, 'install_docker') as install_docker, \
                mock.patch.object(manager, 'prepare_host') as prepare_host:
            with self.assertRaises(MTUBudgetError):
                manager.install_protocol('awg2')
        self.assertFalse(configure.called)
        self.assertFalse(remove.called)
        self.assertFalse(backup.called)
        self.assertFalse(install_docker.called)
        self.assertFalse(prepare_host.called)
        self.assertFalse(ssh.run_sudo_command.called)
        self.assertFalse(ssh.run_command.called)
        self.assertFalse(ssh.upload_file_sudo.called)


class GeneratedDefaultsTests(unittest.TestCase):
    """What a fresh install would pick, per protocol generation."""

    def setUp(self):
        # The generator draws random sizes; an unlucky draw made
        # test_awg3_default_would_not_fit_a_standard_link fail about one run
        # in ten. Pin the sequence so the suite is deterministic.
        self._saved_state = random.getstate()
        random.seed('awg-mtu-budget')

    def tearDown(self):
        random.setstate(self._saved_state)

    def test_awg3_default_would_not_fit_a_standard_link(self):
        params = generate_awg_params(awg3=True)
        oversized = int(AWG_DEFAULTS['mtu']) + transport_overhead(params)
        self.assertGreater(oversized, DEFAULT_LINK_MTU,
                           'AWG 3.x padding is what makes the old default unsafe')

    def test_derived_default_fits_for_every_generation(self):
        for label, params in (
            ('awg_legacy', generate_awg_params()),
            ('awg2', generate_awg_params(use_ranges=True)),
            ('awg3', generate_awg_params(awg3=True)),
        ):
            with self.subTest(label):
                mtu = safe_client_mtu(params)['mtu']
                self.assertLessEqual(mtu + transport_overhead(params), DEFAULT_LINK_MTU)
                self.assertGreaterEqual(mtu, MIN_CLIENT_MTU)


class JunkPacketCountTests(unittest.TestCase):
    """The official amneziawg-go README recommends Jc 4-12."""

    def test_jc_stays_in_the_recommended_band(self):
        for label, params in (
            ('awg_legacy', generate_awg_params()),
            ('awg2', generate_awg_params(use_ranges=True)),
            ('awg3', generate_awg_params(awg3=True)),
        ):
            with self.subTest(label):
                self.assertGreaterEqual(int(params['junk_packet_count']), 4)
                self.assertLessEqual(int(params['junk_packet_count']), 12)

    def test_jmin_jmax_stay_consistent(self):
        params = generate_awg_params(awg3=True)
        jmin = int(params['junk_packet_min_size'])
        jmax = int(params['junk_packet_max_size'])
        self.assertLessEqual(jmin, jmax)


if __name__ == '__main__':
    unittest.main()
