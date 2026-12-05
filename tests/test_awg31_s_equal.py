"""S1-S4 у новых инсталляций AWG 3.1 должны быть равны.

Документация AmneziaWG при включённом RandomTrailers рекомендует одинаковые
размеры S1-S4: при разных размерах пакет, добитый до одного из них, можно
принять за пакет другого типа. Тест фиксирует, что generate_awg_params(awg3=True)
берёт один скаляр на все четыре поля, а AWG 2.0 и legacy остаются независимыми.
"""

import random
import unittest
from unittest import mock

from managers.awg_manager import AWG3_MIN_JUNK_SIZE, generate_awg_params


S_KEYS = (
    'init_packet_junk_size',
    'response_packet_junk_size',
    'cookie_reply_packet_junk_size',
    'transport_packet_junk_size',
)
S_MIN, S_MAX = AWG3_MIN_JUNK_SIZE, 50


def s_values(params):
    return [int(params[key]) for key in S_KEYS]


class Awg31EqualJunkSizeTests(unittest.TestCase):
    def test_one_scalar_for_all_four_s_over_100_runs(self):
        for _ in range(100):
            params = generate_awg_params(awg3=True)
            values = s_values(params)
            self.assertEqual(len(set(values)), 1, values)
            self.assertGreaterEqual(values[0], S_MIN)
            self.assertLessEqual(values[0], S_MAX)
            # Поля остаются строками конфига.
            for key in S_KEYS:
                self.assertIsInstance(params[key], str)

    def test_exactly_one_sized_draw_for_awg3(self):
        """Один вызов randint на диапазоне S означает общий скаляр."""
        counts = []
        for _ in range(100):
            counts.append(self._count_s_draws(awg3=True))
        self.assertEqual(counts, [1] * 100)

    def test_four_draws_without_awg3(self):
        """Без awg3 размеры S не связываются: четыре независимых вызова."""
        counts = []
        for _ in range(100):
            counts.append(self._count_s_draws(awg3=False))
        self.assertEqual(counts, [4] * 100)

    def _count_s_draws(self, awg3, use_ranges=False):
        real_randint = random.randint
        seen = []

        def fake_randint(lo, hi):
            if (lo, hi) == (S_MIN if awg3 else 10, S_MAX):
                seen.append(1)
                # Разные значения на каждый вызов: если бы код копировал
                # одно значение, тест на неравенство это увидел.
                return lo + (len(seen) - 1) % (hi - lo + 1)
            return real_randint(lo, hi)

        with mock.patch.object(random, 'randint', fake_randint):
            params = generate_awg_params(use_ranges=use_ranges, awg3=awg3)
        self.assertEqual(len(seen), 1 if awg3 else 4)
        if awg3:
            self.assertEqual(len(set(s_values(params))), 1)
        else:
            self.assertEqual(len(set(s_values(params))), 4)
        return len(seen)


class Awg2JunkSizeIndependenceTests(unittest.TestCase):
    def test_plain_awg2_runs_are_not_forced_equal(self):
        """Реальный ГПСЧ: хотя бы в одном из 100 прогонов S различаются.

        Вероятность случайного совпадения всех четырёх S в каждом прогоне
        порядка (1/41)^3, поэтому провал здесь означает именно принудительное
        равенство в коде, а не невезение.
        """
        unequal = 0
        for _ in range(100):
            if len(set(s_values(generate_awg_params()))) > 1:
                unequal += 1
        self.assertGreater(unequal, 0)

    def test_awg2_range_runs_are_not_forced_equal(self):
        unequal = 0
        for _ in range(100):
            params = generate_awg_params(use_ranges=True)
            if len(set(s_values(params))) > 1:
                unequal += 1
        self.assertGreater(unequal, 0)

    def test_awg2_range_values_stay_in_10_50(self):
        for _ in range(100):
            for value in s_values(generate_awg_params(use_ranges=True)):
                self.assertGreaterEqual(value, 10)
                self.assertLessEqual(value, S_MAX)


if __name__ == '__main__':
    unittest.main()
