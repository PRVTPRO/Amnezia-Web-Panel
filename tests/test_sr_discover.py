from __future__ import annotations

import ipaddress
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
from managers.sr_review.discover import discover as DISCOVER

A = "192.0.2.0/24"
B = "198.51.100.0/24"
C = "203.0.113.0/24"


def patch_global(replace, hidden=()):
    hidden = set(hidden)
    replace(
        ipaddress.IPv4Network,
        "is_global",
        property(lambda self: str(self) not in hidden),
    )


class DiscoverTests(unittest.TestCase):
    def replace(self, obj, key, value):
        self.enterContext(patch.object(obj, key, value))

    def test_sorted_deduplicated_and_direct_exclusion(self):
        replace = self.replace
        patch_global(replace)
        rows, next_cursor = DISCOVER(
            ["192.0.2.0/25"],
            [A, B, C],
            [C, A, B, B, C, "198.51.100.0/255.255.255.0"],
        )
        assert rows == [B, C]
        assert next_cursor == 0

    def test_exact_24_only_and_no_prefix_expansion(self):
        replace = self.replace
        patch_global(replace)
        rows, next_cursor = DISCOVER(
            [],
            [B],
            ["198.51.100.0/25", "198.51.100.128/25", B, B],
        )
        assert rows == [B]
        assert next_cursor == 0

    def test_geo_requires_full_coverage(self):
        replace = self.replace
        patch_global(replace)
        assert DISCOVER([], ["192.0.2.0/25"], [A]) == ([], 0)
        assert DISCOVER([], ["198.51.100.0/25", "198.51.100.128/25"], [B]) == (
            [B],
            0,
        )
        assert DISCOVER([], [C], [A, B]) == ([], 0)
        assert DISCOVER([], [A, B, C], [A, B, C]) == ([A, B, C], 0)

    def test_direct_intersection_rejects_whole_candidate(self):
        replace = self.replace
        patch_global(replace)
        assert DISCOVER([A], [A, B], [A, B]) == ([B], 0)
        assert DISCOVER(["192.0.2.0/32"], [A, B], [A, B]) == ([B], 0)
        assert DISCOVER(["192.0.2.128/25"], [A, B], [A, B]) == ([B], 0)
        assert DISCOVER(
            ["192.0.2.0/25", "192.0.2.128/25"], [A, B], [A, B]
        ) == ([B], 0)

    def test_is_global_filter_uses_mock(self):
        replace = self.replace
        patch_global(replace, hidden={B})
        rows, next_cursor = DISCOVER([], [A, B, C], [C, B, A])
        assert rows == [A, C]
        assert next_cursor == 0

    def test_cyclic_cursor_pagination(self):
        replace = self.replace
        patch_global(replace)
        args = ([], [A, B, C], [A, B, C])
        assert DISCOVER(*args, limit=2, cursor=0) == ([A, B], 2)
        assert DISCOVER(*args, limit=2, cursor=2) == ([C], 0)
        assert DISCOVER(*args, limit=1, cursor=0) == ([A], 1)
        assert DISCOVER(*args, limit=1, cursor=1) == ([B], 2)
        assert DISCOVER(*args, limit=1, cursor=2) == ([C], 0)
        assert DISCOVER(*args, limit=1, cursor=999) == ([A], 1)
        assert DISCOVER(*args, limit=8, cursor=0) == ([A, B, C], 0)

    def test_empty_and_generator_inputs(self):
        replace = self.replace
        patch_global(replace)
        assert DISCOVER([], [], []) == ([], 0)
        assert DISCOVER([], [A], []) == ([], 0)
        assert DISCOVER([], [], [A]) == ([], 0)
        rows, next_cursor = DISCOVER(
            (item for item in [B]),
            (item for item in [A, B, C]),
            (item for item in [C, A, B]),
        )
        assert rows == [A, C]
        assert next_cursor == 0

    def test_invalid_inputs_raise(self):
        with self.assertRaises(ValueError):
            DISCOVER(["bad"], [], [])
        with self.assertRaises(ValueError):
            DISCOVER([], ["192.0.2.0/33"], [])
        with self.assertRaises(ValueError):
            DISCOVER([], [], ["192.0.2.0/33"])
        with self.assertRaises(ValueError):
            DISCOVER([], [], [], limit=0)
        with self.assertRaises(ValueError):
            DISCOVER([], [], [], cursor=-1)
        with self.assertRaises(TypeError):
            DISCOVER([], [], [], limit=True)
        with self.assertRaises(TypeError):
            DISCOVER([], [], [], cursor="0")
