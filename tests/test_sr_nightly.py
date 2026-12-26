import ipaddress
import json

import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path

from managers.sr_review import nightly as sr


POLICY = [["192.0.2.0/24", 64496, "ORG-AA1-RIPE"]]


class NightlyTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(
            ipaddress.IPv4Network, "is_global",
            property(lambda self: True)))

    def replace(self, obj, key, value):
        self.enterContext(patch.object(obj, key, value))

    def test_ttl_and_revocation(self):
        replace = self.replace
        replace(sr, "signals", lambda *args: "ok")
        now = 1000000
        expected = [POLICY[0][0]]
        out, state = sr.evaluate(POLICY, {}, True, now=now)
        assert out == expected

        def offline(*args):
            raise TimeoutError

        replace(sr, "signals", offline)
        out, cached = sr.evaluate(POLICY, state, True, now=now + 86400)
        assert out == expected
        for when in (now - 1, now + sr.TTL):
            assert sr.evaluate(POLICY, cached, True, now=when)[0] == []
        assert sr.evaluate(POLICY, {}, True, now=now)[0] == []
        changed = [[*POLICY[0][:2], "ORG-BB2-RIPE"]]
        assert sr.evaluate(changed, state, False, now=now)[0] == []
        replace(sr, "signals", lambda *args: "rejected")
        out, denied = sr.evaluate(POLICY, state, True, now=now+1)
        assert out == []
        assert sr.evaluate(POLICY, denied, False, now=now+2)[0] == []

    def test_routing_status(self):
        replace = self.replace
        replace(sr, "check", lambda *args: "ok")
        data = {"resource": POLICY[0][0], "more_specifics": [],
                "origins": [{"origin": 64496, "route_objects": ["RIPE"]}],
                "query_time": "2026-01-01T00:00:00"}
        fetch = lambda url: {"status": "ok", "data": data}
        now = 1767225600
        assert sr.signals(*POLICY[0], fetch, now) == "ok"
        with self.assertRaises(ValueError):
            sr.signals(*POLICY[0], fetch, now + 90000)
        data["more_specifics"] = ["192.0.2.0/25"]
        assert sr.signals(*POLICY[0], fetch, now) == "rejected"
        data["more_specifics"] = []
        data["origins"][0]["origin"] += 1
        assert sr.signals(*POLICY[0], fetch, now) == "rejected"

    def test_atomic_state(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        path = tmp_path / "state.json"
        sr.save(path, {"a": 1})
        sr.save(path, {"a": 2})
        assert json.loads(path.read_text()) == {"a": 2}
        assert json.loads(next(tmp_path.glob("state.json.bak.*")).read_text()) == {"a": 1}

    def test_policy_bounds(self):
        assert sr.evaluate([], {}, True) == ([], {})
        for invalid in [None, POLICY*2, [["192.0.2.0/23", 64496, "ORG-AA1-RIPE"]]]:
            with self.assertRaises(ValueError):
                sr.validate(invalid)
        with patch.object(
                ipaddress.IPv4Network, "is_global",
                property(lambda self: False)):
            with self.assertRaises(ValueError):
                sr.validate(POLICY)
