import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from managers.sr_review import scheduler as jobs
from managers.sr_review import inventory, node, scout
from managers import smartroute_manager as sr


class SharedReviewTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory())) / "state"
        self.servers = []
        self.service = SimpleNamespace(
            load_data=lambda: {"servers": self.servers},
            get_ssh=lambda server: server["uid"],
        )
        self.publish = self.enterContext(patch.object(node, "publish"))

    def review(self, now=1800000000):
        jobs.run_job(self.service, self.folder, "review", now)

    def add(self, uid, **settings):
        self.servers.append({"uid": uid, "smartroute": {"installed": True, **settings}})

    def test_existing_without_split_and_new_install_no_target_list(self):
        self.add("disabled", enabled=False)
        self.add("removed", installed=False)
        self.review()
        self.assertFalse(self.folder.exists())
        self.add("old")
        self.review()
        self.publish.assert_called_once_with("old", {})
        self.assertEqual(json.loads((self.folder / "policy.json").read_bytes()), [])
        self.assertEqual(json.loads((self.folder / "verified.json").read_bytes()), {})
        self.review()
        self.publish.assert_called_once()
        self.add("new", enabled=True)
        self.review()
        self.publish.assert_called_with("new", {})
        self.servers[-1]["smartroute"]["enabled"] = False
        self.review()
        self.publish.assert_called_with("old", {})

    def test_failure_does_not_skip_other_hosts_or_complete_window(self):
        self.add("first")
        self.add("second")
        self.publish.side_effect = [TimeoutError, None]
        with self.assertLogs(jobs.log, level="WARNING"), self.assertRaises(RuntimeError):
            self.review()
        self.publish.assert_called_with("second", {})
        self.publish.side_effect = None
        self.review()
        self.review()
        self.assertEqual(self.publish.call_count, 4)

    def test_validate_only_once_and_revoke(self):
        self.add("one")
        self.add("two")
        jobs.initialize(self.folder)
        prefix = "192.0.2.0/24"
        (self.folder / "policy.json").write_text(json.dumps([[prefix, 64496, "ORG-T1-RIPE"]]))
        with patch.object(jobs.nightly, "signals", return_value="ok") as check:
            self.review()
            check.assert_called_once()
            self.assertIn(prefix, self.publish.call_args.args[1])
            check.return_value = "rejected"
            self.review(1800086400)
            self.publish.assert_called_with("two", {})

    def test_discovery_uses_snapshots_but_cannot_approve(self):
        self.add("first")
        self.add("second")
        prefix = "192.0.2.0/24"
        row = [prefix, 64496, "ORG-T1-RIPE"]
        snapshot = self.enterContext(patch.object(node, "snapshot", return_value={"198.51.100.0/24"}))
        self.enterContext(patch.object(scout, "geo_feed", return_value=[prefix]))
        self.enterContext(patch.object(scout, "registrations", return_value={64496}))
        self.enterContext(patch.object(scout, "discover", return_value=([prefix], 0)))
        self.enterContext(patch.object(scout, "inspect", return_value=("review", row)))
        for _ in range(2):
            jobs.run_job(self.service, self.folder, "discovery", 1800000000)
        report = json.loads((self.folder / "report.json").read_bytes())
        self.assertEqual(report["pending"][prefix]["row"], row)
        self.assertTrue(report["review_only"])
        self.assertEqual(snapshot.call_count, 2)
        self.assertEqual(json.loads((self.folder / "policy.json").read_bytes()), [])
        self.publish.assert_not_called()

    def test_snapshot_must_be_complete(self):
        raw = "192.0.2.0/24\n"
        self.assertEqual(inventory._parse_snapshot(raw + inventory._END_MARKER, 0),
                         {"192.0.2.0/24"})
        with self.assertRaises(ValueError):
            inventory._parse_snapshot(raw, 0)

    def test_custom_data_location(self):
        self.enterContext(patch.object(sr, "_review_folder", None))
        self.enterContext(patch.object(jobs, "_folder", None))
        with patch.dict(jobs.os.environ, {"SMARTR_REVIEW_DIR": ""}):
            jobs.configure(self.folder / "custom.json")
        self.assertEqual(sr._review_folder, self.folder / "custom.json.smartroute")
        self.assertEqual(sr._review_folder, jobs._folder)
