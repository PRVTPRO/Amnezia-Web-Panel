import ipaddress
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
        self.enterContext(patch.object(
            ipaddress.IPv4Network, "is_global",
            property(lambda self: True)))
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
        self.assertEqual(self.publish.call_count, 3)
        self.publish.assert_called_with("first", {})

    def test_review_retry_uses_same_window_validation(self):
        self.add("one")
        self.add("two")
        jobs.initialize(self.folder)
        prefix = "192.0.2.0/24"
        (self.folder / "policy.json").write_text(
            json.dumps([[prefix, 64496, "ORG-T1-RIPE"]]))
        failed = {"value": False}

        def publish(ssh, leases):
            if ssh == "two" and not failed["value"]:
                failed["value"] = True
                raise RuntimeError("host down")

        self.publish.side_effect = publish
        with patch.object(jobs.nightly, "signals", return_value="ok") as check:
            with self.assertRaises(RuntimeError):
                self.review()
            self.review()
            self.assertEqual(check.call_count, 1)
            self.assertEqual(self.publish.call_count, 3)
            self.assertEqual(self.publish.call_args.args[0], "two")

    def test_review_republishes_when_endpoint_changes(self):
        self.add("one")
        self.servers[0].update(
            host="192.0.2.10", ssh_port=22, username="test")
        self.review()
        self.servers[0]["host"] = "192.0.2.20"
        self.review()
        self.assertEqual(self.publish.call_count, 2)

    def test_discovery_keeps_pending_on_transient_failure(self):
        self.add("one")
        jobs.initialize(self.folder)
        prefix = "192.0.2.0/24"
        other = "198.51.100.0/24"
        row = [prefix, 64496, "ORG-T1-RIPE"]
        now = int(jobs.time.time())
        jobs.nightly.save(self.folder / "report.json", {
            "checked": now - 60,
            "cursor": 0,
            "counts": {},
            "nodes": 1,
            "pending": {prefix: {"row": row, "checked": now - 60}},
            "review_only": True,
        })
        self.enterContext(patch.object(
            node, "snapshot", return_value={"203.0.113.0/24"}))
        self.enterContext(patch.object(
            scout, "geo_feed", return_value=[prefix, other]))
        self.enterContext(patch.object(
            scout, "registrations", return_value={64496}))
        self.enterContext(patch.object(
            scout, "discover", return_value=([prefix, other], 0)))

        def inspect(name, registered, fetch, timestamp):
            if name == "192.0.2.0/24":
                raise TimeoutError("source unavailable")
            return "rejected", None

        self.enterContext(patch.object(scout, "inspect", side_effect=inspect))
        jobs.run_job(self.service, self.folder, "discovery", 1800000000)
        report = json.loads((self.folder / "report.json").read_bytes())
        self.assertIn("192.0.2.0/24", report["pending"])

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

    def test_feed_requests_are_pinned_to_registry_urls(self):
        from managers.sr_review.sources import GEO_URL, DELEGATED_URL
        with patch.object(jobs.nightly.urllib.request, "build_opener") as opener:
            for url in (GEO_URL, DELEGATED_URL):
                jobs.nightly.open_source(url, 10)
                with self.assertRaises(ValueError):
                    jobs.nightly.open_source(url.replace("https:", "http:"), 10)
                with self.assertRaises(ValueError):
                    jobs.nightly.open_source(url + "/other", 10)
            self.assertEqual(opener.call_count, 2)
            with self.assertRaises(ValueError):
                opener.call_args.args[0].redirect_request(None)
