"""Upgrade test: old aggregator without the shared-review marker must migrate."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from managers.smartroute_manager import (
    SMARTR_AGG_BIN,
    SMARTR_AGG_PY,
    SMARTR_AGG_SERVICE_UNIT,
    SMARTR_AGG_TIMER_UNIT,
    SMARTR_AGG_VERSION,
    SMARTR_DIR,
    build_aggregate_script,
    build_aggregate_units,
    build_aggregator_sync_script,
)

TEST_OWN = "192.0.2.0/24\n"
TEST_EXIT = "198.51.100.0/25\n"
TEST_REVIEWED = "203.0.113.0/24"
OLD_EPOCH = 1000000000
MARKER = "reviewed-v1.json"


class SmartRouteAggregatorUpgradeReviewTests(unittest.TestCase):
    def _render_sync(self):
        return (
            build_aggregator_sync_script()
            .replace(SMARTR_DIR, "smartroute")
            .replace(SMARTR_AGG_BIN, "bin/agg.sh")
            .replace(SMARTR_AGG_PY, "smartroute/aggregate.py")
            .replace(SMARTR_AGG_TIMER_UNIT, "systemd/agg.timer")
            .replace(SMARTR_AGG_SERVICE_UNIT, "systemd/agg.service")
            .replace("/run/smartroute.lock", "./smartroute.lock")
        )

    def _write_executable(self, path, text):
        path.write_text(text, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def _make_env(self, root):
        bin_dir = root / "bin"
        self._write_executable(bin_dir / "flock", "#!/bin/bash\nexit 0\n")
        self._write_executable(
            bin_dir / "systemctl",
            "#!/bin/bash\n"
            'echo "$*" >> systemctl.calls\n'
            'if [ "$1" = list-timers ]; then echo "x y"; fi\n'
            "exit 0\n",
        )
        python = Path(sys.executable).as_posix()
        self._write_executable(
            bin_dir / "python3",
            f'#!/bin/bash\nexec "{python}" "$@"\n',
        )
        return {
            **os.environ,
            "PATH": bin_dir.as_posix()
            + os.pathsep
            + os.environ.get("PATH", ""),
        }

    def _run_sync(self, script, root, env):
        bash = shutil.which("bash") or "bash"
        proc = subprocess.run(
            [bash, "-s"],
            input=script.encode("utf-8"),
            capture_output=True,
            cwd=root,
            env=env,
            timeout=120,
        )
        proc.stdout = proc.stdout.decode("utf-8", "replace")
        proc.stderr = proc.stderr.decode("utf-8", "replace")
        return proc

    def test_old_aggregator_without_review_marker_migrates_and_is_idempotent(self):
        old_aggregate = (
            "#!/usr/bin/env python3\n"
            "# legacy aggregator payload\n"
            "LEGACY_AGGREGATOR = 1\n"
        )
        old_wrapper = (
            "#!/bin/bash\n"
            "# Smart Route RU base aggregator (panel-managed): full nightly rebuild.\n"
            f"SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}\n"
        )
        units = build_aggregate_units()
        old_timer = units["timer"]
        old_service = units["service"].replace(SMARTR_AGG_BIN, "bin/agg.sh")
        reviewed_payload = json.dumps({TEST_REVIEWED: 1800000000})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bin").mkdir()
            (root / "systemd").mkdir()
            (root / "smartroute").mkdir()
            env = self._make_env(root)

            wrapper = root / "bin" / "agg.sh"
            wrapper.write_text(old_wrapper, encoding="utf-8", newline="\n")
            wrapper.chmod(0o755)
            aggregate = root / "smartroute" / "aggregate.py"
            aggregate.write_text(old_aggregate, encoding="utf-8", newline="\n")
            timer = root / "systemd" / "agg.timer"
            timer.write_text(old_timer, encoding="utf-8", newline="\n")
            service = root / "systemd" / "agg.service"
            service.write_text(old_service, encoding="utf-8", newline="\n")
            own = root / "smartroute" / "own.cidr"
            own.write_text(TEST_OWN, encoding="utf-8", newline="\n")
            forced = root / "smartroute" / "exit.cidr"
            forced.write_text(TEST_EXIT, encoding="utf-8", newline="\n")
            reviewed = root / "smartroute" / MARKER
            reviewed.write_text(reviewed_payload, encoding="utf-8", newline="\n")
            os.utime(own, (OLD_EPOCH, OLD_EPOCH))
            os.utime(forced, (OLD_EPOCH, OLD_EPOCH))

            self.assertIn(f"SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}", old_wrapper)
            self.assertNotIn(MARKER, old_aggregate)
            self.assertIn("OnCalendar=", old_timer)
            self.assertIn("ExecStart=bin/agg.sh", old_service)
            own_mtime = own.stat().st_mtime
            forced_mtime = forced.stat().st_mtime

            rendered = self._render_sync()
            first = self._run_sync(rendered, root, env)
            self.assertEqual(
                first.returncode, 0, first.stdout + first.stderr
            )
            self.assertIn("smartroute-aggregator: installed", first.stdout)
            self.assertNotIn("smartroute-aggregator: unchanged", first.stdout)

            new_aggregate = aggregate.read_text(encoding="utf-8")
            self.assertNotEqual(new_aggregate, old_aggregate)
            self.assertIn(MARKER, new_aggregate)
            compile(new_aggregate, "aggregate.py", "exec")
            new_wrapper = wrapper.read_text(encoding="utf-8")
            self.assertIn(
                f"SMARTR_AGG_VERSION={SMARTR_AGG_VERSION}", new_wrapper
            )
            self.assertIn("OnCalendar=", timer.read_text(encoding="utf-8"))
            self.assertIn(
                "ExecStart=bin/agg.sh",
                service.read_text(encoding="utf-8"),
            )

            aggregate_backups = list(
                (root / "smartroute").glob("aggregate.py.bak.*")
            )
            self.assertTrue(aggregate_backups)
            self.assertTrue(
                any(path.read_text(encoding="utf-8") == old_aggregate
                    for path in aggregate_backups)
            )
            self.assertTrue(list((root / "bin").glob("agg.sh.bak.*")))
            self.assertTrue(list((root / "systemd").glob("agg.timer.bak.*")))
            self.assertTrue(list((root / "systemd").glob("agg.service.bak.*")))

            self.assertEqual(own.read_text(encoding="utf-8"), TEST_OWN)
            self.assertEqual(forced.read_text(encoding="utf-8"), TEST_EXIT)
            self.assertEqual(own.stat().st_mtime, own_mtime)
            self.assertEqual(forced.stat().st_mtime, forced_mtime)
            self.assertEqual(
                reviewed.read_text(encoding="utf-8"), reviewed_payload
            )

            calls_path = root / "systemctl.calls"
            first_calls = calls_path.read_text(encoding="utf-8")
            self.assertIn("daemon-reload", first_calls)
            self.assertIn("enable smartroute-aggregate.service", first_calls)
            self.assertIn(
                "enable --now smartroute-aggregate.timer", first_calls
            )
            self.assertIn("restart smartroute-aggregate.timer", first_calls)
            self.assertIn(
                "list-timers smartroute-aggregate.timer", first_calls
            )

            backups_before = sorted(
                str(path.relative_to(root))
                for path in root.rglob("*.bak.*")
            )
            files_before = {
                path: path.read_bytes()
                for path in (
                    aggregate,
                    wrapper,
                    timer,
                    service,
                    own,
                    forced,
                    reviewed,
                    *aggregate_backups,
                )
            }
            second = self._run_sync(rendered, root, env)
            self.assertEqual(
                second.returncode, 0, second.stdout + second.stderr
            )
            self.assertIn("smartroute-aggregator: unchanged", second.stdout)
            self.assertNotIn("smartroute-aggregator: installed", second.stdout)
            for path, data in files_before.items():
                self.assertEqual(path.read_bytes(), data)
            self.assertEqual(
                sorted(
                    str(path.relative_to(root))
                    for path in root.rglob("*.bak.*")
                ),
                backups_before,
            )
            self.assertEqual(
                calls_path.read_text(encoding="utf-8"), first_calls
            )
            self.assertEqual(own.stat().st_mtime, own_mtime)
            self.assertEqual(forced.stat().st_mtime, forced_mtime)
            self.assertEqual(own.read_text(encoding="utf-8"), TEST_OWN)
            self.assertEqual(forced.read_text(encoding="utf-8"), TEST_EXIT)
