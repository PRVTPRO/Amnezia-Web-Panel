from __future__ import annotations

import ipaddress
import json
import runpy
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path

import managers.smartroute_manager as sr

TEST_A = "192.0.2.0/24"
TEST_B = "198.51.100.0/24"
TEST_C = "203.0.113.0/24"
FORCED_C = "203.0.113.0/25"
REVIEW_FILE = "reviewed-v1.json"


def mock_global(replace):
    replace(
        ipaddress.IPv4Network,
        "is_global",
        property(lambda self: True),
    )


def run_bash(snippet, cwd=None):
    bash = shutil.which("bash")
    assert bash is not None
    return subprocess.run(
        [bash, "-e", "-c", snippet],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )


def write_verified(path, rows):
    path.write_text(json.dumps(rows), encoding="utf-8")
    return path


def prepare_root(root, *, exit_cidr="", reviewed=None):
    root.mkdir(parents=True, exist_ok=True)
    (root / "sources").mkdir()
    (root / "asn.d").mkdir()
    (root / "sources" / "ripe-delegated.cidr").write_text(
        TEST_A + "\n", encoding="utf-8"
    )
    (root / "asn.d" / "AS64500.cidr").write_text(
        TEST_B + "\n", encoding="utf-8"
    )
    (root / "own.cidr").write_text("", encoding="utf-8")
    (root / "exit.cidr").write_text(exit_cidr, encoding="utf-8")
    if reviewed is not None:
        if isinstance(reviewed, str):
            (root / REVIEW_FILE).write_text(reviewed, encoding="utf-8")
        else:
            (root / REVIEW_FILE).write_text(
                json.dumps(reviewed), encoding="utf-8"
            )
    return root


def write_generated_aggregate(root, replace):
    replace(sr, "SMARTR_MIN_PREFIXES", 1)
    payload = sr.build_aggregate_py()
    aggregate = root / "aggregate.py"
    aggregate.write_text(payload, encoding="utf-8")
    return aggregate


def run_generated_build(self, replace, aggregate, root):
    replace(
        sys, "argv", [str(aggregate), "--build", "--root", str(root)]
    )
    with self.assertRaises(SystemExit) as caught:
        runpy.run_path(str(aggregate), run_name="__main__")
    assert caught.exception.code in (0, None)


def read_lines(path):
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def load_generated_module(payload):
    namespace = {"__name__": "sr_fresh_aggregate_check"}
    exec(compile(payload, "aggregate.py", "exec"), namespace)
    return namespace










def assert_bash_syntax(tmp_path, name, text):
    bash = shutil.which("bash")
    assert bash is not None
    path = tmp_path / name
    path.write_text(text, encoding="utf-8", newline="\n")
    result = subprocess.run(
        [bash, "-n", path.as_posix()],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    assert result.returncode == 0, result.stderr


class FreshTests(unittest.TestCase):
    def replace(self, obj, key, value):
        self.enterContext(patch.object(obj, key, value))

    def test_review_seed_filters_fresh_expired_and_bad_data(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        now = int(time.time())
        etc = tmp_path / "server"
        etc.mkdir()
        replace(sr, "SMARTR_DIR", etc.as_posix())
        verified = write_verified(
            tmp_path / "verified.json",
            {
                TEST_A: now - 60,
                TEST_B: now - 36 * 3600 - 60,
                TEST_C: now + 600,
            },
        )
        seed = sr._review_seed(verified)
        assert seed != ""
        assert seed.startswith(
            f"if [ ! -e {etc.as_posix()}/{REVIEW_FILE} ]; then"
        )
        result = run_bash(seed, cwd=tmp_path)
        assert result.returncode == 0, result.stderr
        target = etc / REVIEW_FILE
        assert json.loads(target.read_text(encoding="utf-8")) == {
            TEST_A: now - 60
        }

        target.write_text('{"existing": 1}', encoding="utf-8")
        result = run_bash(seed, cwd=tmp_path)
        assert result.returncode == 0, result.stderr
        assert target.read_text(encoding="utf-8") == '{"existing": 1}'

        assert sr._review_seed(tmp_path / "missing.json") == ""
        verified.write_text(
            json.dumps({TEST_A: now - 60, TEST_B: True}), encoding="utf-8"
        )
        mixed_seed = sr._review_seed(verified)
        assert TEST_A in mixed_seed
        assert TEST_B not in mixed_seed
        bad_payloads = [
            "not-json",
            "[]",
            json.dumps({TEST_A: True}),
            json.dumps({TEST_A: "fresh"}),
            json.dumps({"192.0.2.0/25": now - 60}),
            json.dumps({"192.0.2.1/24": now - 60}),
            json.dumps({TEST_A: now - 36 * 3600}),
            json.dumps({TEST_A: now - 36 * 3600 - 1}),
            json.dumps(
                {
                    f"192.0.2.{index}/24": now - 60
                    for index in range(17)
                }
            ),
        ]
        for payload in bad_payloads:
            verified.write_text(payload, encoding="utf-8")
            assert sr._review_seed(verified) == "", payload

    def test_reviewed_networks_boundaries_and_bad_data(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        fixed = 1_800_000_000
        replace(sr.time, "time", lambda: fixed)
        module = load_generated_module(sr.build_aggregate_py())
        reviewed_networks = module["reviewed_networks"]
        root = tmp_path / "root"
        root.mkdir()
        (root / REVIEW_FILE).write_text(
            json.dumps(
                {
                    TEST_A: fixed,
                    TEST_B: fixed - 36 * 3600 + 1,
                    TEST_C: fixed - 36 * 3600,
                }
            ),
            encoding="utf-8",
        )
        assert [str(n) for n in reviewed_networks(str(root), False)] == [
            TEST_A,
            TEST_B,
        ]
        assert [str(n) for n in reviewed_networks(str(root), True)] == [
            TEST_A,
            TEST_B,
        ]

        bad_payloads = [
            "not-json",
            "[]",
            json.dumps({TEST_A: fixed, TEST_B: True}),
            json.dumps({TEST_A: fixed, TEST_B: "fresh"}),
            json.dumps({"192.0.2.0/25": fixed}),
            json.dumps({"192.0.2.1/24": fixed}),
            json.dumps(
                {
                    f"192.0.2.{index}/24": fixed
                    for index in range(17)
                }
            ),
        ]
        for payload in bad_payloads:
            (root / REVIEW_FILE).write_text(payload, encoding="utf-8")
            assert reviewed_networks(str(root), True) == [], payload
        (root / REVIEW_FILE).unlink()
        assert reviewed_networks(str(root), True) == []

    def test_install_script_phase_auto_seeds_from_substituted_verified_path(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        now = int(time.time())
        fresh_stamp = now - 30
        etc = tmp_path / "new-server"
        etc.mkdir()
        verified = write_verified(
            tmp_path / "verified.json",
            {
                TEST_A: fresh_stamp,
                TEST_B: now - 36 * 3600 - 30,
            },
        )
        replace(sr, "SMARTR_DIR", etc.as_posix())
        replace(sr._review_seed, "__defaults__", (verified,))
        body = sr._install_phase_body("script")
        seed = sr._review_seed(verified)
        assert seed
        assert seed in body
        assert f"if [ ! -e {etc.as_posix()}/{REVIEW_FILE} ]" in body
        assert sr.build_aggregate_py() in body
        assert sr.build_aggregate_script() in body
        assert "python3 -m py_compile" in body
        assert not (etc / REVIEW_FILE).exists()
        result = run_bash(seed, cwd=tmp_path)
        assert result.returncode == 0, result.stderr
        assert json.loads((etc / REVIEW_FILE).read_text(encoding="utf-8")) == {
            TEST_A: fresh_stamp
        }
        module = load_generated_module(sr.build_aggregate_py())
        assert [str(n) for n in module["reviewed_networks"](str(etc), True)] == [
            TEST_A
        ]

    def test_install_script_phase_without_verified_has_no_seed(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        etc = tmp_path / "new-server"
        etc.mkdir()
        replace(sr, "SMARTR_DIR", etc.as_posix())
        replace(
            sr._review_seed, "__defaults__", (tmp_path / "missing.json",)
        )
        body = sr._install_phase_body("script")
        assert f"if [ ! -e {etc.as_posix()}/{REVIEW_FILE} ]" not in body
        assert sr._review_seed(tmp_path / "missing.json") == ""
        assert not (etc / REVIEW_FILE).exists()

    def test_payloads_script_phase_and_sync_script_are_complete(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        payload = sr.build_aggregate_py()
        compile(payload, "aggregate.py", "exec")
        assert "def reviewed_networks" in payload
        assert REVIEW_FILE in payload
        assert f"MIN_PREFIXES = {sr.SMARTR_MIN_PREFIXES}" in payload
        for placeholder in (
            "__SMARTR_DIR__",
            "__MIN_PREFIXES__",
            "__MIN_COVERAGE__",
            "__AGG_VERSION__",
            "__REGISTRY_JSON__",
            "__ASNS_JSON__",
        ):
            assert placeholder not in payload

        body = sr._install_phase_body("script")
        wrapper = sr.build_aggregate_script()
        assert "SMARPBIN" in body
        assert "SMARPAGG" in body
        assert "SMARTPY" in body
        assert "python3 -m py_compile" in body
        assert payload in body
        assert wrapper in body
        assert f"SMARTR_SCRIPT_VERSION={sr.SMARTR_SCRIPT_VERSION}" in body
        assert_bash_syntax(
            tmp_path, "phase_script.sh", "#!/bin/bash\nset -eu\n" + body
        )

        sync = sr.build_aggregator_sync_script()
        units = sr.build_aggregate_units()
        assert payload in sync
        assert wrapper in sync
        assert units["service"] in sync
        assert units["timer"] in sync
        assert "grep -qF 'reviewed-v1.json' \"$PY\"" in sync
        assert f"SMARTR_AGG_VERSION={sr.SMARTR_AGG_VERSION}" in sync
        for placeholder in (
            "__FLOCK_FN__",
            "__SMARTR_DIR__",
            "__AGG_BIN__",
            "__AGG_PY_PATH__",
            "__AGG_TIMER_PATH__",
            "__AGG_SERVICE_PATH__",
            "__AGG_VERSION__",
            "__NIGHTLY_CALENDAR__",
            "__AGG_PY__",
            "__AGG_SH__",
            "__AGG_SERVICE_UNIT__",
            "__AGG_TIMER_UNIT__",
        ):
            assert placeholder not in sync
        assert_bash_syntax(tmp_path, "aggregator_sync.sh", sync)

    def test_full_build_fresh_server_without_review_files(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        root = prepare_root(tmp_path / "fresh-no-review", exit_cidr="")
        aggregate = write_generated_aggregate(root, replace)
        run_generated_build(self, replace, aggregate, root)
        assert read_lines(root / "merged_v4.cidr") == [TEST_A, TEST_B]
        assert read_lines(root / "forced_exit_v4.cidr") == []
        status = json.loads((root / "status.json").read_text(encoding="utf-8"))
        assert status["merged_v4"] == 2
        assert status["forced_exit_v4"] == 0
        assert status["aggregator_version"] == sr.SMARTR_AGG_VERSION
        module = load_generated_module(
            aggregate.read_text(encoding="utf-8")
        )
        assert module["reviewed_networks"](str(root), True) == []

    def test_full_build_new_server_after_seed_includes_review_and_forced(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        now = int(time.time())
        root = tmp_path / "new-server"
        prepare_root(root, exit_cidr=FORCED_C + "\n", reviewed=None)
        verified = write_verified(
            tmp_path / "verified.json",
            {
                TEST_C: now - 30,
                TEST_B: now - 36 * 3600 - 30,
            },
        )
        replace(sr, "SMARTR_DIR", root.as_posix())
        replace(sr._review_seed, "__defaults__", (verified,))
        body = sr._install_phase_body("script")
        seed = sr._review_seed(verified)
        assert seed
        assert seed in body
        assert not (root / REVIEW_FILE).exists()
        result = run_bash(seed, cwd=tmp_path)
        assert result.returncode == 0, result.stderr
        assert json.loads((root / REVIEW_FILE).read_text(encoding="utf-8")) == {
            TEST_C: now - 30
        }

        aggregate = write_generated_aggregate(root, replace)
        run_generated_build(self, replace, aggregate, root)
        assert read_lines(root / "merged_v4.cidr") == [
            TEST_A,
            TEST_B,
            "203.0.113.128/25",
        ]
        assert read_lines(root / "forced_exit_v4.cidr") == [FORCED_C]
        status = json.loads((root / "status.json").read_text(encoding="utf-8"))
        assert status["merged_v4"] == 3
        assert status["forced_exit_v4"] == 1
        module = load_generated_module(
            aggregate.read_text(encoding="utf-8")
        )
        assert [str(n) for n in module["reviewed_networks"](str(root), True)] == [
            TEST_C
        ]

    def test_full_build_excludes_expired_and_corrupt_review_data(self):
        tmp_path = Path(self.enterContext(TemporaryDirectory()))
        replace = self.replace
        mock_global(replace)
        now = int(time.time())
        root = prepare_root(
            tmp_path / "stale-review",
            exit_cidr="",
            reviewed={TEST_C: now - 36 * 3600 - 10},
        )
        aggregate = write_generated_aggregate(root, replace)
        run_generated_build(self, replace, aggregate, root)
        assert read_lines(root / "merged_v4.cidr") == [TEST_A, TEST_B]
        module = load_generated_module(
            aggregate.read_text(encoding="utf-8")
        )
        assert module["reviewed_networks"](str(root), True) == []

        (root / REVIEW_FILE).write_text("{broken", encoding="utf-8")
        run_generated_build(self, replace, aggregate, root)
        assert read_lines(root / "merged_v4.cidr") == [TEST_A, TEST_B]
        assert module["reviewed_networks"](str(root), True) == []
