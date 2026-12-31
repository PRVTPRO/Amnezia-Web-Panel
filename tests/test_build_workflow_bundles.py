"""PyInstaller builds must bundle the RKN payload the panel reads at runtime.

The panel reads scripts/rknblock from beside __file__ (inside PyInstaller's
_MEI* extraction directory when frozen). The build workflow must add that
directory to every platform's binary and verify the built archive; otherwise
install/repair fails with FileNotFoundError for
.../scripts/rknblock/rkn-extra-block.sh (issue #520).
"""
import importlib.util
import re
import unittest
from pathlib import Path

import yaml

import app as panel


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'build.yml'
RKN_DIR = ROOT / 'scripts' / 'rknblock'
CHECKER_PATH = ROOT / 'scripts' / 'check_pyinstaller_archive.py'

_spec = importlib.util.spec_from_file_location('check_pyinstaller_archive',
                                                CHECKER_PATH)
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)


class BuildWorkflowBundleTests(unittest.TestCase):
    def setUp(self):
        data = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))
        self.jobs = data['jobs']
        self.steps = {
            step.get('name', ''): step
            for step in data['jobs']['build']['steps']
        }

    def test_rknblock_is_bundled_for_every_platform(self):
        expected = {
            'Build Linux': '--add-data "scripts/rknblock:scripts/rknblock" \\',
            'Build Windows': '--add-data "scripts/rknblock;scripts/rknblock" `',
            'Build macOS': '--add-data "scripts/rknblock:scripts/rknblock" \\',
        }
        for name, flag in expected.items():
            self.assertIn(name, self.steps)
            lines = [line.strip()
                     for line in self.steps[name].get('run', '').splitlines()]
            self.assertIn(flag, lines)

    def test_protocol_naive_is_bundled_for_every_platform(self):
        expected = {
            'Build Linux': '--add-data "protocol_naive:protocol_naive" \\',
            'Build Windows': '--add-data "protocol_naive;protocol_naive" `',
            'Build macOS': '--add-data "protocol_naive:protocol_naive" \\',
        }
        for name, flag in expected.items():
            self.assertIn(name, self.steps)
            lines = [line.strip()
                     for line in self.steps[name].get('run', '').splitlines()]
            self.assertIn(flag, lines)
        for filename in ('Dockerfile', 'stats.proto'):
            self.assertTrue((ROOT / 'protocol_naive' / filename).is_file())

    def test_every_added_data_source_exists(self):
        for name, step in self.steps.items():
            if not name.startswith('Build '):
                continue
            run = step.get('run', '')
            for source, _dest in re.findall(
                    r'--add-data "([^:;"]+)[:;]([^"]+)"', run):
                path = ROOT / source
                if path.suffix:
                    self.assertTrue(path.is_file(),
                                    f'{name}: missing --add-data file {source}')
                else:
                    self.assertTrue(path.is_dir(),
                                    f'{name}: missing --add-data dir {source}')

    def test_rkn_paths_point_to_bundled_dir(self):
        self.assertEqual(Path(panel.RKN_BLOCK_DIR).resolve(), RKN_DIR.resolve())
        install = Path(panel.RKN_INSTALL_CMD).resolve()
        self.assertEqual(install.parent, RKN_DIR.resolve())
        self.assertEqual(install.name, 'install-rkn-extra.sh')

    def test_runtime_rkn_files_exist_in_repo(self):
        payload = getattr(panel, 'RKN_PAYLOAD_FILES', panel.RKN_REPAIR_FILES)
        required = [name for name, _dest, _mode in payload]
        required.append(Path(panel.RKN_INSTALL_CMD).name)
        for name in required:
            self.assertTrue((RKN_DIR / name).is_file(), f'missing {name}')

    def test_built_binary_is_verified_in_ci(self):
        expected = {
            'Verify Linux bundle': 'dist/Amnezia-Web-Panel-Linux',
            'Verify Windows bundle': 'dist/Amnezia-Web-Panel-Windows.exe',
            'Verify macOS bundle': 'dist/Amnezia-Web-Panel-macOS',
        }
        for name, binary in expected.items():
            self.assertIn(name, self.steps)
            run = self.steps[name].get('run', '')
            self.assertIn('scripts/check_pyinstaller_archive.py', run)
            self.assertIn(binary, run)

    def test_tag_publication_requires_test_workflows(self):
        test_workflows = {
            'release-tests': 'test.yml',
            'release-rkn-tests': 'rkn-tests.yml',
        }
        for job, filename in test_workflows.items():
            spec = self.jobs[job]
            dependency = WORKFLOW.with_name(filename)
            workflow = yaml.safe_load(dependency.read_text(encoding='utf-8'))
            with self.subTest(job=job):
                self.assertEqual(spec['uses'], f'./.github/workflows/{filename}')
                self.assertIn('workflow_call', workflow[True])  # YAML 1.1 parses "on" as True.
                self.assertEqual(spec['if'], "startsWith(github.ref, 'refs/tags/v')")
                self.assertNotIn('continue-on-error', spec)
                self.assertIn(job, self.jobs['docker']['needs'])
                self.assertIn(f"needs.{job}.result == 'success'", self.jobs['docker']['if'])
        self.assertIn('build', self.jobs['docker']['needs'])
        self.assertIn("needs.build.result == 'success'", self.jobs['docker']['if'])
        self.assertEqual(set(self.jobs['release']['needs']), {'build', 'docker', *test_workflows})
        self.assertEqual(self.jobs['release']['if'], "startsWith(github.ref, 'refs/tags/v')")
        for job in ('docker', 'release'):
            self.assertNotIn('continue-on-error', self.jobs[job])

    def test_binaries_use_the_python_version_covered_by_the_full_suite(self):
        workflow = yaml.safe_load(WORKFLOW.with_name('test.yml').read_text(encoding='utf-8'))
        job = workflow['jobs']['unittest']
        self.assertNotIn('matrix', job.get('strategy', {}))
        setup = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/setup-python@'))
        self.assertEqual(setup['with']['python-version'], '3.13')
        self.assertEqual(self.steps['Set up Python']['with']['python-version'], '3.13')
        self.assertTrue(any('unittest discover -s tests' in s.get('run', '') for s in job['steps']))

    def test_release_checks_all_three_assets_before_and_after_upload(self):
        self.assertFalse(self.jobs['build']['strategy']['fail-fast'])
        self.assertEqual(self.steps['Upload artifacts']['with']['if-no-files-found'], 'error')
        steps = {step['name']: step for step in self.jobs['release']['steps']}
        publish = steps['Publish Release']['with']
        assets = {'artifacts/Amnezia-Web-Panel-Linux', 'artifacts/Amnezia-Web-Panel-macOS',
                  'artifacts/Amnezia-Web-Panel-Windows.exe'}
        self.assertEqual(set(publish['files'].splitlines()), assets)
        self.assertTrue(publish['fail_on_unmatched_files'])
        for path in assets:
            self.assertIn(f'test -s {path}', steps['Prepare release assets']['run'])
        self.assertLess(list(steps).index('Publish Release'), list(steps).index('Verify published binaries'))
        verify = steps['Verify published binaries']['run']
        self.assertIn('gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --json assets', verify)
        self.assertIn('jq -e', verify)
        self.assertIn('.state == "uploaded"', verify)
        self.assertIn('.size == $size', verify)

    def test_archive_checker_parses_posix_and_windows_listings(self):
        names = sorted(path.name for path in RKN_DIR.iterdir()
                       if path.is_file())
        self.assertTrue(names)
        posix_lines = [
            f" 123, 1, 1, 1, 'b', 'scripts/rknblock/{name}'"
            for name in names
        ]
        windows_lines = [
            f" 123, 1, 1, 1, 'b', 'scripts\\\\rknblock\\\\{name}'"
            for name in names
        ]
        brief_lines = [f'scripts/rknblock/{name}' for name in names]
        for lines in (posix_lines, windows_lines, brief_lines):
            listing = '\n'.join(lines)
            entries = checker.archive_entries(listing)
            self.assertIn('scripts/rknblock/rkn-extra-block.sh', entries)
            self.assertEqual(checker.missing_entries(listing, RKN_DIR), [])

    def test_archive_checker_reports_missing_entries(self):
        listing = " 123, 1, 1, 1, 'b', 'scripts/rknblock/other.sh'\n"
        missing = checker.missing_entries(listing, RKN_DIR)
        self.assertIn('scripts/rknblock/rkn-extra-block.sh', missing)


if __name__ == '__main__':
    unittest.main()
