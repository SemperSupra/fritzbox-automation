"""R196 CLI/DX contract tests for the four discovery CLIs.

These pin the surface an operator or an agent meets first: --help works and
documents exit codes, usage errors exit 2, input errors are one-line stderr
messages without tracebacks, and the mesh checker's stdin identity-key
contract is documented in --help and cannot block on a missing input file.
Stdlib only, like the rest of the discovery suite.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
DISCOVERY = ROOT / "scripts" / "discovery"
CLIS = {
    "diff": DISCOVERY / "diff_discovery_maps.py",
    "mesh": DISCOVERY / "mesh_topology_v87_readonly.py",
    "fleet": DISCOVERY / "project_fritz_fleet_to_map.py",
    "smoke": DISCOVERY / "project_fritz_smoke_to_map.py",
}


def run_cli(path: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(path), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CliHelpContractTests(unittest.TestCase):
    def test_help_exits_zero_and_documents_exit_codes(self) -> None:
        for name, cli in CLIS.items():
            with self.subTest(cli=name):
                result = run_cli(cli, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.strip())
                self.assertIn("exit codes", result.stdout.lower())

    def test_no_args_is_a_usage_error(self) -> None:
        for name, cli in CLIS.items():
            with self.subTest(cli=name):
                result = run_cli(cli)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("usage", result.stderr.lower())

    def test_mesh_help_documents_the_stdin_identity_key(self) -> None:
        result = run_cli(CLIS["mesh"], "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        lowered = result.stdout.lower()
        self.assertIn("stdin", lowered)
        self.assertIn("identity key", lowered)


class CliErrorPresentationTests(unittest.TestCase):
    def test_diff_missing_file_is_a_clean_error_naming_the_path(self) -> None:
        missing = pathlib.Path(tempfile.gettempdir()) / "r196-no-such-map.json"
        result = run_cli(CLIS["diff"], str(missing), str(missing))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn(str(missing), result.stderr)

    def test_smoke_missing_manifest_is_a_clean_error(self) -> None:
        missing = pathlib.Path(tempfile.gettempdir()) / "r196-no-such-bundle.json"
        result = run_cli(CLIS["smoke"], "--manifest", str(missing), "--report", str(missing))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(result.stderr.strip())

    def test_fleet_missing_report_is_a_clean_error(self) -> None:
        missing = pathlib.Path(tempfile.gettempdir()) / "r196-no-such-report.json"
        result = run_cli(
            CLIS["fleet"], "--report", str(missing),
            "--source-revision", "0" * 40, "--evidence-locator", "evidence/x.json",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertTrue(result.stderr.strip())

    def test_fleet_bad_source_revision_names_the_constraint(self) -> None:
        fleet_tests = load_module(
            "fleet_tests_for_r196", ROOT / "tests" / "discovery" / "test_project_fritz_fleet_to_map.py"
        )
        loader = unittest.TestLoader()
        first = list(loader.loadTestsFromTestCase(fleet_tests.FritzFleetProjectionTests))[0]
        case = fleet_tests.FritzFleetProjectionTests(first._testMethodName)
        with tempfile.TemporaryDirectory() as directory:
            report = pathlib.Path(directory) / "report.json"
            report.write_text(json.dumps(case.make_report()) + "\n", encoding="utf-8")
            result = run_cli(
                CLIS["fleet"], "--report", str(report),
                "--source-revision", "not-a-sha", "--evidence-locator", "evidence/x.json",
            )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("40-character", result.stderr)


class MeshStdinOrderingTests(unittest.TestCase):
    def test_missing_topology_fails_before_any_stdin_read(self) -> None:
        audit = load_module("mesh_for_r196", CLIS["mesh"])

        class ExplodingStdin:
            buffer = SimpleNamespace(
                readline=lambda *_args: (_ for _ in ()).throw(
                    AssertionError("stdin read before the topology was checked")
                )
            )

        missing = pathlib.Path(tempfile.gettempdir()) / "r196-no-such-topology.json"
        target = pathlib.Path(tempfile.gettempdir()) / "r196-never-created.json"
        with mock.patch.object(audit.sys, "stdin", ExplodingStdin()):
            with self.assertRaises(FileNotFoundError):
                audit.main([str(missing), str(target)])
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
