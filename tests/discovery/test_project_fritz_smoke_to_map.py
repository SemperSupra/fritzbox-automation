from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "discovery" / "project_fritz_smoke_to_map.py"
SPEC = importlib.util.spec_from_file_location("project_fritz_smoke_to_map", MODULE_PATH)
assert SPEC and SPEC.loader
projector = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = projector
SPEC.loader.exec_module(projector)


class ProjectFritzSmokeTests(unittest.TestCase):
    def make_report(self) -> dict:
        return {
            "readOnly": True,
            "ok": True,
            "privacy": {
                "authorizationHeadersIncluded": False,
                "challengeIncluded": False,
                "cookiesIncluded": False,
                "credentialsIncluded": False,
                "rawIpAddressesIncluded": False,
                "rawMacAddressesIncluded": False,
                "rawMeshTopologyIncluded": False,
                "sidIncluded": False,
                "telephoneNumbersIncluded": False,
            },
            "mutationAudit": {
                "httpMethodsInvoked": ["GET"],
                "mutatingHttpMethodsInvoked": [],
                "tr064ActionsInvoked": ["DeviceInfo.GetInfo"],
                "mutatingTr064ActionsInvoked": [],
            },
            "tooling": {
                "python": "3.12.10",
                "fritzconnection": "1.15.1",
                "requests": "2.34.2",
            },
            "target": {
                "expectedModel": "FRITZ!Box 7590",
                "expectedSemanticFritzOS": "8.25",
                "expectedTr064SoftwareVersion": "154.08.25",
                "observedModel": "FRITZ!Box 7590",
                "observedFritzOS": "154.08.25",
                "identityMatch": True,
            },
            "probes": {
                "tcp": {
                    "80": {"ok": True, "port": 80},
                    "49000": {"ok": True, "port": 49000},
                },
                "tr064Identity": {
                    "ok": True,
                    "model": "FRITZ!Box 7590",
                    "hardwareVersion": "FRITZ!Box 7590",
                    "fritzOS": "154.08.25",
                    "service": "DeviceInfo1",
                },
                "webAuthentication": {
                    "ok": True,
                    "challengeVersion": "pbkdf2-v2",
                },
            },
            "handoff": {
                "correlationId": "FRITZ-TEST-001",
                "sourceRepository": "SemperSupra/fritzbox-automation",
                "sourceRevision": "1" * 40,
                "sourceDirty": False,
                "readOnlyRouterOperation": True,
            },
        }

    def write_bundle(self, directory: pathlib.Path, report: dict) -> tuple[pathlib.Path, pathlib.Path]:
        report_path = directory / "report.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        report_hash = projector.sha256_file(report_path)
        manifest = {
            "correlationId": "FRITZ-TEST-001",
            "sourceRepository": "SemperSupra/fritzbox-automation",
            "sourceRevision": "1" * 40,
            "evidenceBranch": "evidence/test/fritz-test-001",
            "target": {
                "model": "FRITZ!Box 7590",
                "semanticFritzOS": "8.25",
                "tr064SoftwareVersion": "154.08.25",
            },
            "report": {
                "path": "evidence/test/fritz-test-001/report.json",
                "sha256": report_hash,
            },
        }
        manifest_path = directory / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return manifest_path, report_path

    def test_projection_is_deterministic_and_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            manifest_path, report_path = self.write_bundle(directory, self.make_report())
            manifest = projector.load_json(manifest_path)
            report = projector.load_json(report_path)
            report_hash = projector.validate_bundle(manifest, report, report_path)

            first = projector.build_map(manifest, report, report_hash)
            second = projector.build_map(manifest, report, report_hash)

            self.assertEqual(first, second)
            self.assertTrue(first["observation"]["readOnly"])
            self.assertEqual(first["evidence"][0]["sha256"], report_hash)
            self.assertEqual(first["devices"][0]["identity"]["model"], "FRITZ!Box 7590")
            self.assertEqual(first["devices"][0]["identityEvidenceState"], "verified-read")

            actuators = [
                actuator
                for resource in first["devices"][0]["resources"]
                for actuator in resource["candidateActuators"]
            ]
            self.assertEqual(actuators, [])

    def test_failed_read_only_observation_can_still_be_projected(self) -> None:
        report = self.make_report()
        report["ok"] = False
        report["probes"]["tr064Identity"]["ok"] = False
        report["target"]["identityMatch"] = False

        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            manifest_path, report_path = self.write_bundle(directory, report)
            manifest = projector.load_json(manifest_path)
            loaded = projector.load_json(report_path)
            report_hash = projector.validate_bundle(manifest, loaded, report_path)
            projected = projector.build_map(manifest, loaded, report_hash)

            self.assertEqual(projected["devices"][0]["identityEvidenceState"], "observed")
            codes = {item["code"] for item in projected["diagnostics"]}
            self.assertIn("TR064_IDENTITY_FAILED", codes)

    def test_sensitive_report_is_rejected(self) -> None:
        report = self.make_report()
        report["privacy"]["sidIncluded"] = True
        with self.assertRaises(ValueError):
            projector.assert_safe_report(report)

    def test_mutating_report_is_rejected(self) -> None:
        report = self.make_report()
        report["mutationAudit"]["mutatingHttpMethodsInvoked"] = ["POST"]
        with self.assertRaises(ValueError):
            projector.assert_safe_report(report)

    def test_manifest_report_hash_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            manifest_path, report_path = self.write_bundle(directory, self.make_report())
            manifest = projector.load_json(manifest_path)
            manifest["report"]["sha256"] = "0" * 64
            report = projector.load_json(report_path)
            with self.assertRaises(ValueError):
                projector.validate_bundle(manifest, report, report_path)


if __name__ == "__main__":
    unittest.main()
