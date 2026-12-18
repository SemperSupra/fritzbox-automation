from __future__ import annotations

import copy
import contextlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "discovery" / "diff_discovery_maps.py"
SPEC = importlib.util.spec_from_file_location("diff_discovery_maps", MODULE_PATH)
assert SPEC and SPEC.loader
differ = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = differ
SPEC.loader.exec_module(differ)


def fp(scope: str, value: str) -> dict:
    return {"algorithm": "sha256", "scope": scope, "value": value * 64}


def base_map() -> dict:
    return {
        "schemaVersion": 1,
        "mapId": "map:one",
        "observation": {"observationId": "observation:one"},
        "devices": [
            {
                "id": "device:one",
                "identity": {
                    "manufacturer": "Example",
                    "model": "Example Device",
                    "semanticSoftwareVersion": "1.0",
                    "exactSoftwareVersion": "1.0.0",
                },
                "identityEvidenceState": "verified-read",
                "identityFingerprint": fp("device.identity", "1"),
                "authDomains": [],
                "transports": [],
                "resources": [
                    {
                        "id": "resource:dns",
                        "kind": "dns",
                        "stateVariableRefs": [],
                        "nativeUiProjectionRefs": [],
                        "readSurfaces": [
                            {
                                "id": "surface:dns",
                                "operation": {"protocol": "http", "method": "GET"},
                                "available": True,
                                "sensitivity": "private",
                                "responseSchemaFingerprint": fp("dns.schema", "2"),
                                "evidenceState": "verified-read",
                                "sensitiveValuesIncluded": False,
                                "evidenceRefs": ["evidence:old"],
                                "drift": {"status": "unchanged"},
                            },
                            {
                                "id": "surface:status",
                                "operation": {"protocol": "http", "method": "GET"},
                                "available": True,
                                "sensitivity": "private",
                                "responseSchemaFingerprint": fp("status.schema", "3"),
                                "evidenceState": "verified-read",
                                "sensitiveValuesIncluded": False,
                                "evidenceRefs": ["evidence:old"],
                                "drift": {"status": "unchanged"},
                            },
                        ],
                        "candidateActuators": [
                            {
                                "id": "actuator:dns",
                                "operation": {"protocol": "http", "method": "POST"},
                                "verificationSurfaceRefs": ["surface:dns"],
                                "nativeUiProjectionRef": None,
                                "uiClass": "experimental",
                                "dangerous": None,
                                "couplingStatus": "unknown",
                                "evidenceState": "characterized",
                                "mutationAuthorization": "inspect-plan-only",
                                "evidenceRefs": ["evidence:old"],
                                "drift": {"status": "unchanged"},
                            },
                            {
                                "id": "actuator:status-unrelated",
                                "operation": {"protocol": "http", "method": "POST"},
                                "verificationSurfaceRefs": ["surface:status"],
                                "nativeUiProjectionRef": None,
                                "uiClass": "experimental",
                                "dangerous": None,
                                "couplingStatus": "unknown",
                                "evidenceState": "characterized",
                                "mutationAuthorization": "inspect-plan-only",
                                "evidenceRefs": ["evidence:old"],
                                "drift": {"status": "unchanged"},
                            },
                        ],
                        "verifiedTransitions": [],
                        "diagnostics": [],
                        "drift": {"status": "unchanged"},
                    }
                ],
                "diagnostics": [],
                "drift": {"status": "unchanged"},
            }
        ],
        "evidence": [{"id": "evidence:old"}],
    }


class DiscoveryMapDiffTests(unittest.TestCase):
    def test_cli_rejects_wrapped_inputs_without_overwriting_prior_diff(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            src = pathlib.Path(directory) / "input.json"
            out = pathlib.Path(directory) / "diff.json"
            src.write_text(json.dumps({"kind": "historical-discovery-envelope",
                                       "map": base_map()}), encoding="utf-8")
            out.write_text("prior", encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as errors:
                status = differ.main([str(src), str(src), "--output", str(out)])
            self.assertEqual(status, 2)
            self.assertEqual(errors.getvalue(), "Invalid discovery map input\n")
            self.assertEqual(out.read_text(encoding="utf-8"), "prior")

    def test_wrappers_cannot_compare_as_empty_or_partial_maps(self) -> None:
        valid = base_map()
        envelope = {"kind": "historical-discovery-envelope", "map": valid, "receipt": {}}
        for invalid in (envelope, {**valid, **envelope}, {}, {"mapId": "map:no-devices"},
                        {"devices": []}, {"mapId": "", "devices": []},
                        {"mapId": "map:bad", "devices": {}}, {"mapId": "map:bad", "devices": [{}]}):
            for pair in ((invalid, valid), (valid, invalid), (invalid, invalid)):
                with self.subTest(keys=tuple(invalid)), self.assertRaisesRegex(ValueError, "discovery map"):
                    differ.diff_maps(*pair)

    def test_explicit_empty_device_list_still_describes_a_map(self) -> None:
        old = base_map()
        empty = dict(old, mapId="map:empty", devices=[])
        result = differ.diff_maps(old, empty)
        self.assertFalse(result["normalizedEquivalent"])
        self.assertEqual({"removed"}, {item["status"] for item in result["changes"]})
        self.assertTrue(differ.diff_maps(empty, empty)["normalizedEquivalent"])

    def test_run_and_evidence_noise_is_normalized_away(self) -> None:
        old = base_map()
        new = copy.deepcopy(old)
        new["mapId"] = "map:two"
        new["observation"] = {"observationId": "observation:two", "correlationId": "new-run"}
        new["evidence"] = [{"id": "evidence:new"}]
        for resource in new["devices"][0]["resources"]:
            for surface in resource["readSurfaces"]:
                surface["evidenceRefs"] = ["evidence:new"]
            for actuator in resource["candidateActuators"]:
                actuator["evidenceRefs"] = ["evidence:new"]

        result = differ.diff_maps(old, new)
        self.assertTrue(result["normalizedEquivalent"])
        self.assertEqual(result["summary"]["materialChangeCount"], 0)
        self.assertEqual(result["revalidationRequirements"], [])

    def test_one_surface_drift_revalidates_only_its_dependent_actuator(self) -> None:
        old = base_map()
        new = copy.deepcopy(old)
        new["mapId"] = "map:two"
        new["devices"][0]["resources"][0]["readSurfaces"][0]["responseSchemaFingerprint"] = fp("dns.schema", "4")

        result = differ.diff_maps(old, new)
        changes = {item["id"]: item["status"] for item in result["changes"]}
        self.assertEqual(changes["surface:dns"], "drifted")
        self.assertEqual(changes["device:one"], "unchanged")
        self.assertEqual(changes["resource:dns"], "unchanged")
        self.assertEqual(changes["surface:status"], "unchanged")

        required = {item["capabilityId"] for item in result["revalidationRequirements"]}
        self.assertEqual(required, {"actuator:dns"})

    def test_device_identity_drift_revalidates_all_device_actuators(self) -> None:
        old = base_map()
        new = copy.deepcopy(old)
        new["devices"][0]["identityFingerprint"] = fp("device.identity", "5")

        result = differ.diff_maps(old, new)
        changes = {item["id"]: item["status"] for item in result["changes"]}
        self.assertEqual(changes["device:one"], "drifted")
        required = {item["capabilityId"] for item in result["revalidationRequirements"]}
        self.assertEqual(required, {"actuator:dns", "actuator:status-unrelated"})

    def test_removed_surface_is_material_change(self) -> None:
        old = base_map()
        new = copy.deepcopy(old)
        new["devices"][0]["resources"][0]["readSurfaces"] = [
            new["devices"][0]["resources"][0]["readSurfaces"][1]
        ]

        result = differ.diff_maps(old, new)
        changes = {item["id"]: item["status"] for item in result["changes"]}
        self.assertEqual(changes["surface:dns"], "removed")
        required = {item["capabilityId"] for item in result["revalidationRequirements"]}
        self.assertEqual(required, {"actuator:dns"})


if __name__ == "__main__":
    unittest.main()
