from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts" / "discovery" / "project_fritz_fleet_to_map.py"
SPEC = importlib.util.spec_from_file_location("project_fritz_fleet_to_map", MODULE_PATH)
assert SPEC and SPEC.loader
projector = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = projector
SPEC.loader.exec_module(projector)


class FritzFleetProjectionTests(unittest.TestCase):
    def make_report(self) -> dict:
        return {
            "schemaVersion": 1,
            "readOnly": True,
            "master": {
                "model": "FRITZ!Box 7590",
                "fritzOS": "154.08.25",
                "host": {"redacted": True, "sha256": "a" * 64, "length": 9},
                "hostsService": "Hosts1",
            },
            "mesh": {
                "listPath": {"redacted": True, "sha256": "b" * 64, "length": 20},
                "transfer": {"status": 200, "rawIncluded": False},
                "topologyCanonicalSha256": "c" * 64,
                "candidateDeviceObjects": 2,
                "rawTopologyIncluded": False,
            },
            "devices": [
                {
                    "model": "FRITZ!Box 7590",
                    "fritzOS": "8.25",
                    "manufacturer": "AVM",
                    "role": "master",
                    "identifiers": {
                        "uid": {"redacted": True, "sha256": "1" * 64, "length": 8}
                    },
                    "candidateObjectSha256": "2" * 64,
                },
                {
                    "model": "FRITZ!Repeater Synthetic",
                    "fritzOS": "8.20",
                    "manufacturer": "AVM",
                    "role": "repeater",
                    "uplink": "wlan",
                    "candidateObjectSha256": "3" * 64,
                },
            ],
            "firmwareAcquisitionKeys": [
                "FRITZ!Box 7590::8.25",
                "FRITZ!Repeater Synthetic::8.20",
            ],
            "tooling": {
                "fritzconnectionVersion": "1.15.1",
                "python": "3.12.10",
            },
            "privacy": {
                "credentialsIncluded": False,
                "rawMeshTopologyIncluded": False,
                "networkAddressesIncluded": False,
                "macAddressesIncluded": False,
                "uidsIncluded": False,
                "networkIdentifiersHashed": True,
            },
            "mutation": {
                "authorized": False,
                "mutatingActionsCalled": [],
            },
        }

    def make_v2_report(self) -> dict:
        return {
            "schemaVersion": 2,
            "ok": True,
            "readOnly": True,
            "master": {
                "model": "FRITZ!Box 7590",
                "fritzOS": "154.08.25",
                "hardwareVersion": "FRITZ!Box 7590",
                "serialHash": "a" * 64,
                "hostsService": "Hosts1",
            },
            "mesh": {
                "meshPathSidPresent": True,
                "meshPathSidValueIncludedInOutput": False,
                "rawTopologyIncluded": False,
                "topologyCanonicalSha256": "b" * 64,
                "structuralSummary": {"objectCount": 20, "rawValuesIncluded": False},
                "transfer": {
                    "status": 200,
                    "contentType": "application/json",
                    "bytes": 1000,
                    "sha256": "c" * 64,
                    "redirectCount": 0,
                    "redirects": [],
                    "urlIncludedInOutput": False,
                    "sidIncludedInOutput": False,
                },
            },
            "devices": [
                {
                    "model": "FRITZ!Box 7590",
                    "fritzOS": "154.08.25",
                    "manufacturer": "AVM",
                    "role": "master",
                    "identifiers": {
                        "node_uid": {"redacted": True, "sha256": "4" * 64, "length": 8}
                    },
                    "candidateObjectSha256": "5" * 64,
                },
                {
                    "model": "FRITZ!Repeater Synthetic",
                    "fritzOS": "8.20",
                    "manufacturer": "AVM",
                    "role": "unknown",
                    "identifiers": {
                        "node_uid": {"redacted": True, "sha256": "6" * 64, "length": 8}
                    },
                    "candidateObjectSha256": "7" * 64,
                },
            ],
            "summary": {
                "candidateDeviceObjects": 2,
                "devicesWithModelVersionRole": 1,
                "diagnosticCount": 1,
            },
            "diagnostics": [
                {
                    "code": "FLEET_DEVICE_IDENTITY_INCOMPLETE",
                    "deviceIndex": 1,
                    "missingFields": ["role"],
                }
            ],
            "firmwareAcquisitionKeys": [
                "FRITZ!Box 7590::154.08.25",
                "FRITZ!Repeater Synthetic::8.20",
            ],
            "tooling": {"fritzconnection": "1.15.1", "python": "3.12.10", "requests": "2.34.2"},
            "privacy": {
                "credentialsIncluded": False,
                "usernameIncluded": False,
                "sidIncluded": False,
                "rawMeshTopologyIncluded": False,
                "rawNetworkAddressesIncluded": False,
                "rawMacAddressesIncluded": False,
                "rawDeviceIdentifiersIncluded": False,
                "rawFriendlyNamesIncluded": False,
                "networkIdentifiersHashed": True,
            },
            "mutationAudit": {
                "httpMethodsInvoked": ["GET"],
                "mutatingHttpMethodsInvoked": [],
                "tr064ActionsInvoked": ["DeviceInfo.GetInfo", "Hosts.X_AVM-DE_GetMeshListPath"],
                "mutatingTr064ActionsInvoked": [],
            },
        }

    def make_live_shape_report(self) -> dict:
        report = self.make_v2_report()
        report["devices"] = [
            {
                "model": "FRITZ!Box 7590",
                "fritzOS": "154.08.25",
                "manufacturer": "AVM",
                "role": "master",
                "identifiers": {"device_id": {"redacted": True, "sha256": "1" * 64, "length": 56}},
                "candidateObjectSha256": "a" * 64,
            },
            {
                "model": "FRITZ!Powerline 1220",
                "fritzOS": "3.0.0.0-7",
                "manufacturer": "AVM",
                "role": "unknown",
                "identifiers": {"device_id": {"redacted": True, "sha256": "2" * 64, "length": 56}},
                "candidateObjectSha256": "b" * 64,
            },
            {
                "model": "FRITZ!Powerline 1260",
                "fritzOS": "249.08.25",
                "manufacturer": "AVM",
                "role": "slave",
                "identifiers": {"device_id": {"redacted": True, "sha256": "3" * 64, "length": 56}},
                "candidateObjectSha256": "c" * 64,
            },
        ]
        report["summary"] = {
            "candidateDeviceObjects": 3,
            "devicesWithModelVersionRole": 3,
            "diagnosticCount": 0,
        }
        report["firmwareAcquisitionKeys"] = [
            "FRITZ!Box 7590::154.08.25",
            "FRITZ!Powerline 1220::3.0.0.0-7",
            "FRITZ!Powerline 1260::249.08.25",
        ]
        return report

    def project(self, report: dict) -> dict:
        return projector.build_map(
            report,
            report_hash="f" * 64,
            source_repository="SemperSupra/fritzbox-automation",
            source_revision="1" * 40,
            evidence_locator="evidence/fleet/test/report.json",
            correlation_id="FRITZ-FLEET-TEST",
        )

    def test_projects_legacy_multiple_devices_without_inventing_actuators(self) -> None:
        projected = self.project(self.make_report())
        self.assertEqual(len(projected["devices"]), 2)
        by_model = {item["identity"]["model"]: item for item in projected["devices"]}
        observed = by_model["FRITZ!Box 7590"]["identity"]
        self.assertEqual(observed["observedSoftwareVersion"], "8.25")
        self.assertEqual(observed["softwareVersionSource"], "legacy.fritzOS")
        self.assertEqual(observed["softwareVersionClassification"], "unresolved")
        self.assertIsNone(observed["semanticSoftwareVersion"])
        self.assertIsNone(observed["exactSoftwareVersion"])
        master_target = projected["evidence"][0]["target"]
        self.assertEqual(master_target["observedSoftwareVersion"], "154.08.25")
        self.assertEqual(master_target["exactSoftwareVersion"], "154.08.25")
        self.assertEqual(master_target["softwareVersionClassification"], "exact-device-version")
        self.assertTrue(projected["observation"]["readOnly"])
        for device in projected["devices"]:
            self.assertEqual(device["resources"], [])

    def test_projects_v2_raw_version_and_unresolved_identity_diagnostics(self) -> None:
        projected = self.project(self.make_v2_report())
        by_model = {item["identity"]["model"]: item for item in projected["devices"]}
        master = by_model["FRITZ!Box 7590"]
        repeater = by_model["FRITZ!Repeater Synthetic"]
        self.assertEqual("154.08.25", master["identity"]["observedSoftwareVersion"])
        self.assertEqual("unresolved", master["identity"]["softwareVersionClassification"])
        self.assertIsNone(master["identity"]["semanticSoftwareVersion"])
        self.assertIsNone(master["identity"]["exactSoftwareVersion"])
        self.assertEqual("FRITZ!Box 7590", projected["evidence"][0]["target"]["hardwareRevision"])
        self.assertEqual("154.08.25", projected["evidence"][0]["target"]["exactSoftwareVersion"])
        codes = {item["code"] for item in repeater["diagnostics"]}
        self.assertIn("FLEET_DEVICE_IDENTITY_INCOMPLETE", codes)
        self.assertIn("FLEET_DEVICE_ROLE_UNRESOLVED", codes)
        self.assertIn("FLEET_SOFTWARE_VERSION_UNCLASSIFIED", codes)
        self.assertTrue(repeater["drift"]["revalidationRequired"])
        self.assertEqual("revalidation-required", repeater["drift"]["status"])

    def test_live_version_shapes_are_not_semantically_inferred(self) -> None:
        projected = self.project(self.make_live_shape_report())
        by_model = {item["identity"]["model"]: item for item in projected["devices"]}
        expected = {
            "FRITZ!Box 7590": "154.08.25",
            "FRITZ!Powerline 1220": "3.0.0.0-7",
            "FRITZ!Powerline 1260": "249.08.25",
        }
        for model, raw_version in expected.items():
            identity = by_model[model]["identity"]
            self.assertEqual(raw_version, identity["observedSoftwareVersion"])
            self.assertEqual("mesh.device_firmware_version", identity["softwareVersionSource"])
            self.assertEqual("unresolved", identity["softwareVersionClassification"])
            self.assertIsNone(identity["semanticSoftwareVersion"])
            self.assertIsNone(identity["exactSoftwareVersion"])
            self.assertTrue(by_model[model]["drift"]["revalidationRequired"])

        powerline_1220 = by_model["FRITZ!Powerline 1220"]
        self.assertIsNone(powerline_1220["identity"]["role"])
        codes = {item["code"] for item in powerline_1220["diagnostics"]}
        self.assertIn("FLEET_DEVICE_ROLE_UNRESOLVED", codes)

    def test_mac_hash_is_the_only_durable_device_key(self) -> None:
        row = {
            "identifiers": {
                "device_id": {"sha256": "f" * 64},
                "device_mac_address": {"sha256": "0" * 64},
                "uid": {"sha256": "1" * 64},
            }
        }
        device_id, durable = projector.device_id_for(row)
        self.assertTrue(durable)
        self.assertEqual("device:fritz:" + "0" * 20, device_id)

    def test_uid_and_device_id_hashes_are_snapshot_only(self) -> None:
        row = {
            "candidateObjectSha256": "a" * 64,
            "identifiers": {
                "device_id": {"sha256": "f" * 64},
                "uid": {"sha256": "1" * 64},
            },
        }
        device_id, durable = projector.device_id_for(row)
        self.assertFalse(durable)
        self.assertEqual("device:fritz-observation:" + "a" * 20, device_id)
        self.assertEqual("1" * 64, projector.snapshot_identifier_hash(row))

    def test_mac_hash_yields_durable_device_key(self) -> None:
        report = self.make_report()
        report["devices"][0]["identifiers"] = {
            "device_mac_address": {"sha256": "1" * 64},
            "uid": {"sha256": "2" * 64},
        }
        projected = self.project(report)
        ids = {item["id"] for item in projected["devices"]}
        self.assertIn("device:fritz:" + "1" * 20, ids)

    def test_snapshot_identifier_does_not_change_mac_based_id(self) -> None:
        row = {"identifiers": {"device_mac_address": {"sha256": "a" * 64}}}
        first, first_durable = projector.device_id_for(row)
        row["identifiers"]["uid"] = {"sha256": "b" * 64}
        second, second_durable = projector.device_id_for(row)
        self.assertTrue(first_durable)
        self.assertTrue(second_durable)
        self.assertEqual(first, second)

    def test_snapshot_uid_churn_does_not_change_durable_identity_fingerprint(self) -> None:
        first = self.make_report()
        first["devices"][0]["identifiers"] = {
            "device_mac_address": {"sha256": "a" * 64},
            "uid": {"sha256": "b" * 64},
        }
        second = self.make_report()
        second["devices"][0]["identifiers"] = {
            "device_mac_address": {"sha256": "a" * 64},
            "uid": {"sha256": "c" * 64},
        }
        first_map = self.project(first)
        second_map = self.project(second)
        first_device = next(item for item in first_map["devices"] if item["id"] == "device:fritz:" + "a" * 20)
        second_device = next(item for item in second_map["devices"] if item["id"] == "device:fritz:" + "a" * 20)
        self.assertEqual(
            first_device["identityFingerprint"]["value"],
            second_device["identityFingerprint"]["value"],
        )
        self.assertNotEqual(
            first_device["snapshotIdentityFingerprint"]["value"],
            second_device["snapshotIdentityFingerprint"]["value"],
        )

    def test_missing_identifier_is_explicitly_weak(self) -> None:
        projected = self.project(self.make_report())
        repeater = next(item for item in projected["devices"] if item["identity"]["model"] == "FRITZ!Repeater Synthetic")
        self.assertTrue(repeater["id"].startswith("device:fritz-observation:"))
        self.assertEqual("snapshot", repeater["identityScope"])
        self.assertTrue(repeater["drift"]["revalidationRequired"])
        self.assertEqual("revalidation-required", repeater["drift"]["status"])
        codes = {item["code"] for item in repeater["diagnostics"]}
        self.assertIn("FLEET_DEVICE_IDENTITY_WEAK_KEY", codes)

    def test_snapshot_uid_is_retained_separately_from_durable_identity(self) -> None:
        report = self.make_report()
        report["devices"][0]["identifiers"] = {
            "device_mac_address": {"sha256": "a" * 64},
            "uid": {"sha256": "b" * 64},
        }
        projected = self.project(report)
        device = next(item for item in projected["devices"] if item["id"] == "device:fritz:" + "a" * 20)
        self.assertEqual("durable", device["identityScope"])
        self.assertIsNotNone(device["snapshotIdentityFingerprint"])
        self.assertEqual("fritz.fleet.snapshot-identity", device["snapshotIdentityFingerprint"]["scope"])

    def test_legacy_privacy_violation_is_rejected(self) -> None:
        report = self.make_report()
        report["privacy"]["networkAddressesIncluded"] = True
        with self.assertRaises(ValueError):
            projector.assert_safe_inventory(report)

    def test_legacy_mutating_inventory_is_rejected(self) -> None:
        report = self.make_report()
        report["mutation"]["mutatingActionsCalled"] = ["Synthetic.SetValue"]
        with self.assertRaises(ValueError):
            projector.assert_safe_inventory(report)

    def test_v2_privacy_violation_is_rejected(self) -> None:
        report = self.make_v2_report()
        report["privacy"]["rawDeviceIdentifiersIncluded"] = True
        with self.assertRaises(ValueError):
            projector.assert_safe_inventory(report)

    def test_v2_mutating_inventory_is_rejected(self) -> None:
        report = self.make_v2_report()
        report["mutationAudit"]["mutatingTr064ActionsInvoked"] = ["Synthetic.SetValue"]
        with self.assertRaises(ValueError):
            projector.assert_safe_inventory(report)


if __name__ == "__main__":
    unittest.main()
