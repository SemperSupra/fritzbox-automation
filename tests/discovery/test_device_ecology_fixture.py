#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "schemas" / "device-ecology.schema.json"
FIXTURE = ROOT / "fixtures" / "discovery-map" / "synthetic-device-ecology.json"


def load(path: pathlib.Path):
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def walk(value):
    yield value
    if isinstance(value, dict):
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


class DeviceEcologyFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = load(SCHEMA)
        cls.fixture = load(FIXTURE)
        cls.device = cls.fixture["devices"][0]

    def test_schema_and_fixture_versions_match(self) -> None:
        self.assertEqual(self.schema["properties"]["schemaVersion"]["const"], 1)
        self.assertEqual(self.fixture["schemaVersion"], 1)

    def test_ecology_joins_by_stable_device_reference(self) -> None:
        self.assertEqual(self.device["deviceRef"], "device:synthetic-smart-device")

    def test_resource_survey_has_versioned_artifact_classes(self) -> None:
        kinds = {item["kind"] for item in self.device["artifacts"]}
        self.assertIn("firmware", kinds)
        self.assertIn("sdk", kinds)
        for item in self.device["artifacts"]:
            self.assertIn("authority", item)
            self.assertIn("redistribution", item)
            self.assertIn("evidenceState", item)
            self.assertIn("drift", item)

    def test_artifact_source_and_acquisition_metadata_are_distinct(self) -> None:
        by_id = {item["id"]: item for item in self.device["artifacts"]}
        firmware = by_id["artifact:synthetic-firmware"]
        sdk = by_id["artifact:synthetic-sdk"]

        self.assertEqual(4096, firmware["sourceMetadata"]["byteLength"])
        self.assertEqual("verified", firmware["acquisition"]["status"])
        self.assertEqual(4096, firmware["acquisition"]["byteLength"])
        self.assertIsNotNone(firmware["sha256"])

        self.assertEqual(123456, sdk["sourceMetadata"]["byteLength"])
        self.assertEqual("metadata-only", sdk["acquisition"]["status"])
        self.assertIsNone(sdk["acquisition"]["retrievedAt"])
        self.assertIsNone(sdk["acquisition"]["byteLength"])
        self.assertIsNone(sdk["sha256"])

    def test_verified_acquisition_schema_requires_content_identity(self) -> None:
        artifact = self.schema["$defs"]["artifactResource"]
        verified_rule = artifact["allOf"][0]
        then_props = verified_rule["then"]["properties"]
        self.assertIn("$ref", then_props["sha256"])
        acquisition = then_props["acquisition"]
        self.assertIn("retrievedAt", acquisition["required"])
        self.assertIn("byteLength", acquisition["required"])

    def test_acquired_schema_requires_local_byte_metadata(self) -> None:
        artifact = self.schema["$defs"]["artifactResource"]
        acquired_rule = artifact["allOf"][1]
        acquisition = acquired_rule["then"]["properties"]["acquisition"]
        self.assertIn("retrievedAt", acquisition["required"])
        self.assertIn("byteLength", acquisition["required"])
        self.assertEqual("string", acquisition["properties"]["retrievedAt"]["type"])
        self.assertEqual("integer", acquisition["properties"]["byteLength"]["type"])

    def test_metadata_only_schema_forbids_local_acquired_byte_metadata(self) -> None:
        artifact = self.schema["$defs"]["artifactResource"]
        metadata_rule = artifact["allOf"][2]
        acquisition = metadata_rule["then"]["properties"]["acquisition"]["properties"]
        self.assertEqual("null", acquisition["retrievedAt"]["type"])
        self.assertEqual("null", acquisition["byteLength"]["type"])

    def test_component_lineage_distinguishes_implementation_classes(self) -> None:
        classes = {item["implementationClass"] for item in self.device["components"]}
        self.assertIn("upstream", classes)
        self.assertIn("vendor-custom", classes)

    def test_multiple_ecosystem_roles_are_representable(self) -> None:
        ecosystems = {item["ecosystem"]: item for item in self.device["ecosystems"]}
        self.assertGreaterEqual(len(ecosystems), 2)
        self.assertIn("accessory", {item["role"] for item in ecosystems.values()})
        self.assertIn("cloud-client", {item["role"] for item in ecosystems.values()})

    def test_advertised_relationship_is_not_promoted_to_verified(self) -> None:
        advertised = [item for item in self.device["ecosystems"] if item["evidenceState"] == "advertised"]
        self.assertTrue(advertised)
        self.assertTrue(all(item["evidenceState"] != "verified" for item in advertised))

    def test_radio_protocol_inventory_is_separate_from_ecosystems(self) -> None:
        technologies = {item["technology"] for item in self.device["radiosAndProtocols"]}
        self.assertGreaterEqual(len(technologies), 2)

    def test_powerline_is_first_class_and_retains_homeplug_detail(self) -> None:
        enum = self.schema["$defs"]["radioProtocol"]["properties"]["technology"]["enum"]
        self.assertIn("powerline", enum)
        powerline = next(
            item for item in self.device["radiosAndProtocols"]
            if item["technology"] == "powerline"
        )
        self.assertEqual("documented", powerline["evidenceState"])
        self.assertIn("HomePlug AV", powerline["bandOrTransport"])
        self.assertIn("2x2 MIMO", powerline["bandOrTransport"])
        self.assertNotEqual("other", powerline["technology"])

    def test_powerline_data_plane_does_not_infer_control_authority(self) -> None:
        powerline = next(
            item for item in self.device["radiosAndProtocols"]
            if item["technology"] == "powerline"
        )
        self.assertEqual("data-plane-bridge", powerline["role"])
        self.assertNotIn("capabilityRefs", powerline)
        self.assertNotIn("mutationAuthorization", powerline)
        self.assertNotIn("candidateActuators", powerline)

    def test_network_behavior_has_addressing_and_resolution_evidence(self) -> None:
        behavior = self.device["networkBehavior"]
        self.assertIn("addressing", behavior)
        self.assertIn("dns", behavior)
        self.assertIn("cloudDependency", behavior)
        self.assertIn("sideChannels", behavior)
        self.assertIn("tls", behavior)

    def test_addressing_schema_includes_common_and_unknown_states(self) -> None:
        enum = self.schema["$defs"]["networkBehavior"]["properties"]["addressing"]["properties"]["mode"]["enum"]
        for value in ("dhcp", "static", "self-assigned", "mixed", "unknown"):
            self.assertIn(value, enum)

    def test_sensitive_values_are_not_marked_as_included(self) -> None:
        for node in walk(self.fixture):
            if isinstance(node, dict) and "sensitiveValuesIncluded" in node:
                self.assertIs(node["sensitiveValuesIncluded"], False)

    def test_revalidation_is_a_first_class_drift_state(self) -> None:
        self.assertIn("revalidation-required", self.schema["$defs"]["driftStatus"]["enum"])


if __name__ == "__main__":
    unittest.main()
