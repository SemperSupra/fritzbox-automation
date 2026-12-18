#!/usr/bin/env python3
"""Offline invariants for the initial discovery/capability-map contract.

Uses only the Python standard library. A full JSON Schema validator may be added to
CI later, but these tests deliberately require no new workstation dependency.
"""
from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "discovery-capability-map.schema.json"
FIXTURE_PATH = ROOT / "fixtures" / "discovery-map" / "issue-20-pass.json"

STABLE_ID = re.compile(r"^[a-z0-9][a-z0-9._:-]*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SOURCE_REVISION = re.compile(r"^[0-9a-f]{40}$")
FORBIDDEN_SECRET_KEYS = {
    "password",
    "sid",
    "challenge",
    "cookie",
    "cookies",
    "authorization",
    "authorizationHeader",
    "authorizationHeaders",
    "rawIpAddress",
    "rawIpAddresses",
    "rawMacAddress",
    "rawMacAddresses",
    "rawMeshTopology",
}


def load_json(path: pathlib.Path):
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


def collect_ids(value) -> list[str]:
    ids: list[str] = []
    for node in walk(value):
        if isinstance(node, dict) and isinstance(node.get("id"), str):
            ids.append(node["id"])
    return ids


def collect_evidence_refs(value) -> list[str]:
    refs: list[str] = []
    for node in walk(value):
        if isinstance(node, dict) and isinstance(node.get("evidenceRefs"), list):
            refs.extend(str(item) for item in node["evidenceRefs"])
    return refs


def collect_candidate_actuators(value) -> list[dict]:
    result: list[dict] = []
    for node in walk(value):
        if isinstance(node, dict) and isinstance(node.get("candidateActuators"), list):
            result.extend(item for item in node["candidateActuators"] if isinstance(item, dict))
    return result


def collect_read_surfaces(value) -> list[dict]:
    result: list[dict] = []
    for node in walk(value):
        if isinstance(node, dict) and isinstance(node.get("readSurfaces"), list):
            result.extend(item for item in node["readSurfaces"] if isinstance(item, dict))
    return result


class DiscoveryMapFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = load_json(SCHEMA_PATH)
        cls.fixture = load_json(FIXTURE_PATH)

    def test_schema_and_fixture_parse_and_share_version(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.fixture["schemaVersion"], 1)
        self.assertEqual(self.schema["properties"]["schemaVersion"]["const"], 1)

    def test_top_level_required_fields_are_present(self) -> None:
        for name in self.schema["required"]:
            self.assertIn(name, self.fixture)

    def test_source_and_evidence_are_bound_to_exact_revision(self) -> None:
        revision = self.fixture["observation"]["sourceRevision"]
        self.assertRegex(revision, SOURCE_REVISION)
        live = next(item for item in self.fixture["evidence"] if item["id"] == "evidence:synthetic-issue20-pass")
        self.assertEqual(live["sourceRevision"], revision)
        self.assertRegex(live["sha256"], SHA256)

    def test_stable_ids_are_unique_and_schema_compatible(self) -> None:
        ids = collect_ids(self.fixture)
        self.assertEqual(len(ids), len(set(ids)), "stable IDs must be unique within one map")
        for value in ids:
            self.assertRegex(value, STABLE_ID)

    def test_all_evidence_references_resolve(self) -> None:
        evidence_ids = {item["id"] for item in self.fixture["evidence"]}
        for ref in collect_evidence_refs(self.fixture):
            self.assertIn(ref, evidence_ids)

    def test_fixture_contains_no_secret_bearing_keys(self) -> None:
        for node in walk(self.fixture):
            if isinstance(node, dict):
                forbidden = FORBIDDEN_SECRET_KEYS.intersection(node.keys())
                self.assertFalse(forbidden, f"secret/private raw field keys present: {sorted(forbidden)}")
                for key, value in node.items():
                    if key in {"sensitiveValuesIncluded", "secretMaterialIncluded"}:
                        self.assertIs(value, False)

    def test_candidate_actuator_is_not_authorized_by_discovery(self) -> None:
        actuators = collect_candidate_actuators(self.fixture)
        self.assertTrue(actuators)
        candidate = next(item for item in actuators if item["id"] == "actuator:dns.native.save")
        self.assertEqual(candidate["evidenceState"], "advertised")
        self.assertEqual(candidate["mutationAuthorization"], "disabled")
        self.assertIsNone(candidate["dangerous"])
        self.assertEqual(candidate["couplingStatus"], "unknown")
        self.assertTrue(candidate["drift"]["revalidationRequired"])

    def test_unknown_dangerous_state_cannot_be_interpreted_as_enabled(self) -> None:
        for actuator in collect_candidate_actuators(self.fixture):
            if actuator.get("dangerous") is None:
                self.assertNotEqual(actuator["mutationAuthorization"], "enabled-by-policy")

    def test_verified_read_surfaces_cover_identity_dns_and_mesh(self) -> None:
        surfaces = {item["id"]: item for item in collect_read_surfaces(self.fixture)}
        required = {
            "surface:deviceinfo.getinfo",
            "surface:dns.generic-api.read",
            "surface:mesh.path.read",
            "surface:mesh.document.read",
        }
        self.assertTrue(required.issubset(surfaces))
        for surface_id in required:
            self.assertEqual(surfaces[surface_id]["evidenceState"], "verified-read")
            self.assertTrue(surfaces[surface_id]["available"])

    def test_native_dns_redirect_is_diagnostic_not_global_failure(self) -> None:
        dns = next(
            resource
            for resource in self.fixture["devices"][0]["resources"]
            if resource["id"] == "resource:dns.upstream"
        )
        native = next(item for item in dns["readSurfaces"] if item["id"] == "surface:dns.native-page.read")
        generic = next(item for item in dns["readSurfaces"] if item["id"] == "surface:dns.generic-api.read")
        self.assertFalse(native["available"])
        self.assertTrue(generic["available"])
        self.assertEqual(dns["diagnostics"][0]["layer"], "read-surface")
        self.assertFalse(dns["diagnostics"][0]["sensitiveValuesIncluded"])

    def test_schema_allows_explicit_unknown_dangerous_value(self) -> None:
        dangerous_schema = self.schema["$defs"]["candidateActuator"]["properties"]["dangerous"]
        self.assertIn("null", dangerous_schema["type"])
        self.assertIn("boolean", dangerous_schema["type"])


if __name__ == "__main__":
    unittest.main()
