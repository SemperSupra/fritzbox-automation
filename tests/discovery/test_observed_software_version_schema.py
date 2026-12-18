#!/usr/bin/env python3
from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "discovery-capability-map.schema.json"


class ObservedSoftwareVersionSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with SCHEMA_PATH.open("r", encoding="utf-8") as handle:
            cls.schema = json.load(handle)

    def test_raw_observation_fields_exist_without_forcing_interpretation(self) -> None:
        binding = self.schema["$defs"]["targetBinding"]
        props = binding["properties"]
        self.assertIn("observedSoftwareVersion", props)
        self.assertIn("softwareVersionSource", props)
        self.assertIn("softwareVersionClassification", props)
        self.assertNotIn("observedSoftwareVersion", binding.get("required", []))
        self.assertNotIn("semanticSoftwareVersion", binding.get("required", []))
        self.assertNotIn("exactSoftwareVersion", binding.get("required", []))

    def test_unresolved_is_a_first_class_classification(self) -> None:
        allowed = set(
            self.schema["$defs"]["targetBinding"]["properties"]["softwareVersionClassification"]["enum"]
        )
        self.assertTrue({"unresolved", "semantic-release", "exact-device-version", "component-firmware"}.issubset(allowed))


if __name__ == "__main__":
    unittest.main()
