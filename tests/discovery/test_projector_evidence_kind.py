"""Projector evidence-kind contract regression (public projection).

The projector scripts stamp the evidence kind for maps built from a
caller-supplied report. That report is unverified: the stamp must not
claim live authenticity, so the projectors emit ``caller-report``.
Both schema enums must accept ``caller-report`` alongside
``synthetic-report`` (the kind carried by this tree's sanitized
fixtures); ``live-report`` is not part of the public contract.

Validation uses a real JSON Schema validator when ``jsonschema`` is
importable; otherwise it falls back to checking the evidence entries
against the schema's evidence-kind enum and required fields, which is
the contract this regression pins.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests" / "discovery"
CAPABILITY_SCHEMA_PATH = ROOT / "schemas" / "discovery-capability-map.schema.json"


def load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def evidence_kind_enum(schema_path: pathlib.Path) -> list:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    return schema["$defs"]["evidenceRef"]["properties"]["kind"]["enum"]


def schema_errors(instance: dict, schema: dict) -> list:
    """Return validation errors for instance against schema (empty = valid)."""
    try:
        import jsonschema
    except ImportError:
        enum = schema["$defs"]["evidenceRef"]["properties"]["kind"]["enum"]
        errors = []
        for entry in instance.get("evidence", []):
            if entry.get("kind") not in enum:
                errors.append(f"evidence kind {entry.get('kind')!r} not in enum")
            for field in ("id", "kind", "locator", "target", "sensitiveValuesIncluded"):
                if field not in entry:
                    errors.append(f"evidence entry missing {field!r}")
        return errors
    validator = jsonschema.Draft202012Validator(schema)
    return [error.message for error in validator.iter_errors(instance)]


class ProjectorEvidenceKindTests(unittest.TestCase):
    def smoke_output(self) -> dict:
        module = load(
            "projector_kind_smoke_tests",
            TESTS / "test_project_fritz_smoke_to_map.py",
        )
        case = module.ProjectFritzSmokeTests(
            "test_projection_is_deterministic_and_read_only"
        )
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            manifest_path, report_path = case.write_bundle(
                directory, case.make_report()
            )
            manifest = module.projector.load_json(manifest_path)
            report = module.projector.load_json(report_path)
            report_hash = module.projector.validate_bundle(
                manifest, report, report_path
            )
            return module.projector.build_map(manifest, report, report_hash)

    def fleet_output(self) -> dict:
        module = load(
            "projector_kind_fleet_tests",
            TESTS / "test_project_fritz_fleet_to_map.py",
        )
        case = module.FritzFleetProjectionTests(
            "test_projects_legacy_multiple_devices_without_inventing_actuators"
        )
        return case.project(case.make_report())

    def outputs(self):
        return (("smoke", self.smoke_output()), ("fleet", self.fleet_output()))

    def test_projector_outputs_use_caller_report_kind(self) -> None:
        for name, output in self.outputs():
            with self.subTest(projector=name):
                self.assertEqual(output["evidence"][0]["kind"], "caller-report")

    def test_projector_outputs_validate_against_capability_schema(self) -> None:
        schema = json.loads(CAPABILITY_SCHEMA_PATH.read_text(encoding="utf-8"))
        for name, output in self.outputs():
            with self.subTest(projector=name):
                self.assertEqual(schema_errors(output, schema), [])

    def test_unknown_evidence_kind_is_rejected(self) -> None:
        schema = json.loads(CAPABILITY_SCHEMA_PATH.read_text(encoding="utf-8"))
        for name, output in self.outputs():
            with self.subTest(projector=name):
                mutated = copy.deepcopy(output)
                mutated["evidence"][0]["kind"] = "bogus-kind"
                self.assertNotEqual(schema_errors(mutated, schema), [])

    def test_both_schemas_accept_caller_and_synthetic_kinds(self) -> None:
        for schema_name in (
            "device-ecology.schema.json",
            "discovery-capability-map.schema.json",
        ):
            with self.subTest(schema=schema_name):
                enum = evidence_kind_enum(ROOT / "schemas" / schema_name)
                self.assertIn("caller-report", enum)
                self.assertIn("synthetic-report", enum)


if __name__ == "__main__":
    unittest.main()
