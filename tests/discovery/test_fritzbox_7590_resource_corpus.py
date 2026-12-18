from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "discovery-map" / "fritzbox-7590-8.25-resource-corpus.json"


class Fritz7590ResourceCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.device = cls.document["devices"][0]
        cls.artifacts = {item["id"]: item for item in cls.device["artifacts"]}
        cls.components = {item["id"]: item for item in cls.device["components"]}

    def test_official_binary_artifacts_do_not_claim_unacquired_hashes(self) -> None:
        for artifact_id in (
            "artifact:fritz7590-8.25-firmware",
            "artifact:fritz7590-8.25-recovery",
            "artifact:fritz7590-8.25-osp",
        ):
            artifact = self.artifacts[artifact_id]
            self.assertEqual(artifact["authority"], "vendor-official")
            self.assertIsNone(artifact["sha256"])
            self.assertEqual(artifact["redistribution"], "metadata-only")
            self.assertEqual(artifact["evidenceState"], "documented")

    def test_official_binary_source_provenance_is_machine_readable(self) -> None:
        expected = {
            "artifact:fritz7590-8.25-firmware": (42393600, "2026-03-26T13:44:00+01:00"),
            "artifact:fritz7590-8.25-recovery": (42782488, "2026-03-26T13:44:00+01:00"),
            "artifact:fritz7590-8.25-osp": (633140613, "2026-03-26T14:58:00+01:00"),
        }
        for artifact_id, (byte_length, modified) in expected.items():
            artifact = self.artifacts[artifact_id]
            self.assertEqual(byte_length, artifact["sourceMetadata"]["byteLength"])
            self.assertEqual(modified, artifact["sourceMetadata"]["lastModified"])
            self.assertEqual("metadata-only", artifact["acquisition"]["status"])
            self.assertIsNone(artifact["acquisition"]["retrievedAt"])
            self.assertIsNone(artifact["acquisition"]["byteLength"])
            self.assertIsNone(artifact["sha256"])

    def test_community_catalog_is_corroborating_not_authoritative(self) -> None:
        artifact = self.artifacts["artifact:freetz-ng-7590-osp-catalog"]
        self.assertEqual(artifact["authority"], "community")
        self.assertEqual(artifact["kind"], "community-research")
        self.assertEqual(artifact["drift"]["reasonCode"], "CORROBORATING_NOT_AUTHORITATIVE")

    def test_platform_marker_does_not_claim_specific_hardware(self) -> None:
        platform = self.components["component:platform-grx5"]
        self.assertEqual(platform["kind"], "sdk-bsp")
        self.assertEqual(platform["implementationClass"], "unknown")
        self.assertEqual(platform["evidenceState"], "documented")
        self.assertEqual(
            platform["drift"]["reasonCode"],
            "PLATFORM_LABEL_ONLY_COMPONENT_BOM_UNRESOLVED",
        )

    def test_verified_components_require_official_and_live_evidence(self) -> None:
        hosts = self.components["component:avm-tr064-hosts"]
        mesh = self.components["component:avm-mesh-topology"]
        self.assertEqual(hosts["evidenceState"], "verified")
        self.assertEqual(mesh["evidenceState"], "verified")
        self.assertIn("evidence:synthetic-issue20-pass", hosts["evidenceRefs"])
        self.assertIn("evidence:synthetic-issue20-pass", mesh["evidenceRefs"])
        self.assertIn("evidence:avm-tr064-hosts-v31", hosts["evidenceRefs"])
        self.assertIn("evidence:avm-mesh-topology-v4", mesh["evidenceRefs"])

    def test_uncharacterized_ecology_domains_remain_empty_or_unknown(self) -> None:
        self.assertEqual(self.device["ecosystems"], [])
        self.assertEqual(self.device["radiosAndProtocols"], [])

        behavior = self.device["networkBehavior"]
        self.assertEqual(behavior["addressing"]["mode"], "unknown")
        self.assertEqual(behavior["addressing"]["evidenceState"], "hypothesis")
        for key, observation in behavior["dns"].items():
            self.assertEqual(observation["state"], "unknown", key)
            self.assertEqual(observation["evidenceState"], "hypothesis", key)
        for key in ("ipv6", "timeSource", "discovery", "cloudDependency", "sideChannels", "tls"):
            self.assertEqual(behavior[key]["state"], "unknown", key)
            self.assertEqual(behavior[key]["evidenceState"], "hypothesis", key)

    def test_live_evidence_is_bound_to_full_pass_source_and_hash(self) -> None:
        evidence = {item["id"]: item for item in self.document["evidence"]}
        live = evidence["evidence:synthetic-issue20-pass"]
        self.assertEqual(
            live["sha256"],
            "3bf03763a1217b2b6d240d6d05f46a88aa6fb1c288a49b1a828f3df5de3c0226",
        )
        self.assertEqual(
            live["sourceRevision"],
            "94cf27a5ffe6bd20859fc6acd61278b7009981c3",
        )
        self.assertFalse(live["sensitiveValuesIncluded"])


if __name__ == "__main__":
    unittest.main()
