from __future__ import annotations

import json
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "discovery-map" / "fritz-powerline-1220-1260-ecology.json"


class FritzPowerlineEcologyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = json.loads(FIXTURE.read_text(encoding="utf-8"))
        cls.devices = {item["deviceRef"]: item for item in cls.document["devices"]}

    def test_both_devices_use_first_class_powerline_transport(self) -> None:
        for device_ref in ("device:fritz-powerline-1220", "device:fritz-powerline-1260"):
            device = self.devices[device_ref]
            powerline = [item for item in device["radiosAndProtocols"] if item["technology"] == "powerline"]
            self.assertEqual(1, len(powerline), device_ref)
            self.assertNotEqual("other", powerline[0]["technology"])
            self.assertIn("HomePlug AV", powerline[0]["bandOrTransport"])
            self.assertIn("2x2 MIMO", powerline[0]["bandOrTransport"])
            self.assertEqual("documented", powerline[0]["evidenceState"])

    def test_1220_is_ethernet_powerline_only_in_documented_fixture(self) -> None:
        technologies = {
            item["technology"]
            for item in self.devices["device:fritz-powerline-1220"]["radiosAndProtocols"]
        }
        self.assertEqual({"powerline", "ethernet"}, technologies)

    def test_1260_retains_wifi_ethernet_and_powerline_data_planes(self) -> None:
        technologies = {
            item["technology"]
            for item in self.devices["device:fritz-powerline-1260"]["radiosAndProtocols"]
        }
        self.assertEqual({"powerline", "ethernet", "wifi"}, technologies)

    def test_transport_evidence_does_not_grant_control_authority(self) -> None:
        for device in self.devices.values():
            self.assertEqual([], device["components"])
            # A documented management relationship is distinct from control authority.
            for relationship in device["ecosystems"]:
                self.assertEqual("documented", relationship["evidenceState"])
                self.assertTrue(relationship["evidenceRefs"])
                self.assertEqual([], relationship["capabilityRefs"])
                self.assertNotIn("mutationAuthorization", relationship)
                self.assertNotIn("candidateActuators", relationship)
            for transport in device["radiosAndProtocols"]:
                self.assertNotIn("capabilityRefs", transport)
                self.assertNotIn("mutationAuthorization", transport)
                self.assertNotIn("candidateActuators", transport)
            self.assertEqual(
                "CONTROL_AND_NETWORK_BEHAVIOR_UNVERIFIED",
                device["drift"]["reasonCode"],
            )

    def test_documented_control_plane_is_separate_from_data_plane(self) -> None:
        for device_ref, expected_radios in {
            "device:fritz-powerline-1220": {
                "radio:fritz1220-powerline",
                "radio:fritz1220-ethernet",
            },
            "device:fritz-powerline-1260": {
                "radio:fritz1260-powerline",
                "radio:fritz1260-ethernet",
                "radio:fritz1260-wifi",
            },
        }.items():
            device = self.devices[device_ref]
            self.assertEqual(1, len(device["ecosystems"]))
            control = device["ecosystems"][0]
            self.assertEqual("AVM FRITZ local management", control["ecosystem"])
            self.assertEqual("managed-endpoint", control["role"])
            self.assertEqual("local", control["locality"])
            self.assertEqual("documented", control["evidenceState"])
            self.assertEqual([], control["capabilityRefs"])
            self.assertEqual(expected_radios, set(control["radioProtocolRefs"]))
            self.assertEqual(
                "DIRECT_CONTROL_PLANE_NOT_RUNTIME_VERIFIED",
                control["drift"]["reasonCode"],
            )

    def test_network_behavior_remains_unknown(self) -> None:
        for device in self.devices.values():
            behavior = device["networkBehavior"]
            self.assertEqual("unknown", behavior["addressing"]["mode"])
            for item in behavior["dns"].values():
                self.assertEqual("unknown", item["state"])
            for key in ("ipv6", "timeSource", "discovery", "cloudDependency", "sideChannels", "tls"):
                self.assertEqual("unknown", behavior[key]["state"])


if __name__ == "__main__":
    unittest.main()
