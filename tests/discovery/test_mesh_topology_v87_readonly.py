"""Official v8.7-shaped synthetic topology safety/identity tests. No device IO."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "discovery" / "mesh_topology_v87_readonly.py"
SPEC = importlib.util.spec_from_file_location("mesh_topology_v87_readonly", SOURCE)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
KEY = b"k" * 48


def device(uid, mac, role, iface, *, meshed=None, links=None, media="LAN", addresses=None):
    obj = {
        "uid": uid, "device_mac_address": mac, "device_model": "FRITZ!Box synthetic",
        "device_manufacturer": "AVM", "mesh_role": role, "metrics": {"wan_counters": None, "latency_measurement": None},
        "node_interfaces": [{"uid": iface, "type": media, "mac_address": mac,
                             "is_upstream": False, "node_uid": uid,
                             "node_links": links or []}],
    }
    if meshed is not None:
        obj["is_meshed"] = meshed
    if addresses is not None:
        obj["ip_addresses"] = addresses
    return obj


def link(uid, n1, n2, i1, i2, media="LAN", state="CONNECTED", **extra):
    return {"uid":uid, "type":media, "state":state, "node_1_uid":n1, "node_2_uid":n2,
            "node_interface_1_uid":i1, "node_interface_2_uid":i2, **extra}


def topology():
    l = link("transient-link", "M", "R", "M-lan", "R-lan", "LAN",
             cur_availability_rx=255, cur_availability_tx=88)
    m = device("M", "02:11:22:33:44:01", "master", "M-lan", meshed=True,
               links=[copy.deepcopy(l)], addresses=[
                   {"version":"V4", "value":"192.0.2.1/24", "attributes":["STATIC"]},
                   {"version":"V6", "value":"2001:db8::1/64", "attributes":["STATIC"]},
               ])
    r = device("R", "02:11:22:33:44:02", "slave", "R-lan", meshed=True,
               links=[copy.deepcopy(l)])
    u = device("U", "02:11:22:33:44:03", "unknown", "U-plc", meshed=False, media="PLC")
    return {"schema_version":"8.7", "nodes":[m,r,u]}


class MeshV87Audit(unittest.TestCase):
    def test_schema_shaped_v87_topology_dedupes_two_sided_link(self):
        result = audit.project(topology(), KEY)
        self.assertEqual(result["summary"]["nodeCount"], 3)
        self.assertEqual(result["summary"]["linkCountDistinct"], 1)
        self.assertEqual(result["summary"]["linkOccurrences"], 2)
        self.assertEqual(result["summary"]["connectedLinksByMedia"], {"LAN": 1})
        self.assertEqual(result["summary"]["masterRoleObserved"], 1)
        self.assertEqual(result["links"][0]["availabilityRxPercent"], None)
        self.assertEqual(result["links"][0]["availabilityTxPercent"], 88)
        self.assertEqual(result["summary"]["connectedCyclesObserved"], 0)
        self.assertTrue(all(d["identityScope"]=="DURABLE_MAC_DERIVED" for d in result["nodes"]))
        self.assertEqual(max(d["addressCountVerified"] for d in result["nodes"]), 2)
        self.assertFalse(result["nativeFritzMeshMembershipInferred"])
        self.assertEqual(result["mutationAuthority"], "NONE")

    def test_macs_are_hmac_pseudonyms_and_raw_contents_never_echoed(self):
        s = json.dumps(audit.project(topology(),KEY), sort_keys=True)
        for forbidden in ("02:11:22:33:44", "192.0.2.1", "2001:db8::1", "transient-link",
                          '"M-lan"', '"R-lan"', '"M"', '"R"', "FRITZ!Box synthetic"):
            self.assertNotIn(forbidden, s)
        self.assertIn('"publicationAuthority": "PRIVATE_ONLY"', s)
        self.assertFalse(audit.project(topology(),KEY)["rawTopologyPublished"])

    def test_uid_churn_does_not_change_durable_device_identity(self):
        original = topology()
        changed = copy.deepcopy(original)
        changed["nodes"][0]["uid"] = "other-master-UID"
        changed["nodes"][1]["uid"] = "other-repeater-UID"
        changed["nodes"][0]["node_interfaces"][0]["uid"] = "new-master-iface"
        changed["nodes"][1]["node_interfaces"][0]["uid"] = "new-repeat-iface"
        changed["nodes"][0]["node_interfaces"][0]["node_uid"] = "other-master-UID"
        changed["nodes"][1]["node_interfaces"][0]["node_uid"] = "other-repeater-UID"
        for node in changed["nodes"][:2]:
            l = node["node_interfaces"][0]["node_links"][0]
            l.update(uid="changed-link", node_1_uid="other-master-UID", node_2_uid="other-repeater-UID",
                     node_interface_1_uid="new-master-iface", node_interface_2_uid="new-repeat-iface")
        a, b = audit.project(original,KEY), audit.project(changed,KEY)
        self.assertEqual({n["deviceRef"] for n in a["nodes"]},
                         {n["deviceRef"] for n in b["nodes"]})
        self.assertNotEqual(a["snapshotFingerprintHmacSha256"],b["snapshotFingerprintHmacSha256"])

    def test_duplicate_macs_force_snapshot_scoped_refs(self):
        d = topology()
        d["nodes"][1]["device_mac_address"] = d["nodes"][0]["device_mac_address"]
        a = audit.project(d,KEY)
        self.assertEqual(sum(n["identityScope"]=="SNAPSHOT_ONLY" for n in a["nodes"]),2)
        self.assertEqual(sum(x["code"]=="DURABLE_DEVICE_ID_UNVERIFIED" for x in a["diagnostics"]),2)

    def test_weak_refs_do_not_alias_distinct_snapshot_contents(self):
        a = topology()
        a["nodes"][2]["device_mac_address"] = None
        b = copy.deepcopy(a)
        b["nodes"][2]["uid"] = "replacement"
        b["nodes"][2]["node_interfaces"][0]["node_uid"] = "replacement"
        pa, pb = audit.project(a, KEY), audit.project(b, KEY)
        weak = lambda p: next(n["deviceRef"] for n in p["nodes"] if n["identityScope"] == "SNAPSHOT_ONLY")
        self.assertNotEqual(pa["snapshotFingerprintHmacSha256"], pb["snapshotFingerprintHmacSha256"])
        self.assertNotEqual(weak(pa), weak(pb))
        self.assertEqual(weak(pa), weak(audit.project(a, KEY)))
        self.assertTrue(weak(pa).startswith("s:" + pa["snapshotFingerprintHmacSha256"] + ":"))

    def test_group_addresses_never_become_durable_device_refs(self):
        for mac in ("01:00:5e:00:00:01", "33:33:00:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            with self.subTest(mac=mac):
                d = topology()
                d["nodes"][0]["device_mac_address"] = mac
                master = next(n for n in audit.project(d, KEY)["nodes"] if n["meshRole"] == "master")
                self.assertEqual(master["identityScope"], "SNAPSHOT_ONLY")
        d = topology()
        master = next(n for n in audit.project(d, KEY)["nodes"] if n["meshRole"] == "master")
        self.assertEqual(master["identityScope"], "DURABLE_MAC_DERIVED")

    def test_plc_loops_are_allowed_not_defective_router_cycles(self):
        d = {"schema_version":"8.7", "nodes":[]}
        for i in range(3):
            d["nodes"].append(device(str(i),f"02:00:00:00:00:0{i+1}","slave",f"iface-{i}",media="PLC"))
        for i,j in ((0,1),(1,2),(0,2)):
            row=link(f"plc-{i}-{j}",str(i),str(j),f"iface-{i}",f"iface-{j}","PLC")
            for n in (i,j):
                d["nodes"][n]["node_interfaces"][0]["node_links"].append(copy.deepcopy(row))
        a=audit.project(d,KEY)
        self.assertEqual(a["summary"]["connectedLinksByMedia"],{"PLC":3})
        self.assertEqual(a["summary"]["connectedCyclesObserved"],1)
        self.assertFalse(a["summary"]["cycleDetectedIsAnError"])

    def test_unlinked_node_is_unknown_not_assumed_offline(self):
        a=audit.project(topology(),KEY)
        self.assertEqual(sum(n["observedLinkState"]=="NO_CONNECTED_LINK_OBSERVED" for n in a["nodes"]),1)
        self.assertFalse(any("OFFLINE" in x["code"] for x in a["diagnostics"]))

    def test_dangling_link_is_explicit_unknown_not_inferred(self):
        d=topology()
        d["nodes"][1]["node_interfaces"][0]["node_links"].clear()
        d["nodes"][1]["node_interfaces"].clear()
        a=audit.project(d,KEY)
        self.assertEqual(a["summary"]["linksWithUnresolvedEndpoint"],1)
        self.assertEqual(a["summary"]["connectedLinksByMedia"],{})
        self.assertTrue(any(x["code"]=="LINK_ENDPOINT_UNVERIFIED" for x in a["diagnostics"]))

    def test_conflicting_duplicate_link_is_denied(self):
        d=topology()
        d["nodes"][1]["node_interfaces"][0]["node_links"][0]["state"]="DISCONNECTED"
        with self.assertRaisesRegex(audit.MeshEvidenceError,"LINK_UID_CONFLICT"):
            audit.project(d,KEY)

    def test_reused_node_uid_is_denied(self):
        d=topology();d["nodes"][1]["uid"]="M"
        with self.assertRaisesRegex(audit.MeshEvidenceError,"DUPLICATE_TOPOLOGY_UID"):
            audit.project(d,KEY)

    def test_wrong_schema_version_denied(self):
        d=topology();d["schema_version"]="7.8"
        with self.assertRaisesRegex(audit.MeshEvidenceError,"UNQUALIFIED_SCHEMA_VERSION"):
            audit.project(d,KEY)

    def test_invalid_cidr_not_endpoint_evidence(self):
        d=topology();d["nodes"][0]["ip_addresses"]=[
            {"version":"V4", "value":"192.0.2.1/24", "attributes":[]},
            {"version":"V4", "value":"not-an-ip/24", "attributes":[]},
            {"version":"V6", "value":"2001:db8::1/64", "attributes":[]},
        ]
        a=audit.project(d,KEY)
        self.assertEqual(max(n["addressCountVerified"] for n in a["nodes"]),2)
        self.assertTrue(any(x["code"]=="ADDRESS_UNVERIFIED" for x in a["diagnostics"]))

    def test_unknown_availability_255_not_percentage(self):
        d=topology()
        for node in d["nodes"][:2]:
            node["node_interfaces"][0]["node_links"][0]["cur_availability_rx"]=255
        a=audit.project(d,KEY)
        self.assertIsNone(a["links"][0]["availabilityRxPercent"])

    def test_standard_11k11v_fields_are_observations_not_mesh_membership(self):
        d=topology()
        d["nodes"][0]["node_interfaces"][0].update(type="WLAN", steering_enabled=True,
                            **{"11k_friendly":True,"11v_friendly":False})
        a=audit.project(d,KEY)
        master=next(n for n in a["nodes"] if n["meshRole"]=="master")
        self.assertEqual(master["steering"], {"enabled": True,"k11": True,"v11": False})
        self.assertFalse(a["steeringStandardsProvedBySchema"])

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(audit.MeshEvidenceError,"DUPLICATE_JSON_KEY"):
            audit.load_bytes(b'{"schema_version":"8.7","schema_version":"7.8","nodes":[]}')

    def test_short_identity_key_rejected(self):
        with self.assertRaisesRegex(audit.MeshEvidenceError,"IDENTITY_KEY_REQUIRED"):
            audit.project(topology(),b"weak")

    def test_conflicting_duplicate_link_metrics_do_not_promote_quality(self):
        d=topology()
        d["nodes"][1]["node_interfaces"][0]["node_links"][0]["cur_availability_tx"]=25
        a=audit.project(d,KEY)
        self.assertIsNone(a["links"][0]["availabilityRxPercent"])
        self.assertIsNone(a["links"][0]["availabilityTxPercent"])
        self.assertTrue(any(x["code"]=="LINK_MEASUREMENT_CONFLICT" for x in a["diagnostics"]))

    def test_link_uid_colliding_with_later_interface_is_rejected(self):
        d=topology()
        d["nodes"][2]["node_interfaces"][0]["uid"]="transient-link"
        with self.assertRaisesRegex(audit.MeshEvidenceError,"LINK_UID_COLLIDES_WITH_NODE_OR_INTERFACE"):
            audit.project(d,KEY)

    def test_no_global_mutation_on_repeated_projection(self):
        d=topology()
        x=json.dumps(d,sort_keys=True)
        a,b=audit.project(d,KEY),audit.project(d,KEY)
        self.assertEqual(a,b)
        self.assertEqual(x,json.dumps(d,sort_keys=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
