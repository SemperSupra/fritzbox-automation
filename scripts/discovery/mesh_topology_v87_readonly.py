#!/usr/bin/env python3
"""FRITZ!OS 8.25 Mesh topology v8.7: private, read-only evidence projection.

This is a bounded *subset* checker and normalized diagnostic projection, not
complete JSON Schema validation or the AVM proprietary Mesh control protocol.
It never uses topology UIDs/LLDP IDs as durable identities. No network calls,
control operations, WPS, SSID/key extraction, or live topology publication.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import sys

SCHEMA_VERSION = "8.7"
AVM_SCHEMA_URL = "https://fritz.support/resources/Mesh-Topology_Schema_v8.7.json"
MAX_BYTES = 4 * 1024 * 1024
MAX_NODES = 4096
MAX_INTERFACES = 32768
MAX_LINKS = 131072
MAX_UID_LEN = 256
MEDIA = frozenset(("LAN", "WLAN", "PLC", "DECT", "unknown"))
ROLES = frozenset(("master", "slave", "unknown"))
MAC = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


class MeshEvidenceError(ValueError):
    """Bounded fail-closed structural, identity, or input error."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise MeshEvidenceError(code)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result



def bound_depth(obj, limit=64):
    pending=[(obj,1)]
    while pending:
        item,depth=pending.pop()
        if isinstance(item,(dict,list)):
            if depth>limit: raise ValueError("NESTING_LIMIT")
            children=item.values() if isinstance(item,dict) else item
            pending.extend((child,depth+1) for child in children)

def finite_float(text):
    import math
    value=float(text)
    if not math.isfinite(value): raise ValueError("NONFINITE_NUMBER")
    return value

def load_bytes(raw: bytes) -> dict:
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES, "INPUT_SIZE")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs, parse_float=finite_float,
                              parse_constant=lambda _: require(False, "NONFINITE_JSON"))
        bound_depth(document)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise MeshEvidenceError("INVALID_JSON") from exc
    except MeshEvidenceError:
        raise
    except (ValueError, RecursionError) as exc:
        raise MeshEvidenceError("INVALID_JSON") from exc
    require(isinstance(document, dict), "ROOT_NOT_OBJECT")
    return document


def _uid(value, kind):
    require(isinstance(value, str) and 0 < len(value) <= MAX_UID_LEN, kind + "_UID")
    return value


def _valid_mac(value):
    return (isinstance(value, str) and MAC.fullmatch(value) is not None
            and (int(value[:2], 16) & 1) == 0
            and value.lower() != "00:00:00:00:00:00")


def _tri(value, label):
    require(value is None or type(value) is bool, label + "_INVALID")
    return value


def _availability(value, diagnostics, node_ref):
    if value is None or value == 255:
        return None
    if type(value) is not int or not 0 <= value <= 100:
        diagnostics.append({"code": "LINK_AVAILABILITY_UNKNOWN", "nodeRef": node_ref})
        return None
    return value


def _addr_count(node, diagnostics, node_ref):
    values = node.get("ip_addresses")
    if values is None:
        return 0
    require(isinstance(values, list) and len(values) <= 64, "IP_ADDRESS_SHAPE")
    count = 0
    for row in values:
        require(isinstance(row, dict), "IP_ADDRESS_SHAPE")
        raw = row.get("value")
        version = row.get("version")
        if not isinstance(raw, str) or version not in ("V4", "V6"):
            diagnostics.append({"code": "ADDRESS_UNVERIFIED", "nodeRef": node_ref})
            continue
        try:
            interface = ipaddress.ip_interface(raw)
        except ValueError:
            diagnostics.append({"code": "ADDRESS_UNVERIFIED", "nodeRef": node_ref})
            continue
        if interface.version != (4 if version == "V4" else 6):
            diagnostics.append({"code": "ADDRESS_UNVERIFIED", "nodeRef": node_ref})
            continue
        count += 1
    return count


def _reduced_link(row):
    require(isinstance(row, dict), "LINK_SHAPE")
    uid = _uid(row.get("uid"), "LINK")
    medium = row.get("type")
    state = row.get("state")
    require(isinstance(medium, str) and medium in MEDIA and isinstance(state, str) and state in ("CONNECTED", "DISCONNECTED"), "LINK_TYPE_STATE")
    keys = ("node_1_uid", "node_2_uid", "node_interface_1_uid", "node_interface_2_uid")
    endpoints = tuple(_uid(row.get(key), "LINK_ENDPOINT") for key in keys)
    return uid, medium, state, endpoints


def _reported_flag_coverage(rows, field, collection_present):
    # Coverage of rows in this report only, never exhaustive device observation.
    true_count = sum(row.get(field) is True for row in rows)
    false_count = sum(row.get(field) is False for row in rows)
    unknown_count = len(rows) - true_count - false_count
    status = ("MISSING_COLLECTION" if not collection_present else
              "NO_REPORTED_ROWS" if not rows else
              "PARTIAL_REPORTED_ROWS" if unknown_count else "ALL_REPORTED_ROWS_KNOWN")
    return {"reportedRows": len(rows), "trueRows": true_count,
            "falseRows": false_count, "unknownRows": unknown_count,
            "reportCoverage": status}


def _observation_coverage(node, address_count):
    present = "node_interfaces" in node
    interfaces = node.get("node_interfaces", [])
    wlan = [row for row in interfaces if row["type"] == "WLAN"]
    addresses = node.get("ip_addresses")
    if "ip_addresses" not in node:
        address_status = "MISSING_COLLECTION"
    elif addresses is None:
        address_status = "NULL_COLLECTION"
    elif not addresses:
        address_status = "NO_REPORTED_ROWS"
    elif address_count < len(addresses):
        address_status = "PARTIAL_REPORTED_ROWS"
    else:
        address_status = "ALL_REPORTED_ROWS_VERIFIED"
    return {"scope": "REPORTED_RECORDS_ONLY", "deviceCompleteness": "NOT_ESTABLISHED",
            "upstream": _reported_flag_coverage(interfaces, "is_upstream", present),
            "steering": {name: _reported_flag_coverage(wlan, field, present) for field, name in
                         (("steering_enabled", "enabled"), ("11k_friendly", "k11"), ("11v_friendly", "v11"))},
            "addresses": {"reportCoverage": address_status,
                          "reportedRows": len(addresses) if addresses is not None else None,
                          "verifiedRows": address_count,
                          "unverifiedRows": len(addresses) - address_count if addresses is not None else None}}


def project(topology: dict, secret: bytes, *, include_report_provenance=False,
            include_observation_coverage=False) -> dict:
    if include_observation_coverage:
        include_report_provenance = True
    require(isinstance(secret, bytes) and 32 <= len(secret) <= 128, "IDENTITY_KEY_REQUIRED")
    require(isinstance(topology, dict) and topology.get("schema_version") == SCHEMA_VERSION,
            "UNQUALIFIED_SCHEMA_VERSION")
    nodes = topology.get("nodes")
    require(isinstance(nodes, list) and len(nodes) <= MAX_NODES, "NODES_SHAPE_OR_CAP")

    by_uid = {}
    used_uids = set()
    identities = Counter()
    # Validate all snapshot-local node UIDs before building independent projections.
    for node in nodes:
        require(isinstance(node, dict) and isinstance(node.get("metrics"), dict), "NODE_SHAPE")
        uid = _uid(node.get("uid"), "NODE")
        require(uid not in used_uids, "DUPLICATE_TOPOLOGY_UID")
        used_uids.add(uid)
        by_uid[uid] = node
        mac = node.get("device_mac_address")
        if _valid_mac(mac):
            identities[mac.lower()] += 1

    # Bind weak references to snapshot content, not a reusable ordinal alone.
    # Identical content is reproducible; this does not prove acquisition identity.
    encoded = json.dumps(topology, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("utf-8")
    snapshot = hmac.new(secret, b"fritz-mesh-snapshot-v1:" + encoded, hashlib.sha256).hexdigest()

    def ref(uid, ordinal):
        mac = by_uid[uid].get("device_mac_address")
        if _valid_mac(mac) and identities[mac.lower()] == 1:
            return "d:" + hmac.new(secret, b"fritz-mesh-device-v1:" + mac.lower().encode("ascii"), hashlib.sha256).hexdigest()
        return "s:" + snapshot + ":" + str(ordinal)  # Content-scoped only.

    node_refs = {node["uid"]: ref(node["uid"], index) for index, node in enumerate(nodes)}
    diagnostics = []
    interfaces = {}
    links = {}
    link_occurrences = Counter()
    carrier_occurrences = {}
    summary_nodes = []

    for ordinal, node in enumerate(nodes):
        uid = node["uid"]
        node_ref = node_refs[uid]
        role = node.get("mesh_role", "unknown")
        require(isinstance(role, str) and role in ROLES, "MESH_ROLE_INVALID")
        member = _tri(node.get("is_meshed"), "IS_MESHED")
        if member is None or role == "unknown":
            diagnostics.append({"code": "MESH_ROLE_OR_MEMBERSHIP_UNKNOWN", "nodeRef": node_ref})
        if node_ref.startswith("s:"):
            diagnostics.append({"code": "DURABLE_DEVICE_ID_UNVERIFIED", "nodeRef": node_ref})
        node_interfaces = node.get("node_interfaces", [])
        require(isinstance(node_interfaces, list), "INTERFACES_SHAPE")
        up = 0
        steering = {"enabled": None, "k11": None, "v11": None}
        mixed_steering = set()
        for iface in node_interfaces:
            require(isinstance(iface, dict), "INTERFACE_SHAPE")
            iface_uid = _uid(iface.get("uid"), "INTERFACE")
            require(iface_uid not in used_uids, "DUPLICATE_TOPOLOGY_UID")
            used_uids.add(iface_uid)
            medium = iface.get("type")
            require(isinstance(medium, str) and medium in MEDIA, "INTERFACE_MEDIA")
            if iface.get("node_uid") is not None:
                require(iface["node_uid"] == uid, "INTERFACE_PARENT_CONFLICT")
            _tri(iface.get("is_upstream"), "UPSTREAM")
            if iface.get("is_upstream") is True:
                up += 1
            if medium == "WLAN":
                for source, target in (("steering_enabled", "enabled"), ("11k_friendly", "k11"),
                                       ("11v_friendly", "v11")):
                    val = _tri(iface.get(source), "STEERING")
                    if val is not None and target not in mixed_steering:
                        prior = steering[target]
                        if prior is not None and prior != val:
                            steering[target] = None
                            mixed_steering.add(target)
                            diagnostics.append({"code": "WLAN_STEERING_MIXED_INTERFACES", "nodeRef": node_ref})
                        else:
                            steering[target] = val
            interfaces[iface_uid] = {"nodeUid": uid, "medium": medium}
            rows = iface.get("node_links", [])
            require(isinstance(rows, list), "NODE_LINKS_SHAPE")
            for row in rows:
                link_uid, link_medium, state, endpoints = _reduced_link(row)
                if link_uid in used_uids:
                    raise MeshEvidenceError("LINK_UID_COLLIDES_WITH_NODE_OR_INTERFACE")
                candidate = (link_medium, state, endpoints)
                rates = (row.get("cur_availability_rx"), row.get("cur_availability_tx"))
                if link_uid in links:
                    require(links[link_uid]["record"] == candidate, "LINK_UID_CONFLICT")
                    if any(type(x) is not type(y) or x != y for x, y in zip(links[link_uid]["rates"], rates)):
                        links[link_uid]["metricConflict"] = True
                else:
                    links[link_uid] = {"record": candidate, "row": row,
                                       "rates": rates, "metricConflict": False}
                    require(len(links) <= MAX_LINKS, "LINKS_CAP")
                link_occurrences[link_uid] += 1
                if include_report_provenance:
                    # Classify record placement only, not the reporter or a forwarding witness.
                    category = ("endpoint1" if (uid, iface_uid) == (endpoints[0], endpoints[2]) else
                                "endpoint2" if (uid, iface_uid) == (endpoints[1], endpoints[3]) else "indirect")
                    carrier_occurrences.setdefault(link_uid, Counter())[category] += 1
        require(len(interfaces) <= MAX_INTERFACES, "INTERFACES_CAP")
        summary_nodes.append({
            "deviceRef": node_ref,
            "identityScope": "DURABLE_MAC_DERIVED" if node_ref.startswith("d:") else "SNAPSHOT_ONLY",
            "meshRole": role, "isMeshed": member,
            "addressCountVerified": _addr_count(node, diagnostics, node_ref),
            "upstreamInterfaceCount": up,
            "observedLinkState": "NOT_ASSESSED", "steering": steering,
        })

        if include_observation_coverage:
            summary_nodes[-1]["observationCoverage"] = _observation_coverage(node, summary_nodes[-1]["addressCountVerified"])

    require(not (set(links) & used_uids), "LINK_UID_COLLIDES_WITH_NODE_OR_INTERFACE")
    connected = Counter()
    disconnected = Counter()
    summary_edges = []
    linked_node_refs = set()
    parent = {k: k for k in node_refs.values()}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    cycles = 0
    unresolved = 0
    for link_uid, data in links.items():
        medium, state, (n1, n2, i1, i2) = data["record"]
        if (n1 not in node_refs or n2 not in node_refs or i1 not in interfaces or
            i2 not in interfaces or interfaces[i1]["nodeUid"] != n1 or
            interfaces[i2]["nodeUid"] != n2):
            unresolved += 1
            diagnostics.append({"code": "LINK_ENDPOINT_UNVERIFIED", "linkIndex": len(summary_edges)})
            continue
        a, b = node_refs[n1], node_refs[n2]
        row = data["row"]
        if data["metricConflict"]:
            diagnostics.append({"code": "LINK_MEASUREMENT_CONFLICT", "nodeRef": a})
        edge = {
            "endpoints": sorted((a, b)), "medium": medium, "state": state,
            "availabilityRxPercent": None if data["metricConflict"] else _availability(row.get("cur_availability_rx"), diagnostics, a),
            "availabilityTxPercent": None if data["metricConflict"] else _availability(row.get("cur_availability_tx"), diagnostics, b),
        }
        if include_report_provenance:
            edge["reportedEndpointOrder"] = [a, b]
            edge["recordPlacementCounts"] = {key: carrier_occurrences[link_uid][key]
                                             for key in ("endpoint1", "endpoint2", "indirect")}
            edge["forwardingWitness"] = "NOT_ESTABLISHED"
            edge["directionalMetricSemantics"] = "UNVERIFIED"
        summary_edges.append(edge)
        if state == "CONNECTED":
            connected[medium] += 1
            linked_node_refs.update((a, b))
            pa, pb = find(a), find(b)
            if pa == pb:
                cycles += 1
            else:
                parent[pa] = pb
        else:
            disconnected[medium] += 1

    for node in summary_nodes:
        if node["deviceRef"] not in linked_node_refs:
            node["observedLinkState"] = "NO_CONNECTED_LINK_OBSERVED"
            diagnostics.append({"code": "NO_CONNECTED_LINK_OBSERVED", "nodeRef": node["deviceRef"]})
        else:
            node["observedLinkState"] = "CONNECTED_LINK_PRESENT"

    # A UID remains snapshot-local. The raw source is never returned or stored.
    return {
        "schema": ("fritz.mesh.topology-readonly/3" if include_observation_coverage else
                   "fritz.mesh.topology-readonly/2" if include_report_provenance else "fritz.mesh.topology-readonly/1"), "sourceMeshSchemaVersion": "8.7",
        "officialSourceSchema": AVM_SCHEMA_URL,
        "schemaValidationScope": "BOUNDED_V87_CONTRACT_NOT_COMPLETE_JSON_SCHEMA",
        "snapshotFingerprintHmacSha256": snapshot,
        "nodes": sorted(summary_nodes, key=lambda n: n["deviceRef"]),
        "links": sorted(summary_edges, key=lambda x: (x["endpoints"], x["medium"], x["state"])),
        "summary": {
            "nodeCount": len(nodes), "interfaceCount": len(interfaces),
            "linkCountDistinct": len(links), "linkOccurrences": sum(link_occurrences.values()),
            "connectedLinksByMedia": dict(sorted(connected.items())),
            "disconnectedLinksByMedia": dict(sorted(disconnected.items())),
            "linksWithUnresolvedEndpoint": unresolved, "connectedCyclesObserved": cycles,
            "cycleDetectedIsAnError": False,
            "meshedMembersObserved": sum(n["isMeshed"] is True for n in summary_nodes),
            "masterRoleObserved": sum(n["meshRole"] == "master" for n in summary_nodes),
        },
        "diagnostics": sorted(diagnostics, key=lambda d: (d["code"], d.get("nodeRef", ""), d.get("linkIndex", -1))),
        "dataLineage": "LOCAL_OFFLINE_TOPOLOGY_EVIDENCE_ONLY",
        "nativeFritzMeshMembershipInferred": False,
        "steeringStandardsProvedBySchema": False,
        "meshControlProtocolReimplemented": False,
        "actualDeviceObservedByThisCode": False,
        "rawTopologyPublished": False,
        "sourceMacsSsidsIpsUidsPublished": False,
        "publicationAuthority": "PRIVATE_ONLY",
        "mutationAuthority": "NONE",
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Key handling: the HMAC identity key (32-128 bytes) is read as "
        "the first line of stdin; it is never accepted as a command-line "
        "argument or from the environment. Example: printf '%s' "
        "\"$FRITZ_IDENTITY_KEY\" | python3 mesh_topology_v87_readonly.py "
        "topology.json evidence.json. The output path is created exclusively "
        "(mode 0600 on POSIX) and is never overwritten. Validation failures "
        "raise MeshEvidenceError codes (for example IDENTITY_KEY_REQUIRED, "
        "INPUT_SIZE). Exit codes: 0 = success, 1 = error, 2 = usage error.",
    )
    parser.add_argument("topology", type=Path, help="owner-private raw v8.7 topology JSON")
    parser.add_argument("output", type=Path, help="new owner-private evidence JSON path")
    parser.add_argument("--include-report-provenance", action="store_true",
                        help="opt in to v2 report placement and evidence uncertainty (default: v1)")
    parser.add_argument("--include-observation-coverage", action="store_true",
                        help="opt in to v3 reported-record coverage (includes v2 provenance; not device completeness)")
    args = parser.parse_args(argv)
    # Read at most the configured budget plus one sentinel byte. Do not rely
    # on a separate stat or load the whole source before enforcing the bound.
    # The bounded source read happens before the key read so that a missing
    # or unreadable topology fails immediately instead of blocking on stdin.
    with args.topology.open("rb") as source:
        data = source.read(MAX_BYTES + 1)
    # Same HMAC key must be supplied on stdin for durable MAC matching across runs.
    # Do not put it in CLI arguments or environment variables.
    isatty = getattr(sys.stdin, "isatty", None)
    if callable(isatty) and isatty():
        print("mesh_topology_v87_readonly: enter the identity key "
              "(32-128 bytes), then press Enter:", file=sys.stderr)
    secret = sys.stdin.buffer.readline(130).rstrip(b"\r\n")
    report = project(load_bytes(data), secret,
                     include_report_provenance=args.include_report_provenance,
                     include_observation_coverage=args.include_observation_coverage)
    # Exclusive creation remains mandatory. On POSIX, permissions must be
    # private at creation, not corrected by pathname after publishing data.
    # Windows file modes are not an ACL guarantee; use private directories.
    with open(args.output, "x", encoding="utf-8",
              opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        if os.name == "posix":
            os.fchmod(stream.fileno(), 0o600)
        json.dump(report, stream, sort_keys=True, ensure_ascii=True, indent=2)
        stream.write("\n")
    print("READ_ONLY_MESH_V87_PROJECTION_ACCEPTED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
