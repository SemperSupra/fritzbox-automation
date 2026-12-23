#!/usr/bin/env python3
"""Diff two discovery/capability maps by stable semantic IDs.

The diff deliberately ignores run/evidence identity noise while retaining capability,
identity, transport, authentication, read-surface, actuator, and verification semantics.
Container nodes are compared without recursively embedding their children so drift is
scoped to the narrowest stable node. The result reports dependency-scoped revalidation
requirements without granting or changing mutation authority in either input map.
"""

from __future__ import annotations

import argparse
import copy
import json
import math
import pathlib
import sys
from typing import Any


IGNORED_NODE_FIELDS = {"drift", "evidenceRefs"}
CONTAINER_CHILD_FIELDS = {
    "device": {"authDomains", "transports", "resources", "diagnostics"},
    "resource": {"readSurfaces", "candidateActuators", "verifiedTransitions", "diagnostics"},
}


# Match the Mesh reader's strict JSON semantics without importing its CLI.
def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON value")
    return value


def _reject_constant(_text):
    raise ValueError("nonfinite JSON constant")


def load_json(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as handle:
        value = json.load(handle, object_pairs_hook=_unique_pairs,
                          parse_float=_finite_float, parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object in {path}")
    return value


def normalized_node(node: dict[str, Any], kind: str) -> dict[str, Any]:
    result = copy.deepcopy(node)
    for key in IGNORED_NODE_FIELDS | CONTAINER_CHILD_FIELDS.get(kind, set()):
        result.pop(key, None)
    return result


def fingerprint_values(value: Any) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            if item.get("algorithm") == "sha256" and isinstance(item.get("value"), str) and isinstance(item.get("scope"), str):
                found.add((item["scope"], item["value"]))
            for child in item.values():
                walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)

    walk(value)
    return found


def flatten_map(document: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, str], dict[str, str]]:
    """Return nodes, node->kind, and node->containing-resource mappings."""
    nodes: dict[str, dict[str, Any]] = {}
    kinds: dict[str, str] = {}
    resource_of: dict[str, str] = {}

    def add(node: dict[str, Any], kind: str, resource_id: str | None = None) -> None:
        node_id = node.get("id")
        if not isinstance(node_id, str):
            return
        if node_id in nodes:
            raise ValueError(f"duplicate stable ID in discovery map: {node_id}")
        nodes[node_id] = normalized_node(node, kind)
        kinds[node_id] = kind
        if resource_id:
            resource_of[node_id] = resource_id

    for device in document.get("devices", []):
        if not isinstance(device, dict):
            continue
        add(device, "device")
        for auth in device.get("authDomains", []):
            if isinstance(auth, dict):
                add(auth, "auth-domain")
        for transport in device.get("transports", []):
            if isinstance(transport, dict):
                add(transport, "transport")
        for resource in device.get("resources", []):
            if not isinstance(resource, dict):
                continue
            add(resource, "resource")
            resource_id = resource.get("id") if isinstance(resource.get("id"), str) else None
            for surface in resource.get("readSurfaces", []):
                if isinstance(surface, dict):
                    add(surface, "read-surface", resource_id)
            for actuator in resource.get("candidateActuators", []):
                if isinstance(actuator, dict):
                    add(actuator, "candidate-actuator", resource_id)
            for transition in resource.get("verifiedTransitions", []):
                if isinstance(transition, dict):
                    add(transition, "verified-transition", resource_id)

    return nodes, kinds, resource_of


def containment(document):
    parents = {}
    for device in document.get("devices", []):
        if not isinstance(device, dict):
            continue
        for key in ("authDomains", "transports", "resources"):
            for child in device.get(key, []):
                if isinstance(child, dict) and isinstance(child.get("id"), str):
                    parents[child["id"]] = device.get("id")
                if key == "resources" and isinstance(child, dict):
                    for group in ("readSurfaces", "candidateActuators", "verifiedTransitions"):
                        for leaf in child.get(group, []):
                            if isinstance(leaf, dict) and isinstance(leaf.get("id"), str):
                                parents[leaf["id"]] = child.get("id")
    return parents


def classify_nodes(old: dict[str, Any], new: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    old_nodes, old_kinds, _old_resource = flatten_map(old)
    new_nodes, new_kinds, _new_resource = flatten_map(new)
    old_parent, new_parent = containment(old), containment(new)
    changes: list[dict[str, Any]] = []
    material_ids: set[str] = set()

    for node_id in sorted(set(old_nodes) | set(new_nodes)):
        if node_id not in old_nodes:
            status = "added"
            kind = new_kinds[node_id]
        elif node_id not in new_nodes:
            status = "removed"
            kind = old_kinds[node_id]
        elif (old_nodes[node_id] == new_nodes[node_id]
              and old_kinds[node_id] == new_kinds[node_id]
              and old_parent.get(node_id) == new_parent.get(node_id)):
            status = "unchanged"
            kind = new_kinds[node_id]
        else:
            old_fp = fingerprint_values(old_nodes[node_id])
            new_fp = fingerprint_values(new_nodes[node_id])
            status = "drifted" if old_fp != new_fp and (old_fp or new_fp) else "changed"
            kind = new_kinds.get(node_id, old_kinds[node_id])

        if status != "unchanged":
            material_ids.add(node_id)
        changes.append({"id": node_id, "kind": kind, "status": status})

    return changes, material_ids


def capability_dependencies(document: dict[str, Any]) -> dict[str, set[str]]:
    """Follow explicit verification dependencies, including cycles, without grants.

    Parent links point upward only: drift of a device/resource invalidates its
    dependent capabilities, but unrelated siblings do not become dependencies.
    Missing explicit references remain in the closure so removal is material.
    This is a revalidation recommendation, not an authorization engine.
    """
    nodes, kinds, resource_of = flatten_map(document)
    edges: dict[str, set[str]] = {node_id: set() for node_id in nodes}

    for device in document.get("devices", []):
        if not isinstance(device, dict) or device.get("id") not in nodes:
            continue
        for key in ("authDomains", "transports", "resources"):
            for child in device.get(key, []):
                if isinstance(child, dict) and child.get("id") in edges:
                    edges[child["id"]].add(device["id"])
    for node_id, resource_id in resource_of.items():
        edges[node_id].add(resource_id)

    single_refs = {
        "auth-domain": ("transportRef",),
        "transport": ("authDomainRef",),
        "read-surface": ("authDomainRef",),
        "candidate-actuator": ("nativeUiProjectionRef",),
        "verified-transition": ("actuatorRef",),
    }
    for node_id, node in nodes.items():
        kind = kinds[node_id]
        edges[node_id].update(node[key] for key in single_refs.get(kind, ())
                              if isinstance(node.get(key), str))
        if kind in ("candidate-actuator", "verified-transition"):
            edges[node_id].update(ref for ref in node.get("verificationSurfaceRefs", [])
                                  if isinstance(ref, str))

    dependencies: dict[str, set[str]] = {}
    for node_id, kind in kinds.items():
        if kind not in ("candidate-actuator", "verified-transition"):
            continue
        seen: set[str] = set()
        pending = [node_id]
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            pending.extend(edges.get(ref, ()) - seen if ref in edges else ())
        dependencies[node_id] = seen
    return dependencies

def revalidation_requirements(new: dict[str, Any], material_ids: set[str]) -> list[dict[str, Any]]:
    dependencies = capability_dependencies(new)
    requirements: list[dict[str, Any]] = []
    for capability_id in sorted(dependencies):
        triggering = sorted(dependencies[capability_id] & material_ids)
        if triggering:
            requirements.append(
                {
                    "capabilityId": capability_id,
                    "required": True,
                    "triggeringRefs": triggering,
                    "recommendedMutationAuthorization": "revalidation-required",
                }
            )
    return requirements


def diff_maps(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    # A missing devices member is not an explicit empty inventory. In particular,
    # comparing two custody envelopes used to report zero unchanged nodes as a match.
    for document in (old, new):
        if (not isinstance(document, dict)
                or document.get("kind") == "historical-discovery-envelope"
                or not isinstance(document.get("mapId"), str) or not document["mapId"].strip()
                or not isinstance(document.get("devices"), list)
                or any(not isinstance(d, dict) or not isinstance(d.get("id"), str)
                       or not d["id"].strip() for d in document["devices"])):
            raise ValueError("expected a discovery map with mapId and explicit device inventory")
    # Validate the traversed structural boundary before normalization can discard
    # malformed nested nodes. Full semantic schema admission remains upstream.
    def checked_children(node, groups):
        for key in groups:
            children = node.get(key, [])
            if (not isinstance(children, list)
                    or any(not isinstance(child, dict)
                           or not isinstance(child.get("id"), str)
                           or not child["id"].strip() for child in children)):
                raise ValueError("invalid nested discovery map inventory")
    for document in (old, new):
        for device in document["devices"]:
            checked_children(device, ("authDomains", "transports", "resources"))
            for resource in device.get("resources", []):
                checked_children(resource, ("readSurfaces", "candidateActuators", "verifiedTransitions"))
    changes, material_ids = classify_nodes(old, new)
    requirements = revalidation_requirements(new, material_ids)
    counts: dict[str, int] = {}
    for item in changes:
        counts[item["status"]] = counts.get(item["status"], 0) + 1

    material = [item for item in changes if item["status"] != "unchanged"]
    return {
        "schemaVersion": 1,
        "oldMapId": old.get("mapId"),
        "newMapId": new.get("mapId"),
        "normalizedEquivalent": not material,
        "summary": {
            "totalStableNodes": len(changes),
            "counts": {key: counts[key] for key in sorted(counts)},
            "materialChangeCount": len(material),
            "revalidationRequirementCount": len(requirements),
        },
        "changes": changes,
        "revalidationRequirements": requirements,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Exit codes: 0 = diff written (to stdout, or to --output); "
        "2 = usage error or invalid/unreadable input or unwritable output. A computed diff of "
        "differing maps still exits 0; inspect the JSON field "
        "normalizedEquivalent for equality.",
    )
    parser.add_argument("old", type=pathlib.Path, help="baseline discovery map JSON")
    parser.add_argument("new", type=pathlib.Path, help="updated discovery map JSON")
    parser.add_argument("--output", type=pathlib.Path,
                        help="write the diff JSON to this path instead of stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        result = diff_maps(load_json(args.old), load_json(args.new))
    except OSError as exc:
        print(f"Cannot read discovery map input: {exc}", file=sys.stderr)
        return 2
    except (ValueError, RecursionError):
        print("Invalid discovery map input", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, sort_keys=False) + "\n"
    try:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (OSError, UnicodeError) as exc:
        print(f"Cannot write discovery map diff: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
