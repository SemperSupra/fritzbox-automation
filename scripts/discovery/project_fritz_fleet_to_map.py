#!/usr/bin/env python3
"""Project sanitized FRITZ fleet/Mesh inventory evidence into the discovery map.

The projector accepts both the historical PR #18 schema-v1 inventory and the
hardened issue-17 v2+ inventory. It requires explicit read-only/privacy/mutation
invariants, preserves incomplete identity as diagnostics, and emits observed device
identities/roles without inventing per-device actuators or management reachability.

Generic fleet evidence must never infer semantic software-version meaning from a
version string's shape. Raw observed versions are retained with source provenance;
semantic/exact interpretations require separate evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from typing import Any


SOURCE_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")
UNRESOLVED_ROLE_VALUES = {"", "unknown", "unresolved", "none", "null", "n/a", "na"}
DURABLE_IDENTIFIER_KEYS = (
    "device_mac_address",
    "mac",
    "mac_address",
)

SNAPSHOT_IDENTIFIER_KEYS = (
    "uid",
    "node_uid",
    "uuid",
    "device_id",
)


def load_json(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8-sig") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object in {path}")
    return value


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def fingerprint(scope: str, value: Any) -> dict[str, str]:
    return {"algorithm": "sha256", "value": canonical_hash(value), "scope": scope}


def drift(reason: str | None = None, *, revalidation: bool = False) -> dict[str, Any]:
    return {
        "status": "revalidation-required" if revalidation else "unknown",
        "priorFingerprint": None,
        "currentFingerprint": None,
        "revalidationRequired": revalidation,
        "reasonCode": reason,
    }


def slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9._:-]+", "-", value.lower()).strip("-:._")
    return normalized or "unknown"


def _require_false(mapping: dict[str, Any], keys: tuple[str, ...], *, label: str) -> None:
    for key in keys:
        if mapping.get(key) is not False:
            raise ValueError(f"{label} invariant is not explicitly false: {key}")


def assert_safe_inventory(report: dict[str, Any]) -> None:
    if report.get("readOnly") is not True:
        raise ValueError("fleet inventory is not explicitly read-only")
    privacy = report.get("privacy")
    if not isinstance(privacy, dict):
        raise ValueError("fleet inventory privacy block is missing")

    schema_version = int(report.get("schemaVersion") or 0)
    if schema_version >= 2 or "mutationAudit" in report:
        _require_false(
            privacy,
            (
                "credentialsIncluded",
                "usernameIncluded",
                "sidIncluded",
                "rawMeshTopologyIncluded",
                "rawNetworkAddressesIncluded",
                "rawMacAddressesIncluded",
                "rawDeviceIdentifiersIncluded",
                "rawFriendlyNamesIncluded",
            ),
            label="fleet v2 privacy",
        )
        if privacy.get("networkIdentifiersHashed") is not True:
            raise ValueError("fleet v2 inventory does not assert hashed network identifiers")

        mutation = report.get("mutationAudit")
        if not isinstance(mutation, dict):
            raise ValueError("fleet v2 mutationAudit block is missing")
        if mutation.get("mutatingHttpMethodsInvoked"):
            raise ValueError("fleet v2 inventory reports mutating HTTP methods")
        if mutation.get("mutatingTr064ActionsInvoked"):
            raise ValueError("fleet v2 inventory reports mutating TR-064 actions")
    else:
        _require_false(
            privacy,
            (
                "credentialsIncluded",
                "rawMeshTopologyIncluded",
                "networkAddressesIncluded",
                "macAddressesIncluded",
                "uidsIncluded",
            ),
            label="fleet v1 privacy",
        )
        if privacy.get("networkIdentifiersHashed") is not True:
            raise ValueError("fleet v1 inventory does not assert hashed network identifiers")

        mutation = report.get("mutation")
        if not isinstance(mutation, dict):
            raise ValueError("fleet v1 mutation block is missing")
        if mutation.get("authorized") is not False:
            raise ValueError("fleet v1 inventory unexpectedly authorizes mutation")
        if mutation.get("mutatingActionsCalled"):
            raise ValueError("fleet v1 inventory reports mutating actions")


def identifier_hashes(row: dict[str, Any]) -> list[str]:
    identifiers = row.get("identifiers")
    if not isinstance(identifiers, dict):
        return []
    values: list[str] = []
    for item in identifiers.values():
        if isinstance(item, dict) and isinstance(item.get("sha256"), str):
            values.append(item["sha256"])
    return sorted(set(values))


def identifier_hash_for_keys(row: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    identifiers = row.get("identifiers")
    if not isinstance(identifiers, dict):
        return None
    for key in keys:
        item = identifiers.get(key)
        if isinstance(item, dict) and isinstance(item.get("sha256"), str):
            return item["sha256"]
    return None


def durable_identifier_hash(row: dict[str, Any]) -> str | None:
    return identifier_hash_for_keys(row, DURABLE_IDENTIFIER_KEYS)


def snapshot_identifier_hash(row: dict[str, Any]) -> str | None:
    return identifier_hash_for_keys(row, SNAPSHOT_IDENTIFIER_KEYS)


def device_id_for(row: dict[str, Any]) -> tuple[str, bool]:
    preferred = durable_identifier_hash(row)
    if preferred:
        return f"device:fritz:{preferred[:20]}", True
    candidate_hash = row.get("candidateObjectSha256")
    if isinstance(candidate_hash, str) and len(candidate_hash) >= 20:
        return f"device:fritz-observation:{candidate_hash[:20]}", False
    fallback = canonical_hash(
        {
            "model": row.get("model"),
            "version": row.get("observedSoftwareVersion", row.get("fritzOS")),
            "sourcePath": row.get("sourcePath"),
        }
    )
    return f"device:fritz-observation:{fallback[:20]}", False


def _observed_version(row: dict[str, Any], schema_version: int) -> tuple[str | None, str | None, str | None]:
    raw = row.get("observedSoftwareVersion")
    source = row.get("softwareVersionSource")
    classification = row.get("softwareVersionClassification")

    if raw in (None, ""):
        raw = row.get("fritzOS")
    if raw not in (None, ""):
        raw = str(raw)
        if source in (None, ""):
            source = "mesh.device_firmware_version" if schema_version >= 2 else "legacy.fritzOS"
        if classification in (None, ""):
            classification = "unresolved"
    else:
        raw = None
        source = None
        classification = None

    return raw, str(source) if source is not None else None, str(classification) if classification is not None else None


def _normalized_role(row: dict[str, Any]) -> tuple[str | None, str | None]:
    raw = row.get("role")
    if raw in (None, ""):
        return None, None
    text = str(raw)
    if text.strip().lower() in UNRESOLVED_ROLE_VALUES:
        return None, text
    return text, text


def target_binding(row: dict[str, Any], *, schema_version: int) -> dict[str, Any]:
    observed, source, classification = _observed_version(row, schema_version)
    model = str(row.get("model") or "unknown FRITZ device")
    manufacturer = str(row.get("manufacturer") or ("AVM" if "fritz" in model.lower() else "unknown"))
    role, _raw_role = _normalized_role(row)

    semantic = row.get("semanticSoftwareVersion")
    exact = row.get("exactSoftwareVersion")
    return {
        "manufacturer": manufacturer,
        "model": model,
        "hardwareRevision": str(row["hardwareVersion"]) if row.get("hardwareVersion") is not None else None,
        "hardwareSubRevision": None,
        "observedSoftwareVersion": observed,
        "softwareVersionSource": source,
        "softwareVersionClassification": classification or "unresolved",
        "semanticSoftwareVersion": str(semantic) if semantic not in (None, "") else None,
        "exactSoftwareVersion": str(exact) if exact not in (None, "") else None,
        "role": role,
        "region": None,
        "oem": None,
    }


def master_target(report: dict[str, Any]) -> dict[str, Any]:
    master = report.get("master") if isinstance(report.get("master"), dict) else {}
    observed = master.get("observedSoftwareVersion", master.get("fritzOS"))
    observed_text = str(observed) if observed not in (None, "") else None
    semantic = master.get("semanticSoftwareVersion")
    exact = master.get("exactSoftwareVersion")
    if exact in (None, ""):
        exact = observed_text
    return {
        "manufacturer": "AVM",
        "model": str(master.get("model") or "unknown FRITZ Mesh Master"),
        "hardwareRevision": str(master["hardwareVersion"]) if master.get("hardwareVersion") is not None else None,
        "hardwareSubRevision": None,
        "observedSoftwareVersion": observed_text,
        "softwareVersionSource": str(master.get("softwareVersionSource") or "tr064.DeviceInfo.NewSoftwareVersion") if observed_text is not None else None,
        "softwareVersionClassification": str(master.get("softwareVersionClassification") or "exact-device-version") if observed_text is not None else "unresolved",
        "semanticSoftwareVersion": str(semantic) if semantic not in (None, "") else None,
        "exactSoftwareVersion": str(exact) if exact not in (None, "") else None,
        "role": "mesh-master",
        "region": None,
        "oem": None,
    }


def _device_diagnostics(
    row: dict[str, Any],
    *,
    schema_version: int,
    device_id: str,
    durable_key: bool,
    evidence_id: str,
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    if not durable_key:
        diagnostics.append(
            {
                "id": f"diagnostic:weak-device-key:{device_id.rsplit(':', 1)[-1]}",
                "code": "FLEET_DEVICE_IDENTITY_WEAK_KEY",
                "layer": "identity",
                "severity": "warning",
                "summary": "This device observation lacked a hashed stable identifier; its temporary device ID is observation-derived and must not be assumed stable across relearning runs.",
                "affectedRefs": [device_id],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )

    observed, _source, classification = _observed_version(row, schema_version)
    role, raw_role = _normalized_role(row)
    missing: list[str] = []
    if row.get("model") in (None, ""):
        missing.append("model")
    if observed is None:
        missing.append("observedSoftwareVersion")
    if role is None:
        missing.append("role")
    if missing:
        diagnostics.append(
            {
                "id": f"diagnostic:incomplete-device-identity:{device_id.rsplit(':', 1)[-1]}",
                "code": "FLEET_DEVICE_IDENTITY_INCOMPLETE",
                "layer": "identity",
                "severity": "warning",
                "summary": "The Mesh observation did not provide all required Phase-1 identity fields; the device remains observed but requires targeted relearning before exact compatibility claims.",
                "affectedRefs": [device_id],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )

    if raw_role is not None and role is None:
        diagnostics.append(
            {
                "id": f"diagnostic:unresolved-device-role:{device_id.rsplit(':', 1)[-1]}",
                "code": "FLEET_DEVICE_ROLE_UNRESOLVED",
                "layer": "mesh",
                "severity": "warning",
                "summary": "The topology contained a role value whose semantics are unresolved; the canonical role is intentionally left unset pending device-specific characterization.",
                "affectedRefs": [device_id],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )

    if observed is not None and classification == "unresolved":
        diagnostics.append(
            {
                "id": f"diagnostic:unclassified-software-version:{device_id.rsplit(':', 1)[-1]}",
                "code": "FLEET_SOFTWARE_VERSION_UNCLASSIFIED",
                "layer": "identity",
                "severity": "info",
                "summary": "A raw device software/firmware version was observed, but its semantic meaning has not been proven; version-bound automation remains gated on separate evidence.",
                "affectedRefs": [device_id],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )
    return diagnostics


def build_map(
    report: dict[str, Any],
    *,
    report_hash: str,
    source_repository: str,
    source_revision: str,
    evidence_locator: str,
    correlation_id: str,
) -> dict[str, Any]:
    assert_safe_inventory(report)
    if not SOURCE_REVISION_RE.fullmatch(source_revision):
        raise ValueError("source revision must be a 40-character lowercase Git SHA")

    schema_version = int(report.get("schemaVersion") or 0)
    evidence_id = f"evidence:fleet:{report_hash[:16]}"
    devices: list[dict[str, Any]] = []
    map_diagnostics: list[dict[str, Any]] = []

    rows = report.get("devices")
    if not isinstance(rows, list):
        raise ValueError("fleet inventory devices array is missing")

    for row in rows:
        if not isinstance(row, dict):
            continue
        device_id, durable_key = device_id_for(row)
        binding = target_binding(row, schema_version=schema_version)
        snapshot_hash = snapshot_identifier_hash(row)
        durable_hash = durable_identifier_hash(row)
        id_material = (
            {
                "identity": binding,
                "durableIdentifierHash": durable_hash,
            }
            if durable_key
            else {
                "identity": binding,
                "snapshotDeviceId": device_id,
            }
        )
        device_diagnostics = _device_diagnostics(
            row,
            schema_version=schema_version,
            device_id=device_id,
            durable_key=durable_key,
            evidence_id=evidence_id,
        )
        map_diagnostics.extend(device_diagnostics)
        blocking_codes = {
            "FLEET_DEVICE_IDENTITY_INCOMPLETE",
            "FLEET_SOFTWARE_VERSION_UNCLASSIFIED",
        }
        needs_revalidation = (not durable_key) or any(item["code"] in blocking_codes for item in device_diagnostics)
        reason = None
        if any(item["code"] == "FLEET_DEVICE_IDENTITY_INCOMPLETE" for item in device_diagnostics):
            reason = "INCOMPLETE_DEVICE_IDENTITY"
        elif any(item["code"] == "FLEET_SOFTWARE_VERSION_UNCLASSIFIED" for item in device_diagnostics):
            reason = "SOFTWARE_VERSION_UNCLASSIFIED"
        elif not durable_key:
            reason = "WEAK_DEVICE_KEY"

        devices.append(
            {
                "id": device_id,
                "identity": binding,
                "identityEvidenceState": "observed",
                "identityScope": "durable" if durable_key else "snapshot",
                "identityFingerprint": fingerprint("fritz.fleet.device-identity", id_material),
                "snapshotIdentityFingerprint": (
                    fingerprint("fritz.fleet.snapshot-identity", snapshot_hash)
                    if snapshot_hash is not None
                    else None
                ),
                "authDomains": [],
                "transports": [],
                "resources": [],
                "diagnostics": device_diagnostics,
                "drift": drift(reason, revalidation=needs_revalidation),
            }
        )

    devices.sort(key=lambda item: item["id"])
    mesh = report.get("mesh") if isinstance(report.get("mesh"), dict) else {}
    master = report.get("master") if isinstance(report.get("master"), dict) else {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    environment_material = {
        "masterModel": master.get("model"),
        "masterVersion": master.get("observedSoftwareVersion", master.get("fritzOS")),
        "masterHardwareVersion": master.get("hardwareVersion"),
        "hostsService": master.get("hostsService"),
        "topologyCanonicalSha256": mesh.get("topologyCanonicalSha256"),
        "candidateDeviceObjects": summary.get("candidateDeviceObjects", mesh.get("candidateDeviceObjects")),
        "firmwareAcquisitionKeys": sorted(report.get("firmwareAcquisitionKeys") or report.get("softwareAcquisitionKeys") or []),
        "deviceIdentityFingerprints": sorted(
            item["identityFingerprint"]["value"] for item in devices if item.get("identityFingerprint")
        ),
    }

    return {
        "schemaVersion": 1,
        "mapId": f"map:fleet:{slug(correlation_id)}:{report_hash[:12]}",
        "priorMapId": None,
        "observation": {
            "observationId": f"observation:fleet:{slug(correlation_id)}:{report_hash[:12]}",
            "sourceRepository": source_repository,
            "sourceRevision": source_revision,
            "correlationId": correlation_id,
            "readOnly": True,
            "tooling": {str(key): str(value) for key, value in sorted((report.get("tooling") or {}).items())},
            "environmentFingerprint": fingerprint("fritz.fleet.environment", environment_material),
        },
        "devices": devices,
        "diagnostics": map_diagnostics,
        "evidence": [
            {
                "id": evidence_id,
                "kind": "caller-report",
                "locator": evidence_locator,
                "sha256": report_hash,
                "sourceRevision": source_revision,
                "target": master_target(report),
                "sensitiveValuesIncluded": False,
            }
        ],
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Exit codes: 0 = map written (to stdout, or to --output); "
        "1 = input or validation error (one-line message on stderr); "
        "2 = usage error.",
    )
    parser.add_argument("--report", required=True, type=pathlib.Path,
                        help="fleet/Mesh inventory report JSON (schema v1 or v2+)")
    parser.add_argument("--source-repository", default="SemperSupra/fritzbox-automation",
                        help="repository the evidence is attributed to "
                        "(default: %(default)s)")
    parser.add_argument("--source-revision", required=True,
                        help="full 40-character lowercase Git SHA of the source revision")
    parser.add_argument("--evidence-locator", required=True,
                        help="locator of the evidence record this projection cites")
    parser.add_argument("--correlation-id",
                        help="correlation ID for the map (default: derived from the report SHA-256)")
    parser.add_argument("--output", type=pathlib.Path,
                        help="write the map JSON to this path instead of stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        report = load_json(args.report)
        report_hash = sha256_file(args.report)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    correlation = args.correlation_id or f"FRITZ-FLEET-{report_hash[:12].upper()}"
    try:
        projected = build_map(
            report,
            report_hash=report_hash,
            source_repository=args.source_repository,
            source_revision=args.source_revision,
            evidence_locator=args.evidence_locator,
            correlation_id=correlation,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(projected, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
