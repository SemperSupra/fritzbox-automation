#!/usr/bin/env python3
"""Project one sanitized FRITZ local-smoke evidence bundle into the discovery map.

This adapter is intentionally read-only. It consumes the immutable manifest/report
pair produced by the local smoke workflow, validates provenance/privacy/mutation
invariants, and emits a deterministic capability-map projection. It does not add
candidate actuators or mutation authorization from live-read evidence alone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
from typing import Any


SENSITIVE_PRIVACY_FLAGS = (
    "authorizationHeadersIncluded",
    "challengeIncluded",
    "cookiesIncluded",
    "credentialsIncluded",
    "rawIpAddressesIncluded",
    "rawMacAddressesIncluded",
    "rawMeshTopologyIncluded",
    "sidIncluded",
    "telephoneNumbersIncluded",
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
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def fingerprint(scope: str, value: Any) -> dict[str, str]:
    return {"algorithm": "sha256", "value": canonical_hash(value), "scope": scope}


def slug(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9._:-]+", "-", value.lower()).strip("-:._")
    return normalized or "unknown"


def drift(status: str = "unknown", *, reason: str | None = None, revalidate: bool = False) -> dict[str, Any]:
    return {
        "status": status,
        "priorFingerprint": None,
        "currentFingerprint": None,
        "revalidationRequired": revalidate,
        "reasonCode": reason,
    }


def assert_safe_report(report: dict[str, Any]) -> None:
    if report.get("readOnly") is not True:
        raise ValueError("refusing to project a report that is not explicitly read-only")

    privacy = report.get("privacy")
    if not isinstance(privacy, dict):
        raise ValueError("report privacy block is missing")
    for key in SENSITIVE_PRIVACY_FLAGS:
        if privacy.get(key) is not False:
            raise ValueError(f"privacy invariant is not explicitly false: {key}")

    audit = report.get("mutationAudit")
    if not isinstance(audit, dict):
        raise ValueError("report mutation audit is missing")
    if audit.get("mutatingHttpMethodsInvoked"):
        raise ValueError("report contains mutating HTTP methods")
    if audit.get("mutatingTr064ActionsInvoked"):
        raise ValueError("report contains mutating TR-064 actions")

    handoff = report.get("handoff")
    if not isinstance(handoff, dict):
        raise ValueError("report handoff is missing")
    if handoff.get("readOnlyRouterOperation") is not True:
        raise ValueError("handoff is not bound to a read-only router operation")
    if handoff.get("sourceDirty") is not False:
        raise ValueError("handoff source was dirty")


def validate_bundle(manifest: dict[str, Any], report: dict[str, Any], report_path: pathlib.Path) -> str:
    assert_safe_report(report)

    handoff = report["handoff"]
    for manifest_key, report_key in (
        ("correlationId", "correlationId"),
        ("sourceRepository", "sourceRepository"),
        ("sourceRevision", "sourceRevision"),
    ):
        if manifest.get(manifest_key) != handoff.get(report_key):
            raise ValueError(f"manifest/report provenance mismatch: {manifest_key}")

    report_meta = manifest.get("report")
    if not isinstance(report_meta, dict):
        raise ValueError("manifest report block is missing")
    actual_hash = sha256_file(report_path)
    if report_meta.get("sha256") != actual_hash:
        raise ValueError("manifest report hash does not match report bytes")

    target = manifest.get("target")
    report_target = report.get("target")
    if not isinstance(target, dict) or not isinstance(report_target, dict):
        raise ValueError("target provenance is missing")
    if target.get("model") != report_target.get("expectedModel"):
        raise ValueError("manifest/report model binding mismatch")
    if target.get("semanticFritzOS") != report_target.get("expectedSemanticFritzOS"):
        raise ValueError("manifest/report semantic FRITZ!OS binding mismatch")
    if target.get("tr064SoftwareVersion") != report_target.get("expectedTr064SoftwareVersion"):
        raise ValueError("manifest/report exact TR-064 version binding mismatch")

    return actual_hash


def make_evidence_id(report_hash: str) -> str:
    return f"evidence:smoke:{report_hash[:16]}"


def read_surface(
    *,
    surface_id: str,
    operation: dict[str, Any],
    auth_ref: str | None,
    available: bool,
    sensitivity: str,
    evidence_state: str,
    evidence_id: str,
    schema_fp: dict[str, str] | None = None,
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "id": surface_id,
        "operation": operation,
        "authDomainRef": auth_ref,
        "available": available,
        "sensitivity": sensitivity,
        "responseSchemaFingerprint": schema_fp,
        "evidenceState": evidence_state,
        "sensitiveValuesIncluded": False,
        "evidenceRefs": [evidence_id],
        "drift": drift(reason=reason),
    }


def build_map(manifest: dict[str, Any], report: dict[str, Any], report_hash: str) -> dict[str, Any]:
    correlation = str(manifest["correlationId"])
    source_repository = str(manifest["sourceRepository"])
    source_revision = str(manifest["sourceRevision"])
    target_manifest = manifest["target"]
    report_target = report["target"]
    probes = report.get("probes", {})
    tooling = report.get("tooling", {})
    audit = report.get("mutationAudit", {})

    evidence_id = make_evidence_id(report_hash)
    identity = probes.get("tr064Identity") if isinstance(probes.get("tr064Identity"), dict) else {}
    web_auth = probes.get("webAuthentication") if isinstance(probes.get("webAuthentication"), dict) else {}
    dns = probes.get("dnsControlSurface") if isinstance(probes.get("dnsControlSurface"), dict) else {}
    mesh = probes.get("meshTopology") if isinstance(probes.get("meshTopology"), dict) else {}
    tcp = probes.get("tcp") if isinstance(probes.get("tcp"), dict) else {}

    observed_model = report_target.get("observedModel") or target_manifest.get("model")
    observed_exact = report_target.get("observedFritzOS") or target_manifest.get("tr064SoftwareVersion")
    semantic = target_manifest.get("semanticFritzOS")

    target_binding = {
        "manufacturer": "AVM",
        "model": observed_model,
        "hardwareRevision": None,
        "hardwareSubRevision": None,
        "semanticSoftwareVersion": semantic,
        "exactSoftwareVersion": observed_exact,
        "role": None,
        "region": None,
        "oem": None,
    }

    env_material = {
        "target": {
            "model": observed_model,
            "semantic": semantic,
            "exact": observed_exact,
            "identityMatch": report_target.get("identityMatch"),
        },
        "tcp": {str(port): bool(data.get("ok")) for port, data in sorted(tcp.items()) if isinstance(data, dict)},
        "auth": {
            "tr064": bool(identity.get("ok")),
            "web": bool(web_auth.get("ok")),
            "challengeVersion": web_auth.get("challengeVersion"),
        },
        "dns": {
            "ok": bool(dns.get("ok")),
            "genericKeys": sorted((dns.get("genericApi") or {}).get("topLevelKeys") or []),
            "nativeMarkerKeys": sorted(((dns.get("nativePage") or {}).get("markers") or {}).keys()),
        },
        "mesh": {
            "ok": bool(mesh.get("ok")),
            "service": mesh.get("service"),
            "documentAuthentication": mesh.get("documentAuthentication"),
            "schemaKeys": sorted((((mesh.get("document") or {}).get("summary") or {}).get("keys") or [])),
        },
        "tr064Actions": sorted(audit.get("tr064ActionsInvoked") or []),
        "httpMethods": sorted(audit.get("httpMethodsInvoked") or []),
    }

    auth_domains: list[dict[str, Any]] = []
    if identity:
        auth_domains.append(
            {
                "id": "auth:tr064",
                "mechanism": "TR-064 HTTP Digest",
                "transportRef": "transport:tr064-http",
                "secretMaterialIncluded": False,
                "evidenceState": "verified-read" if identity.get("ok") else "observed",
                "evidenceRefs": [evidence_id],
            }
        )
    if web_auth:
        challenge = web_auth.get("challengeVersion") or "unknown"
        auth_domains.append(
            {
                "id": "auth:web-ui",
                "mechanism": f"AVM login_sid.lua {challenge} session",
                "transportRef": "transport:web-http",
                "secretMaterialIncluded": False,
                "evidenceState": "verified-read" if web_auth.get("ok") else "observed",
                "evidenceRefs": [evidence_id],
            }
        )
    if mesh:
        auth_domains.append(
            {
                "id": "auth:mesh-path",
                "mechanism": str(mesh.get("documentAuthentication") or "AVM returned Mesh path authentication"),
                "transportRef": "transport:tr064-http",
                "secretMaterialIncluded": False,
                "evidenceState": "verified-read" if mesh.get("ok") else "observed",
                "evidenceRefs": [evidence_id],
            }
        )

    transport_specs = {
        "80": ("transport:web-http", "http", "auth:web-ui"),
        "443": ("transport:web-https", "https", None),
        "49000": ("transport:tr064-http", "tr064", "auth:tr064"),
        "49443": ("transport:tr064-https", "tr064", "auth:tr064"),
    }
    transports: list[dict[str, Any]] = []
    for port, (transport_id, protocol, auth_ref) in transport_specs.items():
        observed = tcp.get(port)
        if not isinstance(observed, dict):
            continue
        verified = False
        if port == "80":
            verified = bool(web_auth.get("ok"))
        elif port == "49000":
            verified = bool(identity.get("ok"))
        transports.append(
            {
                "id": transport_id,
                "protocol": protocol,
                "port": int(port),
                "addressIdentityHash": None,
                "authDomainRef": auth_ref,
                "evidenceState": "verified-read" if verified else "observed",
                "fingerprint": None,
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )

    resources: list[dict[str, Any]] = []
    diagnostics: list[dict[str, Any]] = []

    if identity:
        identity_ok = bool(identity.get("ok"))
        identity_fp = fingerprint(
            "tr064.identity",
            {
                "model": identity.get("model"),
                "hardwareVersion": identity.get("hardwareVersion"),
                "fritzOS": identity.get("fritzOS"),
                "service": identity.get("service"),
            },
        )
        resources.append(
            {
                "id": "resource:system.identity",
                "kind": "system-identity",
                "stateVariableRefs": [],
                "nativeUiProjectionRefs": [],
                "readSurfaces": [
                    read_surface(
                        surface_id="surface:deviceinfo.getinfo",
                        operation={
                            "protocol": "tr064",
                            "method": None,
                            "service": identity.get("service"),
                            "action": "GetInfo",
                            "path": None,
                            "operationId": "DeviceInfo.GetInfo",
                        },
                        auth_ref="auth:tr064",
                        available=identity_ok,
                        sensitivity="private",
                        evidence_state="verified-read" if identity_ok else "observed",
                        evidence_id=evidence_id,
                        schema_fp=identity_fp,
                        reason=None if identity_ok else "TR064_IDENTITY_FAILED",
                    )
                ],
                "candidateActuators": [],
                "verifiedTransitions": [],
                "diagnostics": [],
                "drift": drift(),
            }
        )
        if not identity_ok:
            diagnostics.append(
                {
                    "id": "diagnostic:tr064-identity-failed",
                    "code": "TR064_IDENTITY_FAILED",
                    "layer": "authentication",
                    "severity": "error",
                    "summary": "Authenticated TR-064 identity inspection did not succeed for this observation.",
                    "affectedRefs": ["surface:deviceinfo.getinfo"],
                    "sensitiveValuesIncluded": False,
                    "evidenceRefs": [evidence_id],
                }
            )

    if dns:
        generic = dns.get("genericApi") if isinstance(dns.get("genericApi"), dict) else {}
        native = dns.get("nativePage") if isinstance(dns.get("nativePage"), dict) else {}
        dns_surfaces: list[dict[str, Any]] = []

        if generic:
            generic_ok = generic.get("status") == 200 and generic.get("jsonReadable") is True
            generic_schema = fingerprint(
                "dns.generic-api.response-shape",
                {
                    "contentType": generic.get("contentType"),
                    "topLevelKeys": sorted(generic.get("topLevelKeys") or []),
                },
            )
            dns_surfaces.append(
                read_surface(
                    surface_id="surface:dns.generic-api.read",
                    operation={
                        "protocol": "http",
                        "method": "GET",
                        "service": None,
                        "action": None,
                        "path": "/api/v0/generic/dnsserver",
                        "operationId": "dns.generic-api.read",
                    },
                    auth_ref="auth:web-ui",
                    available=generic_ok,
                    sensitivity="private",
                    evidence_state="verified-read" if generic_ok else "observed",
                    evidence_id=evidence_id,
                    schema_fp=generic_schema,
                    reason=None if generic_ok else f"HTTP_{generic.get('status', 'UNKNOWN')}",
                )
            )

        if native:
            native_ok = native.get("status") == 200 and native.get("controlMarkersPresent") is True
            native_schema = fingerprint(
                "dns.native-page.control-markers",
                {"markerKeys": sorted((native.get("markers") or {}).keys())},
            )
            native_reason = None if native_ok else f"HTTP_{native.get('status', 'UNKNOWN')}_NATIVE_PAGE"
            dns_surfaces.append(
                read_surface(
                    surface_id="surface:dns.native-page.read",
                    operation={
                        "protocol": "http",
                        "method": "GET",
                        "service": None,
                        "action": None,
                        "path": "/internet/dnsserver.lua",
                        "operationId": "dns.native-page.read",
                    },
                    auth_ref="auth:web-ui",
                    available=native_ok,
                    sensitivity="private",
                    evidence_state="verified-read" if native_ok else "observed",
                    evidence_id=evidence_id,
                    schema_fp=native_schema,
                    reason=native_reason,
                )
            )
            if not native_ok and generic.get("status") == 200 and generic.get("jsonReadable") is True:
                diagnostics.append(
                    {
                        "id": "diagnostic:dns-native-surface-differs",
                        "code": f"DNS_NATIVE_PAGE_HTTP_{native.get('status', 'UNKNOWN')}",
                        "layer": "read-surface",
                        "severity": "info",
                        "summary": "The native DNS page was not a readable control surface while the authenticated generic DNS API remained readable.",
                        "affectedRefs": ["surface:dns.native-page.read", "surface:dns.generic-api.read"],
                        "sensitiveValuesIncluded": False,
                        "evidenceRefs": [evidence_id],
                    }
                )

        resources.append(
            {
                "id": "resource:dns.upstream",
                "kind": "dns-upstream",
                "stateVariableRefs": [],
                "nativeUiProjectionRefs": ["ui:dns.native-page"],
                "readSurfaces": dns_surfaces,
                "candidateActuators": [],
                "verifiedTransitions": [],
                "diagnostics": [item for item in diagnostics if item["id"].startswith("diagnostic:dns-")],
                "drift": drift(),
            }
        )
        if not dns.get("ok"):
            diagnostics.append(
                {
                    "id": "diagnostic:dns-control-surface-failed",
                    "code": "DNS_CONTROL_SURFACE_FAILED",
                    "layer": "read-surface",
                    "severity": "error",
                    "summary": "No required DNS read surface satisfied the observation gate.",
                    "affectedRefs": [surface["id"] for surface in dns_surfaces],
                    "sensitiveValuesIncluded": False,
                    "evidenceRefs": [evidence_id],
                }
            )

    if mesh:
        mesh_action_invoked = "Hosts.X_AVM-DE_GetMeshListPath" in (audit.get("tr064ActionsInvoked") or [])
        document = mesh.get("document") if isinstance(mesh.get("document"), dict) else {}
        document_ok = document.get("status") == 200 and document.get("jsonReadable") is True
        mesh_keys = (((document.get("summary") or {}).get("keys")) or [])
        mesh_schema = fingerprint("mesh.topology.response-shape", {"keys": sorted(mesh_keys)}) if mesh_keys else None
        mesh_surfaces = [
            read_surface(
                surface_id="surface:mesh.path.read",
                operation={
                    "protocol": "tr064",
                    "method": None,
                    "service": mesh.get("service"),
                    "action": "X_AVM-DE_GetMeshListPath",
                    "path": None,
                    "operationId": "Hosts.X_AVM-DE_GetMeshListPath",
                },
                auth_ref="auth:tr064",
                available=mesh_action_invoked,
                sensitivity="sensitive",
                evidence_state="verified-read" if mesh.get("ok") else "observed",
                evidence_id=evidence_id,
                reason=None if mesh_action_invoked else "MESH_PATH_NOT_OBSERVED",
            ),
            read_surface(
                surface_id="surface:mesh.document.read",
                operation={
                    "protocol": "http",
                    "method": "GET",
                    "service": None,
                    "action": None,
                    "path": None,
                    "operationId": "mesh.topology.document.read",
                },
                auth_ref="auth:mesh-path",
                available=document_ok,
                sensitivity="sensitive",
                evidence_state="verified-read" if document_ok else "observed",
                evidence_id=evidence_id,
                schema_fp=mesh_schema,
                reason=None if document_ok else f"HTTP_{document.get('status', 'UNKNOWN')}_MESH_DOCUMENT",
            ),
        ]
        mesh_diagnostics: list[dict[str, Any]] = []
        if not document_ok:
            mesh_diag = {
                "id": "diagnostic:mesh-document-failed",
                "code": f"MESH_DOCUMENT_HTTP_{document.get('status', 'UNKNOWN')}",
                "layer": "mesh",
                "severity": "error",
                "summary": "Mesh path discovery was attempted but the topology document was not a readable HTTP 200 JSON document.",
                "affectedRefs": ["surface:mesh.path.read", "surface:mesh.document.read"],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
            mesh_diagnostics.append(mesh_diag)
            diagnostics.append(mesh_diag)
        resources.append(
            {
                "id": "resource:mesh.topology",
                "kind": "mesh-topology",
                "stateVariableRefs": [],
                "nativeUiProjectionRefs": [],
                "readSurfaces": mesh_surfaces,
                "candidateActuators": [],
                "verifiedTransitions": [],
                "diagnostics": mesh_diagnostics,
                "drift": drift(),
            }
        )

    if web_auth and not web_auth.get("ok"):
        diagnostics.append(
            {
                "id": "diagnostic:web-auth-failed",
                "code": "WEB_AUTHENTICATION_FAILED",
                "layer": "authentication",
                "severity": "error",
                "summary": "AVM Web authentication did not succeed for this observation.",
                "affectedRefs": ["auth:web-ui"],
                "sensitiveValuesIncluded": False,
                "evidenceRefs": [evidence_id],
            }
        )

    report_meta = manifest["report"]
    evidence_locator = f"{manifest.get('evidenceBranch')}:{report_meta.get('path')}"
    short = report_hash[:12]
    correlation_slug = slug(correlation)

    return {
        "schemaVersion": 1,
        "mapId": f"map:smoke:{correlation_slug}:{short}",
        "priorMapId": None,
        "observation": {
            "observationId": f"observation:smoke:{correlation_slug}:{short}",
            "sourceRepository": source_repository,
            "sourceRevision": source_revision,
            "correlationId": correlation,
            "readOnly": True,
            "tooling": {str(key): str(value) for key, value in sorted(tooling.items())},
            "environmentFingerprint": fingerprint("fritz.local-smoke.environment", env_material),
        },
        "devices": [
            {
                "id": "device:fritzbox-target",
                "identity": target_binding,
                "identityEvidenceState": "verified-read" if identity.get("ok") and report_target.get("identityMatch") else "observed",
                "identityFingerprint": fingerprint(
                    "fritz.device.identity",
                    {
                        "model": observed_model,
                        "semanticSoftwareVersion": semantic,
                        "exactSoftwareVersion": observed_exact,
                        "hardwareVersion": identity.get("hardwareVersion"),
                    },
                ),
                "authDomains": auth_domains,
                "transports": transports,
                "resources": resources,
                "diagnostics": diagnostics,
                "drift": drift(),
            }
        ],
        "diagnostics": diagnostics,
        "evidence": [
            {
                "id": evidence_id,
                "kind": "caller-report",
                "locator": evidence_locator,
                "sha256": report_hash,
                "sourceRevision": source_revision,
                "target": target_binding,
                "sensitiveValuesIncluded": False,
            }
        ],
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Exit codes: 0 = map written (to stdout, or to --output); "
        "1 = input, validation, or output error (one-line message on stderr); "
        "2 = usage error.",
    )
    parser.add_argument("--manifest", required=True, type=pathlib.Path,
                        help="local-smoke manifest JSON (bundle descriptor)")
    parser.add_argument("--report", required=True, type=pathlib.Path,
                        help="local-smoke report JSON named by the manifest")
    parser.add_argument("--output", type=pathlib.Path,
                        help="write the map JSON to this path instead of stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        manifest = load_json(args.manifest)
        report = load_json(args.report)
        report_hash = validate_bundle(manifest, report, args.report)
        projected = build_map(manifest, report, report_hash)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(projected, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    try:
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (OSError, UnicodeError) as exc:
        print(f"error: cannot write discovery map: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
