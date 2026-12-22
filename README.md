# fritzbox-automation

Public, sanitized deployment/release repository for reusable FRITZ!Box automation.

The implementation model is `inspect -> plan -> apply -> verify`. Undocumented bindings must carry model/FRITZ!OS provenance and fail closed on unknown firmware drift.

## Repository boundary

- Private development/source of truth: `SemperSupra/fritzbox-automation-private`.
- Public deploy/release surface: this repository.
- Disposable public firmware/static-analysis execution: `SupraShellScripts/github-ops-lab`.
- Infrastructure integration/consumption: `SupraCraft/minecraft-infra`.

This repository must not contain router-specific desired state, credentials, session material, real topology/device identifiers, authenticated captures, or private rollback state. Promotion from private development requires sanitization, license review, and test evidence.

See issue #1 for the initial public contract and scope.

## Discovery capability maps — quickstart

The discovery layer turns read-only FRITZ!Box evidence into a canonical
capability map (devices, transports, auth domains, resources, evidence
states) that humans, automation, and agents consume identically. The JSON
contracts are `schemas/discovery-capability-map.schema.json` and
`schemas/device-ecology.schema.json`; the projection boundary and
sanitization provenance are documented in `docs/RDTE_PROJECTION.md` and
`docs/SANITIZATION_PROVENANCE.md`.

First success from a fresh clone — diff two committed fixture maps
(stdlib-only Python 3, no device contact):

```sh
python3 scripts/discovery/diff_discovery_maps.py \
  fixtures/discovery-map/issue-20-pass.json \
  fixtures/discovery-map/issue-20-pass.json
# exits 0; the JSON reports "normalizedEquivalent": true
```

Run the discovery suite (normal and optimized modes):

```sh
# one-time: fetch AVM's official Mesh v8.7 schema and verify its SHA-256
# (the schema is not committed in this tree; CI does the same)
curl -fsSL https://fritz.support/resources/Mesh-Topology_Schema_v8.7.json \
  -o schemas/mesh-topology-v8.7.official.json
echo "5fac0c1b89af1d3ee89de24a73953d0c34e42c228a7974d80f53ce5eafdbb934  schemas/mesh-topology-v8.7.official.json" | sha256sum -c -

python3 -B -m unittest discover -s tests/discovery -p 'test_*.py'
python3 -B -O -m unittest discover -s tests/discovery -p 'test_*.py'
```

The four discovery CLIs (each has `--help`, including exit codes):

- `scripts/discovery/project_fritz_smoke_to_map.py` — project one
  local-smoke manifest/report bundle into a capability map.
- `scripts/discovery/project_fritz_fleet_to_map.py` — project a fleet/Mesh
  inventory report into a capability map.
- `scripts/discovery/mesh_topology_v87_readonly.py` — project a raw Mesh
  v8.7 topology into an evidence report; the HMAC identity key is read
  as the first line of stdin (see `--help`).
- `scripts/discovery/diff_discovery_maps.py` — diff two capability maps by
  stable semantic IDs.
