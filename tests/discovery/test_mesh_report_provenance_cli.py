"""Offline CLI contract: explicit v2 selection; modeled peers, never native qualification."""
import copy
import contextlib
import io
from types import SimpleNamespace
from unittest import mock
import importlib.util
import itertools
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "scripts/discovery/mesh_topology_v87_readonly.py"
SPEC = importlib.util.spec_from_file_location("mesh_provenance_cli", SOURCE)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
KEY = b"k" * 48
MODELS = ("7590-model-8.25", "3000-model-version-unbound", "WRT3200ACM-model-version-unbound")


def topology(roles, carriers, state):
    n = [{"uid": name, "device_mac_address": f"02:00:00:00:00:0{i+1}",
          "mesh_role": "unknown", "metrics": {"wan_counters": None, "latency_measurement": None}, "node_interfaces": [
              {"uid": name + "-lan", "node_uid": name, "type": "LAN",
               "mac_address": f"02:00:00:00:01:0{i+1}", "is_upstream": False, "node_links": []}]}
         for i, name in enumerate(roles)]
    row = {"uid": "synthetic-link", "type": "LAN", "state": state,
           "node_1_uid": roles[0], "node_2_uid": roles[1],
           "node_interface_1_uid": roles[0] + "-lan", "node_interface_2_uid": roles[1] + "-lan",
           "cur_availability_rx": 31, "cur_availability_tx": 79}
    for i in carriers:
        n[i]["node_interfaces"][0]["node_links"].append(copy.deepcopy(row))
    return {"schema_version": "8.7", "nodes": n}


class ProvenanceCLI(unittest.TestCase):
    def run_cli(self, src, dst, *, opt=False, key=KEY, extra=()):
        args = [str(src), str(dst)]
        if opt:
            args += ["--include-report-provenance"]
        args += list(extra)
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(audit.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(key+b"\n"))), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = audit.main(args)
            except (audit.MeshEvidenceError, FileExistsError, SystemExit) as exc:
                code = exc.code if isinstance(exc, SystemExit) else 1
        return SimpleNamespace(returncode=code, stdout=stdout.getvalue().encode(), stderr=stderr.getvalue().encode())

    def test_subprocess_smoke(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "input.json"
            src.write_text(json.dumps(topology(MODELS, (0, 2), "CONNECTED")), encoding="utf-8")
            for opt in (False, True):
                dst = root / f"report-{opt}.json"
                cmd = [sys.executable, "-I", "-B"] + (["-O"] if sys.flags.optimize else [])
                cmd += [str(SOURCE), str(src), str(dst)]
                if opt:
                    cmd += ["--include-report-provenance"]
                p = subprocess.run(cmd, input=KEY+b"\n", capture_output=True, timeout=10)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(json.loads(dst.read_text()), audit.project(json.loads(src.read_text()), KEY, include_report_provenance=opt))

    def test_mixed_models_legacy_and_opt_in(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "input.json"
            for i, (roles, carriers, state) in enumerate(itertools.product(
                    itertools.permutations(MODELS), ((0,), (0,1), (2,)), ("CONNECTED", "DISCONNECTED"))):
                raw = topology(roles, carriers, state)
                src.write_text(json.dumps(raw), encoding="utf-8")
                for opt in (False, True):
                    dst = root / f"report-{i}-{opt}.json"
                    with self.subTest(roles=roles, carriers=carriers, state=state, opt=opt):
                        p = self.run_cli(src, dst, opt=opt)
                        self.assertEqual(p.returncode, 0, p.stderr)
                        self.assertEqual(p.stdout, b"READ_ONLY_MESH_V87_PROJECTION_ACCEPTED\n")
                        report = json.loads(dst.read_text(encoding="utf-8"))
                        self.assertEqual(report, audit.project(raw, KEY, include_report_provenance=opt))
                        self.assertEqual(report["schema"], f"fritz.mesh.topology-readonly/{2 if opt else 1}")
                        self.assertEqual(report["mutationAuthority"], "NONE")
                        self.assertFalse(report["nativeFritzMeshMembershipInferred"])
                        self.assertFalse(report["actualDeviceObservedByThisCode"])
                        if os.name == "posix":
                            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
                        serialized = dst.read_text(encoding="utf-8")
                        for forbidden in (*MODELS, "synthetic-link", "02:00:00:00:00:"):
                            self.assertNotIn(forbidden, serialized)
                        edge = report["links"][0]
                        if opt:
                            self.assertEqual(edge["recordPlacementCounts"], {
                                "endpoint1": int(0 in carriers), "endpoint2": int(1 in carriers), "indirect": int(2 in carriers)})
                            self.assertEqual(edge["forwardingWitness"], "NOT_ESTABLISHED")
                            self.assertEqual(edge["directionalMetricSemantics"], "UNVERIFIED")
                        else:
                            self.assertNotIn("recordPlacementCounts", edge)

    def test_negative_controls_both_versions(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            src = root / "input.json"
            dst = root / "output.json"
            for opt in (False, True):
                for raw, key, extra in ((b"{", KEY, ()), (b'{"schema_version":"7.8","nodes":[]}', KEY, ()),
                                        (b'{"schema_version":"8.7","nodes":[]}', b"short", ()),
                                        (b'{"schema_version":"8.7","nodes":[]}', KEY, ("--unknown-option",))):
                    src.write_bytes(raw)
                    self.assertNotEqual(self.run_cli(src, dst, opt=opt, key=key, extra=extra).returncode, 0)
                    self.assertFalse(dst.exists())
                src.write_text(json.dumps(topology(MODELS, (0,), "CONNECTED")), encoding="utf-8")
                dst.write_bytes(b"sentinel")
                self.assertNotEqual(self.run_cli(src, dst, opt=opt).returncode, 0)
                self.assertEqual(dst.read_bytes(), b"sentinel")
                dst.unlink()
                if os.name == "posix":
                    other = root / "other"
                    other.write_bytes(b"sentinel")
                    dst.symlink_to(other)
                    self.assertNotEqual(self.run_cli(src, dst, opt=opt).returncode, 0)
                    self.assertTrue(dst.is_symlink())
                    self.assertEqual(other.read_bytes(), b"sentinel")
                    dst.unlink()


if __name__ == "__main__":
    unittest.main()
