"""Offline Mesh CLI input bounds and private-at-creation output controls."""
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[2] / "scripts/discovery/mesh_topology_v87_readonly.py"
SPEC = importlib.util.spec_from_file_location("mesh_cli_io", SOURCE)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
KEY = b"k" * 48
RAW = b'{"schema_version":"8.7","nodes":[]}'


class ReadWitness(io.BytesIO):
    def __init__(self, value):
        super().__init__(value)
        self.sizes = []

    def read(self, size=-1):
        self.sizes.append(size)
        return super().read(size)


class MeshCLIIO(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "input.json"
        self.target = self.root / "report.json"
        self.source.write_bytes(RAW)

    def invoke(self):
        with mock.patch.object(audit.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(KEY + b"\n"))):
            return audit.main([str(self.source), str(self.target)])

    def witness(self, raw):
        reader = ReadWitness(raw)
        original = Path.open

        def opening(path, *args, **kwargs):
            if path == self.source:
                return reader
            return original(path, *args, **kwargs)

        return reader, mock.patch.object(Path, "open", opening)

    def test_exact_cap_reads_only_cap_plus_sentinel(self):
        raw = RAW + b" " * (audit.MAX_BYTES - len(RAW))
        reader, patch = self.witness(raw)
        with patch:
            self.assertEqual(self.invoke(), 0)
        self.assertEqual(reader.sizes, [audit.MAX_BYTES + 1])
        self.assertTrue(self.target.is_file())

    def test_oversize_refused_before_projection_with_bounded_read(self):
        raw = RAW + b" " * (2 * audit.MAX_BYTES - len(RAW))
        reader, patch = self.witness(raw)
        with patch, mock.patch.object(audit, "project", side_effect=AssertionError("projection after oversize")):
            with self.assertRaisesRegex(audit.MeshEvidenceError, "INPUT_SIZE"):
                self.invoke()
        self.assertEqual(reader.sizes, [audit.MAX_BYTES + 1])
        self.assertFalse(self.target.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX mode semantics only")
    def test_mode_is_private_before_first_output_write(self):
        original = audit.json.dump
        for mask in (0o000, 0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                observed = []

                def observe(value, stream, *args, **kwargs):
                    observed.append(stat.S_IMODE(os.fstat(stream.fileno()).st_mode))
                    return original(value, stream, *args, **kwargs)

                prior = os.umask(mask)
                try:
                    with mock.patch.object(audit.json, "dump", observe):
                        self.assertEqual(self.invoke(), 0)
                    self.assertEqual(observed, [0o600])
                    self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
                finally:
                    os.umask(prior)
                    self.target.unlink(missing_ok=True)

    def test_existing_file_never_overwritten(self):
        self.target.write_bytes(b"sentinel")
        with self.assertRaises(FileExistsError):
            self.invoke()
        self.assertEqual(self.target.read_bytes(), b"sentinel")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink semantics only")
    def test_symlink_output_refused_without_touching_target(self):
        other = self.root / "existing"
        other.write_bytes(b"sentinel")
        self.target.symlink_to(other)
        with self.assertRaises(FileExistsError):
            self.invoke()
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(other.read_bytes(), b"sentinel")

    def test_invalid_input_never_creates_output(self):
        for raw in (b"", b"{", b'{"schema_version":"7.8","nodes":[]}'):
            with self.subTest(raw=raw):
                self.source.write_bytes(raw)
                with self.assertRaises(audit.MeshEvidenceError):
                    self.invoke()
                self.assertFalse(self.target.exists())

    def test_successful_report_preserves_projection(self):
        expected = audit.project(audit.load_bytes(RAW), KEY)
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(json.loads(self.target.read_text()), expected)
        self.assertEqual(expected["mutationAuthority"], "NONE")
        self.assertFalse(expected["nativeFritzMeshMembershipInferred"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
