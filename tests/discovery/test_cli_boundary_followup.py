"""Offline CLI regression: ambiguous diff inputs and unwritable output paths."""
import pathlib
import subprocess
import sys
import tempfile
import unittest
import test_project_fritz_smoke_to_map as smoke_tests

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'scripts' / 'discovery'


def run(script, *args):
    return subprocess.run([sys.executable, *(['-O'] if sys.flags.optimize else []),
                           str(SCRIPTS / script), *map(str, args)],
                          capture_output=True, text=True, timeout=15)


class CliBoundaryTests(unittest.TestCase):
    def test_diff_refuses_ambiguous_json(self):
        cases = {
            'duplicate-root': '{"mapId":"a","mapId":"b","devices":[]}',
            'duplicate-nested': '{"mapId":"a","devices":[],"metadata":{"x":1,"x":2}}',
            'nan': '{"mapId":"a","devices":[],"metadata":NaN}',
            'infinity': '{"mapId":"a","devices":[],"metadata":Infinity}',
            'negative-infinity': '{"mapId":"a","devices":[],"metadata":-Infinity}',
            'overflow': '{"mapId":"a","devices":[],"metadata":1e999}',
        }
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / 'map.json'
            out = pathlib.Path(td) / 'result.json'
            for name, raw in cases.items():
                with self.subTest(case=name):
                    p.write_text(raw, encoding='utf-8')
                    result = run('diff_discovery_maps.py', p, p, '--output', out)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(result.stderr.splitlines(), ['Invalid discovery map input'])
                    self.assertFalse(out.exists())

    def test_valid_diff_and_unwritable_diff_or_smoke_output(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            source = p / 'map.json'
            source.write_text('{"mapId":"a","devices":[],"metadata":1.25}', encoding='utf-8')
            result = run('diff_discovery_maps.py', source, source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('"normalizedEquivalent": true', result.stdout)
            failure = p / 'directory'; failure.mkdir()
            case = smoke_tests.ProjectFritzSmokeTests()
            manifest, report = case.write_bundle(p, case.make_report())
            for name, args, code in (
                ('diff_discovery_maps.py', (source, source), 2),
                ('project_fritz_smoke_to_map.py', ('--manifest', manifest, '--report', report), 1),
            ):
                with self.subTest(cli=name):
                    result = run(name, *args, '--output', failure)
                    self.assertEqual(result.returncode, code)
                    self.assertEqual(result.stdout, '')
                    self.assertEqual(len(result.stderr.splitlines()), 1)
                    self.assertIn('write', result.stderr.lower())
                    self.assertTrue(failure.is_dir())
                    self.assertEqual(list(failure.iterdir()), [])

if __name__ == '__main__':
    unittest.main()
