import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
import guard


class GuardTests(unittest.TestCase):
    def test_disguised_binary_and_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'game.jpg'
            p.write_bytes(b'MZ' + b'benign fixture' * 100000)
            row = guard.analyze(p, p.stat(), threading.Event())
            self.assertEqual(row['level'], '검토')
            self.assertEqual(row['sha256'], hashlib.sha256(p.read_bytes()).hexdigest())

    def test_unsigned_is_not_malicious(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'normal.dll'
            p.write_bytes(b'MZbenign')
            row = guard.analyze(p, p.stat(), threading.Event())
            with patch.object(guard, 'powershell', return_value=[{'path': str(p), 'status': 'NotSigned', 'publisher': ''}]):
                guard.signatures([row], threading.Event(), lambda *a: None)
            self.assertEqual(row['level'], '정보')
            self.assertEqual(row['signature'], 'NotSigned')

    def test_code_two_never_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(guard, 'powershell', return_value={}), patch.object(guard, 'run_engine', return_value={'returncode': 2, 'output': 'fixture'}):
                report = guard.scan(Path(temp), False, threading.Event(), lambda *a: None)
            self.assertFalse(report['complete'])
            self.assertIn('오류', report['defender']['status'])

    def test_engine_unavailable_not_clean(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(guard, 'powershell', return_value={}), patch.object(guard, 'run_engine', side_effect=RuntimeError('unavailable')):
                report = guard.scan(Path(temp), False, threading.Event(), lambda *a: None)
            self.assertFalse(report['complete'])
            self.assertTrue(report['errors'])

    def test_script_and_recursive_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            sub = Path(temp) / '하위 폴더 & [literal]'
            sub.mkdir()
            p = sub / 'setup.cmd'
            p.write_text('powershell Add-MpPreference -ExclusionPath C:\\games')
            errors = []
            files = list(guard.walk_files(Path(temp), errors, threading.Event()))
            self.assertEqual(len(files), 1)
            row = guard.analyze(*files[0], threading.Event())
            self.assertTrue(any('Defender 설정' in n for n in row['notes']))

    def test_cancel(self):
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / 'x').write_text('x')
            stop = threading.Event()
            stop.set()
            with self.assertRaises(guard.Stopped):
                list(guard.walk_files(Path(temp), [], stop))

    def test_every_file_is_hashed_even_without_extension(self):
        with tempfile.TemporaryDirectory() as temp:
            for name in ['readme', 'photo.png', 'game.dat', 'page.html']:
                p = Path(temp) / name
                content = b'ordinary content' * 30000
                p.write_bytes(content)
                row = guard.analyze(p, p.stat(), threading.Event())
                self.assertEqual(row['sha256'], hashlib.sha256(content).hexdigest())
                self.assertEqual(row['hashed_bytes'], len(content))
                self.assertEqual(row['preview_bytes'], guard.PREVIEW_LIMIT)

    def test_single_html_file_and_extension_independent_hints(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'page.html'
            p.write_text('<html><script>/* WScript.Shell */</script></html>')
            with patch.object(guard, 'powershell', return_value={}), patch.object(guard, 'run_engine', return_value={'returncode': 0, 'output': 'fixture'}):
                report = guard.scan(p, False, threading.Event(), lambda *a: None)
            self.assertEqual(report['target_kind'], 'file')
            self.assertEqual(report['file_count'], 1)
            self.assertEqual(report['rows'][0]['level'], '검토')
            self.assertTrue(any('시스템 실행' in n for n in report['rows'][0]['notes']))
            self.assertFalse(report['coverage']['executes_target'])
            self.assertEqual(report['defender']['returncode'], 0)

    def test_signature_cancel_is_not_swallowed(self):
        rows = [{'path': 'fixture.dll', 'type': 'MZ/PE 후보', 'signature': '미확인', 'notes': [], 'level': '정보'}]
        with patch.object(guard, 'powershell', side_effect=guard.Stopped):
            with self.assertRaises(guard.Stopped):
                guard.signatures(rows, threading.Event(), lambda *a: None)

    def test_signature_failure_prevents_complete_flag(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'sample.dll'
            p.write_bytes(b'MZ benign fixture')
            def fake_ps(script, **kwargs):
                if 'Get-AuthenticodeSignature' in script:
                    return [{'path': str(p), 'status': 'Error', 'publisher': 'fixture error'}]
                return {}
            with patch.object(guard, 'powershell', side_effect=fake_ps), patch.object(guard, 'run_engine', return_value={'returncode': 0, 'output': 'fixture'}):
                report = guard.scan(p, False, threading.Event(), lambda *a: None)
            self.assertFalse(report['complete'])
            self.assertEqual(report['interpretation']['signature_errors'], 1)


if __name__ == '__main__':
    unittest.main()
