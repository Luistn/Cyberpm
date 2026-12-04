import base64
import tempfile
import unittest
import zipfile
from pathlib import Path
from threading import Event
from unittest.mock import patch

import ctf_autosolve as autosolve


class AutosolveTests(unittest.TestCase):
    def test_score_and_known_test_flags(self):
        flag = 'CTF{mapa_hex_2026}'
        self.assertGreater(autosolve.score_flag(flag, 'tshark'),
                           autosolve.score_flag(flag, 'README.md'))
        self.assertGreater(autosolve.score_flag(flag),
                           autosolve.score_flag('CTF{fake_flag_for_testing}'))
        self.assertEqual(list(autosolve.extract_flags('CTF{fake_flag_for_testing}')), [])
        self.assertEqual(autosolve.normalize_flag('CTF{abc}.'), 'CTF{abc}')

    def test_nested_zip_decodes_base64_and_keeps_relative_names(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'pistas.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('pistas/pista.b64', base64.b64encode(b'CTF{base64_local}'))
                archive.writestr('pistas/README.md', 'Procure a flag decodificada.')
            result = autosolve.run_pipeline(path)
        self.assertEqual(result['kind'], 'archive')
        self.assertEqual(result['flags'][0]['flag'], 'CTF{base64_local}')
        self.assertEqual(autosolve.verdict(result), 'confirmada')
        self.assertIn('pistas.zip/pista.b64', result['files'])

    def test_xor_de_um_byte(self):
        data = bytes(byte ^ 0x2a for byte in b'CTF{xor_um_byte}')
        found = [item['flag'] for _, text in autosolve.xor_candidates(data)
                 for item in autosolve.extract_flags(text, 'xor')]
        self.assertIn('CTF{xor_um_byte}', found)

    def test_capture_signature_dispatches_tshark_and_keeps_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evidence.bin'
            path.write_bytes(bytes.fromhex('d4c3b2a1'))
            with patch('ctf_autosolve.run_tool', return_value='PMERJ{captura_local}') as tool:
                result = autosolve.run_pipeline(path)
        self.assertEqual(result['kind'], 'capture')
        self.assertEqual(tool.call_count, 1)
        self.assertIn('dns.qry.name', tool.call_args_list[0].args[0])
        self.assertIn('PMERJ{captura_local}', autosolve.format_report(result))

    def test_exam_flag_takes_priority_over_another_flag_found_first(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            first = folder / 'primeira.txt'
            first.write_text('Flag: CTF{outra_flag_do_arquivo}', encoding='utf-8')
            (folder / 'segunda.txt').write_text('PMERJ{origem_validada}', encoding='utf-8')
            result = autosolve.run_pipeline(folder, first=first)
        self.assertEqual(result['flags'][0]['flag'], 'PMERJ{origem_validada}')

    def test_cancelled_analysis(self):
        stop = Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            autosolve.run_pipeline(__file__, stop)
