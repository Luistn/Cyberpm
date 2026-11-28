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
            with patch('ctf_autosolve.run_tool', return_value='CTF{captura_local}') as tool:
                result = autosolve.run_pipeline(path)
        self.assertEqual(result['kind'], 'capture')
        self.assertEqual(tool.call_count, 1)
        self.assertIn('dns.qry.name', tool.call_args_list[0].args[0])
        self.assertIn('CTF{captura_local}', autosolve.format_report(result))

    def test_cancelled_analysis(self):
        stop = Event()
        stop.set()
        with self.assertRaises(InterruptedError):
            autosolve.run_pipeline(__file__, stop)

    def test_parse_rejects_invented_flags_even_with_high_confidence(self):
        raw = '{"encontrada": true, "flag": "CTF{x}", "confidence": "alta"}'
        self.assertFalse(autosolve.parse_ai_answer(raw)['encontrada'])
        self.assertTrue(autosolve.parse_ai_answer(raw, evidence='flag CTF{x}')['encontrada'])
        self.assertFalse(autosolve.parse_ai_answer(raw, evidence='flag CTF{xyz}')['encontrada'])

    def test_verifies_encoded_evidence_and_limits_replay_to_offline_actions(self):
        raw = ('{"encontrada": true, "flag": "CTF{mapa}", "steps": ['
               '{"tool": "Codificação", "action": "Converter", "file": "pista.txt", '
               '"fields": {"operation": "Hexadecimal → texto", "extra": "ignored"}},'
               '{"tool": "Web e sessão", "action": "Executar"}, "leia o arquivo"]}')
        answer = autosolve.parse_ai_answer(raw, result={'texts': [('pista.txt', '4354467b6d6170617d')]})
        self.assertTrue(answer['encontrada'])
        self.assertEqual(answer['verification'], 'decodificada')
        self.assertEqual(answer['where'], 'pista.txt')
        self.assertEqual(answer['steps'][0]['fields'], {'operation': 'Hexadecimal → texto'})
        self.assertEqual(answer['steps'][1]['action'], '')
        self.assertEqual(answer['steps'][2]['explain'], 'leia o arquivo')

    def test_ai_redacts_credentials_and_uses_settings(self):
        result = {'source': '/tmp/a.txt', 'kind': 'text', 'flags': [], 'steps': [],
                  'texts': [('a.txt', 'Authorization: Bearer private-value\nCTF{local_only}')],
                  'files': ['a.txt']}
        with patch.dict('os.environ', {'CYBERPM_AI_MODEL': 'configured-model'}), \
                patch('deepseek_assistant.chat_completion', return_value='{}') as chat:
            autosolve.ai_solve(result['source'], {'api_key': 'sk-or-v1-test'}, result)
        self.assertEqual(chat.call_args.args[1:3], ('OpenRouter', 'configured-model'))
        content = chat.call_args.args[3][1]['content']
        self.assertNotIn('private-value', content)
        self.assertIn('CTF{local_only}', content)
        self.assertEqual(chat.call_args.kwargs['temperature'], 0.1)
