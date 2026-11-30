import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import findings
import verify


class ExitCodeTests(unittest.TestCase):
    def test_unreadable_input_is_configuration_error(self):
        with tempfile.TemporaryDirectory() as directory:
            args = ['verify.py', '--input', str(Path(directory) / 'missing.json')]
            with patch('sys.argv', args):
                self.assertEqual(verify.main(), verify.EXIT_CONFIG)

    def test_input_limit_counts_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.json'
            path.write_text('["á"]', encoding='utf-8')
            with patch('verify.MAX_INPUT', 5), self.assertRaisesRegex(ValueError, 'limite'):
                verify.load_findings(path)

    def test_fail_on_policies(self):
        for policy, verdict, expected in (
            ('nenhum', 'confirmado', 0),
            ('confirmado', 'confirmado', 3),
            ('confirmado', 'possivel', 0),
            ('alto', 'confirmado', 0),
        ):
            with self.subTest(policy=policy, verdict=verdict):
                args = ['verify.py', '--url', 'https://example.test/',
                        '--classes', 'headers', '--fail-on', policy, '--out', 'verify-test-output']
                result = findings.veredito(verdict, 90)
                with patch('sys.argv', args), patch.dict(verify.VERIFIERS, {'headers': lambda *_: result}):
                    with patch('findings.export', return_value=[]):
                        self.assertEqual(verify.main(), expected)
