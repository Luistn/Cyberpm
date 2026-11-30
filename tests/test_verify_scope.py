import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import verify


class ScopeTests(unittest.TestCase):
    def test_case_comments_and_domain_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'scope.txt'
            path.write_text(' # comentário\n Example.TEST. # domínio\n', encoding='utf-8')
            domains = verify.load_scope(str(path))
        self.assertTrue(verify.scope_allows('https://sub.example.test:8443/a', domains))
        for url in ('https://otherexample.test/', 'https://example.test.evil.test/',
                    'https://example.test@evil.test/', 'https://[bad/'):
            with self.subTest(url=url):
                self.assertFalse(verify.scope_allows(url, domains))

    def test_empty_scope_does_not_create_client(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'scope.txt'
            path.write_text('# vazio\n', encoding='utf-8')
            argv = ['verify.py', '--url', 'https://example.test/', '--scope', str(path)]
            with patch('sys.argv', argv), patch('verify.Client') as client:
                self.assertEqual(verify.main(), verify.EXIT_OK)
            client.assert_not_called()
