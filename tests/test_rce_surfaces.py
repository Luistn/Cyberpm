import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import findings
import rce_surfaces


class SurfaceTests(unittest.TestCase):
    def test_existing_evidence_metadata_is_classified(self):
        for alias, classe in [('cmdi', 'rce'), ('jndi', 'log4shell'), ('lfi_to_rce', 'lfi_rce')]:
            with self.subTest(alias=alias):
                item = findings.make_finding(alias, 'https://example.test', verdict='confirmado')
                self.assertEqual(item['classe'], classe)
                self.assertEqual(item['severidade'], 'critico')

    def test_requires_successful_response_with_product_marker(self):
        base = {'url': 'https://example.test/actuator/env', 'status': 200, 'body': 'Página inicial'}
        self.assertEqual(rce_surfaces.inventory([base]), [])
        base['body'] = '{"propertySources": []}'
        self.assertEqual(rce_surfaces.inventory([{**base, 'status': 401}]), [])
        rows = rce_surfaces.inventory([base, base])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['severidade'], 'info')

    def test_cli_exports_sanitized_uris(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'captures.json'
            source.write_text(json.dumps([{
                'url': 'https://user:secret@example.test/manager/html?token=secret',
                'status': 200, 'body': 'Tomcat Web Application Manager',
            }]), encoding='utf-8')
            output = Path(directory) / 'report'
            with patch('sys.argv', ['rce_surfaces', '-i', str(source), '-o', str(output)]):
                self.assertEqual(rce_surfaces.main(), 0)
            rows = json.loads(output.with_suffix('.json').read_text())['superficies']
            self.assertEqual(rows[0]['url'], 'https://example.test/manager/html')
            self.assertNotIn('secret', output.with_suffix('.tsv').read_text())
