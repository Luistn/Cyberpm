import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from cyberpm_gui import Cyberpm, findings_inventory


class FindingsInventoryTests(unittest.TestCase):
    def test_collected_resources_appear_without_vulnerability_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / 'example.invalid'
            files = {
                '01_recon/subs.txt': 'api.example.invalid\n',
                '04_crawl/urls.txt': 'https://example.invalid/page\nhttps://example.invalid/page\n',
                '07_params/com_param.txt': 'https://example.invalid/page?id=1\n',
                '17_logins/logins.txt': 'https://example.invalid/login\n',
                '29_js/endpoints.tsv': 'Endpoint\tArquivo\tMetodo\nhttps://example.invalid/api/items\tapp.js\tGET\n',
                '06_api/operacoes.tsv': 'Endpoint\tArquivo\tMetodo\nhttps://example.invalid/api/items\tschema.json\tPOST\n',
            }
            for relative, content in files.items():
                path = base / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding='utf-8')
            rows = list(findings_inventory(base))
            self.assertEqual(len(rows), 6)
            self.assertEqual({row[0] for row in rows}, {
                'Subdomínios', 'URLs', 'URLs com parâmetros', 'Páginas de login',
                'Inventário de endpoints JS', 'Inventário de API'})
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            app.seen_findings = 0
            app.find_rows = {}
            app.ftree = SimpleNamespace(winfo_exists=lambda: True)
            inserted = []
            app.insert_finding = lambda *args: inserted.append(args) or str(len(inserted))
            app.sync_findings(inventory=True)
            app.sync_findings(inventory=True)
            self.assertEqual(len(inserted), 6)
            self.assertTrue(all(row[0] == 'INFORMATIVO' for row in inserted))
