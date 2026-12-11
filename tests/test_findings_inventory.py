import tempfile
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from cyberpm_gui import Cyberpm, findings_inventory, collected_findings


class FindingsInventoryTests(unittest.TestCase):
    def test_shared_snapshot_refreshes_open_list_and_removes_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            base.mkdir()
            (base / '04_crawl').mkdir()
            url = 'https://example.invalid/page'
            (base / '04_crawl/urls.txt').write_text(url + '\n')
            record = f'INFORMATIVO\texample.invalid\tURLs\t{url}\tevidence.txt\n'
            (base / 'achados.tsv').write_text(record * 2)
            (base / 'evidence.txt').write_text(url)
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            visible, counts = [], []
            app.ftree = SimpleNamespace(winfo_exists=lambda: True,
                get_children=lambda: [], delete=lambda *args: visible.clear())
            app.alert_count = SimpleNamespace(set=counts.append)
            app.insert_finding = lambda *row: visible.append(row)
            app.sync_findings()
            self.assertEqual(len(visible), 1)
            self.assertEqual(counts[-1], '1')
            (base / '04_crawl/urls.txt').write_text(url + '\nhttps://example.invalid/new\n')
            app.sync_findings()
            self.assertEqual(len(visible), 2)
            self.assertEqual(counts[-1], '2')
            app.sync_findings(force=True)
            self.assertEqual(len(visible), 2)
            (base / '04_crawl/urls.txt').write_text('')
            app.sync_findings()
            self.assertEqual(len(visible), 1)

    def test_other_inventory_is_grouped_by_type(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "example.invalid"
            base.mkdir()
            for folder in ('02_portas', '03_tech', '18_ident'):
                (base / folder).mkdir()
            (base / '02_portas/portas.json').write_text(json.dumps({
                'ports': [{'port': 443, 'service': 'https'}]}))
            (base / '03_tech/whatweb.txt').write_text('https://example.invalid [200 OK] HTML5\n')
            (base / '18_ident/dados_sensiveis_mascarados.tsv').write_text(
                'Tipo\tValor\tArquivo\nEMAIL\tadmin@example.invalid\tindex.html\n')
            self.assertEqual({row[2] for row in collected_findings(base)}, {'Portas e serviços','Tecnologias / WAF','Identificadores'})
            self.assertTrue((base / '02_portas/portas.json').is_file())

    def test_timestamped_output_uses_target_and_counts_without_open_window(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / 'www.example.invalid_20261211T005453Z_42876'
            recon = base / '01_recon'
            recon.mkdir(parents=True)
            (recon / 'subs.txt').write_text('www.example.invalid\napi.www.example.invalid\nforeign.invalid\n')
            (recon / 'dominio_dados.json').write_text(json.dumps({
                'alvo': 'www.example.invalid', 'campos': {
                    'Nome do titular': 'Organização de teste',
                    'E-mail administrativo': 'admin@example.invalid',
                    'Endereço': 'Endereço de teste',
                    'DNS A': '192.0.2.1', 'DNS AAAA': '2001:db8::1',
                    'Telefone cadastrado': 'Não divulgado / não encontrado'}}), encoding='utf-8')
            rows = list(findings_inventory(base))
            self.assertEqual(len(rows), 7)
            self.assertIn(('Subdomínios', 'api.www.example.invalid', recon / 'subs.txt'), rows)
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            counts = []
            app.alert_count = SimpleNamespace(set=counts.append)
            app.sync_findings(inventory=True)
            app.sync_findings(inventory=True)
            self.assertEqual(counts, ['3', '3'])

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
            app.ftree = SimpleNamespace(winfo_exists=lambda: True, get_children=lambda: [], delete=lambda *args: None)
            inserted = []
            app.insert_finding = lambda *args: inserted.append(args) or str(len(inserted))
            app.sync_findings(inventory=True)
            app.sync_findings(inventory=True)
            self.assertEqual(len(inserted), 5)
            self.assertTrue(all(row[0] == 'INFORMATIVO' for row in inserted))
