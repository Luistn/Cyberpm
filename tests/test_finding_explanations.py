import unittest
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock
from cyberpm_gui import Cyberpm, finding_explanation


class FindingExplanationTests(unittest.TestCase):
    def test_findings_shows_inventory_without_a_findings_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / 'example.invalid'
            (base / '01_recon').mkdir(parents=True)
            (base / '06_api').mkdir()
            (base / '01_recon/subs.txt').write_text('api.example.invalid\n', encoding='utf-8')
            (base / '06_api/apis.txt').write_text('https://example.invalid/openapi.json\n', encoding='utf-8')
            (base / '06_api/operacoes.tsv').write_text(
                'Endpoint\tArquivo\tMetodo\nhttps://example.invalid/api/items\topenapi.json\tGET\n',
                encoding='utf-8')
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            app.ftree = Mock()
            app.ftree.get_children.return_value = ()
            app.ftree.insert.side_effect = ['asset', 'subdomain', 'document', 'operation']
            app.sync_findings(force=True)
            app.sync_findings(inventory=True)
            rows = [call.kwargs['values'] for call in app.ftree.insert.call_args_list[1:]]
            self.assertEqual(rows, [
                ('INFORMATIVO', 'Subdomínios', 'api.example.invalid'),
                ('INFORMATIVO', 'Inventário de API', 'Documentação API · https://example.invalid/openapi.json'),
                ('INFORMATIVO', 'Inventário de API', 'https://example.invalid/api/items · método GET'),
            ])

    def test_sqli_is_conditional_and_has_remediation(self):
        item = finding_explanation('MÉDIO', 'SQLi — requer validação', 'Possível SQLi em parâmetro id')
        self.assertIn('Se confirmada', item['impact'])
        self.assertIn('SQLmap', item['validate'])
        self.assertIn('Prepared statements', item['fix'])
        self.assertIn('repita', item['retest'])

    def test_403_does_not_claim_impact(self):
        item = finding_explanation('BAIXO', 'Cabeçalhos', 'HSTS ausente na resposta HTTP 403')
        self.assertIn('Nenhum impacto foi confirmado', item['impact'])
        self.assertIn('HSTS', item['validate'])

    def test_crawl_is_inventory_not_exploitable_finding(self):
        item = finding_explanation('INFORMATIVO', 'Crawl', '3 URLs mapeadas')
        self.assertIn('inventário', item['impact'])
        self.assertIn('Nenhuma correção', item['fix'])

    def test_report_has_escaped_explanations_for_each_result(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            base = Path(tmp)
            (base / 'achados.tsv').write_text('BAIXO\texample.invalid\tCabeçalhos\tHSTS ausente na resposta HTTP 403 <script>\tevidence.txt\n', encoding='utf-8')
            app = Cyberpm.__new__(Cyberpm)
            app.output_dir = str(base)
            app.stop_requested = False
            app.status = SimpleNamespace(get=lambda: 'Concluído')
            app.target = SimpleNamespace(get=lambda: 'example.invalid')
            app.finished_phases = set()
            app.total_phases = 1
            app.phase_messages = {}
            report = app.open_report(open_browser=False).read_text(encoding='utf-8')
            for title in ('O que foi encontrado', 'O que pode acontecer', 'Como validar ou reproduzir', 'Como corrigir', 'Como confirmar a correção'):
                self.assertIn(title, report)
            self.assertIn('&lt;script&gt;', report)
            self.assertNotIn('<script>', report)
