import json
import tempfile
import unittest
from pathlib import Path

from tool_results import diagnostics, imported_rows, parse_output, summary


class ToolResultsTests(unittest.TestCase):
    def test_formats_scope_duplicates_and_legacy_httpx(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'output'
            path.write_text('https://example.invalid/a\nhttps://example.invalid/a\nhttps://foreign.invalid/a\nbanner\n')
            result = parse_output('gau', path, 'example.invalid')
            self.assertEqual((result['raw'], result['accepted'], result['duplicates'], result['invalid']), (4, 1, 1, 2))
            path.write_text('\n'.join([json.dumps({'url':'https://example.invalid', 'status-code':200, 'tech':['HTML5']}),
                                        '{broken', '[]', json.dumps({'url':'https://example.invalid','tech':'unexpected'})]))
            result = parse_output('httpx', path, 'example.invalid')
            self.assertEqual((result['accepted'], result['invalid']), (1, 3))
            self.assertIn('HTTP 200', result['rows'][0][1])

    def test_explicit_states_partial_coverage_and_stderr(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            folder = base / '01_recon'
            folder.mkdir()
            for tool, code in [('subfinder', 0), ('assetfinder',124), ('curl',22), ('dig',127), ('whois',None)]:
                (folder / f'{tool}.exec.txt').write_text(f'ferramenta={tool}\nestado=encerrado\n'+(f'codigo={code}\n' if code is not None else ''))
            (folder / 'subfinder.stderr').write_text('warning only')
            (folder / 'crt.headers').write_text('HTTP/1.1 200 Connection established\nHTTP/2 502\n')
            (folder / 'other.exec.txt').write_text('ferramenta=other\nestado=executando\n')
            (folder / 'ferramentas.tsv').write_text('missing\tAUSENTE\t0\n')
            records = {r['tool']:r for r in diagnostics(base)}
            self.assertIn('sem resultados', records['subfinder']['state'])
            self.assertIn('Tempo limite', records['assetfinder']['state'])
            self.assertIn('HTTP 502', records['curl']['state'])
            self.assertIn('ausente', records['dig']['state'])
            self.assertIn('Inconclusivo', records['whois']['state'])
            self.assertIn('término não registrado', records['other']['state'])
            self.assertIn('ausente', records['missing']['state'])
            self.assertIn('não aferido', summary(base,'01_recon'))

    def test_older_saved_results_are_imported_without_execution_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / 'example.invalid_20261211T005453Z_42'
            folder = base / '01_recon'
            folder.mkdir(parents=True)
            (folder / 'subfinder.txt').write_text('api.example.invalid\nforeign.invalid\n')
            rows = list(imported_rows(base))
            self.assertEqual(rows, [('Subdomínios','api.example.invalid',folder / 'subfinder.txt')])
