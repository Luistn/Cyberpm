import io
import json
import queue
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

from sarif_export import export
from ui import events, prefs, process, telegram_client
from ui.log_model import LogModel
from verify import Resp, v_headers


class HardeningTests(unittest.TestCase):
    def test_event_value_preserves_delimiters_and_caps_length(self):
        event = events.parse('EVENT|OUTPUT|/a|b')
        self.assertEqual((event.kind, event.value), ('OUTPUT', '/a|b'))
        self.assertEqual(events.parse('EVENT|UNKNOWN|x').kind, 'LINE')
        self.assertEqual(len(events.parse('EVENT|OUTPUT|' + 'a' * 9000).value), events.MAX_VALUE)

    def test_log_retains_latest_paused_lines_in_order(self):
        model = LogModel(max_linhas=2)
        model.paused = True
        self.assertEqual(model.submit('descartado\n[x] erro\nfim\n'), [])
        self.assertEqual(model.resume()[0], ('[x] erro\n', 'error'))
        self.assertFalse(model.paused)
        self.assertEqual(list(model.pending), [])

    def test_preferences_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'prefs.json'
            prefs.salvar(path, {'proxychains': True})
            self.assertEqual(prefs.carregar(path), {'proxychains': True})
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_telegram_form_preserves_punctuation(self):
        with patch('ui.telegram_client.urlopen', return_value=io.BytesIO(b'{"ok":true}')) as transport:
            text = 'meu_site.test https://example.test/?a=1&b=2'
            self.assertEqual(telegram_client.enviar('fake', '123', text), (True, 'enviado'))
            data = transport.call_args.args[0].data
            self.assertEqual(parse_qs(data.decode())['text'], [text])

    def test_complete_headers_are_informational(self):
        headers = dict.fromkeys((
            'strict-transport-security', 'content-security-policy', 'x-frame-options',
            'x-content-type-options', 'referrer-policy', 'permissions-policy',
        ), 'present')
        with patch('verify.Client.fetch', return_value=Resp('https://example.test', 200, headers)):
            from verify import Client

            result = v_headers(Client(), {'url': 'https://example.test'}, None)
        self.assertEqual(result['veredito'], 'informativo')

    def test_process_reader_queues_output_and_exit(self):
        events_queue = queue.Queue()
        proc = process.start([sys.executable, '-c', 'print("evento"); raise SystemExit(4)'], cwd=Path.cwd())
        process.read(proc, events_queue, str.strip)
        self.assertEqual(events_queue.get_nowait(), ('process_line', (proc, 'evento')))
        self.assertEqual(events_queue.get_nowait(), ('process_done', (proc, 4)))

    def test_sarif_preserves_asset_message_and_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'achados.tsv'
            source.write_text('MÉDIO\tsub.example.test\tTLS\tCertificado\tcert.txt\n', encoding='utf-8')
            run = json.loads(json.dumps(export(source, 'example.test')))['runs'][0]
            result = run['results'][0]
            self.assertEqual(result['level'], 'warning')
            self.assertEqual(result['message']['text'], 'Certificado')
            self.assertEqual(result['properties']['evidencia'], 'cert.txt')
            self.assertEqual(result['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                             'https://sub.example.test/')
