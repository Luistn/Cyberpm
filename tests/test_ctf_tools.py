import base64
import io
import json
import os
from pathlib import Path
import queue
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import patch

from ctf_tools import (analyze_ctf_text, capture_command, deepseek_flag_report, extract_hashes, file_report,
                       host_name, http_check_command, log_report,
                       parse_http_response, pdf_guide_report, port_range, published_links_report,
                       sitemap_route_report, target_url, transform,
                       virtualbox_inventory_report, web_command, load_ctf_api_key, save_ctf_api_key)
from ctf_window import CtfWindow
from cyberpm_gui import Cyberpm


class CtfToolsTests(unittest.TestCase):
    def test_fibonacci_xor_wraps_after_last_byte_sized_term(self):
        text = transform('514c47514f736b24400737f18a62305d626b6c526d124506fddd6630617e', 'XOR Fibonacci')
        self.assertEqual(text, 'PMERJ{f1b0nacc1_and_x0r_m4g1c}')

    def test_saved_http_uses_final_status_after_early_hints(self):
        data = b'HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/2 200\r\n\r\ntexto'
        self.assertEqual(parse_http_response(data), ('HTTP/2 200', [], b'texto'))

    def test_links_resolve_html_base_and_skip_malformed_references(self):
        body = (b'<base href="/pasta/"><a href="relatorio">Relatorio</a>'
                b'<a href="//[errado">Invalido</a><a href="/pasta/relatorio">Repetido</a>')
        with patch('ctf_tools.subprocess.run') as run:
            run.return_value.stdout = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n' + body
            report = published_links_report('http://loja.test/inicio')
        self.assertEqual(report.count('a · http://loja.test/pasta/relatorio'), 1)
        self.assertNotIn('[errado', report)

    def test_ctf_api_key_persists_privately_and_can_be_removed(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ', {'XDG_CONFIG_HOME': directory}):
            self.assertEqual(load_ctf_api_key(), '')
            save_ctf_api_key('fake-test-key')
            self.assertEqual(load_ctf_api_key(), 'fake-test-key')
            path = Path(directory) / 'cyberpm' / 'ctf-api-key'
            if os.name != 'nt':
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            save_ctf_api_key('')
            self.assertEqual(load_ctf_api_key(), '')

    def test_openrouter_key_routes_to_requested_deepseek_model(self):
        response = io.BytesIO(b'{"choices":[{"message":{"content":"PMERJ{amostra}"}}]}')
        with patch('ctf_tools.urlopen', return_value=response) as request_api:
            report = deepseek_flag_report('PMERJ{amostra}', 'sk-or-v1-fake-test-key')
        request = request_api.call_args.args[0]
        self.assertEqual(request.full_url, 'https://openrouter.ai/api/v1/chat/completions')
        self.assertEqual(json.loads(request.data)['model'], 'deepseek/deepseek-v4.1-flash-1017')
        self.assertIn('PMERJ{amostra}', report)

    def test_pasted_clues_point_to_the_named_capture(self):
        report = analyze_ctf_text('Revise POP3 na captura de tráfego aula.pcapng.')
        self.assertIn('Capturas → Visão geral', report)
        self.assertIn('ARQUIVOS CITADOS\naula.pcapng', report)

    def test_virtualbox_inventory_uses_local_host_command(self):
        with patch('ctf_tools.shutil.which', return_value='/usr/bin/VBoxManage'), \
                patch('ctf_tools.subprocess.run') as run:
            run.return_value.stdout = '"Ubuntu" {test-id}\n'
            self.assertIn('"Ubuntu" {test-id}', virtualbox_inventory_report())
            self.assertEqual(run.call_args.args[0], ['/usr/bin/VBoxManage', 'list', 'runningvms'])
        with patch('ctf_tools.shutil.which', return_value=None):
            self.assertIn('PowerShell do Windows', virtualbox_inventory_report())

    def test_hash_extraction_keeps_intact_values_in_original_order(self):
        salted = '$6$rounds=5000$sal$' + 'y' * 86
        hex_value = 'a1' * 32
        text = f'digest={hex_value}\nana:!{salted}:19001:0\nrepetição {hex_value}'
        self.assertEqual(extract_hashes(text), [hex_value, salted])
        self.assertEqual(extract_hashes(text, include_hex=False), [salted])

    def test_http_client_builds_head_for_the_exact_url(self):
        url = 'http://loja.test:8080/docs'
        args = http_check_command(url, 'HEAD', 'application/json', connect_ip='127.0.0.1')
        self.assertEqual(args[-2:], ['--', url])
        self.assertIn('--head', args)
        self.assertNotIn('-i', args)
        self.assertIn('loja.test:8080:127.0.0.1', args)
        with self.assertRaises(ValueError):
            http_check_command(url, 'POST', '*/*')

    def test_deepseek_keeps_only_literal_pmerj_candidates(self):
        response = io.BytesIO(b'{"choices":[{"message":{"content":"PMERJ{real} PMERJ{inventada} PMRJ{legado}"}}]}')
        with patch('ctf_tools.urlopen', return_value=response):
            report = deepseek_flag_report('PMERJ{real}\nPMRJ{legado}', 'fake-test-key')
        self.assertIn('PMERJ{real}', report)
        self.assertNotIn('PMERJ{inventada}', report)
        self.assertNotIn('PMRJ{legado}', report)

    def test_pdf_guide_recommends_tools_by_challenge(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'roteiro.pdf'
            path.touch()
            text = '10.1. Desafio 1 — Captura\nAbra o PCAP.\n10.2. Desafio 2 — Cifra\nAnalise o XOR.'
            with patch('ctf_tools.shutil.which', return_value='/usr/bin/pdftotext'), \
                    patch('ctf_tools.subprocess.run') as convert:
                convert.return_value.stdout = text.encode('utf-8')
                report = pdf_guide_report(path)
        first, second = report.split('Desafio 2')
        self.assertIn('Capturas', first)
        self.assertNotIn('Criptografia', first)
        self.assertIn('Criptografia', second)

    def test_pmerj_flags_in_plain_text_and_base64(self):
        encoded = base64.b64encode(b'PMERJ{evidencia_decodificada}').decode()
        report = analyze_ctf_text(f'PMERJ{{evidencia_local}}\n{encoded}\nPMERJ{{}}')
        self.assertIn('PMERJ{evidencia_local} — origem: texto original', report)
        self.assertIn('PMERJ{evidencia_decodificada} — origem: Base64', report)
        self.assertNotIn('PMERJ{}', report)

    def test_decoding_round_trips_unicode_and_recovers_xor_flag(self):
        text = 'CTF{ação}'
        self.assertEqual(transform(transform(text, 'Texto → Base64'), 'Base64 → texto'), text)
        self.assertEqual(transform(transform(text, 'Texto → hexadecimal'), 'Hexadecimal → texto'), text)
        encrypted = bytes(value ^ 42 for value in text.encode()).hex(' ')
        self.assertEqual(transform(encrypted, 'XOR de um byte', '0x2a'), text)
        self.assertIn('ff', transform('/w==', 'Base64 → texto'))
        for operation, data, key in [('Base64 → texto', '%%%', '2a'),
                                     ('Hexadecimal → texto', 'zz', '2a'),
                                     ('XOR de um byte', '00', '100')]:
            with self.assertRaises(ValueError):
                transform(data, operation, key)

    def test_file_signature_hash_and_strings_preserve_source(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'cartao com espaço.bin'
            data = b'\x89PNG\r\n\x1a\nComment\0CTF{comentario_png}'
            source.write_bytes(data)
            result = file_report(source)
            self.assertIn('Assinatura: PNG', result)
            self.assertIn('CTF{comentario_png}', result)
            self.assertIn(hashlib.sha256(data).hexdigest(), result)
            self.assertEqual(source.read_bytes(), data)
            self.assertEqual(capture_command(source, 'Conversa TCP', stream='2')[-1],
                             'follow,tcp,ascii,2')
            args = capture_command(source, 'Resumo filtrado', 'http && tcp.port == 80')
            self.assertIn('http && tcp.port == 80', args)
            self.assertEqual(args[args.index('-r')+1], str(source.resolve()))
            with self.assertRaises(ValueError):
                capture_command(source, 'Conversa TCP', stream='-1')

    def test_log_groups_keep_accounts_separate_and_use_literal_filter(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'acesso.log'
            path.write_text('01 FAIL ip=192.0.2.44 user=aluno\n'
                            '02 FAIL ip=192.0.2.44 user=admin\n'
                            '03 OK ip=192.0.2.44 user=aluno\n', encoding='utf-8')
            result = log_report(path, 'user=aluno')
            self.assertIn('FAIL=1 OK=1', result)
            self.assertIn('FAIL → OK', result)
            self.assertNotIn('user=admin', result)
            self.assertNotIn('FAIL=1', log_report(path, '.*'))

    def test_web_arguments_keep_session_and_url_in_single_arguments(self):
        url = 'http://127.0.0.1:8765/busca?q=Redes&pagina=1'
        for mode in ['Resposta e cabeçalhos', 'SQLmap', 'Dalfox (XSS)']:
            args = web_command(mode, url, 'papel=admin; sessao=teste')
            self.assertIn(url, args)
            self.assertIn('papel=admin; sessao=teste', args)
        self.assertEqual(target_url('http://[::1]:8765/'), 'http://[::1]:8765/')
        for url in ['file:///etc/passwd', 'http://user:pass@localhost/', 'http://localhost:bad']:
            with self.assertRaises(ValueError):
                target_url(url)
        with self.assertRaises(ValueError):
            web_command('Resposta e cabeçalhos', 'http://localhost/', 'a=b\r\nInjected: yes')

    def test_scan_input_rejects_options_and_bad_ranges(self):
        self.assertEqual(port_range('80,443,8780-8789'), '80,443,8780-8789')
        self.assertEqual(host_name('::1'), '::1')
        for value in ['0', '65536', '90-80', '80,,443', '--script=foo']:
            with self.assertRaises(ValueError):
                port_range(value)
        for value in ['--script=foo', 'localhost/path', 'two hosts']:
            with self.assertRaises(ValueError):
                host_name(value)

    def test_web_request_keeps_hostname_and_path_with_vm_ip(self):
        url = 'https://loja.test:8443/documentos'
        args = web_command('Resposta e cabeçalhos', url, connect_ip='::1')
        self.assertIn('loja.test:8443:[::1]', args)
        self.assertEqual(args[-1], url)
        with self.assertRaises(ValueError):
            web_command('Resposta e cabeçalhos', url, connect_ip='loja.test')

    def test_sitemap_lists_unique_urls_and_ignores_invalid_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'sitemap.xml'
            path.write_text(
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                '<url><loc>http://loja.test/documentos?a=1&amp;b=2</loc></url>'
                '<url><loc>http://loja.test/documentos?a=1&amp;b=2</loc></url>'
                '<url><loc>file:///tmp/documento</loc></url>'
                '</urlset>', encoding='utf-8')
            self.assertEqual(sitemap_route_report(path),
                             'URLS DO SITEMAP (1)\nhttp://loja.test/documentos?a=1&b=2')

            path.write_text('<sitemapindex><sitemap><loc>https://loja.test/pages.xml</loc>'
                            '</sitemap></sitemapindex>', encoding='utf-8')
            self.assertEqual(sitemap_route_report(path),
                             'SITEMAPS LISTADOS NO ÍNDICE (1)\nhttps://loja.test/pages.xml')

            path.write_text('<!DOCTYPE urlset><urlset/>', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'DTD'):
                sitemap_route_report(path)


class CtfWindowTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.root.withdraw()
        self.app = Cyberpm.__new__(Cyberpm)
        self.app.root = self.root
        self.window = CtfWindow(self.root)
        self.window.withdraw()

    def tearDown(self):
        if hasattr(self, 'window') and self.window.winfo_exists():
            self.window.close()
        if hasattr(self, 'root'):
            self.root.destroy()

    def test_public_entry_point_analyzes_text_and_reuses_window(self):
        window = self.app.open_ctf_study()
        self.assertIs(self.app.open_ctf_study(), window)
        window.input.insert('1.0', base64.b64encode(b'CTF{teste}').decode())
        window.analyze_text()
        deadline = time.monotonic() + 3
        while window.poll_id is not None and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.02)
        self.assertIn('CTF{teste}', window.output.get('1.0', 'end'))
        window.destroy()

    def test_study_tab_reveals_answer_and_loads_bundled_capture(self):
        window = self.app.open_ctf_study()
        self.assertEqual(window.tabs.select(), str(window.study_tab))
        self.assertNotIn('CTF{ctf_estudo}', window.exercise_text.get('1.0', 'end'))
        window.show_exercise(answer=True)
        self.assertIn('CTF{ctf_estudo}', window.exercise_text.get('1.0', 'end'))

        window.exercise.set('Mapa da captura')
        window.show_exercise()
        with patch.object(window, 'analyze_path') as analyze:
            window.analyze_sample()
        sample = analyze.call_args.args[0]
        self.assertEqual(sample.name, 'trafego.pcap')
        self.assertTrue(sample.is_file())
        self.assertEqual(window.tabs.select(), str(window.analysis_tab))
        window.destroy()

    def test_conversion_finishes(self):
        self.window.input_text.insert('1.0', base64.b64encode(b'CTF{teste}').decode())
        self.window.decode()
        deadline = time.monotonic() + 3
        while self.window.busy and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.02)
        self.assertFalse(self.window.busy)
        self.assertIn('CTF{teste}', self.window.output.get('1.0', 'end'))

    def test_assistant_routes_pasted_capture_description_without_running_tools(self):
        self.window.show_ctf_clues()
        self.window.clues_input.insert('1.0', 'Analise a captura de tráfego aula.pcapng.')
        with patch.object(self.window, 'local') as process_text:
            self.window.analyze_pasted_text()
        self.assertEqual(self.window.current_tab, 'Capturas')
        self.assertIn('aula.pcapng', process_text.call_args.args[0]())

    def test_web_action_passes_explicit_cookie_without_echoing_it(self):
        self.window.url.set('http://127.0.0.1:8765/admin')
        self.window.cookie.set('papel=admin')
        with patch('ctf_window.shutil.which', return_value='/usr/bin/curl'), \
                patch.object(self.window, 'launch') as launch:
            self.window.external(lambda: web_command(self.window.web_mode.get(),
                                 self.window.url.get(), self.window.cookie.get()))
        self.assertIn('papel=admin', launch.call_args.args[0])
        self.assertNotIn('papel=admin', self.window.output.get('1.0', 'end'))

    def test_web_action_uses_vm_ip_for_known_test_url(self):
        self.window.url.set('loja.test/documentos')
        self.window.web_connect_ip.set('127.0.0.1')
        with patch('ctf_window.shutil.which', return_value='/usr/bin/curl'), \
                patch.object(self.window, 'launch') as launch:
            self.window.run_web()
        args = launch.call_args.args[0]
        self.assertIn('loja.test:80:127.0.0.1', args)
        self.assertEqual(args[-1], 'http://loja.test/documentos')

    def test_missing_tool_explains_installation_without_starting(self):
        with patch('ctf_window.shutil.which', return_value=None), \
                patch('ctf_window.messagebox.showerror') as error, \
                patch.object(self.window, 'launch') as launch:
            self.window.scan_ports()
        launch.assert_not_called()
        self.assertIn('nmap', error.call_args.args[1])

    def test_stop_and_failure_status_are_visible(self):
        self.window.begin()
        self.window.events.put(('log', 'erro de teste\n'))
        self.window.events.put(('done', 1))
        self.window.poll()
        self.assertFalse(self.window.busy)
        self.assertIn('Falha', self.window.status.get())
        self.window.begin()
        self.window.stop_event.set()
        self.window.events.put(('done', 1))
        self.window.poll()
        self.assertEqual(self.window.status.get(), 'Interrompido.')


if __name__ == '__main__':
    unittest.main()
