from io import BytesIO
import json
from pathlib import Path
import stat
import tempfile
import threading
import time
import tkinter as tk
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

from ctf_importer import (CTF_LAB_CATALOG, CTF_LAB_MIRROR, import_ctf_lab_results,
                          import_package, is_ctf_lab_url, package_info, safe_member, write_template)
from ctf_import_window import ImportCtfWindow
from ctf_window import CtfWindow


class PackageTests(unittest.TestCase):
    def test_ctf_lab_url_falls_back_to_official_mirror_on_403(self):
        url = CTF_LAB_CATALOG.rsplit('/', 1)[0] + '/#desafios'
        self.assertTrue(is_ctf_lab_url(url))
        entry = {'id': 'example', 'title': 'Exemplo', 'category': 'Logs',
                 'flag': 'CTF{EX42}', 'explanation': 'Resultado do exemplo.'}
        payload = json.dumps({'schema': 'ctf-lab-results-v1', 'results': [entry]}).encode()
        with patch('ctf_importer.build_opener') as build_opener:
            open_url = build_opener.return_value.open
            open_url.side_effect = [HTTPError(CTF_LAB_CATALOG, 403, 'Forbidden', None, None),
                                    BytesIO(payload)]
            self.assertEqual(import_ctf_lab_results(), [entry])
            self.assertEqual([call.args[0] for call in open_url.call_args_list],
                             [CTF_LAB_CATALOG, CTF_LAB_MIRROR])

    def test_template_import_preserves_readme_url_commands_and_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root/'modelo.zip'
            write_template(source)
            original = source.read_bytes()
            info = import_package(source,root/'imports')
            self.assertEqual(info['title'],'Exemplo de importação')
            self.assertIn('Leia evidencia.txt',info['readme'])
            self.assertEqual(info['url'],'http://127.0.0.1:8765/')
            self.assertEqual(info['setup'],['python3 -m http.server 8765 --bind 127.0.0.1'])
            self.assertEqual(len(info['files']),4)
            self.assertEqual(source.read_bytes(),original)

    def test_folder_and_nested_zip_without_manifest_are_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            folder = root/'laboratorio';folder.mkdir()
            (folder/'README.md').write_text('Enunciado externo')
            (folder/'capture.pcap').write_bytes(b'test')
            info = import_package(folder,root/'imports')
            self.assertEqual(info['title'],'laboratorio')
            self.assertIn('Enunciado externo',info['readme'])
            archive = root/'nested.zip'
            with zipfile.ZipFile(archive,'w') as zipped:
                zipped.writestr('./','')
                zipped.writestr('lab/README.txt','Leia as instruções do laboratório.')
                zipped.writestr('lab/compose.yaml','services: {}')
            info = import_package(archive,root/'imports')
            self.assertEqual(info['root'].name,'lab')
            self.assertEqual(info['setup'],['docker compose up --build'])

    def test_traversal_absolute_drive_and_symlink_entries_are_rejected(self):
        for name in ['../outside','/outside','C:/outside','..\\outside']:
            with self.assertRaises(ValueError):
                safe_member(name)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index,name in enumerate(['../outside','safe/../../outside','C:/outside']):
                source = root/f'invalid-{index}.zip'
                with zipfile.ZipFile(source,'w') as zipped:
                    zipped.writestr('first.txt','safe')
                    zipped.writestr(name,'escape')
                with self.assertRaises(ValueError):
                    import_package(source,root/'imports')
                self.assertEqual(list((root/'imports').iterdir()),[])
            source = root/'link.zip'
            entry = zipfile.ZipInfo('link');entry.create_system=3
            entry.external_attr = (stat.S_IFLNK|0o777)<<16
            with zipfile.ZipFile(source,'w') as zipped:
                zipped.writestr(entry,'/outside')
            with self.assertRaises(ValueError):
                import_package(source,root/'imports')

    def test_size_limit_cancellation_and_duplicate_entries_clean_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);source=root/'large.zip';destination=root/'imports'
            with zipfile.ZipFile(source,'w',zipfile.ZIP_DEFLATED) as zipped:
                zipped.writestr('large.txt',b'a'*2_000_000)
            with self.assertRaises(ValueError):
                import_package(source,destination,limit_mib=1)
            self.assertEqual(list(destination.iterdir()),[])
            stop=threading.Event();stop.set()
            with self.assertRaises(InterruptedError):
                import_package(source,destination,stop=stop)
            self.assertEqual(list(destination.iterdir()),[])
            with zipfile.ZipFile(source,'w') as zipped:
                zipped.writestr('A.txt','a');zipped.writestr('a.txt','b')
            with self.assertRaises(ValueError):
                import_package(source,destination)
            self.assertEqual(list(destination.iterdir()),[])

    def test_manifest_is_data_and_invalid_url_does_not_leave_an_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'data.zip';destination=root/'imports'
            manifest={'title':'Externo','setup':['touch should-not-exist']}
            with zipfile.ZipFile(source,'w') as zipped:
                zipped.writestr('ctf.json',json.dumps(manifest))
            info=import_package(source,destination)
            self.assertEqual(info['setup'],['touch should-not-exist'])
            self.assertFalse((info['root']/'should-not-exist').exists())
            manifest['url']='file:///private'
            with zipfile.ZipFile(source,'w') as zipped:
                zipped.writestr('ctf.json',json.dumps(manifest))
            before=set(destination.iterdir())
            with self.assertRaises(ValueError):
                import_package(source,destination)
            self.assertEqual(set(destination.iterdir()),before)

    def test_template_failed_write_preserves_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'original.zip';path.write_bytes(b'original')
            with patch('ctf_importer.os.replace',side_effect=OSError('teste')):
                with self.assertRaises(OSError):
                    write_template(path)
            self.assertEqual(path.read_bytes(),b'original')
            self.assertEqual(list(Path(directory).iterdir()),[path])


class ImportWindowTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root=tk.Tk()
        except tk.TclError as exc:
            self.skipTest(str(exc))
        self.root.withdraw()
        self.directory=tempfile.TemporaryDirectory()
        preferences = patch('ctf_window.AI_SETTINGS', Path(self.directory.name) / 'preferences.json')
        preferences.start()
        self.addCleanup(preferences.stop)
        self.files=[];self.urls=[]
        self.window=ImportCtfWindow(self.root,lambda *args:self.files.append(args),self.urls.append)
        self.window.withdraw()

    def tearDown(self):
        self.window.close()
        self.root.destroy()
        self.directory.cleanup()

    def test_open_zip_routes_to_decoder_and_runs_initial_step(self):
        root = Path(self.directory.name)
        source = root / 'challenge.zip'
        with zipfile.ZipFile(source, 'w') as package:
            package.writestr('evidence.b64', 'Q1RGe2V4YW1wbGV9')
        panel = CtfWindow(self.root)
        try:
            with patch('ctf_window.filedialog.askopenfilename', return_value=str(source)), \
                 patch('ctf_import_window.import_package', side_effect=lambda path, **kw:
                       import_package(path, root / 'imports', **kw)):
                panel.choose_ctf_to_solve()
                self.wait_for(lambda: not panel.import_window.busy and not panel.busy)
            self.assertEqual(panel.current_tab, 'Codificação')
            self.assertEqual(panel.input_text.get('1.0', 'end-1c'), 'Q1RGe2V4YW1wbGV9')
            self.assertIn('ZIP extraído pelo CyberPM', panel.output.get('1.0', 'end'))
            self.assertIn('Converter', panel.output.get('1.0', 'end'))
            self.assertIn('CTF{example}', panel.output.get('1.0', 'end'))
        finally:
            panel.close()

    def test_file_signature_routes_to_capture_and_runs_reader(self):
        source = Path(self.directory.name) / 'captura.bin'
        source.write_bytes(bytes.fromhex('d4c3b2a1'))
        panel = CtfWindow(self.root)
        try:
            with patch('ctf_window.filedialog.askopenfilename', return_value=str(source)), \
                 patch('ctf_autosolve.run_tool', return_value='exemplo.local') as run_tool:
                panel.choose_ctf_to_solve()
                self.wait_for(lambda: not panel.busy)
                self.assertEqual(run_tool.call_count, 2)
                self.assertEqual(run_tool.call_args_list[0].args[0][:3], ['tshark', '-n', '-r'])
            self.assertEqual(panel.current_tab, 'Capturas')
            self.assertEqual(panel.capture.get(), str(source))
            self.assertIn('Ler com TShark', panel.output.get('1.0', 'end'))
        finally:
            panel.close()

    def wait_for(self, finished):
        deadline = time.monotonic() + 3
        while not finished() and time.monotonic() < deadline:
            self.root.update()
            time.sleep(.02)
        self.assertTrue(finished())

    def test_assistant_displays_fallback_in_panel_without_opening_window(self):
        source = Path(self.directory.name) / 'evidence.txt'
        source.write_text('Pista de teste.', encoding='utf-8')
        panel = CtfWindow(self.root)
        try:
            panel.select_tab('Arquivos')
            panel.file.set(str(source))
            children = tuple(panel.winfo_children())
            with patch('ctf_import_window.load_config', return_value={'api_key': 'test'}), \
                    patch('ctf_import_window.analyze_evidence', return_value='1. Li a pista.') as analyze:
                panel.open_ctf_assistant()
                deadline = time.monotonic() + 3
                while panel.busy and time.monotonic() < deadline:
                    self.root.update()
                    time.sleep(.02)
            self.assertFalse(panel.busy)
            analyze.assert_called_once_with(source, {'api_key': 'test'}, excerpt='')
            self.assertEqual(tuple(panel.winfo_children()), children)
            output = panel.output.get('1.0', 'end')
            self.assertIn('Passos executados', output)
            self.assertIn('1. Li a pista.', output)
        finally:
            panel.close()

    def test_lab_ip_and_ai_shortcuts_use_ctf_panel(self):
        panel = CtfWindow(self.root)
        try:
            panel.select_tab('Web e sessão')
            panel.lab_address.set('154.57.164.75:34330')
            with patch('ctf_window.webbrowser.open') as browser:
                panel.open_ctf_lab_address()
            browser.assert_called_once_with('http://154.57.164.75:34330')
            panel.focus_force()
            self.root.update()
            panel.event_generate('<Control-d>')
            self.root.update()
            terminal = panel.ai_terminal
            self.assertTrue(terminal.winfo_exists())
            self.assertIs(terminal.focus_get(), terminal.prompt)
            terminal.prompt.event_generate('<Control-l>')
            self.root.update()
            self.assertIs(terminal.focus_get(), terminal.key_entry)
            terminal.key_entry.event_generate('<Control-d>')
            self.root.update()
            self.assertIs(terminal.focus_get(), terminal.prompt)
            panel.show_ctf_clues()
            self.assertEqual(panel.clues_panel.winfo_manager(), 'pack')
            with patch('ctf_import_window.load_config', return_value={'api_key': 'test'}), \
                    patch('ctf_import_window.analyze_evidence', return_value='Resposta da pista.') as analyze:
                panel.open_ctf_assistant(clues='Enunciado e pista de teste')
                deadline = time.monotonic() + 3
                while panel.busy and time.monotonic() < deadline:
                    self.root.update()
                    time.sleep(.02)
            self.assertEqual(analyze.call_args.kwargs['excerpt'], 'Enunciado e pista de teste')
            self.assertIn('Resposta da pista.', panel.output.get('1.0', 'end'))
        finally:
            panel.close()

    def test_single_file_open_routes_to_tool_and_url_is_prepared(self):
        path=Path(self.directory.name)/'trafego.pcap';path.write_bytes(b'capture')
        self.window.source.set(str(path))
        self.window.start()
        deadline=time.monotonic()+3
        while self.window.busy and time.monotonic()<deadline:
            self.root.update();time.sleep(.02)
        self.assertFalse(self.window.busy)
        self.assertEqual(self.window.tool.get(),'Capturas')
        self.window.send_file()
        self.assertEqual(self.files[-1],('Capturas',str(path.resolve())))
        self.window.url.set('http://localhost:8765/')
        self.window.send_url()
        self.assertEqual(self.urls,['http://localhost:8765/'])

    def test_imported_readme_and_setup_are_visible_and_copyable(self):
        root=Path(self.directory.name);source=root/'modelo.zip';write_template(source)
        info=import_package(source,root/'imports')
        self.window.display(info)
        self.assertIn('ENUNCIADO / README',self.window.document.get('1.0','end'))
        with patch('ctf_import_window.show_document') as show:
            self.window.commands()
        self.assertIn('http.server 8765',show.call_args.args[3])

    def test_folder_lists_each_route_and_loads_encoding_without_extension(self):
        root = Path(self.directory.name)
        source = root / 'evidencias'
        source.mkdir()
        (source / 'pista.txt').write_text('4354467b6d6170617d')
        (source / 'acesso.log').write_text('Registro de acesso')
        (source / 'figura.png').write_bytes(b'\x89PNG')
        panel = CtfWindow(self.root)
        try:
            importer = panel.open_importer()
            importer.source.set(str(source))
            with patch('ctf_import_window.import_package', side_effect=lambda path, **kw:
                       import_package(path, root / 'imports', **kw)):
                importer.start()
                self.wait_for(lambda: not importer.busy and not panel.busy)
            self.assertEqual(panel.current_tab, 'Logs')
            output = panel.output.get('1.0', 'end')
            self.assertIn('pista.txt → Codificação', output)
            self.assertIn('Hexadecimal → texto', output)
            guide, _ = panel.import_guides['Logs']
            self.assertIn('figura.png → Arquivos', guide)
            self.assertIn('exiftool -G1 -a -s --', guide)
            row = next(key for key, path in importer.files.items() if path.name == 'pista.txt')
            importer.tree.selection_set(row)
            importer.selected()
            importer.send_file()
            self.assertEqual(panel.current_tab, 'Codificação')
            self.assertEqual(panel.operation.get(), 'Hexadecimal → texto')
            self.assertEqual(panel.input_text.get('1.0', 'end-1c'), '4354467b6d6170617d')

            self.wait_for(lambda: not panel.busy)
            self.assertIn('CTF{mapa}', panel.output.get('1.0', 'end'))
            importer.source.set('https://example.test/desafio')
            with patch.object(panel, 'run_offline_tool'):
                importer.start()
            self.assertEqual(panel.current_tab, 'Web e sessão')
            self.assertEqual(panel.url.get(), 'https://example.test/desafio')
            self.assertIsNone(panel.solver_source)
        finally:
            panel.close()

    def test_import_ai_button_explains_how_to_repeat_in_the_same_tab(self):
        root = Path(self.directory.name)
        source = root / 'mixed.zip'
        with zipfile.ZipFile(source, 'w') as package:
            package.writestr('notes.txt', 'Exemplo')
            package.writestr('encoded.b64', 'Q1RGe3ZhbG9yX2xvY2FsXzIwMjZ9')
        panel = CtfWindow(self.root)
        try:
            importer = panel.open_importer()
            importer.source.set(str(source))
            with patch('ctf_window.load_config', return_value={'api_key': 'test'}), \
                 patch('ctf_import_window.import_package', side_effect=lambda s, **kw:
                       import_package(s, root / 'imports', **kw)), \
                 patch('ctf_autosolve.ai_solve', return_value={
                     'encontrada': True, 'flag': 'CTF{valor_local_2026}', 'confidence': 'alta',
                     'reasoning': 'A flag saiu da decodificação de encoded.b64.',
                     'steps': ['Na aba Codificação, selecione Base64 → texto.',
                               {'tool': 'Codificação', 'action': 'Converter', 'file': 'encoded.b64',
                                'fields': {'operation': 'Base64 → texto'},
                                'explain': 'Clique em Converter.'}],
                     'next': '',
                 }) as solve:
                importer.start()
                self.wait_for(lambda: not importer.busy and not panel.busy)
                solve.assert_not_called()
                self.assertFalse(panel.busy)
                self.assertEqual(panel.current_tab, 'Codificação')
                self.assertEqual(panel.flag_value.get(), 'CTF{valor_local_2026}')
                panel.select_tab('Logs')
                panel.resolve_with_ai()
                self.wait_for(lambda: not panel.busy)
                solve.assert_called_once()
                self.assertEqual(Path(solve.call_args.args[0]), importer.info['root'])
            self.assertEqual(panel.current_tab, 'Logs')
            self.assertEqual(panel.flag_value.get(), 'CTF{valor_local_2026}')
            output = panel.output.get('1.0', 'end')
            self.assertIn('Como repetir na ferramenta', output)
            self.assertIn('2. Clique em Converter.', output)
            with patch('ctf_window.write_text') as clipboard:
                panel.copy_flag()
            clipboard.assert_called_once_with(panel, 'CTF{valor_local_2026}')
            replay = panel.steps_frame.winfo_children()[1].winfo_children()[1]
            replay.invoke()
            self.wait_for(lambda: not panel.busy)
            self.assertEqual(panel.current_tab, 'Codificação')
            self.assertIn('CTF{valor_local_2026}', panel.output.get('1.0', 'end'))
        finally:
            panel.close()

    def test_ai_switch_persists_and_runs_once_for_unsolved_evidence(self):
        root = Path(self.directory.name)
        sample = root / 'pista.txt'
        sample.write_text('Observe o comentário do enunciado.')
        settings = root / 'ctf.json'
        answer = {'flag': '', 'encontrada': False, 'steps': [],
                  'reasoning': 'Confira o enunciado.', 'next': ''}
        with patch('ctf_window.AI_SETTINGS', settings), \
             patch('ctf_window.load_config', return_value={'api_key': 'test'}), \
             patch('ctf_autosolve.ai_solve', return_value=answer) as solve:
            panel = CtfWindow(self.root)
            try:
                panel.open_evidence_target(str(sample))
                self.wait_for(lambda: not panel.busy)
                solve.assert_not_called()
                def press(key, widget=panel):
                    panel.ai_shortcut(SimpleNamespace(char=key, widget=widget, state=0))

                for key in '111':
                    press(key, panel.input_text)
                self.assertFalse(panel.ai_auto.get())
                for key in '11':
                    press(key)
                self.assertFalse(panel.ai_auto.get())
                press('1')
                self.assertEqual(str(panel.ai_indicator.cget('foreground')), '#22c55e')
                self.wait_for(lambda: not panel.busy)
                solve.assert_called_once()
                self.assertTrue(panel.load_ai_setting())
                for key in '222':
                    press(key)
                self.assertFalse(panel.load_ai_setting())
                self.assertEqual(str(panel.ai_indicator.cget('foreground')), '#ef4444')
                with patch.object(panel, 'resolve_with_ai') as manual:
                    for key in '333':
                        press(key)
                    manual.assert_called_once()
                for key in '111':
                    press(key)
                solve.assert_called_once()
                sample.write_text('CTF{evidencia_local_confirmada}')
                panel.open_evidence_target(str(sample))
                self.wait_for(lambda: not panel.busy)
                solve.assert_called_once()
                self.assertEqual(panel.flag_value.get(), 'CTF{evidencia_local_confirmada}')
            finally:
                panel.close()

    def test_folder_uses_enabled_ai_without_running_local_analyzer(self):
        source = Path(self.directory.name) / 'challenge'
        source.mkdir()
        flag = 'CTF{evidencia_local_confirmada}'
        (source / 'readme.txt').write_text(flag, encoding='utf-8')
        answer = {'flag': flag, 'encontrada': True, 'confidence': 'alta',
                  'steps': [], 'reasoning': '', 'next': ''}
        panel = CtfWindow(self.root)
        try:
            for key in '111':
                panel.ai_shortcut(SimpleNamespace(char=key, widget=panel, state=0))
            with patch('ctf_window.filedialog.askdirectory', return_value=str(source)), \
                 patch('ctf_window.load_config', return_value={'api_key': 'test'}), \
                 patch('ctf_autosolve.analyze_file') as local, \
                 patch('ctf_autosolve.ai_solve', return_value=answer) as solve:
                panel.choose_ctf_to_solve(folder=True)
                self.wait_for(lambda: not panel.import_window.busy and not panel.busy)
            local.assert_not_called()
            solve.assert_called_once()
            self.assertEqual(solve.call_args.args[2]['texts'], [('readme.txt', flag)])
            self.assertEqual(panel.flag_value.get(), flag)
        finally:
            panel.close()

    def test_main_panel_reuses_importer_and_populates_tools(self):
        panel=CtfWindow(self.root);panel.withdraw()
        try:
            imported=panel.open_importer();imported.withdraw()
            self.assertIs(panel.open_importer(),imported)
            panel.open_imported_file('Logs','/tmp/external.log')
            self.assertEqual(panel.current_tab,'Logs')
            self.assertEqual(panel.log.get(),'/tmp/external.log')
            self.wait_for(lambda: not panel.busy)
            with patch.object(panel, 'run_offline_tool') as read_headers:
                panel.use_imported_url('http://localhost:8765/busca?q=Redes')
            url_command = read_headers.call_args.args[0]()
            self.assertIn('--head', url_command)
            self.assertEqual(url_command[-1], 'http://localhost:8765/busca?q=Redes')
            self.assertEqual(panel.current_tab,'Web e sessão')
            self.assertEqual(panel.cookie.get(),'')
            panel.open_imported_file('John · hashes','/tmp/hashes.txt')
            panel.import_john.withdraw()
            self.assertEqual(panel.import_john.hashes.get(),'/tmp/hashes.txt')
        finally:
            panel.close()


if __name__=='__main__':
    unittest.main()
