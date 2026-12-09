"""CTF workstation for local evidence and explicit tool runs."""
import binascii
import os
from pathlib import Path
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText
from urllib.parse import unquote, urlsplit
from terminal_view import configure_terminal, insert_terminal
import webbrowser
import zipfile

import ctf_autosolve
from system_clipboard import write_text

from ctf_tools import (EXAM_FLAG_PREFIXES, FLAG_PATTERN, encoding_operation, analyze_ctf_text, evidence_suggestions,
                       capture_command, ctf_lab_address_url, file_report,
                       local_evidence_guide, local_file, NETWORK_FILTERS, network_capture_command, network_capture_report,
                       log_report, object_access_review, read_http_evidence, target_url, transform, web_command,
                       generate_wordlist, save_wordlist, nmap_command, http_file_report,
                       replace_query, dynamic_xor_report, flag_folder_report, hash_format_report, html_route_report,
                       sitemap_route_report, pdf_guide_report, deepseek_flag_report,
                       extract_hashes, read_hash_text, http_check_command, mail_transport_command, sha_text_report,
                       virtualbox_inventory_report, published_links_report, resolve_ctf_api_key, save_ctf_api_key)
from ctf_help import (ACTION_TOOLS, TOOL_GUIDES,
                      HoverTip, conversion_script, logs_script, with_tip,
                      shell_command, show_document, wordlist_script)
from ctf_examples import CAPTURE_EXERCISES, NETWORK_EXERCISES, READING_EXERCISES, CtfExamples
from ctf_importer import ctf_lab_challenge_url, import_ctf_lab_results, is_ctf_lab_url
from ctf_gdb_terminal import GdbTerminal
from ctf_vm import DISK_TOOLS, vm_flag_report
from ctf_theme import configure_ctf_styles
from sherlock_window import run_process
from study_lists import open_study_lists
from system_install import package_install_command
from ui import telegram_client


class CtfWindow(tk.Toplevel):
    def __init__(self, parent, tools=None, *, telegram_settings=None):
        super().__init__(parent)
        configure_ctf_styles(self)
        self.examples = CtfExamples()
        self.tool_actions = tools or {}
        self.telegram_settings = telegram_settings
        self.title('CTF · ferramentas e estudo')
        width = min(1280, self.winfo_screenwidth() - 32)
        height = min(900, self.winfo_screenheight() - 80)
        self.geometry(f'{width}x{height}')
        self.minsize(min(760, width), min(500, height))
        self.events = queue.Queue()
        self.stop_event = threading.Event()
        self.vm_resume_gate = None
        self.vm_install_result = None
        self.vm_status = ''
        self.vm_location = ''
        self.busy = False
        self.import_guides = {}
        self.fit_tab_job = None
        self.analysis_trace = ''
        self.buttons = []
        self.status = tk.StringVar(value='Abra uma evidência ou escolha uma aba para praticar.')
        self.solver_result = None
        controls = ttk.Frame(self)
        controls.pack(fill='x', padx=10, pady=(8, 0))
        self.toolbar_toggle = ttk.Button(controls, text='Mostrar atalhos', command=self.toggle_toolbar)
        self.toolbar_toggle.pack(side='left')
        self.tools_toggle = ttk.Button(controls, text='Mostrar painel de ferramentas', command=self.toggle_tools)
        self.tools_toggle.pack(side='left', padx=(6, 0))
        with_tip(ttk.Button(controls, text='Nova tarefa…', command=self.open_task),
                 'Abre outra janela CTF com controles e resultados próprios.').pack(side='right')
        self.shortcuts = ttk.Frame(self)
        toolbar = ttk.Frame(self.shortcuts)
        toolbar.pack(fill='x')
        self.assistant_button = ttk.Button(toolbar, text='✦', width=3, command=self.show_assistant_menu,
                                           style='CtfInfo.TButton')
        self.assistant_button.pack(side='right', anchor='n', padx=(6, 0), pady=2)
        HoverTip(self.assistant_button, 'Abre as opções de enunciado, evidências, DeepSeek e ajuda.')
        self.assistant_menu = tk.Menu(self, tearoff=False)
        self.assistant_menu.add_command(label='Colar enunciado…', command=self.show_ctf_clues)
        self.assistant_menu.add_command(label='Abrir arquivo da evidência…', command=self.choose_ctf_to_solve)
        self.assistant_menu.add_command(label='Abrir terminal DeepSeek…', command=self.open_deepseek_terminal)
        self.assistant_menu.add_command(label='Configurar chave da API…', command=self.configure_deepseek)
        self.assistant_menu.add_command(label='Conferir flags no texto com a API', command=self.analyze_pasted_text_deepseek)
        self.assistant_menu.add_separator()
        self.assistant_menu.add_command(label='Como usar', command=lambda: self.show_full_guide('Guias'))
        sources = ttk.Frame(toolbar)
        sources.pack(side='left', fill='x', expand=True)
        sources.columnconfigure((0, 1, 2), weight=1, uniform='sources')
        for index, (label, command, source_tip) in enumerate((
            ('Colar enunciado…', self.show_ctf_clues, 'Abre o campo para colar o enunciado ou as pistas do desafio.'),
            ('Ler roteiro PDF…', self.choose_pdf_guide, 'Lê o roteiro em PDF e sugere ferramentas por desafio.'),
            ('Arquivo ou ZIP…', self.choose_ctf_to_solve, 'Seleciona um arquivo de evidência ou um pacote ZIP para análise.'),
            ('Pasta…', lambda: self.choose_ctf_to_solve(folder=True), 'Seleciona uma pasta com as evidências do desafio.'),
            ('Opções de importação…', self.open_importer, 'Abre a janela para importar evidências e ver os arquivos do pacote.'),
            ('Inspecionar VM…', self.choose_vm, 'Procura flags gravadas em uma pasta ou disco de VM, em modo somente leitura.'),
        )):
            row, column = divmod(index, 3)
            with_tip(ttk.Button(sources, text=label, command=command, style='CtfNav.TButton'), source_tip).grid(
                row=row, column=column, sticky='ew', padx=2, pady=2)

        panes = self.panes = ttk.Panedwindow(self, orient='horizontal')
        panes.pack(fill='both', expand=True, padx=10, pady=10)
        left = self.tools_pane = ttk.Frame(panes, padding=(0, 0, 8, 0))
        self.tools_sash = None
        terminal = ttk.Frame(panes, padding=(8, 0, 0, 0))
        panes.add(terminal, weight=2)
        canvas = tk.Canvas(left, borderwidth=0, highlightthickness=0,
                           background=ttk.Style(self).lookup('TFrame', 'background'))
        scrollbar = ttk.Scrollbar(left, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        canvas.pack(side='left', fill='both', expand=True)
        main = ttk.Frame(canvas)
        content = canvas.create_window(0, 0, window=main, anchor='nw')
        main.bind('<Configure>', lambda event: canvas.configure(scrollregion=canvas.bbox(content)))
        canvas.bind('<Configure>', lambda event: canvas.itemconfigure(content, width=event.width))

        def scroll_tools(event):
            widget = event.widget
            while widget is not None and widget is not canvas:
                widget = widget.master
            if widget is canvas:
                direction = -1 if event.num == 4 or event.delta > 0 else 1
                canvas.yview_scroll(direction, 'units')
                return 'break'

        for sequence in ('<Button-4>', '<Button-5>', '<MouseWheel>'):
            self.bind(sequence, scroll_tools, add='+')

        tools = ttk.LabelFrame(main, text='Ferramentas do CTF', padding=8)
        tools.pack(fill='x', expand=False)
        navigation = ttk.Frame(self.shortcuts)
        navigation.pack(fill='x', pady=(4, 0))
        navigation.columnconfigure(tuple(range(6)), weight=1, uniform='ctf-tabs')
        self.nav_buttons = {}
        self.tab_frames = {}
        self.tool_summary = tk.StringVar()
        help_bar = ttk.Frame(tools)
        help_bar.pack(fill='x', pady=(0, 6))
        with_tip(ttk.Button(help_bar, text='Guia da aba', style='CtfInfo.TButton',
                   command=self.show_help), 'Mostra o passo a passo da aba selecionada.').pack(side='left', padx=(0, 6))
        self.command_buttons = {}
        ttk.Label(tools, textvariable=self.tool_summary, wraplength=420, justify='left').pack(anchor='w', pady=(0, 6))
        ttk.Style(self).layout('Ctf.TNotebook.Tab', [])
        notebook = ttk.Notebook(tools, style='Ctf.TNotebook')
        self.notebook = notebook
        notebook.pack(fill='x')
        pages = (
            ('Arquivos', 'Arquivos', self.file_tab),
            ('Codificação', 'Criptografia', self.decode_tab),
            ('Logs', 'Logs', self.logs_tab),
            ('Capturas', 'Capturas', self.capture_tab),
            ('Rede', 'Protocolos', self.network_tab),
            ('Correio e TLS', 'Correio e TLS', self.mail_transport_tab),
            ('Portas', 'Portas', self.ports_tab),
            ('Web e sessão', 'Web e sessão', self.web_tab),
            ('Cliente HTTP', 'Cliente HTTP', self.http_client_tab),
            ('Revisão IDOR/BOLA', 'IDOR/BOLA', self.access_review_tab),
            ('Links e sitemaps', 'Links e XML', self.links_tab),
            ('Hashes', 'Hashes', self.hashes_tab),
            ('Escalada de privilégios', 'Privilégios', self.privilege_lab_tab),
            ('Gerador de listas', 'Listas', self.wordlist_tab),
            ('John', 'John', lambda tab: self.audit_tool_tab(tab, 'John')),
            ('Hydra', 'Hydra', lambda tab: self.audit_tool_tab(tab, 'Hydra')),
            ('Ferramentas locais', 'Ferramentas', self.guide_tab),
            ('Guias', 'Guias', self.mission_guide_tab),
        )
        for index, (title, label, builder) in enumerate(pages):
            tab = ttk.Frame(notebook, padding=8)
            notebook.add(tab, text=title)
            command_button = with_tip(ttk.Button(tab, text='Ver comando', style='CtfInfo.TButton', command=self.show_code), 'Mostra os comandos ou o código da ferramenta desta aba.')
            command_button.pack(anchor='w', pady=(0, 6))
            self.command_buttons[title] = command_button
            builder(tab)
            button = with_tip(ttk.Button(navigation, text=label, style='CtfNav.TButton',
                                command=lambda name=title: self.select_tab(name)), TOOL_GUIDES[title][0])
            row, column = divmod(index, 6)
            button.grid(row=row, column=column, sticky='ew', padx=2, pady=2)
            self.nav_buttons[title] = button
            self.tab_frames[title] = tab
        self.notebook.bind('<<NotebookTabChanged>>', self.tab_changed)
        self.notebook.bind('<<NotebookTabChanged>>', lambda event: canvas.yview_moveto(0), add='+')
        self.select_tab('Arquivos', reveal=False)
        terminal_bar = ttk.Frame(terminal)
        terminal_bar.pack(fill='x', pady=(0, 8))
        ttk.Label(terminal_bar, text='Resultados', font=('TkDefaultFont', 11, 'bold')).pack(side='left')
        with_tip(ttk.Button(terminal_bar, text='Salvar saída…', command=self.save), 'Grava o conteúdo de Resultados em um arquivo de texto.').pack(side='right')
        self.trace_button = with_tip(ttk.Button(terminal_bar, text='Passos da análise', style='CtfInfo.TButton',
                                       command=self.show_analysis_trace, state='disabled'), 'Mostra as etapas registradas na última análise.')
        self.trace_button.pack(side='right', padx=6)
        ttk.Label(terminal, text='Formato da prova: PMERJ{...}').pack(anchor='w', pady=(0, 4))
        self.vm_progress = ttk.Progressbar(terminal, maximum=100)
        self.vm_location_label = ttk.Label(terminal, wraplength=470)
        result_actions = ttk.Frame(terminal)
        result_actions.pack(fill='x', pady=(0, 8))
        self.stop_button = with_tip(
            ttk.Button(result_actions, text='Parar', style='CtfStop.TButton',
                       command=self.request_stop, state='disabled'), self.stop_tip)
        self.stop_button.pack(side='left', padx=(0, 6))
        self.continue_vm_button = with_tip(
            ttk.Button(result_actions, text='Continuar', style='CtfRun.TButton', command=self.resume_vm),
            'Retoma a inspeção da VM do ponto em que foi pausada.')
        self.import_guide_button = with_tip(ttk.Button(result_actions, text='Roteiro da evidência',
                                               style='CtfInfo.TButton', command=self.show_import_guide), 'Abre as instruções de preparação da evidência importada.')
        self.import_guide_button.pack(side='left')
        self.update_import_guide_button()
        self.flag_item = None
        self.flag_card = ttk.LabelFrame(terminal, text='Candidata a flag', padding=8)
        self.flag_value = tk.StringVar()
        self.flag_source = tk.StringVar()
        flag_row = ttk.Frame(self.flag_card)
        flag_row.pack(fill='x')
        ttk.Entry(flag_row, textvariable=self.flag_value, state='readonly',
                  font=('TkFixedFont', 15, 'bold')).pack(side='left', fill='x', expand=True)
        with_tip(ttk.Button(flag_row, text='Copiar', command=self.copy_flag), 'Copia a candidata a flag para a área de transferência.').pack(side='left', padx=6)

        ttk.Label(self.flag_card, textvariable=self.flag_source, wraplength=470).pack(anchor='w', pady=(6, 0))
        ttk.Label(terminal, textvariable=self.status, wraplength=470).pack(anchor='w',pady=(0,6))
        self.output = ScrolledText(terminal, wrap='word', state='disabled', height=12, width=48)
        configure_terminal(self.output)
        self.output.tag_configure('ctf-flag', foreground='#7df5ab', background='#123524',
                                  font=('TkFixedFont', 13, 'bold'), spacing1=5, spacing3=5)
        self.output.tag_configure('ctf-answer', foreground='#7dd3fc',
                                  font=('TkDefaultFont', 12, 'bold'), spacing1=5, spacing3=5)
        self.output.tag_configure('ctf-step', foreground='#f9d986')
        self.output.tag_configure('ctf-command', foreground='#65e6d4')
        self.output.tag_configure('ctf-warning', foreground='#fdba74')
        self.output.tag_configure('ctf-error', foreground='#fda4af')
        self.output.pack(fill='both', expand=True)
        self.clues_panel = ttk.LabelFrame(terminal, text='Enunciado ou pistas', padding=6)
        self.clues_input = tk.Text(self.clues_panel, height=4, wrap='word')
        self.clues_panel.columnconfigure(0, weight=1)
        self.clues_input.grid(row=0, column=0, columnspan=2, sticky='ew')
        with_tip(ttk.Button(self.clues_panel, text='Analisar localmente', style='CtfRun.TButton',
                   command=self.analyze_pasted_text), 'Analisa o enunciado colado e sugere as ferramentas da aba CTF.').grid(row=1, column=0, sticky='ew', pady=(5, 0))
        with_tip(ttk.Button(self.clues_panel, text='Ocultar', command=self.clues_panel.pack_forget), 'Recolhe o painel de enunciado e pistas.').grid(
            row=1, column=1, sticky='ew', padx=(6, 0), pady=(5, 0))
        with_tip(ttk.Button(self.clues_panel, text='Abrir arquivo…',
                   command=self.choose_ctf_to_solve), 'Seleciona um arquivo de evidência para análise local.').grid(row=2, column=0, sticky='ew', pady=(5, 0))
        with_tip(ttk.Button(self.clues_panel, text='Exemplo de enunciado',
                   command=self.load_clues_example), 'Preenche o painel com um enunciado de prática.').grid(row=2, column=1, sticky='ew', padx=(6, 0), pady=(5, 0))
        self.bind('<Control-Alt-d>', self.configure_deepseek)
        self.clues_input.bind('<Control-Return>', self.analyze_pasted_text_deepseek)
        self.bind('<Control-Shift-v>', self.paste_evidence)
        self.register_drop()
        self.poll_id = self.after(50, self.poll)
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.bind('<Destroy>', self.on_destroy, add='+')

    def toggle_toolbar(self):
        if self.shortcuts.winfo_manager():
            self.shortcuts.pack_forget()
            self.toolbar_toggle.configure(text='Mostrar atalhos')
        else:
            self.shortcuts.pack(before=self.panes, fill='x', padx=10, pady=(4, 0))
            self.toolbar_toggle.configure(text='Ocultar atalhos')

    def toggle_tools(self):
        if str(self.tools_pane) in self.panes.panes():
            self.tools_sash = self.panes.sashpos(0)
            self.panes.forget(self.tools_pane)
            self.tools_toggle.configure(text='Mostrar painel de ferramentas')
        else:
            self.panes.insert(0, self.tools_pane, weight=1)
            position = self.tools_sash
            if position is None:
                position = int(self.panes.winfo_width() * .46)
            self.panes.sashpos(0, position)
            self.tools_toggle.configure(text='Ocultar painel de ferramentas')

    def open_task(self):
        window = CtfWindow(self.master, tools=self.tool_actions, telegram_settings=self.telegram_settings)
        window.title('CTF · nova tarefa')
        window.lift()
        return window

    def choose_ctf_to_solve(self, *, folder=False):
        if self.busy:
            return
        path = (filedialog.askdirectory(parent=self, title='Escolha a pasta do CTF', mustexist=True)
                if folder else filedialog.askopenfilename(parent=self, title='Escolha o arquivo do CTF'))
        if path:
            try:
                self.open_evidence_target(path)
            except (OSError, ValueError) as exc:
                self.status.set(str(exc))

    def open_evidence_target(self, target):
        if self.busy:
            self.status.set('Aguarde a leitura em andamento ou clique em Parar.')
            return
        if not target.strip():
            raise ValueError('Informe um caminho ou uma URL.')
        if target.lower().startswith(('http://', 'https://')):
            self.use_imported_url(target)
            return
        if target.startswith('file:'):
            uri = urlsplit(target)
            if uri.netloc not in ('', 'localhost'):
                raise ValueError('Selecione um arquivo local.')
            target = unquote(uri.path)
        path = Path(target).expanduser().resolve(strict=True)
        if path.is_dir() or path.suffix.lower() == '.zip' or zipfile.is_zipfile(path):
            importer = self.open_importer()
            importer.source.set(str(path))
            importer.start()
        elif path.is_file():
            self.open_local_evidence(None, str(path))
        else:
            raise ValueError('Selecione um arquivo ou uma pasta.')

    def register_drop(self):
        try:
            self.tk.call('package', 'require', 'tkdnd')
            self.tk.call('tkdnd::drop_target', 'register', self, ('DND_Files', 'DND_Text'))
            callback = self.register(self.drop_evidence)
            self.tk.call('bind', self, '<<Drop>>', callback + ' %D')
        except tk.TclError:
            return

    def drop_evidence(self, data):
        try:
            values = self.tk.splitlist(data)
            if len(values) > 1 and not Path(data.strip()).is_file():
                raise ValueError('Abra um arquivo, uma pasta ou uma URL por vez.')
            if values:
                self.open_evidence_target(values[0] if len(values) == 1 else data.strip())
                return 'copy'
        except (OSError, ValueError, tk.TclError) as exc:
            self.status.set(str(exc))
        return 'refuse_drop'

    def paste_evidence(self, _event):
        try:
            self.open_evidence_target(self.clipboard_get().strip())
        except (OSError, ValueError, tk.TclError) as exc:
            self.status.set(str(exc))
        return 'break'

    def show_ctf_clues(self, _event=None):
        self.clues_panel.pack(fill='x', pady=(0, 6), before=self.output)
        self.clues_input.focus_set()
        return 'break'

    def analyze_pasted_text(self):
        if self.busy:
            return
        text = self.clues_input.get('1.0', 'end-1c')
        tabs = list(dict.fromkeys(tab for tab, _ in evidence_suggestions(text)))
        if len(tabs) == 1:
            self.select_tab(tabs[0])
        self.local(lambda: analyze_ctf_text(text))

    def show_assistant_menu(self):
        anchor = self.assistant_button if self.shortcuts.winfo_ismapped() else self.toolbar_toggle
        try:
            self.assistant_menu.tk_popup(anchor.winfo_rootx(), anchor.winfo_rooty() + anchor.winfo_height())
        finally:
            self.assistant_menu.grab_release()

    def load_clues_example(self):
        if self.busy:
            return
        self.show_ctf_clues()
        self.clues_input.delete('1.0', 'end')
        self.clues_input.insert('1.0', 'Abra a captura trafego.pcap e identifique os nomes consultados no DNS.')
        self.status.set('Clique em Analisar localmente. Pratique com o PCAP de exemplo na aba Capturas.')

    def configure_deepseek(self, _event=None):
        value = simpledialog.askstring(
            'DeepSeek Flash', 'Cole a chave do DeepSeek ou do OpenRouter.\n'
            'A chave fica salva neste usuário. Deixe em branco e confirme para remover a configuração salva.',
            show='*', parent=self)
        if value is None:
            return
        key = value.strip()
        try:
            save_ctf_api_key(key)
        except OSError as exc:
            messagebox.showerror('Chave da API', str(exc), parent=self)
            return
        self.status.set('Chave salva para as próximas sessões.' if key else 'Chave salva removida.')

    def analyze_pasted_text_deepseek(self, _event=None):
        if self.busy:
            return 'break'
        text = self.clues_input.get('1.0', 'end-1c')
        if not text.strip():
            self.show_ctf_clues()
            self.status.set('Cole a evidência antes de conferir flags com a API.')
            return 'break'
        try:
            key, openrouter = resolve_ctf_api_key()
        except (OSError, UnicodeError) as exc:
            messagebox.showerror('Ler chave da API', str(exc), parent=self)
            return 'break'
        if not key:
            self.status.set('Use Ctrl+Alt+D para configurar a chave.')
            return 'break'
        self.local(lambda: deepseek_flag_report(text, key, openrouter=openrouter))
        return 'break'

    def open_deepseek_terminal(self):
        terminal = shutil.which('x-terminal-emulator')
        if not terminal:
            self.status.set('Abra um terminal e execute cyberpm ctf deepseek.')
            return
        entry = Path(__file__).resolve().with_name('cyberpm')
        command = [sys.executable, str(entry), 'ctf', 'deepseek']
        if Path(terminal).resolve().name == 'qterminal':
            command = [shlex.join(command)]
        try:
            key, _ = resolve_ctf_api_key()
            if not key:
                self.status.set('Configure a chave da API no menu Assistente do CTF.')
                return
            subprocess.Popen([terminal, '-e', *command])
        except (OSError, UnicodeError) as exc:
            messagebox.showerror('Terminal DeepSeek', str(exc), parent=self)

    def stop_tip(self):
        if self.vm_install_result is None and self.vm_resume_gate and self.vm_resume_gate.is_set():
            return 'Pausa a leitura da VM para que você possa continuar depois.'
        return 'Solicita a interrupção da operação atual.'

    def request_stop(self):
        gate = self.vm_resume_gate
        if self.vm_install_result is not None:
            self.stop_event.set()
            self.stop_button.configure(state='disabled')
            self.status.set('Cancelando a instalação…')
        elif gate is not None and gate.is_set():
            gate.clear()
            self.vm_progress.stop()
            self.stop_button.configure(text='Encerrar')
            self.continue_vm_button.pack(side='left', padx=(0, 6), before=self.import_guide_button)
            self.vm_status = self.status.get()
            self.status.set('Inspeção pausada.')
        else:
            self.stop_event.set()
            if gate is not None:
                self.continue_vm_button.pack_forget()
                self.stop_button.configure(state='disabled')
                self.status.set('Encerrando a inspeção…')

    def resume_vm(self):
        gate = self.vm_resume_gate
        if gate is None or gate.is_set() or self.stop_event.is_set():
            return
        self.stop_button.configure(text='Parar')
        self.continue_vm_button.pack_forget()
        self.status.set(self.vm_status or 'Examinando a VM…')
        if str(self.vm_progress.cget('mode')) == 'indeterminate':
            self.vm_progress.start(100)
        gate.set()

    def choose_vm(self):
        if self.busy:
            return
        choice = messagebox.askyesnocancel(
            'Inspecionar VM', 'A origem é uma pasta?\nSim: pasta. Não: arquivo de disco.', parent=self)
        if choice is None:
            return
        if choice:
            path = filedialog.askdirectory(parent=self, title='Selecione a pasta da VM')
        else:
            path = filedialog.askopenfilename(
                parent=self, title='Selecione o disco da VM',
                filetypes=[('Discos de VM', '*.vdi *.vmdk *.qcow2 *.img *.raw')])
        if not path:
            return
        value = simpledialog.askstring(
            'Formato da flag', 'Vazio usa os formatos comuns. Informe o prefixo antes de {…}, '
            'separe vários por vírgula ou use * para procurar qualquer prefixo.', parent=self)
        if value is None:
            return
        prefixes = (value,)
        guest_directory = '/'
        if not choice:
            value = simpledialog.askstring(
                'Diretório interno da VM', 'Informe / para ler todo o disco ou escolha um diretório, como /home.',
                initialvalue='/', parent=self)
            if value is None:
                return
            guest_directory = value.strip() or '/'
        resume_gate = threading.Event()
        resume_gate.set()
        self.vm_resume_gate = resume_gate
        self.vm_status = ''
        self.vm_location = ''
        self.vm_location_label.configure(text='')
        self.vm_progress.configure(mode='indeterminate', value=0)
        self.vm_progress.pack(fill='x', pady=(0, 6), before=self.output.frame)
        self.vm_location_label.pack(fill='x', pady=(0, 6), before=self.output.frame)
        self.vm_progress.start(100)

        settings = self.telegram_settings() if self.telegram_settings else None
        notifications = queue.Queue() if settings else None
        if settings:
            threading.Thread(
                target=self.send_vm_findings,
                args=(notifications, settings, Path(path).name),
                daemon=True,
            ).start()

        def report_finding(finding):
            self.events.put(('log', finding + '\n'))
            if notifications is not None:
                notifications.put(finding)

        def inspect():
            try:
                if notifications is not None:
                    notifications.put('Inspeção iniciada')
                report = vm_flag_report(path, self.stop_event, prefixes=prefixes,
                                        guest_directory=guest_directory, resume_gate=resume_gate,
                                        progress=lambda status: self.events.put(('status', status)),
                                        on_percent=lambda value: self.events.put(('vm-progress', value)),
                                        on_location=lambda location: setattr(self, 'vm_location', location),
                                        prepare_disk=self.prepare_vm_disk, on_finding=report_finding,
                                        on_hint=lambda hint: self.events.put(('log', hint + '\n')))
                if notifications is not None and not self.stop_event.is_set():
                    notifications.put('Inspeção concluída')
                return report
            finally:
                if notifications is not None:
                    notifications.put(None)

        self.local(inspect, cancellable=True)

    def send_vm_findings(self, notifications, settings, source):
        token, chat = settings
        heading = f'CyberPM · CTF · Inspeção de VM · {source}\n'
        limit = telegram_client.LIMITE - len(heading)
        for message in iter(notifications.get, None):
            for start in range(0, len(message), limit):
                ok, reason = telegram_client.enviar(token, chat, heading + message[start:start + limit])
                if not ok:
                    self.events.put(('log', f'[Telegram] Falha ao enviar notificação da VM ({reason}).\n'))

    def prepare_vm_disk(self):
        missing = [(tool, package) for tool, package in DISK_TOOLS.items() if not shutil.which(tool)]
        if not missing:
            return
        tools, packages = zip(*missing)
        result = queue.Queue()
        self.events.put(('vm-install', (tools, packages, result)))
        while not self.stop_event.is_set() or self.vm_install_result is result:
            try:
                code = result.get(timeout=0.1)
            except queue.Empty:
                continue
            if self.stop_event.is_set():
                break
            if code != 0 or any(not shutil.which(tool) for tool in tools):
                raise ValueError(f'Ferramentas necessárias para ler o disco: {", ".join(tools)}.')
            return
        raise InterruptedError()

    def install_vm_tools(self, tools, packages, result):
        if self.stop_event.is_set():
            return
        self.vm_install_result = result
        self.stop_button.configure(state='disabled')
        args = package_install_command(self, ', '.join(tools), *packages)
        if not args or self.stop_event.is_set():
            self.vm_install_result = None
            result.put(None)
            self.stop_button.configure(state='normal')
            return
        self.stop_button.configure(state='normal')
        self.status.set(f'Instalando {", ".join(packages)}…')
        threading.Thread(target=run_process, args=(args, self.stop_event, self.events, 'instalação da VM'),
                         kwargs={'done_event': 'vm-install-done'}, daemon=True).start()

    def open_importer(self):
        from ctf_import_window import ImportCtfWindow
        window = getattr(self,'import_window',None)
        if window is not None and window.winfo_exists():
            window.lift()
            return window
        self.import_window = ImportCtfWindow(self, self.open_imported_file, self.use_imported_url,
                                            open_evidence=self.open_local_evidence,
                                            route_import=self.route_import)
        return self.import_window

    def open_imported_file(self, tool, path):
        if tool.startswith('John') or tool.startswith('Hydra'):
            name = 'John' if tool.startswith('John') else 'Hydra'
            callback = self.tool_actions.get(name)
            window = callback() if callback is not None else None
            if window is None:
                attribute = 'import_john' if name=='John' else 'import_hydra'
                window = getattr(self,attribute,None)
                if window is None or not window.winfo_exists():
                    if name=='John':
                        from john_window import JohnWindow
                        window = JohnWindow(self)
                    else:
                        from hydra_window import HydraWindow
                        window = HydraWindow(self)
                    setattr(self,attribute,window)
            if name=='Hydra' or 'wordlist' in tool:
                window.wordlist.set(path)
            else:
                window.hashes.set(path)
            window.lift()
            return
        self.open_local_evidence(tool if tool in ('Capturas', 'Logs', 'Arquivos', 'Codificação') else None, path)

    def route_import(self, info, preferred):
        source = info.get('analysis_source') or preferred
        if self.busy:
            self.status.set('Aguarde a análise em andamento para abrir a importação.')
            return
        self.url.set(info.get('url', ''))
        self.open_local_evidence(None, preferred, source=source, info=info)

    def open_local_evidence(self, tool, path, *, source=None, info=None):
        if self.busy:
            self.status.set('Aguarde a análise em andamento antes de abrir outra evidência.')
            return
        if Path(path).suffix.lower() == '.pdf':
            self.select_tab('Guias')
            self.local(lambda: pdf_guide_report(path))
            return
        from ctf_import_window import import_workflow

        importer = getattr(self, 'import_window', None)
        if info is None and importer is not None and importer.winfo_exists():
            current = importer.info
            if current and Path(path) in current['files']:
                info = current
        cached = info.get('guides', {}).get(Path(path)) if info else None
        suggested, _, steps = cached or local_evidence_guide(path)
        tool = tool or suggested
        self.clear_solver_result()
        self.route_evidence(tool, path)
        analysis_source = str(source or (info or {}).get('analysis_source') or path)
        zip_note = (info or {}).get('extraction_note', 'Arquivo pronto. Não precisa extrair um ZIP.')
        guide = f'{zip_note}\n\n{Path(path).name} · {suggested}\n\n{steps}'
        if info:
            if info.get('opened_protected_entries'):
                guide = 'Entradas protegidas abertas com a senha informada.\n\n' + guide
            if len(info['files']) > 1 or info['url']:
                guide += ('\n\nRoteiro completo da importação\n'
                          'Clique duas vezes em um arquivo na janela de importação para abrir sua aba.\n\n'
                          + import_workflow(info))
        self.explain(f'{zip_note}\n\n{Path(path).name} → {tool}\n\n{steps}\n\n'
                     'Roteiro da evidência abre o documento completo.\n')
        self.import_guides[tool] = guide, info
        if tool == 'Capturas':
            self.import_guides['Rede'] = guide, info
        self.update_import_guide_button()
        self.lift()
        self.plan_run(analysis_source, first=path,
                      hint={'Capturas': 'capture', 'Logs': 'log'}.get(tool))

    def inspect_capture(self):
        if self.busy:
            return
        mode = self.capture_mode.get()
        try:
            args = capture_command(self.capture.get(), mode, self.display_filter.get(), self.stream.get())
        except (OSError, ValueError) as exc:
            self.status.set(str(exc))
            return

        def report():
            instructions = {
                'Consultas DNS': 'Confira os nomes consultados. Para respostas TXT, use Rede → DNS.',
                'Conversa TCP': 'Leia as duas direções do fluxo e procure a pista na resposta do servidor.',
                'Resumo filtrado': 'Compare os quadros que atendem ao filtro e anote o número do quadro relevante.',
                'IP e portas': 'Compare os endpoints IP e os pares de endereço e porta nas conversações TCP e UDP.',
            }
            output = ctf_autosolve.run_tool(args, self.stop_event, timeout=20).strip()
            instruction = instructions.get(mode, 'Escolha o índice tcp.stream e use Conversa TCP para ler o fluxo.')
            return (f'{mode}\n\nPassos executados\n1. {instruction}\n\n'
                    f'Comando:\n{shell_command(args)}\n\nResultado\n'
                    f'{output or "Nenhum resultado para essa operação."}\n')

        self.local(report, cancellable=True)

    def run_offline_tool(self, builder, *, keep_output=False):
        if self.busy:
            return
        try:
            args = builder()
        except (ValueError, OSError) as exc:
            self.status.set(str(exc))
            return
        executable = shutil.which(args[0])
        if executable is None:
            self.status.set(f'{args[0]} ausente. Use o botão da ferramenta para instalar e repetir.')
            return
        self.launch([executable, *args[1:]], keep_output=keep_output)

    def update_import_guide_button(self):
        button = getattr(self, 'import_guide_button', None)
        if button is not None:
            button.state(['!disabled' if self.current_tab in self.import_guides else 'disabled'])

    def show_import_guide(self):
        entry = self.import_guides.get(self.current_tab)
        if entry is None:
            self.status.set('Abra uma evidência importada nesta aba para ver o roteiro.')
            return
        guide, _ = entry
        show_document(self, 'Evidência importada · ' + self.current_tab,
                      'Roteiro da evidência selecionada', guide)

    def use_imported_url(self, url):
        url = target_url(url)
        if self.busy:
            self.status.set('Aguarde a análise em andamento antes de abrir outra evidência.')
            return
        self.clear_solver_result()
        self.select_tab('Web e sessão')
        self.url.set(url)
        self.links_url.set(url)
        self.cookie.set('')
        self.parameter_value.set('')
        self.web_mode.set('Resposta e cabeçalhos')
        guide = (f'{url} → Web e sessão\n\n'
                 '1. Leia o status e os cabeçalhos da URL informada.\n'
                 '2. Use Abrir no navegador para ler a página.\n'
                 '3. Use Links e sitemaps → Ler links da URL para inventariar as referências publicadas.\n\n')
        self.explain(guide)
        self.import_guides['Web e sessão'] = guide, None
        self.update_import_guide_button()
        self.lift()
        self.run_offline_tool(lambda: ['curl', '-q', '--silent', '--show-error', '--head',
                                      '--max-time', '6', '--', url], keep_output=True)

    def select_tab(self, title, *, reveal=True):
        if reveal and str(self.tools_pane) not in self.panes.panes():
            self.toggle_tools()
        self.notebook.select(self.tab_frames[title])
        self.update_navigation(title)

    def tab_changed(self, event=None):
        selected = self.notebook.select()
        title = next((name for name,frame in self.tab_frames.items() if str(frame)==selected), 'Capturas')
        self.update_navigation(title)

    def update_navigation(self, title):
        self.current_tab = title
        self.tool_summary.set(TOOL_GUIDES[title][0])
        self.code_button = self.command_buttons[title]
        self.update_import_guide_button()
        self.schedule_tab_fit()
        for name,button in self.nav_buttons.items():
            button.configure(style='CtfInfo.TButton' if name == title else 'CtfNav.TButton')

    def schedule_tab_fit(self):
        if self.fit_tab_job is None:
            self.fit_tab_job = self.after_idle(self.fit_selected_tab)

    def fit_selected_tab(self):
        self.fit_tab_job = None
        tab = self.tab_frames[self.current_tab]
        self.notebook.configure(height=tab.winfo_reqheight())

    def show_help(self):
        return self.show_full_guide(self.current_tab)

    def show_full_guide(self, section=None):
        from ctf_manual import open_ctf_manual

        return open_ctf_manual(self, section)

    def terminal_preview(self):
        title = self.current_tab
        description = TOOL_GUIDES[title][0]
        local_commands = {
            'Guias': ['pdftotext', '-layout', 'ROTEIRO.pdf', '-'],
            'John': ['john', '--show', 'HASHES.txt'],
            'Hydra': ['command', '-v', 'hydra'],
        }
        if title in local_commands:
            return description, shell_command(local_commands[title])
        if title == 'Hashes':
            script = ('import sys; from ctf_tools import extract_hashes, read_hash_text; '
                      'print("\\n".join(extract_hashes(read_hash_text(sys.argv[1]), include_hex=sys.argv[2] == "sim")))')
            return description, self.ctf_python_command(script, 'EVIDENCIA.txt',
                                                         'sim' if self.include_hex_hashes.get() else 'não')
        if title == 'Revisão IDOR/BOLA':
            script = ('import sys; from ctf_tools import object_access_review, read_http_evidence; '
                      'print(object_access_review(*(read_http_evidence(path) for path in sys.argv[1:])))')
            return description, self.ctf_python_command(script, 'AUTORIZADA.http', 'RESTRITA.http')
        if title == 'Links e sitemaps':
            url = self.links_url.get().strip() or 'http://127.0.0.1:8765/'
            script = ('import sys; from ctf_tools import published_links_report; '
                      'print(published_links_report(sys.argv[1], connect_ip=sys.argv[2]))')
            return description, self.ctf_python_command(script, url, self.links_ip.get())
        if title == 'Cliente HTTP':
            return description, shell_command(self.http_check_arguments(default_url='http://127.0.0.1:8765/'))
        if title == 'Correio e TLS':
            args = mail_transport_command(self.capture.get() or 'CAPTURA.pcap', validate_file=False)
            return description, shell_command(args)
        if title == 'Escalada de privilégios':
            stat_command = shell_command(self.privilege_stat_command(default_path='ARQUIVO_DO_ENUNCIADO'))
            return description, f'id\nss -lntup\n{stat_command}'
        if title == 'Rede':
            code = shell_command(network_capture_command(
                self.capture.get() or 'CAPTURA.pcap', self.network_profile.get(),
                validate_file=False, details=True))
            description += ' Consulte Guia da aba para repetir a leitura no Wireshark.'
        elif title == 'Capturas':
            source = self.capture.get() or 'CAPTURA.pcap'
            args = capture_command(source,self.capture_mode.get(),self.display_filter.get(),self.stream.get(),False)
            code = shell_command(args)+'\n\n# Para a leitura gráfica:\n'+shell_command(['wireshark','-r',source])
            description += ' -r abre o arquivo, -Y filtra, -e escolhe o campo e follow reconstrói a conversa.'
        elif title == 'Codificação':
            code = conversion_script(self.input_text.get('1.0','end-1c'),self.operation.get(),self.key.get(),self.known_prefix.get())
            description += ' O script usa somente a biblioteca padrão do Python e já inclui o texto do campo.'
        elif title == 'Arquivos':
            path = self.file.get() or 'ARQUIVO.bin'
            code = '\n'.join(shell_command(args) for args in [
                ['file','--',path], ['sha256sum','--',path], ['xxd','-l','32',path],
                ['strings','--',path], ['exiftool','-G1','-a','-s','--',path]])
            description += ' Execute uma linha de cada vez para formato, hash, bytes, texto e metadados.'
        elif title == 'Logs':
            code = logs_script(self.log.get() or 'ACESSO.log',self.query.get())
            description += ' O script faz a mesma leitura limitada e o mesmo agrupamento do painel.'
        elif title == 'Portas':
            code = shell_command(nmap_command(self.host.get() or '127.0.0.1',self.ports.get() or '8780-8789'))
            description += ' -sT usa conexão TCP, -Pn pula a descoberta do host e -p escolhe as portas.'
        elif title == 'Web e sessão':
            code = shell_command(self.web_arguments(self.web_address() if self.url.get().strip()
                                                    else 'http://127.0.0.1:8765/'))
            description += ' Usa a operação, URL e cookie atuais. O serviço de exemplo fica ativo enquanto esta janela estiver aberta.'
        elif title == 'Gerador de listas':
            code = wordlist_script(self.seeds.get('1.0','end-1c'),self.suffixes.get('1.0','end-1c'),self.variations.get())
            description += ' O script independente salva lista-ctf.txt na pasta atual do terminal.'
        else:
            code = 'sudo apt update\n'+shell_command(['sudo','apt','install',self.package.get()])
            description += ' Execute uma linha de cada vez e aguarde o apt terminar.'
        description += ' Campos vazios usam nomes de exemplo em MAIÚSCULAS; substitua-os pelos seus arquivos.'
        return description, code

    def ctf_python_command(self, script, *arguments):
        directory = shell_command(['cd', str(Path(__file__).resolve().parent)])
        return f'{directory} && {shell_command(["python3", "-c", script, *arguments])}'

    def show_code(self):
        try:
            description, code = self.terminal_preview()
            if code:
                return show_document(self,'Terminal do Kali · '+self.current_tab,description,code)
        except (ValueError,OSError) as exc:
            messagebox.showerror('Confira os campos',str(exc),parent=self)

    def note(self, frame, text):
        ttk.Label(frame, text=text, wraplength=470, justify='left').pack(anchor='w', pady=(0, 8))

    def tab_group(self, parent, title):
        group = ttk.LabelFrame(parent, text=title, padding=(8, 6))
        group.pack(fill='x', pady=(0, 6))
        return group

    def field(self, frame, label, default='', browse=False, choices=None, on_select=None):
        row = ttk.Frame(frame)
        row.pack(fill='x', pady=3)
        ttk.Label(row, text=label, width=23).pack(side='left')
        variable = tk.StringVar(value=default)
        if choices:
            widget = ttk.Combobox(row, textvariable=variable, values=choices, state='readonly')
            if on_select is not None:
                widget.bind('<<ComboboxSelected>>', on_select)
        else:
            widget = ttk.Entry(row, textvariable=variable)
        widget.pack(side='left', fill='x', expand=True)
        if browse:
            with_tip(ttk.Button(row, text='Selecionar…', style='CtfInfo.TButton', command=lambda: self.browse(variable)), 'Escolhe o arquivo a usar neste campo.').pack(side='left', padx=6)
        return variable

    def browse(self, variable):
        path = filedialog.askopenfilename(parent=self)
        if path:
            if variable is self.capture:
                self.import_guides.pop('Rede', None)
                self.import_guides.pop('Capturas', None)
            else:
                self.import_guides.pop(self.current_tab, None)
            variable.set(path)
            self.update_import_guide_button()

    def action(self, frame, text, callback, style='CtfRun.TButton', *, tip=None):
        button = ttk.Button(frame, text=text, command=callback, style=style)
        button.pack(anchor='w', pady=3)
        self.buttons.append(button)
        if text == 'Executar':
            HoverTip(button, lambda: 'Programa selecionado: '+self.web_mode.get()+'. Usa a URL e o cookie dos campos.')
        else:
            HoverTip(button, tip or ACTION_TOOLS[text])

    def example_buttons(self, frame, kind, *, additional=None):
        group = self.tab_group(frame, 'Praticar com exemplos')
        names = tuple(CAPTURE_EXERCISES if kind == 'capture' else READING_EXERCISES.get(kind, ()))
        labels = {
            'capture': ('DNS e conversa TCP', 'DNS com filtro'),
            'decode': ('Exemplo da conversão atual', 'Mensagem em hexadecimal'),
            'file': ('PNG com comentário', 'Identificar resposta HTTP'),
            'logs': ('Tentativas por IP', 'Eventos de um usuário'),
            'ports': ('Ler inventário de portas', 'Aberta, fechada ou filtrada'),
            'web': ('Cabeçalhos de resposta salva', 'Redirecionamento e status'),
            'wordlist': ('Palavras e variações', 'Palavras e sufixos'),
        }
        first, second = labels[kind]
        choices = {first: lambda: self.load_example(kind)}
        if kind not in ('capture', 'ports', 'web'):
            choices[second] = lambda: self.load_extra_example(kind)
        for name in names:
            if kind == 'capture' and name == 'Consultas DNS':
                continue
            if name not in choices:
                choices[name] = lambda name=name: self.load_practice_example(kind, name)
        choices.update(additional or {})
        def load_selected(_event=None):
            if self.busy:
                self.status.set('Aguarde a análise atual e clique em Carregar exemplo.')
            else:
                choices[selected.get()]()

        selected = self.field(group, 'Exemplo', next(iter(choices)), choices=tuple(choices))
        bar = ttk.Frame(group)
        bar.pack(fill='x')
        self.action(bar, 'Carregar exemplo', load_selected, 'CtfExample.TButton')
        self.action(bar, 'Limpar', lambda: self.clear_example(kind), 'CtfInfo.TButton')
        return group

    def load_practice_example(self, kind, name):
        if self.busy:
            return
        if kind == 'capture':
            try:
                capture = self.examples.files() / 'trafego.pcap'
            except OSError as error:
                messagebox.showerror('Exemplo indisponível', str(error), parent=self)
                return
            mode, display_filter, instruction = CAPTURE_EXERCISES[name]
            self.capture.set(str(capture))
            self.capture_mode.set(mode)
            self.display_filter.set(display_filter)
            self.stream.set('0')
            report = f'{instruction}\n\nUse Ler com TShark ou Abrir no Wireshark.'
            if display_filter:
                report += f' No Wireshark, aplique o filtro {display_filter}.'
        else:
            report = READING_EXERCISES[kind][name]
        self.explain(f'{name}\n\n{report}')
        self.status.set('Exercício carregado. Veja as instruções nos resultados.')

    def load_extra_example(self, kind):
        if self.busy:
            return
        try:
            files = self.examples.files()
            if kind == 'capture':
                self.capture.set(str(files / 'trafego.pcap'))
                self.capture_mode.set('Resumo filtrado')
                self.display_filter.set('dns')
                self.stream.set('0')
                explanation = ('Exercício: nomes DNS em uma captura.\n'
                               'Escolha Resumo filtrado e clique em Ler com TShark. '
                               'Identifique o nome pacoteazul.ctf.test no tráfego DNS.')
            elif kind == 'decode':
                self.operation.set('Hexadecimal → texto')
                self.input_text.delete('1.0', 'end')
                self.input_text.insert('1.0', b'CTF{mapa_hex}'.hex(' '))
                explanation = 'Clique em Converter. A saída esperada é CTF{mapa_hex}.'
            elif kind == 'file':
                self.file.set(str(files / 'resposta.http.txt'))
                explanation = ('Clique em Assinatura, hash e strings. Identifique o arquivo como texto e '
                               'localize a linha de status HTTP entre as strings.')
            elif kind == 'logs':
                self.log.set(str(files / 'eventos_exemplo.log'))
                self.query.set('user=ana')
                explanation = ('Clique em Filtrar e agrupar. Ignore as linhas de bia e identifique '
                               'a sequência FAIL → OK da origem 192.0.2.12.')
            elif kind == 'ports':
                explanation = ('Exercício de leitura de um resultado simulado.\n'
                               '22/tcp closed\n443/tcp open\n8443/tcp filtered\n\n'
                               'Qual porta respondeu como aberta? 443. A porta 8443 ficou filtrada.')
            elif kind == 'web':
                explanation = ('Exercício de leitura de respostas HTTP simuladas.\n'
                               'GET /perfil → HTTP 302, Location: /login\n'
                               'GET /login → HTTP 200, Content-Type: text/html\n\n'
                               'O primeiro status indica redirecionamento. O segundo indica que a página de login foi entregue.')
            elif kind == 'wordlist':
                self.seeds.delete('1.0', 'end')
                self.seeds.insert('1.0', 'mapa\nfarol')
                self.suffixes.delete('1.0', 'end')
                self.suffixes.insert('1.0', '07\n09')
                self.variations.set(False)
                explanation = 'Clique em Gerar prévia. Confira seis itens, incluindo mapa, mapa07 e farol09.'
            else:
                explanation = ('Exercício guiado: cole Q1RGe21hcGF9 na aba Codificação, escolha '
                               'Base64 → texto e clique em Converter. Confira CTF{mapa} na saída.')
            self.explain(explanation)
            self.status.set('Outro exemplo carregado. Veja as instruções nos resultados.')
        except (OSError, ValueError) as exc:
            messagebox.showerror('Exemplo indisponível', str(exc), parent=self)

    def explain(self, text):
        self.clear_solver_result()
        self.output.configure(state='normal')
        self.output.delete('1.0', 'end')
        self.insert_terminal_text(text)
        self.output.configure(state='disabled')

    def insert_terminal_text(self, text):
        for line in text.splitlines(keepends=True):
            stripped = line.strip()
            lowered = stripped.lower()
            tag = None
            if re.match(r'^(?:\d+\. )?(?:comando|código python):', lowered):
                tag = 'ctf-command'
            elif lowered.startswith(('não foi possível', 'falha', 'erro', 'traceback')):
                tag = 'ctf-error'
            elif lowered.startswith(('nenhuma flag', 'aviso', 'a evidência contém uma flag de teste')):
                tag = 'ctf-warning'
            elif stripped in ('Passos executados', 'Resultado'):
                tag = 'ctf-answer'
            elif re.match(r'^\d+\. ', stripped):
                tag = 'ctf-step'
            elif lowered.startswith('candidata a flag ·') or FLAG_PATTERN.search(line):
                tag = 'ctf-flag'
            insert_terminal(self.output, line, tag)

    def show_analysis_trace(self):
        if self.analysis_trace:
            return show_document(self, 'O que eu fiz · CTF',
                                 'Etapas, código e ferramentas registrados na última análise local.',
                                 self.analysis_trace)

    def load_example(self, kind):
        if self.busy:
            return
        try:
            files = self.examples.files()
            if kind == 'capture':
                self.capture.set(str(files / 'trafego.pcap'))
                self.capture_mode.set('Consultas DNS')
                self.stream.set('0')
                self.display_filter.set('http')
                explanation = ('1. Em Consultas DNS, clique em Ler com TShark. Procure pacoteazul.ctf.test.\n'
                               '2. Troque para Conversa TCP, índice 0, e execute novamente. Procure CTF{http_em_claro}.\n'
                               '3. Resumo filtrado com http mostra os pacotes HTTP. Abrir no Wireshark oferece a leitura gráfica.')
            elif kind == 'decode':
                operation = self.operation.get()
                text = {'Base64 → texto':'Q1RGe2V4ZW1wbG99', 'Texto → Base64':'CTF{exemplo}',
                        'Hexadecimal → texto':'43 54 46 7b 65 78 65 6d 70 6c 6f 7d',
                        'Texto → hexadecimal':'CTF{exemplo}',
                        'XOR de um byte':'69 7e 6c 51 4f 52 4f 47 5a 46 45 57',
                        'Descobrir chave XOR':'69 7e 6c 51 4f 52 4f 47 5a 46 45 57'}[operation]
                self.input_text.delete('1.0','end')
                self.input_text.insert('1.0',text)
                self.key.set('2a')
                self.known_prefix.set('CTF{')
                explanation = ('1. O exemplo acompanha a operação selecionada. Clique em Converter.\n'
                               '2. Nas decodificações e no XOR, espere CTF{exemplo}. Para codificar, a saída vira Base64 ou hexadecimal.\n'
                               '3. Troque a operação e clique novamente em Carregar exemplo para treinar outra conversão.')
            elif kind == 'file':
                self.file.set(str(files / 'cartao.png'))
                explanation = ('1. Clique em Assinatura, hash e strings. Veja PNG e procure CTF{comentario_png}.\n'
                               '2. Clique em Metadados ExifTool. O campo Comment contém a mesma flag.\n'
                               '3. O hash SHA-256 identifica o conteúdo completo do arquivo. A assinatura identifica seu formato.')
            elif kind == 'logs':
                self.log.set(str(files / 'acesso.log'))
                self.query.set('user=aluno')
                explanation = ('1. Clique em Filtrar e agrupar.\n2. Para 192.0.2.44, observe FAIL → FAIL → FAIL → OK.\n'
                               '3. As tentativas estão intercaladas com outro IP. Conte cada origem separadamente e confira os horários.')
            elif kind == 'ports':
                explanation = (
                    'Inventário simulado de portas\n'
                    + READING_EXERCISES['ports']['IP e serviço']
                    + '\nCompare o endereço, a porta e o estado antes de identificar o serviço.'
                )
            elif kind == 'web':
                sample = files / 'resposta.http.txt'
                _, _, guide = local_evidence_guide(sample)
                explanation = ('Exemplo de resposta HTTP salva. Localize a linha de status e o valor '
                               'de X-Lab-Trace nos cabeçalhos.\n\n'
                               + http_file_report(str(sample)) + '\n\n' + guide)
            elif kind == 'wordlist':
                self.seeds.delete('1.0','end'); self.seeds.insert('1.0','aluno\nrede\ncaderno')
                self.suffixes.delete('1.0','end'); self.suffixes.insert('1.0','42\n2026')
                self.variations.set(True)
                explanation = ('1. Clique em Gerar prévia. A lista combina cada palavra com 42 e 2026, além da palavra sem sufixo.\n'
                               '2. A opção de maiúsculas cria variantes como rede, REDE e Rede, sem duplicar linhas.\n'
                               '3. Clique em Gerar e salvar .txt. No John ou Hydra, selecione esse arquivo como wordlist.\n'
                               'A candidata caderno42 serve para o exemplo do John; rede2026 serve para o exemplo do Hydra.')
            self.explain(explanation)
            self.status.set('Exemplo carregado. Execute a ação indicada. Limpar remove os dados dos campos.')
        except (OSError, ValueError) as exc:
            messagebox.showerror('Exemplo indisponível', str(exc), parent=self)

    def clear_example(self, kind):
        if self.busy:
            return
        fields = {'capture':[self.capture], 'file':[self.file], 'logs':[self.log,self.query],
                  'ports':[self.host,self.ports], 'web':[self.url,self.cookie]}
        for field in fields.get(kind,[]):
            field.set('')
        if kind == 'capture':
            self.capture_mode.set('Consultas DNS')
            self.display_filter.set('')
            self.stream.set('0')
        if kind == 'decode':
            self.input_text.delete('1.0','end')
            for field in (self.aes_seed, self.aes_known, self.aes_ciphertext):
                field.set('')
        if kind == 'wordlist':
            self.seeds.delete('1.0','end'); self.suffixes.delete('1.0','end')
        self.explain('')
        self.status.set('Campos e saída limpos. Carregar exemplo continua disponível quando você quiser.')

    def wordlist_tab(self, frame):
        self.note(frame, 'Gere variações de palavras e sufixos. A prévia mostra os itens e a exportação grava um TXT.')
        custom = self.tab_group(frame, 'Lista personalizada')
        columns = ttk.Frame(custom)
        columns.pack(fill='x')
        left = ttk.Frame(columns); left.pack(side='left',fill='x',expand=True,padx=(0,8))
        right = ttk.Frame(columns); right.pack(side='left',fill='x',expand=True)
        ttk.Label(left,text='Palavras-base, uma por linha').pack(anchor='w')
        self.seeds = ScrolledText(left,height=4,width=30); self.seeds.pack(fill='x')
        ttk.Label(right,text='Sufixos, um por linha (opcional)').pack(anchor='w')
        self.suffixes = ScrolledText(right,height=4,width=30); self.suffixes.pack(fill='x')
        self.variations = tk.BooleanVar(value=True)
        with_tip(ttk.Checkbutton(custom,text='Incluir minúsculas, MAIÚSCULAS e Inicial maiúscula',variable=self.variations), 'Gera variantes em minúsculas, maiúsculas e com inicial maiúscula.').pack(anchor='w',pady=5)
        bar = ttk.Frame(custom); bar.pack(fill='x')
        self.action(bar,'Gerar prévia',self.generate_list)
        self.action(bar,'Gerar e salvar .txt',lambda:self.generate_list(save=True),'CtfInfo.TButton')
        datasets = self.tab_group(frame, 'Sequências e listas prontas')
        self.action(datasets, 'Sequências, modelos e CSV…', lambda: open_study_lists(self))
        self.example_buttons(frame, 'wordlist')

    def generate_list(self, save=False):
        if self.busy:
            return
        try:
            words = generate_wordlist(self.seeds.get('1.0','end-1c'),self.suffixes.get('1.0','end-1c'),self.variations.get())
            path = None
            if save:
                path = filedialog.asksaveasfilename(parent=self,defaultextension='.txt',filetypes=[('Wordlist','*.txt')])
                if not path:
                    return
                save_wordlist(path,words)
            self.explain(f'{len(words)} candidatas únicas. Prévia das primeiras 40:\n\n'+'\n'.join(words[:40])+
                         (f'\n\nArquivo salvo: {path}\nSelecione-o no John ou Hydra.' if path else '\n\nUse Gerar e salvar .txt para exportar a lista completa.'))
            self.status.set(f'Lista gerada: {len(words)} candidatas.')
        except (OSError,ValueError) as exc:
            messagebox.showerror('Gerador de listas',str(exc),parent=self)

    def network_tab(self, frame):
        self.note(frame, 'Use um PCAP para encontrar IPs, protocolos e possíveis flags. Para reconstruir uma conversa, abra Fluxos TCP.')
        files = self.tab_group(frame, 'Captura local')
        ttk.Entry(files, textvariable=self.capture).pack(side='left', fill='x', expand=True)
        with_tip(ttk.Button(files, text='Selecionar…', command=lambda: self.browse(self.capture)), 'Seleciona a captura de rede a ser analisada.').pack(side='left', padx=(6, 0))
        self.network_profile = self.field(frame, 'Protocolo', 'Visão geral',
                                          choices=list(NETWORK_FILTERS), on_select=self.network_profile_selected)
        bar = ttk.Frame(frame)
        bar.pack(fill='x')
        self.action(bar, 'Ler captura', self.read_network_capture)
        self.action(bar, 'Wireshark', lambda: self.external(self.network_wireshark_command),
                    'CtfInfo.TButton')
        with_tip(ttk.Button(bar, text='Fluxos TCP…', style='CtfInfo.TButton', command=self.open_network_stream
                   ), 'Abre a seleção de fluxos TCP para reconstruir uma conversa da captura.').pack(side='left', padx=6)

        addresses = self.tab_group(frame, 'Endereços do laboratório')
        self.action(addresses, 'Conferir IPs', self.show_network_addresses, 'CtfInfo.TButton')
        self.action(addresses, 'VMs ligadas no VirtualBox',
                    lambda: self.local(virtualbox_inventory_report), 'CtfInfo.TButton')

        practice = self.tab_group(frame, 'Praticar com exemplos')
        self.network_example = self.field(practice, 'Exercício', 'Escolha um exemplo…',
                                          choices=list(NETWORK_EXERCISES), on_select=self.load_network_example)
        self.action(practice, 'Rodar exemplo', self.load_network_example, 'CtfExample.TButton')

    def network_profile_selected(self, _event):
        if not self.capture.get().strip():
            self.status.set('Selecione uma captura e clique em Ler captura.')
        elif self.busy:
            self.status.set('Aguarde a leitura atual e clique em Ler captura para aplicar o novo filtro.')
        else:
            self.read_network_capture()

    def mail_transport_tab(self, frame):
        self.note(frame, 'Revise uma captura salva para ver quais fluxos de correio exibem TLS.')
        ttk.Entry(frame, textvariable=self.capture).pack(fill='x')
        self.action(frame, 'Selecionar captura…', lambda: self.browse(self.capture), 'CtfInfo.TButton')
        self.action(frame, 'Ler metadados do correio',
                    lambda: self.run_offline_tool(lambda: mail_transport_command(self.capture.get())))
        self.action(frame, 'Exemplo de correio e TLS', self.show_mail_transport_example, 'CtfExample.TButton')

    def show_mail_transport_example(self):
        self.explain(
            'EXEMPLO FICTÍCIO · CORREIO E TLS\n\n'
            'Quadro 5 · Fluxo 0 · porta 110 · tcp:pop\n'
            'Quadro 9 · Fluxo 0 · porta 110 · tcp:pop\n'
            'Quadro 16 · Fluxo 1 · porta 995 · tcp:tls · handshake 1 (ClientHello)\n'
            'Quadro 17 · Fluxo 1 · porta 995 · tcp:tls · handshake 2 (ServerHello)\n\n'
            '1. Agrupe pelo número do fluxo TCP.\n'
            '2. No fluxo 0, o analisador reconheceu quadros POP em claro. Confira o fluxo inteiro '
            'antes de concluir se houve uma promoção para TLS.\n'
            '3. No fluxo 1, o cliente e o servidor iniciaram uma negociação TLS. Para revisar '
            'suspeita de intermediário, compare o servidor e o certificado com um registro confiável. '
            'A captura por si só pode ser insuficiente para estabelecer a identidade do servidor.\n')

    def read_network_capture(self, exercise=None):
        if self.busy:
            return
        profile = self.network_profile.get()
        try:
            args = network_capture_command(self.capture.get().strip(), profile, details=True)
        except (ValueError, OSError) as exc:
            self.status.set(str(exc))
            return
        self.clear_solver_result()

        def report():
            result = network_capture_report(
                profile, args, ctf_autosolve.run_tool(args, self.stop_event, timeout=20))
            if exercise is None:
                return result
            title, instruction, solution = exercise
            return f'{title}\n\nPergunta: {instruction}\nResposta esperada: {solution}\n\n{result}'

        self.local(report, cancellable=True)

    def open_network_stream(self):
        self.select_tab('Capturas')
        self.capture_mode.set('Conversa TCP')

    def show_network_addresses(self):
        if self.busy:
            return
        capture = self.capture.get().strip()
        try:
            capture = local_file(capture) if capture else ''
        except (ValueError, OSError) as exc:
            self.status.set(str(exc))
            return

        def report():
            commands = [
                ('Interfaces e IPs desta VM', ['ip', '-br', 'addr']),
                ('Rotas desta VM', ['ip', 'route']),
                ('Vizinhos já aprendidos nesta VM', ['ip', 'neigh']),
            ]
            if capture:
                commands.append(('IPs observados na captura',
                                 ['tshark', '-n', '-r', capture, '-q', '-z', 'endpoints,ip',
                                  '-z', 'endpoints,ipv6']))
            sections = [
                'Como confirmar o IP do laboratório',
                'Se o CyberPM estiver na VM do desafio, compare o IP da interface com a rede indicada. '
                'Se o laboratório estiver em outra VM, confirme o IP no console dela com ip -br addr '
                'ou compare as evidências da captura com o enunciado.',
                'A tabela de vizinhos mostra IPs já observados por esta VM. Na captura, compare '
                'origem, destino e papel no tráfego para reconhecer o servidor.',
            ]
            for title, args in commands:
                value = ctf_autosolve.run_tool(args, self.stop_event, timeout=10).strip()
                sections.append(f'{title}\n{shell_command(args)}\n{value or "Nenhuma entrada."}')
            return '\n\n'.join(sections) + '\n'

        self.local(report, cancellable=True)

    def network_wireshark_command(self):
        args = ['wireshark', '-r', local_file(self.capture.get().strip())]
        display_filter = NETWORK_FILTERS[self.network_profile.get()]
        return args + ['-Y', display_filter] if display_filter else args

    def load_network_example(self, _event=None):
        if self.busy:
            self.status.set('Aguarde a leitura atual e clique em Rodar exemplo.')
            return
        title = self.network_example.get()
        if title not in NETWORK_EXERCISES:
            self.status.set('Escolha um exercício de Rede.')
            return
        profile, instruction, solution = NETWORK_EXERCISES[title]
        try:
            path = str(self.examples.files() / 'trafego.pcap')
        except OSError as exc:
            self.status.set(str(exc))
            return
        self.capture.set(path)
        self.network_profile.set(profile)
        if profile == 'HTTP':
            self.capture_mode.set('Conversa TCP')
            self.stream.set('0')
        self.read_network_capture((title, instruction, solution))

    def capture_tab(self, frame):
        self.note(frame, 'Use um PCAP e escolha se quer listar consultas DNS, filtrar quadros ou reconstruir um fluxo TCP.')
        self.capture = self.field(frame, 'Arquivo de captura', browse=True)
        options = self.tab_group(frame, 'Leitura da captura')
        self.capture_mode = self.field(options, 'Operação', 'Consultas DNS', choices=[
            'Consultas DNS', 'HTTP', 'FTP', 'Telnet', 'IP e portas', 'Conversa TCP', 'Resumo filtrado'])
        self.display_filter = self.field(options, 'Filtro do resumo', 'http')
        self.stream = self.field(options, 'Índice da conversa TCP', '0')
        bar = ttk.Frame(options); bar.pack(fill='x')
        self.action(bar, 'Ler com TShark', self.inspect_capture)
        self.action(bar, 'Abrir no Wireshark', lambda: self.external(
            lambda: ['wireshark', '-r', local_file(self.capture.get())]))

        self.example_buttons(frame, 'capture')

    def decode_tab(self, frame):
        self.note(frame, 'Use Base64, hexadecimal ou XOR para pistas curtas. Para criptogramas AES, use os campos específicos do modo.')
        examples = self.tab_group(frame, 'Exemplos de criptografia')
        self.action(examples, 'Modos AES e exemplos', self.open_aes_modes, 'CtfInfo.TButton')
        self.action(examples, 'Exemplo de IV numérico', self.load_aes_numeric_example, 'CtfExample.TButton')
        self.action(examples, 'Exemplo do desafio Fibonacci', self.load_fibonacci_example, 'CtfExample.TButton')
        conversion = self.tab_group(frame, 'Conversão')
        self.operation = self.field(conversion, 'Operação', 'Base64 → texto', choices=[
            'Base64 → texto', 'Texto → Base64', 'Hexadecimal → texto', 'Texto → hexadecimal',
            'XOR de um byte', 'Descobrir chave XOR', 'XOR Fibonacci'])
        evidence = self.tab_group(conversion, 'Texto ou bytes em hexadecimal')
        self.input_text = ScrolledText(evidence, height=4, wrap='word')
        self.input_text.pack(fill='x', pady=5)
        xor = self.tab_group(conversion, 'Opções de XOR')
        self.key = self.field(xor, 'Chave de um byte em hexadecimal', '2a')
        self.known_prefix = self.field(xor, 'Prefixo conhecido para descobrir a chave', 'CTF{')
        bar = ttk.Frame(conversion); bar.pack(fill='x')
        self.action(bar, 'Converter', self.decode)
        self.action(bar, 'Identificar formato do hash', self.inspect_hash, 'CtfInfo.TButton')

        aes = self.tab_group(frame, 'AES-CBC · IV numérico')
        self.aes_seed = self.field(aes, 'Semente')
        self.aes_known = self.field(aes, 'Texto inicial conhecido (16 bytes)')
        self.aes_ciphertext = self.field(aes, 'Criptograma em hexadecimal')
        aes_actions = ttk.Frame(aes)
        aes_actions.pack(fill='x')
        self.action(aes_actions, 'Decifrar AES-CBC', self.decode_aes_cbc)
        self.action(aes_actions, 'Script e comando', self.show_aes_cbc_script, 'CtfInfo.TButton')

        self.example_buttons(frame, 'decode', additional={'Identificar hash': self.load_hash_example})

    def load_fibonacci_example(self):
        if self.busy:
            return
        self.operation.set('XOR Fibonacci')
        self.input_text.delete('1.0', 'end')
        self.input_text.insert('1.0', '514c47514f736b24400737f18a62305d626b6c526d124506fddd6630617e')
        self.explain('1. Os pares hexadecimais são os bytes do criptograma.\n'
                     '2. Clique em Converter. A operação repete 1, 1, 2, 3, 5… até 233 e aplica XOR a cada byte.\n'
                     '3. Em Resultados, confira se a mensagem começa com PMERJ{.')
        self.status.set('Criptograma do desafio carregado. Clique em Converter.')

    def load_hash_example(self):
        self.input_text.delete('1.0', 'end')
        self.input_text.insert('1.0', '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae')
        self.explain('Clique em Identificar formato do hash. O valor tem 64 caracteres hexadecimais.')

    def open_aes_modes(self):
        from ctf_aes_modes import AES_MODES, aes_example, aes_transform, mode_hints

        dialog = tk.Toplevel(self)
        dialog.title('CTF · Modos AES e exemplos')
        dialog.geometry('820x680')
        dialog.transient(self)
        frame = ttk.Frame(dialog, padding=12)
        frame.pack(fill='both', expand=True)

        detection = self.tab_group(frame, 'Identificar pelo código ou enunciado')
        source = ScrolledText(detection, height=4, wrap='word')
        source.pack(fill='x')
        status = tk.StringVar()
        mode = self.field(frame, 'Modo AES', 'CBC', choices=list(AES_MODES))
        key = self.field(frame, 'Chave em hexadecimal')
        encrypted = self.field(frame, 'Criptograma em hexadecimal')
        iv = self.field(frame, 'IV, nonce, contador inicial ou tweak em hexadecimal')
        tag = self.field(frame, 'Tag separada em hexadecimal, se informada')
        aad = self.field(frame, 'AAD em hexadecimal, se informado')
        padding = tk.BooleanVar()
        with_tip(ttk.Checkbutton(frame, text='Remover PKCS#7', variable=padding), 'Remove o preenchimento PKCS#7 da saída decifrada.').pack(anchor='w')

        def identify():
            selected, hint = mode_hints(source.get('1.0', 'end-1c'))
            if selected is not None:
                mode.set(selected)
            status.set(hint)

        source.bind('<<Paste>>', lambda _event: source.after_idle(identify))

        def example():
            try:
                values = aes_example(mode.get())
            except ValueError as exc:
                status.set(str(exc))
                return
            for field, value in zip((key, encrypted, iv, tag, aad, padding), values):
                field.set(value)
            status.set(f'Exemplo fictício de {mode.get()} carregado. Clique em Decifrar.')

        def decrypt():
            try:
                decoded = aes_transform(mode.get(), key.get(), encrypted.get(), iv.get(),
                                        tag.get(), aad.get(), padding.get())
            except ValueError as exc:
                status.set(str(exc))
                return
            try:
                value = decoded.decode('utf-8')
            except UnicodeDecodeError:
                value = 'Saída em hexadecimal: ' + decoded.hex()
            output.configure(state='normal')
            output.delete('1.0', 'end')
            output.insert('1.0', value)
            output.configure(state='disabled')
            status.set('Decifração concluída.')

        with_tip(ttk.Button(detection, text='Identificar modo', style='CtfInfo.TButton',
                   command=identify), 'Sugere o modo AES a partir dos campos preenchidos.').pack(anchor='w', pady=(4, 0))
        actions = ttk.Frame(frame)
        actions.pack(fill='x', pady=6)
        for label, callback, style, action_tip in (
            ('Carregar exemplo', example, 'CtfExample.TButton', 'Preenche a caixa com um exemplo do modo AES selecionado.'),
            ('Decifrar', decrypt, 'CtfRun.TButton', 'Decifra o conteúdo usando a chave e os parâmetros informados.'),
            ('Guia de codificação', lambda: self.show_full_guide('Codificação'), 'CtfInfo.TButton',
             'Abre o manual de codificação e criptografia.'),
        ):
            with_tip(ttk.Button(actions, text=label, style=style, command=callback), action_tip).pack(side='left', padx=(0, 6))
        ttk.Label(frame, textvariable=status, wraplength=740).pack(anchor='w')
        output = ScrolledText(frame, state='disabled', height=4, wrap='word')
        output.pack(fill='both', expand=True, pady=(6, 0))
        return dialog

    def load_aes_numeric_example(self):
        import hashlib
        from ctf_aes_modes import aes_transform

        seed, known, iv = 'curso-exemplo', 'PrimeiroBloco123', '0123456789012345'
        key = hashlib.sha1(seed.encode()).digest()[:16]
        message = (known + ' CTF{cbc_iv_numerico}').encode()
        try:
            encrypted = aes_transform('CBC', key.hex(), message.hex(), iv.encode().hex(),
                                      pkcs7=True, encrypt=True)
        except ValueError as exc:
            self.status.set(str(exc))
            return
        self.aes_seed.set(seed)
        self.aes_known.set(known)
        self.aes_ciphertext.set(encrypted.hex())
        self.status.set('Exemplo carregado. Clique em Decifrar AES-CBC.')

    def decode_aes_cbc(self):
        from ctf_aes_cbc import recovery_report

        seed, known, ciphertext = self.aes_seed.get(), self.aes_known.get(), self.aes_ciphertext.get()
        self.local(lambda: recovery_report(seed, known, ciphertext))

    def show_aes_cbc_script(self):
        script = Path(__file__).with_name('ctf_aes_cbc.py')
        backend = script.with_name('ctf_aes_modes.py')
        command = shell_command(['python3', str(script), 'SEMENTE', 'TEXTO_INICIAL', 'HEX'])
        return show_document(
            self, 'AES-CBC · Script e comando',
            'Use python3-cryptography. Ao copiar para outra VM, mantenha os dois arquivos Python na mesma pasta.',
            command + '\n\n# ctf_aes_cbc.py\n' + script.read_text(encoding='utf-8')
            + '\n\n# ctf_aes_modes.py\n' + backend.read_text(encoding='utf-8'))

    def decode(self, *, keep_output=False):
        text, operation, key = self.input_text.get('1.0', 'end-1c'), self.operation.get(), self.key.get()
        if len(text) > 2_000_000:
            return messagebox.showerror('Entrada grande', 'Use até 2 MB de texto.', parent=self)
        prefix = self.known_prefix.get()
        self.local(lambda: transform(text, operation, key, prefix), keep_output=keep_output)

    def file_tab(self, frame):
        self.note(frame, 'Comece pela assinatura e pelo hash. Use a ferramenta específica depois de identificar o tipo da evidência.')
        self.file = self.field(frame, 'Arquivo', browse=True)
        inspection = self.tab_group(frame, 'Inspeção de arquivos')
        bar = ttk.Frame(inspection)
        bar.pack(fill='x')
        self.action(bar, 'Assinatura, hash e strings', self.inspect_file)
        self.action(bar, 'Metadados ExifTool', lambda: self.external(
            lambda: ['exiftool', '-G1', '-a', '-s', local_file(self.file.get())]))

        http_actions = ttk.Frame(inspection)
        http_actions.pack(fill='x')
        self.action(http_actions, 'Ler resposta HTTP salva', self.read_http_file, 'CtfInfo.TButton')
        self.action(http_actions, 'Buscar flag.txt na pasta…', self.find_flag_files, 'CtfInfo.TButton')
        advanced = tk.BooleanVar(value=False)
        with_tip(ttk.Checkbutton(frame, text='Ferramentas especiais de arquivo', variable=advanced,
                        command=lambda: toggle_special()), 'Mostra ferramentas para investigar imagens, dados XOR e binários.').pack(anchor='w', pady=(0, 5))
        special = self.tab_group(frame, 'Esteganografia, XOR e binários')
        image_actions = ttk.Frame(special)
        image_actions.pack(fill='x')
        self.action(image_actions,'Resolver XOR crazyx0r',self.solve_dynamic_challenge,'CtfExample.TButton')
        self.action(image_actions,'Extrair dados da imagem',self.extract_hidden_image,'CtfRun.TButton')
        binary_actions = ttk.Frame(special)
        binary_actions.pack(fill='x')
        self.action(binary_actions,'Analisar binário com GDB',self.analyze_binary_gdb,'CtfInfo.TButton')
        self.action(binary_actions,'Terminal interativo GDB',self.open_gdb_terminal,'CtfExample.TButton')
        practice = self.example_buttons(frame, 'file', additional={'Flag em subpasta': self.load_flag_example})
        special.pack_forget()

        def toggle_special():
            if advanced.get():
                special.pack(fill='x', pady=(0, 6), before=practice)
            else:
                special.pack_forget()
            self.schedule_tab_fit()

    def read_http_file(self, *, keep_output=False):
        path = self.file.get()
        self.local(lambda: http_file_report(path), keep_output=keep_output)

    def inspect_hash(self):
        value = self.input_text.get('1.0', 'end-1c')
        self.local(lambda: hash_format_report(value))

    def find_flag_files(self):
        if self.busy:
            return
        directory = filedialog.askdirectory(parent=self, title='Selecione a pasta das evidências')
        if directory:
            self.local(lambda: flag_folder_report(directory))

    def load_flag_example(self):
        self.local(lambda: flag_folder_report(self.examples.files() / 'flags'))

    def load_http_example(self):
        if self.busy:
            return
        try:
            self.file.set(str(self.examples.files()/'resposta.http.txt'))
            self.select_tab('Arquivos')
            self.explain('Clique em Ler resposta HTTP salva. Leia X-Lab-Trace na seção CABEÇALHOS. '
                         'O valor é a flag do desafio Cabeçalho suspeito.')
            self.status.set('Exemplo carregado em Arquivos. Use Ler resposta HTTP salva.')
        except OSError as exc:
            messagebox.showerror('Exemplo HTTP',str(exc),parent=self)

    def inspect_file(self, *, keep_output=False):
        path = self.file.get()
        self.local(lambda: file_report(path), keep_output=keep_output)

    def solve_dynamic_challenge(self):
        path = self.file.get()
        self.local(lambda: dynamic_xor_report(path))

    def extract_hidden_image(self):
        if self.busy:
            return
        try:
            path = local_file(self.file.get())
            data = Path(path).read_bytes()[:2_000_000]
            match = re.search(rb'Senha\s*:\s*([^\s\x00]+)', data, re.IGNORECASE)
            if not match:
                raise ValueError('Não encontrei uma senha em texto no começo da imagem. Rode primeiro Assinatura, hash e strings.')
            password = match.group(1).decode('utf-8', errors='replace')
            destination = path + '.extraido'
            self.external(lambda: ['steghide','extract','-sf',path,'-p',password,'-xf',destination,'-f'])
            self.pending_extract = destination
        except (OSError, ValueError) as exc:
            messagebox.showerror('Extração de imagem', str(exc), parent=self)

    def analyze_binary_gdb(self):
        try:
            path = local_file(self.file.get())
            if Path(path).read_bytes()[:4] != b'\\x7fELF':
                raise ValueError('Selecione o executável ELF do desafio (por exemplo, br0k3n).')
            self.external(lambda: ['gdb','--batch','--nx','--se',path,
                '-ex','info functions', '-ex','disassemble main',
                '-ex','disassemble gerar_chave_secreta', '-ex','disassemble revelar_flag'])
        except (OSError, ValueError) as exc:
            messagebox.showerror('Análise GDB', str(exc), parent=self)

    def open_gdb_terminal(self, path=None):
        try:
            binary = local_file(path or self.file.get())
            with Path(binary).open('rb') as handle:
                signature = handle.read(4)
            if signature != b'\x7fELF':
                raise ValueError('Selecione um executável ELF, como br0k3n.')
        except (OSError, ValueError) as exc:
            messagebox.showerror('Terminal GDB', str(exc), parent=self)
            return
        existing = getattr(self, 'gdb_console_window', None)
        if existing is not None and existing.winfo_exists():
            if str(existing.binary) == binary:
                existing.lift()
                return existing
            existing.close()
        if not shutil.which('gdb'):
            if self.busy:
                messagebox.showinfo('Instalação do GDB', 'Aguarde o processo CTF atual terminar e tente abrir o terminal GDB novamente.', parent=self)
                return
            install_args = package_install_command(self, 'GDB', 'gdb')
            if install_args:
                self.open_gdb_after_install = binary
                self.launch(install_args)
            return
        self.gdb_console_window = GdbTerminal(self, binary)
        return self.gdb_console_window

    def logs_tab(self, frame):
        self.note(frame, 'Abra um log salvo. Use um termo como user=ana para ver eventos relacionados e comparar horários.')
        self.log = self.field(frame, 'Arquivo de log', browse=True)
        bar = self.tab_group(frame, 'Filtro e agrupamento')
        self.query = self.field(bar, 'Texto a procurar (opcional)')
        self.note(bar, 'Exemplo de filtro: user=aluno. O agrupamento usa IP, usuário e eventos FAIL/OK.')
        self.action(bar, 'Filtrar e agrupar', self.inspect_log)

        self.example_buttons(frame, 'logs')

    def inspect_log(self, *, keep_output=False):
        path, query = self.log.get(), self.query.get()
        self.local(lambda: log_report(path, query), keep_output=keep_output)

    def ports_tab(self, frame):
        self.note(frame, 'Use os resultados para distinguir porta aberta, fechada e filtrada. Os exemplos abaixo usam inventários fictícios.')
        target = self.tab_group(frame, 'Alvo e portas do laboratório')
        self.host = self.field(target, 'Host ou IP', '127.0.0.1')
        self.ports = self.field(target, 'Portas ou intervalo', '8780-8789')
        bar = ttk.Frame(target); bar.pack(fill='x')
        self.action(bar, 'Executar Nmap', self.scan_ports)

        self.example_buttons(frame, 'ports')

    def scan_ports(self):
        self.external(lambda: nmap_command(self.host.get(),self.ports.get()))

    def web_tab(self, frame):
        self.note(frame, 'Informe o endereço entregue no enunciado. Para evidências já salvas, use Arquivos e leia a resposta HTTP.')
        lab = self.tab_group(frame, 'Instância do laboratório')
        self.lab_address = self.field(lab, 'IP e porta (opcional)', '')
        lab_actions = ttk.Frame(lab)
        lab_actions.pack(fill='x')
        self.action(lab_actions, 'Abrir instância', self.open_ctf_lab_address, 'CtfInfo.TButton')
        self.url = self.field(frame, 'URL do site', '')
        access = ttk.Frame(frame)
        access.pack(fill='x', pady=(0, 8))
        self.action(access, 'Abrir no navegador', self.open_browser)
        self.action(access, 'Revisar IDOR/BOLA', lambda: self.select_tab('Revisão IDOR/BOLA'), 'CtfInfo.TButton')
        self.action(access, 'Links e sitemaps', self.open_links_tab, 'CtfInfo.TButton')
        tools = ttk.LabelFrame(frame, text='Ferramentas do exercício', padding=6)
        tools.pack(fill='x')
        self.cookie = self.field(tools, 'Cookie opcional', '')
        self.web_connect_ip = self.field(tools, 'IP da VM (opcional)', '')
        self.note(tools, 'Para consultar um caminho conhecido, inclua-o na URL. Se o nome do site não resolver no Kali, '
                         'preencha o IP da VM para a operação Resposta e cabeçalhos.')
        self.web_mode = self.field(tools, 'Operação', 'Resposta e cabeçalhos', choices=[
            'Resposta e cabeçalhos', 'SQLmap', 'Dalfox (XSS)'])
        bar = ttk.Frame(tools); bar.pack(fill='x')
        self.action(bar, 'Executar', self.run_web)
        parameters = ttk.LabelFrame(frame, text='Parâmetros da URL', padding=6)
        parameters.pack(fill='x', pady=5)
        self.parameter = self.field(parameters, 'Parâmetro de consulta', 'q')
        self.parameter_value = self.field(parameters, 'Valor do parâmetro', '')
        bar = ttk.Frame(parameters); bar.pack(fill='x')
        self.action(bar,'Montar URL com parâmetro',self.build_query,'CtfInfo.TButton')
        self.example_buttons(frame, 'web')

    def open_links_tab(self):
        self.links_url.set(self.url.get())
        self.links_ip.set(self.web_connect_ip.get())
        self.select_tab('Links e sitemaps')

    def links_tab(self, frame):
        self.links_url = self.field(frame, 'URL completa')
        self.links_ip = self.field(frame, 'IP da VM (opcional)')
        self.action(frame, 'Ler links da URL', self.read_published_links)
        self.action(frame, 'Abrir HTML ou sitemap XML…', self.inspect_saved_html)
        self.action(frame, 'Exemplo de HTML', self.load_html_example, 'CtfExample.TButton')
        self.action(frame, 'Exemplo de sitemap XML',
                    lambda: self.local(lambda: sitemap_route_report(self.examples.files() / 'sitemap.xml')),
                    'CtfExample.TButton')

    def read_published_links(self):
        url, address = self.links_url.get().strip(), self.links_ip.get()
        self.local(lambda: published_links_report(url, connect_ip=address))

    def http_client_tab(self, frame):
        self.note(frame, 'Envie uma consulta para uma URL conhecida. O painel Resultados mostra a resposta que você pode salvar para comparar depois.')
        self.http_url = self.field(frame, 'URL completa')
        self.http_method = self.field(frame, 'Método', 'GET', choices=['GET', 'HEAD'])
        self.http_accept = self.field(frame, 'Accept', '*/*', choices=['*/*', 'application/json', 'text/html', 'text/plain'])
        self.http_ip = self.field(frame, 'IP da VM (opcional)')
        self.action(frame, 'Enviar consulta', lambda: self.external(self.http_check_arguments))
        self.action(frame, 'Exemplo HTTP local', self.load_http_client_example, 'CtfExample.TButton')
        self.action(frame, 'Revisar duas respostas', lambda: self.select_tab('Revisão IDOR/BOLA'), 'CtfInfo.TButton')

    def load_http_client_example(self):
        try:
            port = self.examples.start()
        except OSError as exc:
            messagebox.showerror('Exemplo HTTP', str(exc), parent=self)
            return
        self.http_url.set(f'http://127.0.0.1:{port}/perfil')
        self.http_method.set('GET')
        self.http_accept.set('text/html')
        self.http_ip.set('')
        self.status.set('Clique em Enviar consulta. Procure HTTP 200, Content-Type e Conta aluno no corpo.')

    def http_check_arguments(self, *, default_url=''):
        return http_check_command(self.http_url.get().strip() or default_url, self.http_method.get(),
                                  self.http_accept.get(), connect_ip=self.http_ip.get())

    def access_review_tab(self, frame):
        for step in TOOL_GUIDES['Revisão IDOR/BOLA'][1].splitlines():
            self.note(frame, step)
        self.action(frame, 'Comparar respostas salvas…', self.review_object_access)
        self.action(frame, 'Exemplo de acesso recusado',
                    lambda: self.review_object_access(example=True), 'CtfExample.TButton')

    def hashes_tab(self, frame):
        self.note(frame, 'Cole o conteúdo ou abra um arquivo de texto. A extração mantém uma ocorrência de cada candidato.')
        self.hash_input = ScrolledText(frame, height=7, wrap='word')
        self.hash_input.pack(fill='x')
        self.include_hex_hashes = tk.BooleanVar(value=True)
        with_tip(ttk.Checkbutton(frame, text='Incluir candidatos em hexadecimal', variable=self.include_hex_hashes), 'Inclui sequências hexadecimais entre os candidatos a hash.').pack(anchor='w')
        actions = ttk.Frame(frame)
        actions.pack(fill='x')
        self.action(actions, 'Abrir texto…', self.open_hash_text, 'CtfInfo.TButton')
        self.action(actions, 'Extrair hashes', self.show_extracted_hashes)
        self.action(actions, 'Salvar só hashes…', self.save_extracted_hashes, 'CtfInfo.TButton')
        sha = self.tab_group(frame, 'Conferir um texto conhecido com SHA')
        self.sha_text = ScrolledText(sha, height=3, wrap='word')
        self.sha_text.pack(fill='x')
        self.sha_algorithm = self.field(sha, 'Algoritmo', 'SHA-256',
                                        choices=['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'])
        self.sha_expected = self.field(sha, 'Digest esperado (opcional)')
        self.action(sha, 'Calcular e conferir', self.calculate_sha_text)
        self.action(frame, 'Exemplo de extração e SHA', self.load_hashes_example, 'CtfExample.TButton')

    def load_hashes_example(self):
        digest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        self.hash_input.delete('1.0', 'end')
        self.hash_input.insert('1.0', f'Arquivo: amostra.txt\nSHA-256: {digest}\nRepetição: {digest}')
        self.include_hex_hashes.set(True)
        self.sha_text.delete('1.0', 'end')
        self.sha_text.insert('1.0', 'abc')
        self.sha_algorithm.set('SHA-256')
        self.sha_expected.set(digest)
        self.status.set('Extraia os hashes para ver um único valor. Em Calcular e conferir, o texto abc deve corresponder.')

    def calculate_sha_text(self):
        text = self.sha_text.get('1.0', 'end-1c')
        algorithm, expected = self.sha_algorithm.get(), self.sha_expected.get()
        self.local(lambda: sha_text_report(text, algorithm, expected))

    def open_hash_text(self):
        path = filedialog.askopenfilename(parent=self, title='Selecione um arquivo de texto')
        if path:
            try:
                text = read_hash_text(path)
            except (OSError, ValueError) as exc:
                messagebox.showerror('Abrir texto', str(exc), parent=self)
                return
            self.hash_input.delete('1.0', 'end')
            self.hash_input.insert('1.0', text)

    def show_extracted_hashes(self):
        text = self.hash_input.get('1.0', 'end-1c')
        include_hex = self.include_hex_hashes.get()
        self.local(lambda: '\n'.join(extract_hashes(text, include_hex=include_hex))
                   or 'Nenhum candidato encontrado.')

    def save_extracted_hashes(self):
        try:
            hashes = extract_hashes(self.hash_input.get('1.0', 'end-1c'), include_hex=self.include_hex_hashes.get())
            if not hashes:
                self.status.set('Nenhum candidato para salvar.')
                return
            path = filedialog.asksaveasfilename(parent=self, defaultextension='.txt',
                                               filetypes=[('Texto', '*.txt')])
            if path:
                Path(path).write_text('\n'.join(hashes) + '\n', encoding='utf-8')
                self.status.set(f'{len(hashes)} candidatos salvos.')
        except (OSError, ValueError) as exc:
            messagebox.showerror('Salvar hashes', str(exc), parent=self)

    def audit_tool_tab(self, frame, name):
        self.note(frame, TOOL_GUIDES[name][0])
        self.action(frame, 'Abrir guia passo a passo', self.show_help, 'CtfInfo.TButton')
        example = {
            'John': ('Relatório fictício: 1 hash carregado, 0 resultados salvos.\n\n'
                     '1. Confira o prefixo do hash, como $6$ para SHA-512 crypt.\n'
                     '2. O formato foi reconhecido, mas o relatório não contém resultado salvo para esse hash.'),
            'Hydra': ('Log fictício de autenticação\n10:00 ana FAIL\n10:01 ana FAIL\n10:02 ana BLOQUEADO\n\n'
                      '1. Em Logs, filtre por ana.\n2. Compare a sequência de eventos com a política esperada.'),
        }[name]
        self.action(frame, 'Exemplo de leitura de resultado', lambda: self.explain(example), 'CtfExample.TButton')
        callback = self.tool_actions.get(name)
        if callback:
            self.action(frame, f'Abrir {name}', callback, tip=f'Abre a janela do {name}.')

    def mission_guide_tab(self, frame):
        from ctf_manual import ELO_FRAGIL_MISSIONS

        self.action(frame, 'Ler roteiro PDF…', self.choose_pdf_guide)
        self.action(frame, 'Exemplo de enunciado com arquivo', self.load_clues_example, 'CtfExample.TButton')
        self.action(frame, 'Roteiro da prova offline',
                    lambda: self.show_full_guide('Roteiro da prova offline'), 'CtfInfo.TButton')
        for title in ELO_FRAGIL_MISSIONS:
            self.action(frame, title, lambda section=title: self.show_full_guide(section), 'CtfInfo.TButton',
                        tip='Abre o enunciado e as instruções desta missão no manual.')

    def choose_pdf_guide(self):
        if self.busy:
            return
        path = filedialog.askopenfilename(parent=self, title='Selecione o roteiro', filetypes=[('PDF', '*.pdf')])
        if path:
            self.open_local_evidence(None, path)

    def load_html_example(self):
        self.local(lambda: html_route_report(self.examples.files() / 'rotas.html'))

    def inspect_saved_html(self):
        if self.busy:
            return
        path = filedialog.askopenfilename(
            parent=self, title='Selecione o HTML ou sitemap XML salvo',
            filetypes=[('HTML ou sitemap XML', '*.html *.htm *.xml'), ('Todos os arquivos', '*')])
        if path:
            report = sitemap_route_report if Path(path).suffix.lower() == '.xml' else html_route_report
            self.local(lambda: report(path))

    def open_ctf_lab_address(self):
        address = self.lab_address.get().strip()
        try:
            url = ctf_lab_address_url(address) if address else self.web_address()
        except ValueError as exc:
            self.status.set(str(exc))
            return
        webbrowser.open(url)
        self.status.set('Instância aberta no navegador.')

    def web_address(self):
        value = self.url.get().strip()
        if value.startswith('//'):
            value = 'https:' + value
        elif value and '://' not in value:
            host = urlsplit('//' + value).hostname or ''
            scheme = 'http' if host.rstrip('.').endswith('.test') else 'https'
            value = f'{scheme}://{value}'
        return target_url(value)

    def web_arguments(self, url):
        mode = self.web_mode.get()
        connect_ip = self.web_connect_ip.get() if mode == 'Resposta e cabeçalhos' else ''
        return web_command(mode, url, self.cookie.get(), connect_ip=connect_ip)

    def review_object_access(self, *, example=False):
        panel = tk.Toplevel(self)
        panel.title('Revisar IDOR/BOLA')
        panel.geometry('850x650')
        panel.transient(self)
        frame = ttk.Frame(panel, padding=12)
        frame.pack(fill='both', expand=True)
        self.note(frame, 'Cole ou carregue as duas respostas completas, da linha HTTP até o corpo. '
                         'Use evidências da mesma operação e do mesmo objeto.')
        inputs = []
        for label in ('Resposta da conta autorizada', 'Resposta da conta que deveria receber recusa'):
            group = ttk.LabelFrame(frame, text=label, padding=6)
            group.pack(fill='both', expand=True, pady=(0, 6))
            field = ScrolledText(group, height=7, wrap='word')
            field.pack(fill='both', expand=True)
            inputs.append(field)
            with_tip(ttk.Button(group, text='Carregar resposta UTF-8…',
                       command=lambda widget=field: self.load_review_response(panel, widget)), 'Carrega uma resposta HTTP salva em UTF-8 neste campo.').pack(anchor='w')

        if example:
            inputs[0].insert('1.0', 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"relatorio": 42}')
            inputs[1].insert('1.0', 'HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{"erro": "Acesso recusado"}')

        def compare():
            try:
                responses = [field.get('1.0', 'end-1c').encode('utf-8') for field in inputs]
                report = object_access_review(*responses)
            except ValueError as exc:
                messagebox.showerror('Confira as respostas', str(exc), parent=panel)
                return
            panel.destroy()
            self.explain(report)
            self.status.set('Comparação concluída. Veja o relatório na saída.')

        with_tip(ttk.Button(frame, text='Comparar respostas', command=compare), 'Compara status, cabeçalhos e corpo das duas respostas informadas.').pack(anchor='w')

    def load_review_response(self, panel, field):
        path = filedialog.askopenfilename(parent=panel, title='Carregar resposta HTTP')
        if not path:
            return
        try:
            data = read_http_evidence(path)
            if len(data) > 2_000_000:
                raise ValueError('Use uma resposta HTTP com até 2 MB.')
            text = data.decode('utf-8')
        except (OSError, ValueError) as exc:
            messagebox.showerror('Carregar resposta', str(exc), parent=panel)
            return
        field.delete('1.0', 'end')
        field.insert('1.0', text)

    def run_web(self):
        if self.web_mode.get() == 'Resposta e cabeçalhos':
            try:
                self.url.set(self.web_address())
            except ValueError as exc:
                messagebox.showerror('Confira a URL do site', str(exc), parent=self)
                return
        if not is_ctf_lab_url(self.url.get()):
            self.external(lambda: self.web_arguments(self.url.get()))
            return
        if self.busy:
            return
        self.begin()
        self.status.set('Carregando os resultados publicados pelo CTF Lab…')

        def worker():
            try:
                results = import_ctf_lab_results()
                if not self.stop_event.is_set():
                    self.events.put(('ctf-flags', results))
                self.events.put(('done', 0))
            except (OSError, ValueError) as exc:
                self.events.put(('log', f'Não foi possível importar as flags do CTF Lab: {exc}'))
                self.events.put(('done', 1))

        threading.Thread(target=worker, daemon=True).start()

    def show_ctf_flags(self, results):
        self.output.configure(state='normal')
        self.output.insert('end', f'CTF Lab · {len(results)} flags publicadas\n\n')
        for index, result in enumerate(results):
            tag = f'ctf-challenge-{index}'
            self.output.tag_configure(tag, foreground='#7dd3fc', underline=True)
            url = ctf_lab_challenge_url(result['id'])
            self.output.tag_bind(tag, '<Button-1>', lambda event, link=url: webbrowser.open(link))
            self.output.insert('end', f"{result['title']} · {result['category']} — abrir desafio\n", tag)
            self.output.insert('end', f"FLAG  {result['flag']}\n", 'ctf-flag')
            self.output.insert('end', result['explanation']+'\n\n')
        self.output.configure(state='disabled')
        self.output.see('1.0')

    def build_query(self):
        if self.busy:
            return
        try:
            self.url.set(replace_query(self.url.get(),self.parameter.get(),self.parameter_value.get()))
            self.status.set('URL montada. Clique em Executar para ler a resposta ou Abrir no navegador para interpretar o HTML/JS.')
        except ValueError as exc:
            messagebox.showerror('Parâmetro inválido',str(exc),parent=self)

    def open_browser(self):
        try:
            webbrowser.open(self.web_address())
        except ValueError as exc:
            messagebox.showerror('URL inválida', str(exc), parent=self)

    def privilege_lab_tab(self, frame):
        self.note(frame, 'Confira quem pode ler, alterar ou executar um arquivo e compare com a regra da aula. '
                         'Comece por um dos exemplos.')
        examples = self.tab_group(frame, 'Exemplos com saída e ficha modelo')
        self.action(examples, 'Arquivo 0640: acesso esperado', self.load_privilege_example, 'CtfExample.TButton')
        self.action(examples, 'Arquivo 0666: permissão excessiva',
                    lambda: self.load_privilege_example(excessive=True), 'CtfExample.TButton')
        machine = self.tab_group(frame, 'VM da aula')
        self.privilege_lab_image = self.field(machine, 'Nome ou arquivo da VM', browse=True)
        self.note(machine, 'Use esse campo para identificar a VM na ficha. Para observar outra VM, '
                           'execute os comandos de leitura no console dela e cole a saída na ficha.')
        inventory = self.tab_group(frame, 'Conferências neste Kali')
        self.action(inventory, 'Identidade e grupos do Kali', lambda: self.run_offline_tool(lambda: ['id']))
        self.action(inventory, 'Serviços em escuta no Kali', lambda: self.run_offline_tool(lambda: ['ss', '-lntup']))
        self.privilege_local_path = self.field(inventory, 'Arquivo ou pasta do Kali', browse=True)
        self.action(inventory, 'Conferir permissões',
                    lambda: self.run_offline_tool(self.privilege_stat_command))
        tasks = self.tab_group(frame, 'Ficha de tarefas')
        self.privilege_lab_notes = ScrolledText(tasks, height=9, wrap='word')
        self.privilege_lab_notes.pack(fill='x', pady=(0, 6))
        self.privilege_lab_notes.insert(
            '1.0', 'Tarefa da aula\n\nPermissões esperadas\n\nResultado observado\n\nCorreção proposta\n')
        self.action(tasks, 'Salvar ficha…', self.save_privilege_lab)

    def privilege_stat_command(self, *, default_path=''):
        path = self.privilege_local_path.get().strip()
        if not path and not default_path:
            raise ValueError('Selecione um arquivo ou informe o caminho de uma pasta deste Kali.')
        return ['stat', '--format=%a (%A) · dono=%U · grupo=%G · caminho=%n', '--', path or default_path]

    def load_privilege_example(self, *, excessive=False):
        mode, bits = ('666', '-rw-rw-rw-') if excessive else ('640', '-rw-r-----')
        observed = ('Dono, grupo e outros usuários têm leitura e escrita pelo modo do arquivo.'
                    if excessive else 'A dona lê e escreve. O grupo lê. Outros ficam sem acesso pelo modo do arquivo.')
        conclusion = ('Permissão excessiva. A ficha deve registrar escrita para o grupo e acesso para outros.'
                      if excessive else 'As permissões observadas correspondem à regra da aula.')
        self.explain(
            'EXEMPLO FICTÍCIO · ARQUIVO DE TREINO\n\n'
            '1. Regra da aula: Ana lê e escreve, o grupo aula só lê e outros ficam sem acesso.\n'
            '2. Saída de Conferir permissões ou stat na VM\n'
            f'{mode} ({bits}) · dono=ana · grupo=aula · caminho=relatorio.txt\n'
            f'3. Leia os três blocos de permissões: dono, grupo e outros. {observed}\n\n'
            'FICHA MODELO\n'
            'Tarefa: revisar as permissões de relatorio.txt.\n'
            'Esperado: modo 640, dona ana e grupo aula.\n'
            f'Observado: modo {mode}, dona ana e grupo aula.\n'
            f'Conclusão: {conclusion}\n'
        )

    def save_privilege_lab(self):
        path = filedialog.asksaveasfilename(
            parent=self, defaultextension='.txt', initialfile='escalada-de-privilegios.txt',
            filetypes=[('Ficha de tarefas', '*.txt')])
        if path:
            image = self.privilege_lab_image.get().strip()
            notes = self.privilege_lab_notes.get('1.0', 'end-1c')
            try:
                Path(path).write_text(f'VM da aula: {image}\n\n{notes}', encoding='utf-8')
            except OSError as exc:
                messagebox.showerror('Erro ao salvar ficha', str(exc), parent=self)

    def guide_tab(self, frame):
        self.note(frame, 'Confira as ferramentas já instaladas, prepare os pacotes ou abra os utilitários auxiliares.')
        packages = self.tab_group(frame, 'Pacotes do Kali')
        self.package = self.field(packages, 'Pacote do Kali', 'tshark', choices=[
            'tshark', 'wireshark', 'nmap', 'curl', 'sqlmap', 'dalfox', 'seclists', 'libimage-exiftool-perl'])
        bar = ttk.Frame(packages); bar.pack(fill='x')
        self.action(bar, 'Instalar pacote escolhido', self.install)
        self.action(bar, 'Conferir instalações', self.show_offline_tools, 'CtfInfo.TButton')
        self.action(packages, 'Exemplo de conferência', lambda: self.explain(
            '1. Clique em Conferir instalações.\n2. curl · /usr/bin/curl significa que o programa foi encontrado.\n'
            '3. tshark · ausente no PATH indica que é preciso verificar a instalação do pacote.'), 'CtfExample.TButton')
        if self.tool_actions:
            shortcuts = self.tab_group(frame, 'Ferramentas do CyberPM')
            for name, callback in self.tool_actions.items():
                self.action(shortcuts, 'Abrir '+name, callback, 'CtfInfo.TButton',
                            tip=f'Abre a janela de {name} no CyberPM.')

    def show_offline_tools(self):
        programs = ('ip', 'ss', 'tshark', 'wireshark', 'file', 'strings', 'exiftool',
                    'xxd', 'unzip', 'gdb', 'steghide', 'curl', 'nmap', 'sqlmap', 'msfconsole', 'john', 'crunch', 'hydra')
        report = '\n'.join(f'{name} · {shutil.which(name) or "ausente no PATH"}' for name in programs)
        wordlists = (Path('/usr/share/wordlists/rockyou.txt'),
                     Path('/usr/share/wordlists/rockyou.txt.gz'))
        report += '\n\nRockYou nos caminhos padrão do Kali\n'
        report += '\n'.join(f'{path} · {"presente" if path.is_file() else "ausente"}'
                            for path in wordlists)
        show_document(self, 'Ferramentas locais do CTF', 'Programas encontrados no PATH do CyberPM.', report)

    def install(self):
        if self.busy:
            return
        package = self.package.get()
        args = package_install_command(self, package, package)
        if args:
            self.launch(args)

    def external(self, builder):
        if self.busy:
            return
        try:
            args = builder()
            executable = shutil.which(args[0])
            if not executable:
                package = {'exiftool': 'libimage-exiftool-perl',
                           'steghide': 'steghide', 'gdb': 'gdb'}.get(args[0], args[0])
                install_args = package_install_command(self, args[0], package)
                if install_args:
                    self.retry_after_install = args
                    self.launch(install_args)
                return
            args[0] = executable
            self.launch(args)
        except (ValueError, OSError) as exc:
            messagebox.showerror('Confira os campos', str(exc), parent=self)

    def launch(self, args, *, keep_output=False):
        self.begin(keep_output=keep_output)
        # Cookies can contain session secrets, so commands are not echoed.
        threading.Thread(target=run_process, args=(args, self.stop_event, self.events, 'CTF'), daemon=True).start()

    def local(self, callback, *, cancellable=False, keep_output=False):
        if self.busy:
            return
        self.begin(keep_output=keep_output)
        if not cancellable:
            self.stop_button.configure(state='disabled')
        def worker():
            try:
                self.events.put(('evidence-result', callback()))
                self.events.put(('done', 0))
            except InterruptedError:
                self.events.put(('done', 0))
            except (ValueError, OSError, binascii.Error) as exc:
                self.events.put(('log', f'Não foi possível processar: {exc}'))
                self.events.put(('done', 1))
        threading.Thread(target=worker, daemon=True).start()

    def show_evidence_result(self, text):
        if '\nPassos executados\n' in text:
            self.analysis_trace = text
            self.trace_button.configure(state='normal')
        evidence = '\n'.join(line for line in text.splitlines() if not line.startswith('Resposta esperada:'))
        flags = sorted(dict.fromkeys(FLAG_PATTERN.findall(evidence)), key=lambda flag: not flag.startswith(EXAM_FLAG_PREFIXES))
        self.output.configure(state='normal')
        if flags:
            self.output.insert('end', 'Flags encontradas na evidência\n', 'result')
            for flag in flags:
                self.output.insert('end', f'{flag}\n', 'ctf-flag')
            self.output.insert('end', '\n')
            self.insert_terminal_text(text)
        elif 'candidato:' in text:
            self.output.insert('end', 'SAÍDA DA ANÁLISE\n', 'result')
            for line in text.splitlines(keepends=True):
                insert_terminal(self.output, line, 'ctf-flag' if 'candidato:' in line else None)
        else:
            self.output.insert('end', 'SAÍDA DA ANÁLISE\n', 'result')
            self.insert_terminal_text(text)
        self.output.configure(state='disabled')
        self.output.see('1.0')

    def begin(self, *, keep_output=False):
        self.busy = True
        self.stop_event.clear()
        if not keep_output:
            self.clear_solver_result()
            self.output.configure(state='normal')
            self.output.delete('1.0', 'end')
            self.output.configure(state='disabled')
        for button in self.buttons:
            button.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.status.set('Executando…')

    def clear_solver_result(self):
        self.flag_item = None
        self.solver_result = None
        self.flag_value.set('')
        self.flag_card.pack_forget()
        self.analysis_trace = ''
        self.trace_button.configure(state='disabled')

    def show_solve_result(self, result):
        self.solver_result = result
        self.analysis_trace = ctf_autosolve.format_report(result)
        self.trace_button.configure(state='normal')
        if result.get('url'):
            self.url.set(result['url'])
        if result['flags']:
            item = result['flags'][0]
            self.show_flag(item)
            label = 'Flag encontrada' if ctf_autosolve.verdict(result) == 'confirmada' else 'Candidata a flag'
            self.append_output(f'\n{label} · {item["flag"]}\nOrigem · {item["origin"]}\n')
        else:
            self.append_output('\nNenhuma flag encontrada na leitura local.\n')

    def route_evidence(self, title, path):
        if title == 'Capturas':
            self.capture.set(path)
            self.capture_mode.set('Consultas DNS')
            self.display_filter.set('')
        elif title == 'Logs':
            self.log.set(path)
            self.query.set('')
        elif title == 'Codificação':
            try:
                with Path(path).open(encoding='utf-8') as handle:
                    text = handle.read(2_000_001)
            except (OSError, UnicodeError):
                text = ''
            self.operation.set(encoding_operation(path) or 'Base64 → texto')
            self.input_text.delete('1.0', 'end')
            if len(text) <= 2_000_000:
                self.input_text.insert('1.0', text)
        else:
            self.file.set(path)
        self.select_tab(title)

    def show_flag(self, item):
        self.flag_item = item
        self.flag_value.set(item['flag'])
        self.flag_source.set(f'{item["origin"]} · {item["score"]} pontos · confirme no desafio')
        if not self.flag_card.winfo_manager():
            self.flag_card.pack(fill='x', pady=(0, 8), before=self.output)

    def copy_flag(self):
        if self.flag_item:
            try:
                write_text(self, self.flag_item['flag'])
                self.status.set('Flag copiada para a área de transferência.')
            except (OSError, tk.TclError) as exc:
                self.status.set(f'Falha ao copiar: {exc}')

    def plan_run(self, path, *, first=None, hint=None):
        self.begin(keep_output=True)
        self.status.set('Lendo a evidência…')

        def worker():
            def emit(text):
                self.events.put(('log', text.rstrip() + '\n'))

            try:
                result = ctf_autosolve.run_pipeline(
                    path, self.stop_event, first=first, hint=hint, progress=emit, output=emit)
            except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
                emit(f'Falha na leitura: {exc}')
                self.events.put(('done', 1))
            else:
                self.events.put(('plan-complete', result))

        threading.Thread(target=worker, daemon=True).start()

    def append_output(self, text):
        self.output.configure(state='normal')
        self.insert_terminal_text(text)
        self.output.configure(state='disabled')
        self.output.see('end')

    def poll(self):
        self.after_cancel(self.poll_id)
        if self.vm_resume_gate is not None:
            # Display the latest path without queueing an event for every file.
            location = self.vm_location
            if location != self.vm_location_label.cget('text'):
                self.vm_location_label.configure(text=location)
        for _ in range(200):
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'log':
                self.output.configure(state='normal')
                self.insert_terminal_text(value)
                # Bound the visible output without blocking process drainage.
                if int(self.output.index('end-1c').split('.')[0]) > 12000:
                    self.output.delete('1.0', '2001.0')
                self.output.see('end')
                self.output.configure(state='disabled')
            elif kind == 'status':
                if self.vm_resume_gate is not None:
                    self.vm_status = value
                if not self.stop_event.is_set() and (self.vm_resume_gate is None or self.vm_resume_gate.is_set()):
                    self.status.set(value)
            elif kind == 'vm-install':
                self.install_vm_tools(*value)
            elif kind == 'vm-install-done':
                result = self.vm_install_result
                self.vm_install_result = None
                if result is not None:
                    self.status.set(self.vm_status or 'Examinando a VM…')
                    result.put(value)
            elif kind == 'vm-progress':
                if value is None:
                    self.vm_progress.configure(mode='indeterminate', value=0)
                    if self.vm_resume_gate is not None and self.vm_resume_gate.is_set():
                        self.vm_progress.start(100)
                    continue
                if str(self.vm_progress.cget('mode')) == 'indeterminate':
                    self.vm_progress.stop()
                    self.vm_progress.configure(mode='determinate')
                self.vm_progress.configure(value=value)
            elif kind == 'evidence-result':
                self.show_evidence_result(value)
            elif kind == 'ctf-flags':
                if not self.stop_event.is_set():
                    self.show_ctf_flags(value)
            elif kind in ('done', 'plan-complete'):
                local = value if kind == 'plan-complete' else None
                value = 0 if kind == 'plan-complete' else value
                self.busy = False
                self.vm_resume_gate = None
                self.continue_vm_button.pack_forget()
                self.vm_progress.stop()
                self.vm_progress.pack_forget()
                self.vm_location_label.pack_forget()
                for button in self.buttons:
                    button.configure(state='normal')
                self.stop_button.configure(text='Parar', state='disabled')
                self.status.set('Interrompido.' if self.stop_event.is_set() else
                                'Concluído.' if value == 0 else f'Falha ou resultado parcial (código {value}). Leia a saída.')
                extracted = getattr(self, 'pending_extract', None)
                retry = getattr(self, 'retry_after_install', None)
                open_gdb = getattr(self, 'open_gdb_after_install', None)
                self.pending_extract = self.retry_after_install = self.open_gdb_after_install = None
                if value != 0 or self.stop_event.is_set():
                    continue
                if local is not None:
                    self.show_solve_result(local)
                    self.output.see('1.0')
                    if ctf_autosolve.verdict(local) == 'confirmada':
                        self.status.set('Flag encontrada na leitura local. Confira a origem.')
                    else:
                        self.status.set('Leitura concluída. Confira o roteiro no terminal.')
                if extracted and Path(extracted).is_file():
                    self.file.set(extracted)
                    self.after(100, self.inspect_file)
                if retry:
                    self.after(100, lambda args=retry: self.external(lambda: list(args)))
                if open_gdb:
                    self.after(150, lambda selected=open_gdb: self.open_gdb_terminal(selected))
        self.poll_id = self.after(50, self.poll)

    def save(self):
        path = filedialog.asksaveasfilename(parent=self, defaultextension='.txt')
        if path:
            try:
                Path(path).write_text(self.output.get('1.0', 'end-1c'), encoding='utf-8')
                self.status.set(f'Saída salva em {path}')
            except OSError as exc:
                messagebox.showerror('Falha ao salvar', str(exc), parent=self)

    def on_destroy(self, event):
        if event.widget is self:
            self.after_cancel(self.poll_id)
            if self.fit_tab_job is not None:
                self.after_cancel(self.fit_tab_job)
            self.stop_event.set()
            if self.vm_install_result is not None:
                self.vm_install_result.put(None)
            self.examples.close()
            terminal = getattr(self, 'gdb_console_window', None)
            if terminal is not None and terminal.winfo_exists():
                terminal.close()

    def close(self):
        self.solver_result = None
        self.stop_event.set()
        self.after_cancel(self.poll_id)
        self.examples.close()
        self.destroy()
