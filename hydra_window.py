"""Separate Hydra launcher with streamed output and cancellation."""
import queue
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit
import shlex
import shutil
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from terminal_view import configure_terminal, insert_terminal

from sherlock_window import run_process
from ctf_examples import CtfExamples
from ctf_theme import configure_ctf_styles
from ctf_help import HoverTip, hydra_terminal, show_document, with_tip


def build_command(executable, arguments):
    """Parse quoted arguments without invoking a shell."""
    executable = shutil.which(executable.strip() or 'hydra')
    if not executable:
        raise ValueError('Hydra não encontrado. Selecione o executável. No Kali/Debian: sudo apt install hydra')
    return [executable, *(shlex.split(arguments) or ['-h'])]


SERVICES = ('ssh', 'ftp', 'ftps', 'sftp', 'rdp', 'smb', 'mysql', 'postgres',
            'imap', 'imaps', 'pop3', 'pop3s', 'smtp', 'smtps',
            'http-get', 'https-get', 'http-post-form', 'https-post-form')


def form_command(executable, target, service, username, wordlist, port='', tasks='4',
                 delay='1', module='', stop_first=True):
    target, username = target.strip(), username.strip()
    if not target or target.startswith('-') or any(c.isspace() for c in target):
        raise ValueError('Informe um host ou IP, sem protocolo, caminho ou espacos.')
    try:
        ipaddress.ip_address(target)
    except ValueError:
        if len(target) > 253 or not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
                                       for label in target.rstrip('.').split('.')):
            raise ValueError('Host ou IP invalido.')
    if service not in SERVICES or not username or '\n' in username or '\r' in username:
        raise ValueError('Selecione o servico e informe um usuario.')
    words = Path(wordlist).expanduser()
    if not wordlist or not words.is_file() or words.stat().st_size == 0:
        raise ValueError('Selecione uma wordlist existente e nao vazia.')
    try:
        count, pause = int(tasks), int(delay)
        number = int(port) if port.strip() else None
    except ValueError:
        raise ValueError('Porta, conexoes e intervalo devem ser numeros inteiros.')
    if not 1 <= count <= 64 or not 0 <= pause <= 3600 or (number is not None and not 1 <= number <= 65535):
        raise ValueError('Use 1 a 64 conexoes, intervalo de 0 a 3600 s e porta de 1 a 65535.')
    if service.endswith('post-form') and (not module.strip() or '^USER^' not in module or '^PASS^' not in module):
        raise ValueError('Formulario HTTP requer caminho, campos ^USER^ / ^PASS^ e condicao F= ou S= nas opcoes do servico.')
    if service.endswith('post-form') and not re.search(r'(?:^|:)[FS]=.', module):
        raise ValueError('Informe uma condicao F= ou S= para identificar o resultado do login.')
    args = build_command(executable, '')[:1]
    args += ['-l', username, '-P', str(words.resolve()), '-t', str(count), '-W', str(pause), '-v']
    if stop_first:
        args.append('-f')
    if number is not None:
        args += ['-s', str(number)]
    args += [target, service]
    if module.strip():
        args.append(module.strip())
    return args


def save_wordlist(path, text):
    lines = list(dict.fromkeys(line for line in text.splitlines() if line))
    if not lines:
        raise ValueError('Digite pelo menos uma senha, uma por linha.')
    Path(path).write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return len(lines)


def download_command(url, destination):
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Informe uma URL HTTP ou HTTPS direta para um arquivo de texto.')
    wget = shutil.which('wget')
    if not wget:
        raise ValueError('wget nao encontrado. No Kali: sudo apt install wget')
    return [wget, '--timeout=20', '--tries=2', '-O', str(destination), '--', url.strip()]


class HydraWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        configure_ctf_styles(self)
        self.examples = CtfExamples()
        self.title('Hydra · execução independente')
        self.geometry('1000x800')
        self.minsize(850, 700)
        self.events = queue.Queue()
        self.stop_event = threading.Event()
        self.running = False
        self.executable = tk.StringVar(value=shutil.which('hydra') or '')
        self.target = tk.StringVar()
        self.service = tk.StringVar(value='ssh')
        self.username = tk.StringVar()
        self.wordlist = tk.StringVar()
        self.port = tk.StringVar()
        self.tasks = tk.StringVar(value='4')
        self.delay = tk.StringVar(value='1')
        self.module = tk.StringVar()
        self.url = tk.StringVar()
        self.stop_first = tk.BooleanVar(value=True)
        self.download_path = None
        self.download_temp = None
        self.controls = []
        self.status = tk.StringVar(value='Pronto' if self.executable.get() else 'Hydra não encontrado. Selecione o executável. No Kali/Debian: sudo apt install hydra')

        frame = ttk.Frame(self, padding=14)
        frame.pack(fill='both', expand=True)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text='Hydra testa uma lista de senhas num serviço ativo. O exemplo inicia um login local com a conta aluno. Configure o serviço, campos do formulário e marcador de falha.', wraplength=820).grid(
            row=0, column=0, columnspan=3, sticky='w', pady=(0, 10))
        ttk.Label(frame, text='Executável Hydra').grid(row=1, column=0, sticky='w', padx=(0, 8))
        self.exe_entry = ttk.Entry(frame, textvariable=self.executable)
        self.exe_entry.grid(row=1, column=1, sticky='ew')
        self.browse_button = ttk.Button(frame, text='Selecionar…', command=self.browse)
        self.browse_button.grid(row=1, column=2, padx=(8, 0))
        rows = [
            ('Alvo (host ou IP)', self.target), ('Usuario', self.username),
            ('Wordlist de senhas', self.wordlist), ('Porta (vazio = padrao)', self.port),
            ('Conexoes paralelas (1-64)', self.tasks), ('Intervalo por conexao (segundos)', self.delay),
            ('Opcoes do servico / formulario', self.module), ('URL da wordlist (texto direto)', self.url)]
        for row, (label, variable) in enumerate(rows, start=2):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky='w', padx=(0, 8))
            entry = ttk.Entry(frame, textvariable=variable)
            entry.grid(row=row, column=1, sticky='ew', pady=3)
            self.controls.append(entry)
        for row, label, command, tip in (
            (4, 'Selecionar...', self.browse_words, 'Seleciona um arquivo local para usar como lista de palavras.'),
            (9, 'Baixar com wget', self.download, 'Baixa a lista de palavras da URL preenchida.'),
        ):
            button = ttk.Button(frame, text=label, style='Accent.TButton' if row == 9 else 'Brute.TButton', command=command)
            button.grid(row=row, column=2, padx=(8, 0))
            HoverTip(button, tip)
            self.controls.append(button)
        ttk.Label(frame, text='Servico').grid(row=10, column=0, sticky='w')
        self.service_box = ttk.Combobox(frame, textvariable=self.service, values=SERVICES, state='readonly')
        self.service_box.grid(row=10, column=1, sticky='ew', pady=3)
        create = ttk.Button(frame, text='Criar wordlist...', style='Brute.TButton', command=self.create_words)
        create.grid(row=10, column=2, padx=(8, 0))
        check = ttk.Checkbutton(frame, text='Parar ao encontrar uma senha valida', variable=self.stop_first)
        check.grid(row=11, column=0, columnspan=3, sticky='w')
        self.controls += [self.exe_entry, self.browse_button, create, check]
        ttk.Label(frame, text='Mais conexoes podem causar bloqueios ou erros. HTTP POST requer campos e condicao do formulario.',
                  wraplength=850).grid(row=12, column=0, columnspan=3, sticky='w', pady=4)
        bar = ttk.Frame(frame)
        bar.grid(row=13, column=0, columnspan=3, sticky='ew', pady=6)
        self.start_button = ttk.Button(bar, text='Iniciar teste', style='Start.TButton', command=self.start)
        self.start_button.pack(side='left')
        self.controls.append(self.start_button)
        self.stop_button = ttk.Button(bar, text='Parar', style='Stop.TButton', command=self.stop, state='disabled')
        self.stop_button.pack(side='left', padx=6)
        help_button = ttk.Button(bar, text='Ajuda do servico', command=self.help_service)
        help_button.pack(side='left')
        self.controls.append(help_button)
        example = ttk.Button(bar,text='Carregar exemplo',style='CtfExample.TButton',command=self.load_example)
        example.pack(side='left',padx=6)
        clear = ttk.Button(bar,text='Limpar exemplo',style='CtfInfo.TButton',command=self.clear_example)
        clear.pack(side='left')
        self.controls.extend((example,clear))
        self.output = ScrolledText(frame, wrap='word', state='disabled', height=10)
        configure_terminal(self.output)
        self.output.grid(row=14, column=0, columnspan=3, sticky='nsew')
        frame.rowconfigure(14, weight=1)
        ttk.Label(frame, textvariable=self.status, wraplength=850).grid(
            row=15, column=0, columnspan=3, sticky='w', pady=(8, 0))
        extra = ttk.Frame(frame)
        extra.grid(row=16,column=0,columnspan=3,sticky='ew',pady=6)
        guide = ttk.Button(extra,text='Como usar no CTF',style='CtfExample.TButton',command=self.show_help)
        guide.pack(side='left')
        code = ttk.Button(extra,text='Ver comando / código',style='CtfRun.TButton',command=self.show_code)
        code.pack(side='left',padx=8)
        HoverTip(self.browse_button, 'Seleciona o executável do Hydra.')
        HoverTip(create, 'Abre o editor para criar uma lista de palavras.')
        HoverTip(check, 'Encerra o teste assim que uma senha válida for encontrada.')
        HoverTip(self.stop_button, 'Solicita a interrupção do teste atual.')
        HoverTip(help_button, 'Mostra como preencher as opções do serviço selecionado.')
        HoverTip(guide,'Hydra: guia para testar candidatas contra o login do laboratório.')
        HoverTip(code,'Mostra o comando hydra com o host, usuário, lista, porta e opções atuais.')
        HoverTip(self.start_button,'Hydra envia as tentativas ao serviço de laboratório selecionado.')
        HoverTip(example,'Inicia um formulário local e preenche o exemplo de HTTP POST com quatro senhas.')
        HoverTip(clear,'Limpa os campos e encerra o servidor do exemplo.')
        self.protocol('WM_DELETE_WINDOW', self.close)
        self.bind('<Destroy>', self.on_destroy, add='+')
        self.poll_id = self.after(100, self.poll)

    def show_help(self):
        return show_document(self,'Hydra no CTF','Ferramenta: Hydra, para testar uma lista contra um serviço ativo.',
            '1. No desafio Login de laboratório, extraia hydra-lab.zip e execute python3 lab.py no Kali. '
            'Carregar exemplo inicia um formulário local automaticamente.\n'
            '2. Alvo recebe só o IP/host. Use 127.0.0.1 para um serviço no mesmo Kali. A porta vem do laboratório; o exemplo preenche a sua.\n'
            '3. Digite aluno no Usuário e selecione senhas.txt como Wordlist. Selecione o serviço http-post-form.\n'
            '4. Em Opções do serviço, use /login:user=^USER^&pass=^PASS^:F=LOGIN_INVALIDO. /login é a rota, '
            'user e pass são os campos. Hydra substitui ^USER^ e ^PASS^ por cada tentativa; F identifica o texto de falha.\n'
            '5. Comece com uma conexão e clique em Iniciar teste. Procure password: na saída. No exemplo, a senha aceita é rede2026.\n'
            '6. Para a missão do site, envie CTF{rede2026}. Para outra missão, use a senha que você encontrou.\n'
            '7. Limpar exemplo encerra o formulário de treino. Ver comando / código oferece a mesma configuração para o terminal.')

    def show_code(self):
        return show_document(self,'Hydra no terminal',
            'O comando usa os campos atuais. -l escolhe o usuário, -P a lista, -s a porta, -t as conexões, '
            '-W a espera entre conexões e -f para no primeiro resultado. O formulário de exemplo permanece ativo enquanto esta janela estiver aberta.',
            hydra_terminal(self.target.get(),self.service.get(),self.username.get(),self.wordlist.get(),
                           self.port.get(),self.tasks.get(),self.delay.get(),self.module.get(),self.stop_first.get()))

    def load_example(self):
        if self.running:
            return
        try:
            files = self.examples.files()
            port = self.examples.start()
            self.target.set('127.0.0.1')
            self.username.set('aluno')
            self.wordlist.set(str(files/'senhas.txt'))
            self.port.set(str(port))
            self.tasks.set('1'); self.delay.set('1')
            self.service.set('http-post-form')
            self.module.set('/login:user=^USER^&pass=^PASS^:F=LOGIN_INVALIDO')
            self.stop_first.set(True)
            self.output.configure(state='normal'); self.output.delete('1.0','end'); self.output.configure(state='disabled')
            self.append(f'1. Um login local foi iniciado em 127.0.0.1:{port}.\n'
                        '2. Clique em Iniciar teste. O Hydra testará quatro senhas para aluno.\n'
                        '3. Procure password: rede2026 na saída. No CTF, a flag é CTF{rede2026}.\n'
                        '4. ^USER^ e ^PASS^ são substituídos pela conta e cada candidata. F=LOGIN_INVALIDO indica falha.\n'
                        '5. Limpar exemplo remove os campos e encerra o login de treino.\n')
            self.status.set('Exemplo carregado. Clique em Iniciar teste.')
        except OSError as exc:
            messagebox.showerror('Exemplo Hydra',str(exc),parent=self)

    def clear_example(self):
        if self.running:
            return
        for variable in (self.target,self.username,self.wordlist,self.port,self.module,self.url):
            variable.set('')
        self.examples.close()
        self.output.configure(state='normal'); self.output.delete('1.0','end'); self.output.configure(state='disabled')
        self.status.set('Campos limpos. Carregar exemplo continua disponível.')

    def browse(self):
        path = filedialog.askopenfilename(parent=self, title='Selecione o executável Hydra')
        if path:
            self.executable.set(path)

    def append(self, text):
        self.output.configure(state='normal')
        insert_terminal(self.output, text)
        self.output.see('end')
        self.output.configure(state='disabled')

    def browse_words(self):
        path = filedialog.askopenfilename(parent=self, title='Selecione a wordlist de senhas')
        if path:
            self.wordlist.set(path)

    def create_words(self):
        editor = tk.Toplevel(self)
        editor.title('Criar wordlist - uma senha por linha')
        editor.geometry('560x420')
        text = ScrolledText(editor, wrap='none')
        text.pack(fill='both', expand=True, padx=10, pady=10)

        def save():
            if self.running:
                return
            path = filedialog.asksaveasfilename(parent=editor, defaultextension='.txt', title='Salvar wordlist')
            if not path:
                return
            try:
                count = save_wordlist(path, text.get('1.0', 'end-1c'))
            except (OSError, ValueError) as exc:
                messagebox.showerror('Wordlist', str(exc), parent=editor)
                return
            self.wordlist.set(path)
            self.status.set(f'Wordlist salva: {count} senhas sem duplicatas.')
            editor.title(f'Wordlist salva - {count} senhas')
        with_tip(ttk.Button(editor, text='Salvar e selecionar', style='Start.TButton', command=save),
                 'Salva a lista como TXT e seleciona o arquivo para o teste.').pack(pady=(0, 10))

    def launch(self, args, tool='Hydra'):
        self.running = True
        self.stop_event.clear()
        for widget in self.controls:
            widget.configure(state='disabled')
        self.service_box.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.status.set(tool + ' em execucao...')
        self.append('\nIniciando ' + tool + '...\n')
        threading.Thread(target=run_process, args=(args, self.stop_event, self.events, tool), daemon=True).start()

    def start(self):
        if self.running:
            return
        try:
            args = form_command(self.executable.get(), self.target.get(), self.service.get(),
                                self.username.get(), self.wordlist.get(), self.port.get(),
                                self.tasks.get(), self.delay.get(), self.module.get(), self.stop_first.get())
        except (OSError, ValueError) as exc:
            messagebox.showerror('Hydra', str(exc), parent=self)
            return
        self.launch(args)

    def help_service(self):
        if self.running:
            return
        try:
            args = build_command(self.executable.get(), '')[:1] + ['-U', self.service.get()]
        except ValueError as exc:
            messagebox.showerror('Hydra', str(exc), parent=self)
            return
        self.launch(args)

    def download(self):
        if self.running:
            return
        path = filedialog.asksaveasfilename(parent=self, defaultextension='.txt', title='Baixar wordlist para')
        if not path:
            return
        import tempfile
        try:
            # Keep an existing destination intact if download fails or is cancelled.
            args = download_command(self.url.get(), path)
            with tempfile.NamedTemporaryFile(dir=Path(path).parent, prefix='.cyberpm-', delete=False) as temp:
                partial = Path(temp.name)
            args[args.index('-O') + 1] = str(partial)
        except (OSError, ValueError) as exc:
            messagebox.showerror('Wordlist', str(exc), parent=self)
            return
        self.download_path, self.download_temp = Path(path), partial
        self.launch(args, 'wget')

    def stop(self):
        if self.running:
            self.stop_event.set()
            self.status.set('Interrompendo Hydra…')

    def poll(self):
        for _ in range(200):
            try:
                kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'log':
                self.append(value)
            else:
                self.running = False
                for widget in self.controls:
                    widget.configure(state='normal')
                self.service_box.configure(state='readonly')
                self.stop_button.configure(state='disabled')
                if self.download_temp is not None:
                    try:
                        if value == 0 and not self.stop_event.is_set() and self.download_temp.stat().st_size:
                            self.download_temp.replace(self.download_path)
                            self.wordlist.set(str(self.download_path))
                            self.append('Wordlist baixada e selecionada. Clique em Iniciar teste.\n')
                        elif value == 0 and not self.stop_event.is_set():
                            value = None
                            self.append('Download vazio; selecao anterior preservada.\n')
                    except OSError as exc:
                        value = None
                        self.append(f'Falha ao salvar wordlist: {exc}\n')
                    finally:
                        self.download_temp.unlink(missing_ok=True)
                        self.download_path = self.download_temp = None
                self.status.set('Interrompido' if self.stop_event.is_set() else
                                'Falha ao executar' if value is None else f'Encerrado (código {value})')
        self.poll_id = self.after(100, self.poll)

    def on_destroy(self, event):
        if event.widget is self:
            self.after_cancel(self.poll_id)
            self.stop_event.set()
            self.examples.close()

    def close(self):
        self.examples.close()
        self.stop()
        if self.running:
            self.status.set('Aguardando processo encerrar para fechar...')
            self.after(100, self.close)
            return
        self.after_cancel(self.poll_id)
        self.destroy()
