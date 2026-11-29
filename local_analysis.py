"""Run defensive checks against user-selected local artifacts."""
import hashlib
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading
import tkinter as tk
import zipfile
from tkinter import filedialog, scrolledtext, ttk
from terminal_view import configure_terminal, insert_terminal

PROJECT_TOOLS = (
    ('Semgrep', 'semgrep'),
    ('Gitleaks', 'gitleaks'),
    ('Checkov', 'checkov'),
    ('OSV-Scanner', 'osv-scanner'),
    ('Syft', 'syft'),
    ('Grype', 'grype'),
)


def choose_local_target(parent, kind):
    if kind == 'APK':
        return filedialog.askopenfilename(parent=parent, title='Selecionar APK',
                                          filetypes=[('APK Android', '*.apk')])
    return filedialog.askdirectory(parent=parent, title='Selecionar pasta de código', mustexist=True)


def analysis_args(tool, path, rules='auto'):
    return {
        'semgrep': ['scan', '--metrics=off', '--json', '--config', rules, path],
        'gitleaks': ['dir', '--redact=100', '--no-banner', '--no-color', '--verbose', path],
        'checkov': ['--directory', path, '--framework', 'terraform,kubernetes,dockerfile',
                    '--skip-download', '--output', 'json'],
        'osv-scanner': ['scan', 'source', '--format', 'json', '--recursive', path],
        'syft': ['scan', 'dir:' + path, '-o', 'cyclonedx-json'],
        'grype': ['sbom:' + path, '-o', 'json'],
    }[tool]


def run_project(path, emit):
    sbom = ''
    incomplete = False
    with tempfile.TemporaryDirectory(prefix='cyberpm-local-') as directory:
        for label, tool in PROJECT_TOOLS:
            emit('running', label)
            executable = shutil.which(tool)
            if not executable:
                emit('warning', f'{label} indisponível no PATH.')
                incomplete = True
                continue
            source = str(path)
            try:
                if tool == 'grype':
                    if not sbom:
                        emit('warning', 'Grype ignorado porque o Syft não gerou um SBOM.')
                        incomplete = True
                        continue
                    sbom_path = Path(directory) / 'inventario.cdx.json'
                    sbom_path.write_text(sbom, encoding='utf-8')
                    source = str(sbom_path)
                result = subprocess.run([executable, *analysis_args(tool, source)],
                                        stdin=subprocess.DEVNULL, capture_output=True,
                                        encoding='utf-8', errors='replace', timeout=300)
            except subprocess.TimeoutExpired:
                emit('warning', f'{label} excedeu o limite de 300 segundos.')
                incomplete = True
                continue
            except OSError as error:
                emit('warning', f'Falha no {label}. {error}')
                incomplete = True
                continue
            output = '\n'.join(part for part in (result.stdout, result.stderr) if part.strip())
            if output:
                emit('output', output)
            if result.returncode:
                emit('warning', f'{label} encerrou com código {result.returncode}. Consulte a saída.')
                incomplete = True
            elif tool == 'syft':
                sbom = result.stdout
    return sbom, incomplete


def apk_report(path):
    with path.open('rb') as stream, zipfile.ZipFile(stream) as archive:
        entries = [item.filename for item in archive.infolist() if not item.is_dir()]
        if 'AndroidManifest.xml' not in entries:
            raise ValueError('O pacote não contém AndroidManifest.xml.')
        dex = sorted(name for name in entries if '/' not in name and name.startswith('classes') and name.endswith('.dex'))
        abis = sorted({name.split('/')[1] for name in entries
                       if name.startswith('lib/') and name.count('/') >= 2 and name.endswith('.so')})
        stream.seek(0)
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()

    lines = [f'APK {path.name}', f'SHA-256 {digest}', f'Arquivos no pacote {len(entries)}',
             'DEX ' + (', '.join(dex) or 'nenhum'),
             'Arquiteturas nativas ' + (', '.join(abis) or 'nenhuma')]
    aapt = shutil.which('aapt') or shutil.which('aapt2')
    if not aapt:
        lines.append('\nInstale aapt ou aapt2 para ler o manifesto e as permissões.')
        return '\n'.join(lines)
    try:
        manifest = subprocess.run([aapt, 'dump', 'badging', str(path)], stdin=subprocess.DEVNULL,
                                  capture_output=True, encoding='utf-8', errors='replace', timeout=20)
    except (OSError, subprocess.TimeoutExpired) as error:
        lines.append(f'\nManifesto indisponível. {error}')
    else:
        if manifest.returncode == 0:
            lines.extend(('', 'Manifesto e permissões', manifest.stdout.strip()))
        else:
            lines.extend(('', 'Falha ao ler o manifesto.', manifest.stderr.strip()))
    return '\n'.join(lines)


class LocalAnalysisWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title('CyberPM — Análise local')
        self.geometry('920x640')
        self.protocol('WM_DELETE_WINDOW', self.withdraw)
        self.run_results = queue.Queue()
        self.busy = False
        self.sbom = ''

        controls = ttk.Frame(self, padding=12)
        controls.pack(fill='x')
        controls.columnconfigure(1, weight=1)
        self.kind = tk.StringVar(self, value='Pasta de código')
        self.target = tk.StringVar(self)
        self.mode = ttk.Combobox(controls, textvariable=self.kind, state='readonly', width=16,
                                 values=('Pasta de código', 'APK'))
        self.mode.grid(row=0, column=0, padx=(0, 8))
        self.mode.bind('<<ComboboxSelected>>', lambda event: self.target.set(''))
        self.entry = ttk.Entry(controls, textvariable=self.target)
        self.entry.grid(row=0, column=1, sticky='ew')
        self.entry.bind('<Return>', lambda event: self.start())
        self.choose_button = ttk.Button(controls, text='Selecionar…', command=self.choose_target)
        self.choose_button.grid(row=0, column=2, padx=8)
        self.start_button = ttk.Button(controls, text='▶ Iniciar', command=self.start)
        self.start_button.grid(row=0, column=3)
        self.save_button = ttk.Button(controls, text='Salvar SBOM…', command=self.save_sbom, state='disabled')
        self.save_button.grid(row=1, column=3, pady=(8, 0))

        self.status = tk.StringVar(self, value='Selecione o APK ou a pasta de código.')
        ttk.Label(self, textvariable=self.status, padding=(12, 0, 12, 8)).pack(fill='x')
        self.output = scrolledtext.ScrolledText(self, wrap='word', state='disabled')
        configure_terminal(self.output)
        self.output.pack(fill='both', expand=True, padx=12, pady=(0, 12))

    def choose_target(self):
        selected = choose_local_target(self, self.kind.get())
        if selected:
            self.target.set(selected)

    def start(self, target=None, kind=None):
        if self.busy:
            return
        if target is not None:
            self.target.set(target)
            self.kind.set(kind)
        selected = self.target.get().strip()
        apk = self.kind.get() == 'APK'
        path = Path(selected).expanduser().absolute()
        valid = path.is_file() and path.suffix.lower() == '.apk' if apk else path.is_dir()
        if not selected or not valid:
            self.status.set('Selecione um arquivo APK válido.' if apk else 'Selecione uma pasta existente.')
            return

        self.busy = True
        self.sbom = ''
        for widget in (self.mode, self.entry, self.choose_button, self.start_button, self.save_button):
            widget.state(['disabled'])
        self.status.set('Iniciando análise…')
        self.output.configure(state='normal')
        self.output.delete('1.0', 'end')
        self.output.configure(state='disabled')
        self.append_output(f'Alvo: {path}\n', 'result')
        threading.Thread(target=self.run, args=(path, apk), daemon=True).start()
        self.after(150, self.poll_result)

    def run(self, path, apk):
        def emit(event, value):
            self.run_results.put((event, value))

        try:
            if apk:
                emit('running', 'Inspeção do APK')
                emit('output', apk_report(path))
                sbom, status = '', 'Análise do APK concluída.'
            else:
                sbom, incomplete = run_project(path, emit)
                status = 'Análise concluída. Consulte os avisos.' if incomplete else 'Análise concluída.'
        except (OSError, ValueError, zipfile.BadZipFile) as error:
            sbom, status = '', f'Falha na análise. {error}'
            emit('warning', status)
        emit('done', (sbom, status))

    def append_output(self, text, tag=None):
        self.output.configure(state='normal')
        insert_terminal(self.output, text, tag)
        self.output.configure(state='disabled')
        self.output.see('end')

    def poll_result(self):
        while True:
            try:
                event, value = self.run_results.get_nowait()
            except queue.Empty:
                self.after(150, self.poll_result)
                return
            if event == 'done':
                self.sbom, status = value
                self.status.set(status)
                self.append_output(f'\n{status}\n', 'result')
                self.busy = False
                for widget in (self.mode, self.entry, self.choose_button, self.start_button):
                    widget.state(['!disabled'])
                if self.sbom:
                    self.save_button.state(['!disabled'])
                return
            if event == 'running':
                self.status.set(f'Executando {value}…')
                self.append_output(f'\n{value}\n', 'result')
            else:
                self.append_output(value.rstrip() + '\n', 'warning' if event == 'warning' else None)

    def save_sbom(self):
        path = filedialog.asksaveasfilename(parent=self, initialfile='inventario.cdx.json', defaultextension='.json')
        if path:
            try:
                Path(path).write_text(self.sbom, encoding='utf-8')
                self.status.set(f'SBOM salvo em {path}')
            except OSError as error:
                self.status.set(f'Falha ao salvar o SBOM. {error}')
