"""Optional import of external evidence, URLs and lab packages."""
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText
from terminal_view import configure_terminal
import webbrowser
import zipfile

from ctf_help import HoverTip, shell_command, show_document, with_tip
from ctf_importer import import_ctf_lab_results, import_package, write_template, zip_requires_password
from ctf_theme import configure_ctf_styles
from ctf_tools import FLAG_PATTERN, local_evidence_guide, target_url
def request_zip_password(parent, path):
    if not Path(path).is_file() or not zip_requires_password(path):
        return True, None
    password = simpledialog.askstring('ZIP protegido', f'Informe a senha de {Path(path).name}.',
                                      parent=parent, show='•')
    return password is not None, password


def preferred_evidence_file(files, guides):
    priority = {'Capturas': 0, 'Logs': 1, 'Codificação': 2}
    return min(files, key=lambda key: (priority.get(guides[files[key]][0], 3),
                                       files[key].name.lower() in ('readme', 'readme.md', 'readme.txt', 'enunciado.md', 'enunciado.txt', 'ctf.json')))


def import_workflow(info):
    lines = []
    for path, (tool, _, steps) in info['guides'].items():
        lines.append(f'{path.relative_to(info["root"])} → {tool}\n{steps}')
    if info['url']:
        lines.append(f'{info["url"]} → Web e sessão\n'
                     'Selecione Resposta e cabeçalhos e clique em Executar para ler a resposta.')
    return '\n\n'.join(lines)


class ImportCtfWindow(tk.Toplevel):
    def __init__(self, parent, open_file, use_url, *, open_evidence=None, route_import=None):
        super().__init__(parent)
        configure_ctf_styles(self)
        self.title('Importação de CTF · evidências e laboratório')
        self.geometry('1020x800')
        self.minsize(760,620)
        self.open_file = open_file
        self.open_evidence = open_evidence or open_file
        self.use_url = use_url
        self.route_import = route_import
        self.events = queue.Queue()
        self.stop = threading.Event()
        self.busy = False
        self.info = None
        self.files = {}
        frame = ttk.Frame(self,padding=12)
        frame.pack(fill='both',expand=True)
        ttk.Label(frame, text='Selecione um arquivo, ZIP ou pasta. O CyberPM lê o enunciado do pacote '
                  'e sugere a ferramenta para cada evidência.', wraplength=710).pack(anchor='w', pady=(0, 8))
        self.source = tk.StringVar()
        row = ttk.Frame(frame)
        row.pack(fill='x')
        self.source_entry = ttk.Entry(row,textvariable=self.source)
        self.source_entry.pack(side='left',fill='x',expand=True)
        self.source_entry.bind('<Return>', lambda _event: self.start())
        with_tip(ttk.Button(row,text='Arquivo ou ZIP…',style='CtfInfo.TButton',command=self.browse_file), 'Seleciona um arquivo de evidência ou um pacote ZIP.').pack(side='left',padx=6)
        with_tip(ttk.Button(row,text='Pasta…',style='CtfInfo.TButton',command=self.browse_folder), 'Seleciona uma pasta com as evidências do desafio.').pack(side='left')
        bar = ttk.Frame(frame)
        bar.pack(fill='x',pady=7)
        self.import_button = with_tip(ttk.Button(bar,text='Importar / abrir',style='CtfRun.TButton',command=self.start), 'Importa a origem escolhida e lista as evidências disponíveis.')
        self.import_button.pack(side='left')
        self.stop_button = with_tip(ttk.Button(bar,text='Parar',style='CtfStop.TButton',command=self.stop.set,state='disabled'), 'Solicita a interrupção da importação em andamento.')
        self.stop_button.pack(side='left',padx=8)
        ttk.Label(bar,text='Limite de extração (MiB)').pack(side='left')
        self.limit = tk.StringVar(value='512')
        ttk.Entry(bar,textvariable=self.limit,width=7).pack(side='left',padx=6)
        with_tip(ttk.Button(bar,text='Criar ZIP modelo…',style='CtfExample.TButton',command=self.template), 'Grava um ZIP de exemplo com a estrutura aceita pelo importador.').pack(side='left')
        self.status = tk.StringVar(value='Escolha os arquivos ou informe uma URL abaixo.')
        ttk.Label(frame,textvariable=self.status,wraplength=960).pack(anchor='w',pady=5)
        files_frame = ttk.Frame(frame)
        files_frame.pack(fill='x')
        self.tree = ttk.Treeview(files_frame,columns=('size','tool'),height=6)
        self.tree.heading('#0',text='Arquivos disponíveis')
        self.tree.heading('size',text='Bytes')
        self.tree.column('size',width=100,stretch=False)
        self.tree.heading('tool',text='Aba sugerida')
        self.tree.column('tool',width=130,stretch=False)
        self.tree.pack(side='left',fill='x',expand=True)
        scroll = ttk.Scrollbar(files_frame,orient='vertical',command=self.tree.yview)
        scroll.pack(side='right',fill='y')
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind('<<TreeviewSelect>>',self.selected)
        self.tree.bind('<Double-1>',self.open_selected_row)
        tool_bar = ttk.Frame(frame)
        tool_bar.pack(fill='x',pady=7)
        self.tool = tk.StringVar(value='Arquivos')
        ttk.Label(tool_bar,text='Abrir seleção em').pack(side='left',padx=(0,8))
        ttk.Combobox(tool_bar,textvariable=self.tool,state='readonly',width=23,values=[
            'Capturas','Arquivos','Logs','Codificação','John · hashes','John · wordlist','Hydra · wordlist']).pack(side='left')
        self.open_selected_button = ttk.Button(tool_bar, text='Abrir evidência', style='CtfRun.TButton',
                                               command=self.send_file, state='disabled')
        self.open_selected_button.pack(side='left', padx=8)
        self.setup_button = with_tip(ttk.Button(tool_bar, text='Preparação da VM', style='CtfInfo.TButton',
                                       command=self.commands, state='disabled'), 'Mostra as instruções de preparação da VM da evidência selecionada.')
        self.setup_button.pack(side='left')
        HoverTip(self.open_selected_button, 'Abre o arquivo selecionado na aba indicada.')
        self.document = ScrolledText(frame,height=12,wrap='word',state='disabled')
        configure_terminal(self.document)
        self.document.tag_configure('flag', foreground='#103d23', background='#baf3cb',
                                    font=('TkFixedFont', 13, 'bold'), spacing1=5, spacing3=5)
        self.document.pack(fill='both',expand=True,pady=6)
        url_bar = ttk.Frame(frame)
        url_bar.pack(fill='x')
        self.url = tk.StringVar()
        ttk.Label(url_bar,text='URL do laboratório').pack(side='left',padx=(0,7))
        ttk.Entry(url_bar,textvariable=self.url).pack(side='left',fill='x',expand=True)
        with_tip(ttk.Button(url_bar,text='Usar URL em Web e sessão',style='CtfRun.TButton',command=self.send_url), 'Preenche a URL do laboratório na aba Web e sessão.').pack(side='left',padx=7)
        with_tip(ttk.Button(url_bar,text='Abrir no navegador',style='CtfInfo.TButton',command=self.open_browser), 'Abre a URL do laboratório no navegador padrão.').pack(side='left')
        with_tip(ttk.Button(url_bar,text='Catálogo do CTF Lab',style='CtfInfo.TButton',
                   command=self.start_ctf_lab_import), 'Carrega o catálogo de desafios do CTF Lab.').pack(side='left',padx=7)
        self.poll_id = self.after(100,self.poll)
        self.protocol('WM_DELETE_WINDOW',self.close)
        self.bind('<Destroy>',self.on_destroy,add='+')

    def browse_file(self):
        path = filedialog.askopenfilename(parent=self, title='Escolha uma evidência ou pacote ZIP')
        if path:
            self.source.set(path)

    def browse_folder(self):
        path = filedialog.askdirectory(parent=self, title='Escolha a pasta do laboratório')
        if path:
            self.source.set(path)

    def start(self):
        if self.busy:
            return
        if self.source.get().strip().lower().startswith(('http://', 'https://')):
            self.url.set(self.source.get().strip())
            self.send_url()
            return
        try:
            source = Path(self.source.get()).expanduser().resolve(strict=True)
            if not self.source.get().strip():
                raise ValueError('Selecione um arquivo ou pasta.')
            limit = int(self.limit.get())
            if limit<=0:
                raise ValueError('Informe um limite positivo em MiB.')
            proceed, password = request_zip_password(self, source)
            if not proceed:
                self.status.set('Importação cancelada.')
                return
        except (OSError,ValueError,zipfile.BadZipFile) as exc:
            messagebox.showerror('Confira a origem',str(exc),parent=self)
            return
        is_zip = source.suffix.lower() == '.zip'
        self.busy = True
        self.stop.clear()
        self.import_button.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.status.set('Importando arquivos. O CyberPM extrai ZIPs automaticamente.')
        def worker():
            try:
                archive = source.is_file() and (is_zip or zipfile.is_zipfile(source))
                is_package = archive or source.is_dir()
                if is_package:
                    info = import_package(source,limit_mib=limit,stop=self.stop,zip_password=password)
                else:
                    info = {'root':source.parent,'title':source.name,'description':'Evidência individual selecionada.',
                            'instructions':'Escolha a ferramenta e clique em Usar arquivo na ferramenta.',
                            'readme':'','url':'','setup':[],'files':[source]}
                info['extraction_note'] = (
                    'ZIP extraído pelo CyberPM. Não precisa descompactar manualmente.'
                    if archive else 'Evidência pronta. Não precisa extrair um ZIP.')
                info['analysis_source'] = info['root'] if is_package else source
                info['guides'] = {}
                for path in info['files']:
                    if self.stop.is_set():
                        break
                    info['guides'][path] = local_evidence_guide(path)
                if not self.stop.is_set():
                    self.events.put(('ready', info))
                else:
                    self.events.put(('error', 'Importação interrompida.'))
            except (OSError,ValueError,zipfile.BadZipFile,RuntimeError) as exc:
                self.events.put(('error',str(exc)))
        threading.Thread(target=worker,daemon=True).start()

    def start_ctf_lab_import(self):
        if self.busy:
            return
        self.busy = True
        self.stop.clear()
        self.import_button.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.status.set('Carregando o catálogo de resultados do CTF Lab…')

        def worker():
            try:
                results = import_ctf_lab_results()
                if self.stop.is_set():
                    raise InterruptedError('Importação interrompida.')
                self.events.put(('flags', results))
            except (OSError, ValueError) as exc:
                self.events.put(('error', str(exc)))

        threading.Thread(target=worker,daemon=True).start()

    def display_ctf_lab_results(self, results):
        self.info = None
        self.files.clear()
        self.tree.delete(*self.tree.get_children())
        self.document.configure(state='normal')
        self.document.delete('1.0','end')
        self.document.insert('end', 'CTF Lab · Respostas publicadas pelo laboratório\n\n')
        for result in results:
            self.document.insert('end', f"{result['title']} · {result['category']}\n")
            self.document.insert('end', f"FLAG  {result['flag']}\n", 'flag')
            self.document.insert('end', result['explanation']+'\n\n')
        self.document.configure(state='disabled')
        self.document.see('1.0')
        self.status.set(f"{len(results)} flags importadas. Consulte os resultados destacados abaixo.")

    def display(self, info):
        self.info = info
        self.setup_button.state(['!disabled'])
        self.open_selected_button.state(['disabled'])
        if 'guides' not in info:
            info['guides'] = {path: local_evidence_guide(path) for path in info['files']}
        self.tree.delete(*self.tree.get_children())
        self.files = {}
        for index,path in enumerate(info['files']):
            key = str(index)
            self.files[key] = path
            try:
                name = str(path.relative_to(info['root']))
            except ValueError:
                name = path.name
            self.tree.insert('', 'end',iid=key,text=name,
                             values=(path.stat().st_size, info['guides'][path][0]))
        text = info['title']+'\n\n'+info['description']+'\n\n'+info['instructions']
        if info.get('extraction_note'):
            text = info['extraction_note'] + '\n\n' + text
        if info['readme']:
            text += '\n\nENUNCIADO / README\n'+info['readme']
        text += '\n\nPasta do laboratório\n'+str(info['root'])
        workflow = import_workflow(info)
        if workflow:
            text = 'Roteiro de ferramentas\n\n' + workflow + '\n\n' + text
        self.document.configure(state='normal')
        self.document.delete('1.0','end')
        self.document.insert('end',text)
        for match in FLAG_PATTERN.finditer(text):
            before = text[:match.start()]
            after = text[:match.end()]
            start = f'{before.count(chr(10))+1}.{len(before.rsplit(chr(10),1)[-1])}'
            end = f'{after.count(chr(10))+1}.{len(after.rsplit(chr(10),1)[-1])}'
            self.document.tag_add('flag',start,end)
        self.document.configure(state='disabled')
        self.url.set(info['url'])
        self.status.set(f'{len(self.files)} arquivos disponíveis.')
        if self.files:
            preferred = preferred_evidence_file(self.files, info['guides'])
            path = self.files[preferred]
            tool, _, _ = info['guides'][path]
            self.tree.selection_set(preferred)
            self.selected()
            if self.route_import is not None:
                self.route_import(info, str(path))
            else:
                self.open_evidence(tool, str(path))
        elif info['url']:
            if self.route_import is not None:
                self.status.set('O pacote fornece uma URL. Importe uma captura, resposta salva ou log para análise local.')
            else:
                self.use_url(info['url'])

    def selected(self, event=None):
        selection = self.tree.selection()
        self.open_selected_button.state(['!disabled' if selection else 'disabled'])
        if not selection:
            return
        path = self.files[selection[0]]
        self.tool.set(self.info['guides'][path][0])

    def send_file(self):
        selection = self.tree.selection()
        if not selection:
            self.status.set('Selecione um arquivo da lista primeiro.')
            return
        tool = self.tool.get()
        path = self.files[selection[0]]
        if tool in ('Capturas', 'Logs', 'Arquivos', 'Codificação'):
            self.open_evidence(tool, str(path))
        else:
            self.open_file(tool, str(path))

    def open_selected_row(self, event):
        row = self.tree.identify_row(event.y)
        if row in self.files:
            self.tree.selection_set(row)
            self.selected()
            self.send_file()

    def send_url(self):
        try:
            url = target_url(self.url.get())
        except ValueError as exc:
            messagebox.showerror('URL inválida',str(exc),parent=self)
            return
        self.use_url(url)

    def open_browser(self):
        try:
            url = target_url(self.url.get())
        except ValueError as exc:
            messagebox.showerror('URL inválida', str(exc), parent=self)
            return
        webbrowser.open(url)

    def commands(self):
        if self.info is None:
            self.status.set('Importe o pacote ou selecione uma pasta primeiro.')
            return
        text = shell_command(['cd',str(self.info['root'])])+'\n'
        text += '\n'.join(self.info['setup']) if self.info['setup'] else '# Consulte o README acima para preparar este laboratório.'
        show_document(self,'Preparação do laboratório','Leia o README e os comandos de preparação. '
                      'Copie para o terminal quando quiser iniciar o laboratório.',text)

    def template(self):
        path = filedialog.asksaveasfilename(parent=self,defaultextension='.zip',initialfile='ctf-modelo.zip')
        if not path:
            return
        try:
            write_template(path)
        except OSError as exc:
            messagebox.showerror('Pacote modelo',str(exc),parent=self)
            return
        self.source.set(path)
        self.status.set('Modelo salvo. Clique em Importar / abrir para testar o formato.')

    def poll(self):
        for _ in range(20):
            try:
                kind,value = self.events.get_nowait()
            except queue.Empty:
                break
            self.busy = False
            self.import_button.configure(state='normal')
            self.stop_button.configure(state='disabled')
            if kind=='ready':
                self.display(value)
            elif kind=='flags':
                self.display_ctf_lab_results(value)
            else:
                self.status.set('Falha na importação: '+value)
        self.poll_id = self.after(100,self.poll)

    def on_destroy(self, event):
        if event.widget is self:
            self.stop.set()
            self.after_cancel(self.poll_id)

    def close(self):
        self.stop.set()
        if self.busy:
            self.status.set('Interrompendo a importação…')
            self.after(100,self.close)
            return
        self.destroy()
