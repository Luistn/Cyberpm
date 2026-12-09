#!/usr/bin/env python3
"""Janela independente de descoberta de conteudo (Gobuster / Feroxbuster).

Abre pelo botao "Conteudo" na fileira superior, ao lado de John e Sherlock.
Tem alvo, wordlist, profundidade, terminal ao vivo, Parar, copia e salvamento.
Resultados em ~/.config/cyberpm/conteudo-results/. Nao depende das fases.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

TITULO = 'Descoberta de conteúdo (Gobuster / Feroxbuster)'
RESULTADOS = Path.home() / '.config' / 'cyberpm' / 'conteudo-results'

WORDLISTS = [
    '/usr/share/wordlists/dirb/common.txt',
    '/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt',
    '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt',
    '/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt',
    '/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt',
    '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt',
]

INTERESSANTES = [
    (r'^/\.git(/|$)', 'ALTO', 'repositório .git exposto'),
    (r'^/\.svn(/|$)', 'ALTO', 'metadados .svn expostos'),
    (r'^/\.env', 'ALTO', 'arquivo .env exposto'),
    (r'^/(backup|backups|bak|old)(/|$)', 'ALTO', 'pasta de backup'),
    (r'\.(zip|tar|tar\.gz|tgz|rar|7z|sql|bak|old|orig|save)$', 'ALTO', 'compactado ou dump exposto'),
    (r'^/(server-status|server-info)', 'MEDIO', 'status do servidor'),
    (r'^/phpmyadmin(/|$)', 'MEDIO', 'phpMyAdmin'),
    (r'^/(admin|administrator|wp-admin|manager|painel|dashboard)(/|$)', 'MEDIO', 'área administrativa'),
    (r'^/(debug|test|tests|dev|homolog|staging)(/|$)', 'MEDIO', 'ambiente de teste'),
    (r'^/(config|conf|settings)(/|\.|$)', 'MEDIO', 'arquivos de configuração'),
    (r'^/(logs?|log)(/|$)', 'MEDIO', 'pasta de logs'),
    (r'^/(db|database|dump|mysql)(/|$)', 'MEDIO', 'pasta de banco ou dump'),
    (r'^/(uploads?|arquivos)(/|$)', 'INFORMATIVO', 'pasta de upload'),
    (r'^/api(/|$)', 'INFORMATIVO', 'raiz de API'),
]

RE_GOBUSTER = re.compile(r'^(/\S*)\s+\(Status:\s*(\d{3})\)\s*(?:\[Size:\s*(\d+)\])?\s*(?:\[-->\s*(\S+)\])?')
RE_FEROX = re.compile(r'^(\d{3})\s+\S+\s+(?:[\d]+[lw]\s+)*([\d]+)c\s+(\S+)\s*$')
RE_URL = re.compile(r'^(https?://[^\s/]+)')
OK = {200, 201, 204, 301, 302, 307, 308, 401, 403}


# ───────────────────────── botão na fileira superior ─────────────────────────

def _percorrer(widget):
    for filho in widget.winfo_children():
        yield filho
        yield from _percorrer(filho)


def _achar_botao(root, alvos):
    for widget in _percorrer(root):
        if isinstance(widget, (ttk.Button, tk.Button)):
            try:
                texto = str(widget.cget('text')).strip().lower()
            except Exception:
                continue
            if texto in alvos:
                return widget
    return None


def _ja_existe(root):
    return _achar_botao(root, {'conteúdo', 'conteudo'}) is not None


def _clonar(root, referencia):
    pai = referencia.master
    opcoes = {}
    for chave in ('style', 'width', 'font', 'padding', 'compound', 'cursor'):
        try:
            valor = referencia.cget(chave)
            if valor not in ('', None):
                opcoes[chave] = valor
        except Exception:
            continue
    botao = ttk.Button(pai, text='Conteúdo', command=lambda: abrir(root), **opcoes)
    gerenciador = referencia.winfo_manager()
    if gerenciador == 'grid':
        info = referencia.grid_info()
        coluna = int(info.get('column', 0))
        ocupadas = {int(w.grid_info().get('column', -1)) for w in pai.winfo_children()
                    if w is not botao and w.winfo_manager() == 'grid'}
        while coluna + 1 in ocupadas:
            coluna += 1
        botao.grid(row=int(info.get('row', 0)), column=coluna + 1, padx=2, pady=2, sticky='w')
    elif gerenciador == 'pack':
        botao.pack(side='left', padx=2)
    else:
        botao.place(x=referencia.winfo_x() + referencia.winfo_width() + 4, y=referencia.winfo_y())
    return botao


def injetar_botao(root, tentativa=0):
    try:
        if root.winfo_exists() and _ja_existe(root):
            return
        referencia = _achar_botao(root, {'sherlock', 'john'})
        if referencia is not None:
            _clonar(root, referencia)
            return
    except Exception:
        pass
    if tentativa < 250:
        try:
            root.after(700, lambda: injetar_botao(root, tentativa + 1))
        except Exception:
            pass


# ─────────────────────────────── janela ──────────────────────────────────────

class JanelaConteudo:
    def __init__(self, root):
        self.proc = None
        self.rodando = False
        self.pasta = None
        self.linhas = []

        self.janela = tk.Toplevel(root)
        self.janela.title(TITULO)
        self.janela.geometry('900x600')
        self.janela.minsize(760, 480)
        self.janela.protocol('WM_DELETE_WINDOW', self.fechar)

        corpo = ttk.Frame(self.janela, padding=8)
        corpo.pack(fill='both', expand=True)

        ttk.Label(corpo, text='Alvo (URL ou host):').grid(row=0, column=0, sticky='w')
        self.alvo = tk.StringVar(value=self._alvo_do_painel(root))
        ttk.Entry(corpo, textvariable=self.alvo).grid(row=0, column=1, columnspan=3, sticky='we', padx=4)
        ttk.Button(corpo, text='Colar', width=8, command=self.colar).grid(row=0, column=4)

        ttk.Label(corpo, text='Wordlist:').grid(row=1, column=0, sticky='w')
        self.wordlist = tk.StringVar(value=self._wordlist_padrao())
        ttk.Entry(corpo, textvariable=self.wordlist).grid(row=1, column=1, columnspan=3, sticky='we', padx=4)
        ttk.Button(corpo, text='Escolher…', width=10, command=self.escolher).grid(row=1, column=4)

        opcoes = ttk.Frame(corpo)
        opcoes.grid(row=2, column=0, columnspan=5, sticky='w', pady=6)
        self.usar_gobuster = tk.BooleanVar(value=shutil.which('gobuster') is not None)
        self.usar_ferox = tk.BooleanVar(value=shutil.which('feroxbuster') is not None)
        ttk.Checkbutton(opcoes, text='Gobuster (1 nível)', variable=self.usar_gobuster).pack(side='left')
        ttk.Checkbutton(opcoes, text='Feroxbuster (recursivo)', variable=self.usar_ferox).pack(side='left', padx=10)
        ttk.Label(opcoes, text='Profundidade:').pack(side='left', padx=(14, 2))
        self.profundidade = tk.StringVar(value='2')
        ttk.Combobox(opcoes, textvariable=self.profundidade, width=3, state='readonly',
                     values=('1', '2', '3', '4')).pack(side='left')
        ttk.Label(opcoes, text='Threads:').pack(side='left', padx=(14, 2))
        self.threads = tk.StringVar(value='20')
        ttk.Spinbox(opcoes, from_=1, to=100, width=4, textvariable=self.threads).pack(side='left')
        ttk.Label(opcoes, text='Req/s:').pack(side='left', padx=(14, 2))
        self.rate = tk.StringVar(value='40')
        ttk.Spinbox(opcoes, from_=1, to=500, width=4, textvariable=self.rate).pack(side='left')

        acoes = ttk.Frame(corpo)
        acoes.grid(row=3, column=0, columnspan=5, sticky='w', pady=4)
        self.btn_iniciar = ttk.Button(acoes, text='Iniciar', command=self.iniciar)
        self.btn_iniciar.pack(side='left')
        self.btn_parar = ttk.Button(acoes, text='Parar', command=self.parar, state='disabled')
        self.btn_parar.pack(side='left', padx=4)
        ttk.Button(acoes, text='Limpar', command=self.limpar).pack(side='left')
        ttk.Button(acoes, text='Copiar resultados', command=self.copiar).pack(side='left', padx=4)
        ttk.Button(acoes, text='Salvar saída', command=self.salvar).pack(side='left')
        ttk.Button(acoes, text='Comandos do terminal', command=self.ver_comando).pack(side='left', padx=4)

        self.status = tk.StringVar(value='Pronto. Resultados ficam em ~/.config/cyberpm/conteudo-results/')
        ttk.Label(corpo, textvariable=self.status, foreground='#444').grid(
            row=4, column=0, columnspan=5, sticky='w')

        self.saida = scrolledtext.ScrolledText(corpo, wrap='none', height=20, background='#101418',
                                               foreground='#d8dee9', insertbackground='#d8dee9')
        self.saida.grid(row=5, column=0, columnspan=5, sticky='nsew', pady=(6, 0))
        corpo.columnconfigure(1, weight=1)
        corpo.rowconfigure(5, weight=1)
        self._log(f'# {TITULO}\n# Gobuster: {"ok" if shutil.which("gobuster") else "ausente"} | '
                  f'Feroxbuster: {"ok" if shutil.which("feroxbuster") else "ausente"}\n')

    # utilidades -------------------------------------------------------------
    def _alvo_do_painel(self, root):
        try:
            for widget in _percorrer(root):
                if isinstance(widget, tk.Entry):
                    valor = str(widget.get()).strip()
                    if valor.startswith(('http://', 'https://')) or re.match(r'^[\w.-]+\.[a-z]{2,}', valor):
                        return valor
        except Exception:
            pass
        return ''

    def _wordlist_padrao(self):
        for caminho in WORDLISTS:
            if Path(caminho).is_file():
                return caminho
        return ''

    def _log(self, texto, tag=None):
        self.saida.configure(state='normal')
        self.saida.insert('end', texto + ('\n' if not texto.endswith('\n') else ''), tag)
        self.saida.see('end')
        self.saida.configure(state='disabled')

    def colar(self):
        try:
            self.alvo.set(self.janela.clipboard_get().strip())
        except Exception:
            self.status.set('Área de transferência vazia.')

    def escolher(self):
        caminho = filedialog.askopenfilename(title='Escolha a wordlist',
                                             initialdir='/usr/share/wordlists')
        if caminho:
            self.wordlist.set(caminho)

    def limpar(self):
        self.saida.configure(state='normal')
        self.saida.delete('1.0', 'end')
        self.saida.configure(state='disabled')
        self.linhas.clear()

    def copiar(self):
        try:
            self.janela.clipboard_clear()
            self.janela.clipboard_append(self.saida.get('1.0', 'end').strip())
            self.status.set(f'{len(self.saida.get("1.0", "end"))} caracteres copiados.')
        except Exception:
            self.status.set('Não foi possível copiar.')

    def salvar(self):
        destino = filedialog.asksaveasfilename(defaultextension='.txt', initialfile='descoberta.txt')
        if not destino:
            return
        try:
            Path(destino).write_text(self.saida.get('1.0', 'end'), encoding='utf-8')
            self.status.set(f'Saída salva em {destino}')
        except OSError as exc:
            messagebox.showerror(TITULO, f'Falha ao salvar: {exc}', parent=self.janela)

    def ver_comando(self):
        comandos = self._comandos()
        if not comandos:
            messagebox.showwarning(TITULO, 'Marque ao menos uma ferramenta.', parent=self.janela)
            return

        texto = '\n'.join(shlex.join(comando) for comando in comandos)
        janela = tk.Toplevel(self.janela)
        janela.title('Comandos do terminal')
        janela.transient(self.janela)
        painel = scrolledtext.ScrolledText(janela, wrap='word', height=8, width=80)
        painel.pack(fill='both', expand=True, padx=12, pady=12)
        painel.insert('1.0', texto)
        painel.configure(state='disabled')

        def copiar_comandos():
            self.janela.clipboard_clear()
            self.janela.clipboard_append(texto)
            botao.configure(text='Comandos copiados')

        botao = ttk.Button(janela, text='Copiar comandos', command=copiar_comandos)
        botao.pack(anchor='e', padx=12, pady=(0, 12))

    def fechar(self):
        if self.rodando and not messagebox.askokcancel(TITULO, 'Interromper a execução e fechar?',
                                                       parent=self.janela):
            return
        self.parar()
        self.janela.destroy()

    # execução ---------------------------------------------------------------
    def _alvo_normalizado(self):
        alvo = self.alvo.get().strip()
        if not alvo:
            return ''
        if not alvo.startswith(('http://', 'https://')):
            alvo = 'https://' + alvo
        return alvo.rstrip('/')

    def _comandos(self):
        base = self._alvo_normalizado()
        lista = self.wordlist.get().strip()
        threads = self.threads.get().strip() or '20'
        rate = self.rate.get().strip() or '40'
        profundidade = self.profundidade.get().strip() or '2'
        comandos = []
        if self.usar_gobuster.get():
            comandos.append(['gobuster', 'dir', '-u', base, '-w', lista, '-k', '-t', threads,
                             '--timeout', '10s', '--random-agent', '--no-progress',
                             '--status-codes-blacklist', '',
                             '-s', '200,201,204,301,302,307,308,401,403'])
        if self.usar_ferox.get():
            comandos.append(['feroxbuster', '-u', base, '-w', lista, '-k', '-A', '-q',
                             '--no-state', '--auto-tune', '-d', profundidade, '-t', threads,
                             '--rate-limit', rate, '-C', '404', '--timeout', '10'])
        return comandos

    def _verificar_ferramentas(self):
        faltam = [n for n, ok in (('gobuster', self.usar_gobuster.get()),
                                  ('feroxbuster', self.usar_ferox.get()))
                  if ok and shutil.which(n) is None]
        if not faltam:
            return True
        if self._tentar_instalar(faltam):
            self._log(f'# Instalado: {", ".join(faltam)}')
            return True
        return messagebox.askokcancel(
            TITULO, 'Ferramenta ausente: ' + ', '.join(faltam) +
            '\n\nInstale com:\n\nsudo apt install -y ' + ' '.join(faltam) +
            '\n\nContinuar assim mesmo?', parent=self.janela)

    def _tentar_instalar(self, pacotes):
        try:
            import system_install as si
        except Exception:
            return False
        for nome in ('instalar_pacotes', 'instalar', 'install_packages', 'garantir', 'ensure'):
            funcao = getattr(si, nome, None)
            if not callable(funcao):
                continue
            for argumentos in ((pacotes,), (tuple(pacotes),), tuple(pacotes)):
                try:
                    funcao(*argumentos)
                    if all(shutil.which(p) for p in pacotes):
                        return True
                except Exception:
                    continue
        return False

    def iniciar(self):
        if self.rodando:
            return
        alvo = self._alvo_normalizado()
        if not alvo:
            messagebox.showwarning(TITULO, 'Informe o alvo.', parent=self.janela)
            return
        lista = self.wordlist.get().strip()
        if not lista or not Path(lista).is_file():
            messagebox.showwarning(TITULO, 'Wordlist inválida.', parent=self.janela)
            return
        if not self.usar_gobuster.get() and not self.usar_ferox.get():
            messagebox.showwarning(TITULO, 'Marque ao menos uma ferramenta.', parent=self.janela)
            return
        if not self._verificar_ferramentas():
            return

        carimbo = time.strftime('%Y%m%d_%H%M%S')
        self.pasta = RESULTADOS / carimbo
        self.pasta.mkdir(parents=True, exist_ok=True)
        self.linhas.clear()
        self.rodando = True
        self.btn_iniciar.configure(state='disabled')
        self.btn_parar.configure(state='normal')
        self.status.set(f'Executando… evidências em {self.pasta}')
        threading.Thread(target=self._executar, args=(alvo, lista), daemon=True).start()

    def _executar(self, alvo, lista):
        codigos = []
        for comando in self._comandos():
            if not self.rodando:
                break
            nome = Path(comando[0]).name
            self._log(f'\n=== {nome} ===\n$ ' + shlex.join(comando))
            try:
                self.proc = subprocess.Popen(
                    comando, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    start_new_session=True, text=True, errors='replace', bufsize=1)
            except OSError as exc:
                self._log(f'[x] {exc}')
                codigos.append(127)
                continue
            for linha in self.proc.stdout:
                if not self.rodando:
                    break
                linha = linha.rstrip('\n')
                self.linhas.append(linha)
                self._log(linha)
            try:
                codigos.append(self.proc.wait(timeout=10))
            except subprocess.TimeoutExpired:
                codigos.append(124)
            self.proc = None
        self.rodando = False
        try:
            self.janela.after(0, lambda: self._finalizar(alvo, codigos))
        except Exception:
            pass

    def parar(self):
        if not self.rodando:
            return
        self.rodando = False
        if self.proc is not None:
            for sinal in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(self.proc.pid, sinal)
                except OSError:
                    pass
                try:
                    self.proc.wait(timeout=5)
                    break
                except subprocess.TimeoutExpired:
                    continue
        self.status.set('Interrompido; resultado parcial preservado.')

    def _finalizar(self, alvo, codigos):
        self.btn_iniciar.configure(state='normal')
        self.btn_parar.configure(state='disabled')
        encontrados = self._parsear(alvo)
        resumo = self._resumo(alvo, encontrados, codigos)
        self._log('\n' + resumo)
        if self.pasta:
            try:
                (self.pasta / 'saida.txt').write_text('\n'.join(self.linhas) + '\n', encoding='utf-8')
                (self.pasta / 'descobertas.tsv').write_text(
                    '\n'.join('\t'.join(l) for l in encontrados) + '\n', encoding='utf-8')
                (self.pasta / 'resumo.txt').write_text(resumo + '\n', encoding='utf-8')
            except OSError:
                pass
        self.status.set(f'{len(encontrados)} caminho(s) registrado(s) em {self.pasta}')

    def _parsear(self, alvo):
        raiz = RE_URL.match(alvo)
        prefixo = raiz.group(1) if raiz else alvo
        achados = {}
        for linha in self.linhas:
            m = RE_GOBUSTER.match(linha.strip())
            if m:
                achados[(int(m.group(2)), m.group(1))] = (m.group(3) or '', m.group(4) or '', 'gobuster')
                continue
            m = RE_FEROX.match(linha.strip())
            if m:
                caminho = re.sub(r'^https?://[^/]+', '', m.group(3)) or '/'
                achados[(int(m.group(1)), caminho)] = (m.group(2) or '', '', 'feroxbuster')
        return [(str(status), caminho, dados[0], dados[1], dados[2])
                for (status, caminho), dados in sorted(achados.items(), key=lambda i: i[0][1])]

    def _resumo(self, alvo, encontrados, codigos):
        linhas = ['', '=== RESUMO ===', f'Alvo: {alvo}']
        if not encontrados:
            linhas.append('Nenhum caminho encontrado. Confira a wordlist, o alvo e bloqueios do servidor.')
        else:
            contagem = {}
            for status, *_ in encontrados:
                contagem[status] = contagem.get(status, 0) + 1
            linhas.append('Por código HTTP: ' + ', '.join(f'{k}={v}' for k, v in sorted(contagem.items())))
            for status, caminho, _, _, _ in encontrados:
                for padrao, severidade, descricao in INTERESSANTES:
                    if re.search(padrao, caminho, re.IGNORECASE):
                        linhas.append(f'[{severidade}] {descricao}: {caminho} (HTTP {status})')
                        break
        linhas.append('Códigos das ferramentas: ' + ', '.join(map(str, codigos)))
        linhas.append('Caminho encontrado é inventário, não vulnerabilidade confirmada.')
        return '\n'.join(linhas)


def abrir(root):
    return JanelaConteudo(root)


if __name__ == '__main__':
    raiz = tk.Tk()
    raiz.withdraw()
    JanelaConteudo(raiz)
    raiz.mainloop()
