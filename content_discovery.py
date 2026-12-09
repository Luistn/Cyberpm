#!/usr/bin/env python3
"""Fase 30 do Cyberpm: descoberta de conteudo com Gobuster e Feroxbuster.

Faz forca bruta de diretorios/arquivos no alvo autorizado, grava evidencias na
pasta da fase, alimenta 04_crawl/urls.txt e registra achados no formato do
Cyberpm (achados.tsv + EVENT|FINDING). Somente biblioteca padrao.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

DEPTH = {'rapido': 1, 'completo': 2, 'profundo': 3}

WORDLISTS = {
    'rapido': [
        '/usr/share/wordlists/dirb/common.txt',
        '/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt',
    ],
    'completo': [
        '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt',
        '/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt',
        '/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt',
        '/usr/share/wordlists/dirb/common.txt',
    ],
    'profundo': [
        '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt',
        '/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt',
        '/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt',
        '/usr/share/wordlists/dirb/common.txt',
    ],
}

# (regex no caminho, severidade, descricao)
INTERESTING = [
    (r'^/\.git(/|$)', 'ALTO', 'repositorio .git exposto'),
    (r'^/\.svn(/|$)', 'ALTO', 'metadados .svn expostos'),
    (r'^/\.env', 'ALTO', 'arquivo .env exposto'),
    (r'^/\.(htaccess|htpasswd|ds_store)', 'ALTO', 'arquivo de configuracao exposto'),
    (r'^/(backup|backups|bak|old)(/|$)', 'ALTO', 'pasta de backup'),
    (r'\.(zip|tar|tar\.gz|tgz|rar|7z|sql|bak|old|orig|save)$', 'ALTO', 'compactado ou dump exposto'),
    (r'^/(server-status|server-info)', 'MEDIO', 'status do servidor Apache'),
    (r'^/phpmyadmin(/|$)', 'MEDIO', 'phpMyAdmin'),
    (r'^/(admin|administrator|wp-admin|wp-login\.php|manager|painel|dashboard)(/|$)', 'MEDIO', 'area administrativa'),
    (r'^/(debug|test|tests|dev|homolog|staging)(/|$)', 'MEDIO', 'ambiente de teste'),
    (r'^/(config|conf|settings|configuracao)(/|\.|$)', 'MEDIO', 'arquivos de configuracao'),
    (r'^/(logs?|log)(/|$)', 'MEDIO', 'pasta de logs'),
    (r'^/(db|database|dump|mysql)(/|$)', 'MEDIO', 'pasta de banco ou dump'),
    (r'^/(uploads?|arquivos)(/|$)', 'INFORMATIVO', 'pasta de upload'),
    (r'^/api(/|$)', 'INFORMATIVO', 'raiz de API'),
    (r'^/(docs?|swagger|openapi)', 'INFORMATIVO', 'documentacao exposta'),
]

RE_GOBUSTER = re.compile(
    r'^(/\S*)\s+\(Status:\s*(\d{3})\)\s*(?:\[Size:\s*(\d+)\])?\s*(?:\[-->\s*(\S+)\])?')
RE_FEROX = re.compile(r'^(\d{3})\s+\S+\s+(?:[\d]+[lw]\s+)*([\d]+)c\s+(\S+)\s*$')
OK_STATUS = {200, 201, 204, 301, 302, 307, 308, 401, 403}


def say(kind, msg):
    prefix = {'info': '[·]', 'ok': '[✓]', 'warn': '[!]', 'err': '[x]'}[kind]
    print(f'{prefix} {msg}', flush=True)


def resolve_wordlist(mode, explicit):
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_file():
            return str(p)
        say('warn', f'Wordlist informada nao encontrada: {explicit}')
    for var in ('CD_WORDLIST', 'CYBERPM_WORDLIST'):
        if os.environ.get(var):
            p = Path(os.environ[var]).expanduser()
            if p.is_file():
                return str(p)
    for candidate in WORDLISTS.get(mode, WORDLISTS['completo']):
        if Path(candidate).is_file():
            return candidate
    return ''


def run(cmd, prefix, timeout):
    """Executa a ferramenta gravando .stdout/.stderr/.exec.txt, como o Cyberpm."""
    exec_txt = Path(f'{prefix}.exec.txt')
    out_path = Path(f'{prefix}.stdout')
    err_path = Path(f'{prefix}.stderr')
    exec_txt.write_text(
        f'ferramenta={Path(cmd[0]).name}\ninicio={time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}\n'
        f'limite_segundos={timeout}\ncomando={" ".join(cmd)}\nestado=executando\n', encoding='utf-8')
    rc = 0
    with open(out_path, 'w', encoding='utf-8', errors='replace') as out, \
            open(err_path, 'w', encoding='utf-8', errors='replace') as err:
        try:
            proc = subprocess.Popen(cmd, stdout=out, stderr=err, start_new_session=True)
        except OSError as exc:
            err.write(str(exc))
            rc = 127
            proc = None
        if proc is not None:
            try:
                rc = proc.wait(timeout=timeout if timeout else None)
            except subprocess.TimeoutExpired:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(proc.pid, sig)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=5)
                        break
                    except subprocess.TimeoutExpired:
                        continue
                rc = 124
    with open(exec_txt, 'a', encoding='utf-8') as handle:
        handle.write(f'fim={time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}\ncodigo={rc}\n'
                     f'stdout_bytes={out_path.stat().st_size}\nstderr_bytes={err_path.stat().st_size}\n')
    return rc


def parse_gobuster(text):
    found = []
    for line in text.splitlines():
        m = RE_GOBUSTER.match(line.strip())
        if not m:
            continue
        found.append({'status': int(m.group(2)), 'path': m.group(1),
                      'size': m.group(3) or '', 'redirect': m.group(4) or '',
                      'tool': 'gobuster'})
    return found


def parse_feroxbuster(text):
    found = []
    for line in text.splitlines():
        m = RE_FEROX.match(line.strip())
        if not m:
            continue
        url = m.group(3)
        path = re.sub(r'^https?://[^/]+', '', url) or '/'
        found.append({'status': int(m.group(1)), 'path': path,
                      'size': m.group(2) or '', 'redirect': url if m.group(1) in (301, 302, 307, 308) else '',
                      'tool': 'feroxbuster'})
    return found


def clean(field):
    return str(field).replace('\t', ' ').replace('\n', ' ').strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', required=True)
    ap.add_argument('--root', required=True)
    ap.add_argument('--host', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--mode', default='completo', choices=sorted(DEPTH))
    ap.add_argument('--budget', type=int, default=0)
    ap.add_argument('--asset', default='')
    ap.add_argument('--wordlist', default='')
    ap.add_argument('--find', default='')
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    asset = args.asset or args.host
    root = args.root.rstrip('/')
    depth = DEPTH[args.mode]

    gobuster = shutil.which('gobuster')
    ferox = shutil.which('feroxbuster')
    if not gobuster and not ferox:
        say('err', 'Gobuster e Feroxbuster ausentes.')
        return 3

    wordlist = resolve_wordlist(args.mode, args.wordlist)
    if not wordlist:
        say('err', 'Nenhuma wordlist encontrada. Instale o SecLists ou use --wordlist / CD_WORDLIST.')
        return 1
    say('info', f'Wordlist: {wordlist}')
    say('info', f'Profundidade de recursao: {depth}')

    budget = args.budget if args.budget > 0 else 0
    if budget:
        if gobuster and ferox:
            gob_budget, ferox_budget = max(60, int(budget * 0.35)), max(60, int(budget * 0.6))
        elif gobuster:
            gob_budget, ferox_budget = max(60, int(budget * 0.9)), 0
        else:
            gob_budget, ferox_budget = 0, max(60, int(budget * 0.9))
    else:
        gob_budget = ferox_budget = 0

    results = []
    failures = []

    if gobuster:
        say('info', 'Gobuster: varredura de um nivel por dicionario')
        cmd = [gobuster, 'dir', '-u', root, '-w', wordlist, '-k',
               '-t', '10', '--timeout', '10s', '--random-agent', '--no-progress',
               '--status-codes-blacklist', '',
               '-s', '200,201,204,301,302,307,308,401,403']
        rc = run(cmd, str(out / 'gobuster'), gob_budget)
        results += parse_gobuster((out / 'gobuster.stdout').read_text(errors='replace'))
        if rc in (0, 124, 137):
            say('ok' if rc == 0 else 'warn',
                'Gobuster concluido' if rc == 0 else 'Gobuster interrompido pelo limite de tempo')
        else:
            failures.append(f'gobuster={rc}')
            say('warn', f'Gobuster retornou codigo {rc}')

    if ferox:
        say('info', 'Feroxbuster: varredura recursiva')
        cmd = [ferox, '-u', root, '-w', wordlist, '-k', '-A', '-q', '--no-state',
               '--auto-tune', '-d', str(depth), '-t', '20', '--rate-limit', '40',
               '-C', '404', '--timeout', '10']
        rc = run(cmd, str(out / 'feroxbuster'), ferox_budget)
        results += parse_feroxbuster((out / 'feroxbuster.stdout').read_text(errors='replace'))
        if rc in (0, 124, 137):
            say('ok' if rc == 0 else 'warn',
                'Feroxbuster concluido' if rc == 0 else 'Feroxbuster interrompido pelo limite de tempo')
        else:
            failures.append(f'feroxbuster={rc}')
            say('warn', f'Feroxbuster retornou codigo {rc}')

    # Deduplica por (status, caminho)
    unicos = {}
    for item in results:
        unicos.setdefault((item['status'], item['path']), item)
    ordenado = sorted(unicos.values(), key=lambda i: (i['path'], i['status']))

    with open(out / 'descobertas.tsv', 'w', encoding='utf-8') as handle:
        for item in ordenado:
            handle.write('\t'.join([str(item['status']), clean(item['path']), clean(item['size']),
                                    clean(item['redirect']), clean(item['tool'])]) + '\n')

    urls = [f"{root}{i['path']}" for i in ordenado
            if i['status'] in OK_STATUS and not i['path'].endswith('/')]
    with open(out / 'urls_descobertas.txt', 'w', encoding='utf-8') as handle:
        handle.write('\n'.join(dict.fromkeys(urls)) + ('\n' if urls else ''))

    # Alimenta as fases seguintes (JS, API, parametros).
    crawl = out.parent / '04_crawl'
    crawl.mkdir(parents=True, exist_ok=True)
    urls_file = crawl / 'urls.txt'
    existentes = set(urls_file.read_text(errors='replace').split()) if urls_file.exists() else set()
    novos = [u for u in dict.fromkeys(urls) if u not in existentes]
    if novos:
        with open(urls_file, 'a', encoding='utf-8') as handle:
            handle.write('\n'.join(novos) + '\n')
        say('ok', f'{len(novos)} URL(s) novas enviadas para 04_crawl/urls.txt')

    # Achados
    achados = []
    for item in ordenado:
        if item['status'] not in OK_STATUS:
            continue
        for padrao, sev, desc in INTERESTING:
            if re.search(padrao, item['path'], re.IGNORECASE):
                achados.append((sev, f'{desc}: /{item["path"].lstrip("/")} (HTTP {item["status"]})'))
                break
        if len(achados) >= 40:
            break

    if args.find:
        with open(args.find, 'a', encoding='utf-8') as handle:
            for sev, msg in achados:
                handle.write('\t'.join([sev, clean(asset), 'Conteudo', clean(msg),
                                        clean(out / 'descobertas.tsv')]) + '\n')
                print(f'EVENT|FINDING|{sev}', flush=True)

    contagem = {}
    for item in ordenado:
        contagem[item['status']] = contagem.get(item['status'], 0) + 1

    resumo = [
        'DESCOBERTA DE CONTEUDO (Gobuster / Feroxbuster)',
        f'Alvo: {root}',
        f'Wordlist: {wordlist}',
        f'Profundidade: {depth}',
        f'Limite total: {budget or "sem limite"}s',
        f'Gobuster: {"presente" if gobuster else "ausente"} | Feroxbuster: {"presente" if ferox else "ausente"}',
        '',
        'Resultado por codigo HTTP:',
    ]
    resumo += [f'  HTTP {code}: {total}' for code, total in sorted(contagem.items())] or ['  nenhum caminho']
    resumo += [
        '',
        f'Total de caminhos unicos: {len(ordenado)}',
        f'URLs enviadas para as fases seguintes: {len(novos)}',
        '',
        'Leitura: caminho descoberto e inventario, nao vulnerabilidade.',
        'HTTP 401/403 indica recurso existente com acesso restrito.',
        'Status 200 em /.git, /.env ou backup merece revisao manual.',
        'Resultado parcial: confira gobuster.stderr e feroxbuster.stderr.',
    ]
    (out / 'resumo.txt').write_text('\n'.join(resumo) + '\n', encoding='utf-8')

    if args.find and ordenado:
        with open(args.find, 'a', encoding='utf-8') as handle:
            handle.write('\t'.join(['INFORMATIVO', clean(asset), 'Conteudo',
                                    clean(f'{len(ordenado)} caminho(s) descoberto(s) por forca bruta de conteudo'),
                                    clean(out / 'descobertas.tsv')]) + '\n')
            print('EVENT|FINDING|INFORMATIVO', flush=True)

    say('ok', f'{len(ordenado)} caminho(s) unico(s) registrados em descobertas.tsv')
    if failures:
        say('warn', 'Falhas: ' + ', '.join(failures))
        return 1
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
