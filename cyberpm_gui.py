#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cyberpm v1.0.0 — painel moderno, duas colunas, IP/MAC no painel."""
import ast
import os, json, queue, re, shutil, subprocess, threading, time, csv, html
import sys
import shlex
from ui import events as ui_events, prefs, process, telegram_client, theme, widgets
from ui.window_visibility import WindowVisibility
from ui.log_model import LogModel, MAX_LINHAS
from ui.phase_meta import PHASES, ESSENTIAL, BUG_BOUNTY_PHASES
from gui_helpers import log_tag, scoped_subdomains, report_links, report_path_link, execution_outcome, secret_rows
from asset_inventory import load_assets
from ui.asset_inventory import open_asset_inventory
from startup_screen import WelcomeScreen
from system_clipboard import write_text
from terminal_view import configure_terminal, insert_terminal
from port_review import review_inventory as read_port_inventory
from login_checks import check_login
from cve_guidance import guidance as cve_guidance
from audit_helpers import target_host, target_origin
from cleanup_results import result_directory
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, scrolledtext, ttk
from pathlib import Path
from urllib.parse import urlparse, urljoin
from urllib.request import build_opener
from api_probe import NoRedirect, probe
from endpoint_inventory import is_static_asset
from tool_results import imported_rows, summary as tool_summary, target_for
from findings_view import organize as organize_findings, group_for, GROUPS, observation_evidence, scoped_url as view_scoped_url, saved_vulnerabilities, information_evidence, headline_count
from ui.inventory_notifications import send_collection

ROOT = Path(__file__).resolve().parent
from update_checker import display_version
from deepseek_assistant import DeepSeekAssistant
from ctf_manual import open_ctf_manual
from ctf_help import HoverTip
APP_VERSION = display_version(ROOT)
CFG = Path.home() / '.config' / 'cyberpm'
LEGACY_CFG = Path.home() / '.config' / 'pentest-gui'
PREFS = CFG / 'preferencias.json'
TGCFG = CFG / 'telegram.json'

from ui.theme import (
    ACCENT, ANON, BG, BLUE, BORDER, FG, GREEN, HOVER, MUTED, ORANGE,
    PANEL, PANEL2, PINK, PURPLE, RED,
)

PHASE_RE=re.compile(r'FASE\s+(\d+)')
ANSI=re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
SECRET=re.compile(r'(?i)(authorization:\s*(?:bearer|basic)\s+|--bearer\s+|--cookie\s+|--pass\s+|password=|token=)(\S+)')
FIND_RE=re.compile(r'\[ACHADO (CRÍTICO|ALTO|MÉDIO|BAIXO|INFORMATIVO)\]')
SEV_COLOR={'CRÍTICO':'#ff7b72','ALTO':'#ffa657','MÉDIO':'#e3b341','BAIXO':'#79c0ff','INFORMATIVO':'#8b949e'}

KNOW={
 'Arquivos sensíveis':('Acesse a URL (ex.: curl -s https://alvo/.env). Em .env veja DB_, SMTP, API keys, JWT secret. Em /.git use git-dumper.','Bloqueie /.git e .env; use variáveis de ambiente no build.'),
 'JavaScript / segredos':('Os .js estão em 29_js/arquivos. Procure AIza..., AKIA..., sk_live, ghp_ e endpoints escondidos; teste as chaves na API.','Restrinja chaves de front por domínio/permissão.'),
 'CVE potencial':('Confira os pré-requisitos e a reprodução contextual abaixo. Detecção de versão não confirma exploração.','Consulte o aviso oficial da CVE e valide a correção no componente e fluxo afetados.'),
 'XSS':('Confira o endpoint e parâmetro do log do Dalfox. Em uma conta de teste, use primeiro um marcador inofensivo e verifique onde ele é refletido no HTML/DOM. Confirme execução somente em uma prova controlada, sem acessar sessões ou dados de terceiros. Reflexão de texto sozinha não confirma XSS.','Faça codificação de saída de acordo com o contexto HTML, atributo ou JavaScript; evite inserir entrada não confiável com innerHTML e use sanitização apropriada quando HTML for necessário. CSP é uma defesa adicional e não substitui corrigir a origem da injeção.'),
 'CORS':('fetch de outro domínio com credentials.','Whitelist no Allow-Origin.'),
 'Redirecionamento aberto':('?url=https://evil.com.','Valide contra whitelist.'),
 'SSRF':('http://169.254.169.254/latest/meta-data/.','Bloqueie faixas internas.'),
 'Injeção':('SSTI {{7*7}} · LFI ../../etc/passwd.','Autoescape / normalize path.'),
 'Host header / CRLF':('%0d%0aX-Injected:%20vnc.','server_name/ALLOWED_HOSTS.'),
 'Cabeçalhos':('Sem CSP/XFO → clickjacking.','HSTS, CSP, XFO, XCTO.'),
 'Subdomínio takeover':('CNAME órfão.','Remova ou reivindique.'),
 'IDOR / BOLA':('/users/1 → /users/2.','Autorização por objeto; UUIDs.'),
 'SQLi':('Use o comando REPRODUZIR da fase SQLmap para o endpoint e parâmetro indicados, em dados de teste. Compare uma requisição normal com a requisição apontada no log; confirme a diferença reproduzível sem extrair dados reais. HTTP 403, erro genérico ou timeout não confirmam SQLi.','Use consultas parametrizadas (Prepared statements), elimine concatenação de entrada em SQL e limite as permissões da conta do banco. Valide também os pontos de ordenação e filtros que não podem ser parametrizados diretamente.'),
 'Força bruta':('Use a senha candidata no login.','Rate limit, MFA.'),
 'Métodos HTTP':('Tente PUT/DELETE.','Restrinja métodos.'),
 'API exposta':('Abra swagger/openapi e liste endpoints.','Restrinja o interno.'),
 'Recon':('Enumere subdomínios e rode 2/3/4 neles.','—'),
 'Crawl':('Use as URLs nas fases 5/7/9/29.','—'),
 'Identificadores':('Inventário de identificadores. A revisão básica de autorização roda ao final quando as fases 27/28 são selecionadas; não usa dados pessoais nem testa contas automaticamente.','Revise minimização de dados e controle de acesso com contas de teste.'),
 'Scanner — requer validação':('Reproduza manualmente.','Correção do template.'),
}
def classification(sev,cat,msg,evid=''):
    """Distingue inventário, hipótese e achado confirmado sem elevar severidade."""
    text=(cat+' '+msg+' '+evid).lower()
    if cat in ('Subdomínios', 'Inventário de API'):
        return 'INVENTÁRIO / INFORMATIVO', 'Recurso identificado durante a coleta.'
    if cat == 'Cabeçalhos' and re.search(r'http (?:3|4|5)\d\d', text):
        return 'INCONCLUSIVO / RESPOSTA NÃO REPRESENTATIVA', 'O cabeçalho foi avaliado em uma resposta de erro ou redirecionamento, que pode vir do proxy/WAF. Não confirma a configuração da página normal da aplicação nem uma vulnerabilidade.'
    if 'http 403' in text:
        return 'NÃO CONFIRMADO / ACESSO NEGADO', 'O servidor recusou esta requisição. A resposta não confirma o achado e não determina, sozinha, a causa do bloqueio.'
    if 'http 301' in text or 'http 302' in text:
        return 'INCONCLUSIVO / REDIRECIONAMENTO', 'Foi observado um redirecionamento; a resposta do destino precisa ser avaliada dentro do escopo.'
    if 'robots.txt' in text or 'sitemap.xml' in text:
        return 'RECURSO PÚBLICO', 'Arquivo normalmente público; não é vulnerabilidade por si só.'
    if 'parastorage.com' in text or 'thunderbolt' in text:
        return 'TECNOLOGIA / RECURSO PÚBLICO', 'Recurso de infraestrutura Wix; não comprova vulnerabilidade.'
    if cat in ('Recon','Crawl','Inventário de endpoints JS','JavaScript / segredos','Identificadores') or sev=='INFORMATIVO':
        return 'INVENTÁRIO / INFORMATIVO', 'Descoberta de recurso; não é evidência de exploração.'
    if cat in ('Possíveis segredos (não confirmados)','Scanner — requer validação','CVE potencial','IDOR / BOLA','CORS','Cabeçalhos','API exposta'):
        return 'POTENCIAL / REQUER VALIDAÇÃO', 'Verifique resposta, contexto e impacto antes de confirmar.'
    return 'ACHADO A VALIDAR', 'Necessário reproduzir e verificar o impacto.'


def findings_inventory(base):
    def lines(relative):
        try:
            return (base / relative).read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            return []

    domain_path = '01_recon/dominio_dados.json'
    try:
        domain = json.loads('\n'.join(lines(domain_path)))
        if not isinstance(domain, dict): domain = {}
    except (ValueError, TypeError):
        domain = {}
    target = domain.get('alvo') or re.sub(r'_\d{8}T\d{6}Z_\d+$', '', base.name)
    subdomains = '01_recon/subs.txt'
    for host in scoped_subdomains(lines(subdomains), target):
        yield 'Subdomínios', host, base / subdomains
    if target.lower() in {line.strip().lower() for line in lines(subdomains)}:
        yield 'Domínio', target, base / subdomains
    fields = domain.get('campos', {})
    if isinstance(fields, dict):
        for label, value in fields.items():
            value = str(value or '').strip()
            if not value or value.lower().startswith(('não divulgado', 'não encontrado', 'não informado')):
                continue
            yield 'Registro do domínio / DNS', f'{label}: {value}', base / domain_path

    ports_path = '02_portas/portas.json'
    try:
        ports = json.loads('\n'.join(lines(ports_path)))
        for row in ports.get('ports', []):
            if isinstance(row, dict) and type(row.get('port')) is int:
                yield 'Portas e serviços', f'{row["port"]}/tcp · {row.get("service") or "serviço não identificado"}', base / ports_path
    except (ValueError, TypeError, AttributeError):
        pass

    yield from imported_rows(base)

    identifiers = '18_ident/dados_sensiveis_mascarados.tsv'
    for row in csv.DictReader(lines(identifiers), delimiter='\t'):
        origin=row.get('URL de origem') or row.get('URL')
        if origin and not view_scoped_url(origin,target):
            continue
        if row.get('Tipo') and row.get('Valor'):
            yield 'Identificadores', f'{row["Tipo"]}: {row["Valor"]} · {row.get("Arquivo", "")}', base / identifiers

    for relative, category in (('04_crawl/urls.txt', 'URLs'),
                               ('07_params/com_param.txt', 'URLs com parâmetros'),
                               ('17_logins/logins.txt', 'Páginas de login')):
        for url in dict.fromkeys(line.strip() for line in lines(relative) if line.strip()):
            if urlparse(url).scheme in ('http', 'https') and urlparse(url).netloc:
                yield category, url, base / relative

    endpoints = '29_js/endpoints.tsv'
    for row in csv.DictReader(lines(endpoints), delimiter='\t'):
        url = row.get('Endpoint')
        if url and not is_static_asset(url):
            yield 'Inventário de endpoints JS', f'{url} · método {row.get("Metodo") or "UNKNOWN"}', base / endpoints

    documents = '06_api/apis.txt'
    for url in dict.fromkeys(line.strip() for line in lines(documents) if line.strip()):
        yield 'Inventário de API', f'Documentação API · {url}', base / documents

    operations = '06_api/operacoes.tsv'
    seen = set()
    for row in csv.DictReader(lines(operations), delimiter='\t'):
        url, method = row.get('Endpoint'), row.get('Metodo')
        if not url or not method or is_static_asset(url) or (url, method) in seen:
            continue
        seen.add((url, method))
        yield 'Inventário de API', f'{url} · método {method}', base / operations

    candidates = '06_api/candidatos.txt'
    for url in dict.fromkeys(line.strip() for line in lines(candidates) if line.strip()):
        if not is_static_asset(url):
            yield 'Inventário de API', f'URL candidata · {url}', base / candidates

    results = '06_api/api_resultados.tsv'
    for row in csv.DictReader(lines(results), delimiter='\t'):
        url = row.get('url')
        method = row.get('method')
        if not url or not method or is_static_asset(url):
            continue
        status = row.get('status')
        parts = [f'{method} {url}']
        if status and status.isdecimal() and status != '0':
            parts.append(f'HTTP {status}')
        if assessment := row.get('assessment'):
            parts.append(assessment)
        yield 'Resultado de API', ' · '.join(parts), base / results

def collected_findings(base):
    """One offline snapshot shared by the list, counter and button."""
    rows = []
    target = target_for(base)
    try:
        lines = (base / 'achados.tsv').read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        lines = []
    for line in lines:
        parts = line.split('\t')
        if len(parts) >= 5:
            row = tuple(parts[:5])
            evidence=Path(row[4])
            if not evidence.is_absolute(): evidence=base/evidence
            if evidence.is_file() and evidence.stat().st_size:
                rows.append((row[0],target if row[1]==base.name else row[1],row[2],row[3],str(evidence)))
    for category, message, evidence in findings_inventory(base):
        rows.append(('INFORMATIVO', target, category, message, str(evidence)))
    # Consume only an existing verifier export; this view never executes tests.
    for path in (base/'reports/verify_out.json',base/'verify_out.json'):
        try:
            verified=json.loads(path.read_text(encoding='utf-8'))
            for item in verified.get('achados',[]):
                if (not isinstance(item,dict) or item.get('veredito')!='confirmado'
                    or not item.get('evidencia') or not item.get('reproducao')
                    or not view_scoped_url(item.get('url',''),target)):
                    continue
                sev={'critico':'CRÍTICO','alto':'ALTO','medio':'MÉDIO','baixo':'BAIXO'}.get(item.get('severidade'),'INFORMATIVO')
                rows.append((sev,target,'Confirmado — '+str(item.get('nome') or item.get('classe') or 'Verificador'),item['url'],str(path)))
        except (OSError,ValueError,AttributeError,TypeError): pass
    rows.extend(saved_vulnerabilities(base,target))
    return organize_findings(rows,target)


def finding_explanation(sev, cat, msg, evidence=''):
    status, reason = classification(sev, cat, msg, evidence)
    validate, fix = know(cat, msg)
    key = cat.split(' — ', 1)[0]
    risks = {
        'SQLi': 'Se confirmada, a manipulação de consultas pode permitir leitura ou alteração de dados conforme as permissões do banco. O log do scanner precisa demonstrar o parâmetro afetado e uma diferença reproduzível em relação à requisição de controle.',
        'XSS': 'Se confirmada, a execução de JavaScript no contexto da página pode permitir ações com os privilégios do usuário ou leitura de conteúdo acessível ao script. O impacto depende de onde o valor entra e de como é renderizado.',
        'IDOR / BOLA': 'Se confirmada com duas contas de teste, uma falha de autorização por objeto pode permitir que uma conta leia ou altere recursos de outra. Um ID numérico, isoladamente, não demonstra essa falha.',
        'CORS': 'Se uma origem não autorizada puder ler respostas sensíveis no navegador, dados podem ser expostos. Cabeçalhos isolados não comprovam leitura autenticada nem impacto.',
        'Possíveis segredos (não confirmados)': 'Se o valor for uma credencial real, válida e com privilégios, sua exposição pode permitir acesso ao serviço associado. Um nome de campo, exemplo ou chave pública não comprova esse risco.',
        'Arquivos sensíveis': 'Se o conteúdo sensível estiver acessível sem autorização, configurações, código ou credenciais podem ser expostos. HTTP 200 sozinho pode ser uma página genérica e não confirma vazamento.',
        'CVE potencial': 'O impacto depende do produto, versão, configuração e pré-requisitos descritos no aviso oficial. Uma referência à CVE não comprova que o alvo seja vulnerável.',
        'Cabeçalhos': ('Sem HSTS, o navegador pode não impor HTTPS nas visitas futuras; o risco depende do acesso por HTTP e das demais políticas do navegador. Isso não confirma interceptação nem clickjacking.' if 'hsts' in msg.lower() else 'O efeito depende do cabeçalho e do fluxo afetado. A ausência isolada não demonstra exploração; valide o comportamento real da página.'),
    }
    risk = risks.get(key, 'O impacto não foi determinado por esta evidência. É necessário identificar o comportamento afetado e reproduzi-lo antes de declarar uma vulnerabilidade.')
    if status in ('INVENTÁRIO / INFORMATIVO', 'RECURSO PÚBLICO', 'TECNOLOGIA / RECURSO PÚBLICO'):
        risk = 'Esta observação é inventário. Não foi demonstrada uma falha nem um impacto de segurança.'
        fix = 'Nenhuma correção é indicada apenas por esta observação. Compare o recurso com a política de exposição do seu projeto.'
    elif 'INCONCLUSIVO' in status or 'ACESSO NEGADO' in status:
        risk = 'Nenhum impacto foi confirmado: a coleta não representa uma resposta normal da aplicação. Primeiro obtenha uma resposta válida dentro do escopo e repita a avaliação.'
    return {'status': status, 'reason': reason, 'observation': msg,
            'impact': risk, 'validate': validate, 'fix': fix,
            'retest': 'Após corrigir, repita o mesmo teste e compare a resposta com a evidência anterior. Confirme que o comportamento esperado continua funcionando e registre o resultado.',
            'evidence': evidence}

TOOLS_BY_CATEGORY={
    'Recon':'whois, RDAP, dig, subfinder, assetfinder, curl/crt.sh',
    'Crawl':'gau, waybackurls, katana, ffuf, curl',
    'Arquivos sensíveis':'curl', 'API exposta':'curl',
    'Scanner — requer validação':'nuclei', 'SQLi':'sqlmap', 'XSS':'dalfox',
    'Cabeçalhos':'curl', 'CORS':'curl',
    'JavaScript / segredos':'curl, grep', 'Inventário de endpoints JS':'curl, grep',
    'Possíveis segredos (não confirmados)':'curl, grep',
    'CVE potencial':'vulnx, nuclei/nmap, grep', 'IDOR / BOLA':'grep',
    'Identificadores':'grep'
}

def know(cat, msg=''):
    if cat in ('Subdomínios', 'Inventário de API'):
        return 'Consulte o arquivo de evidência da coleta.', 'Revise a exposição esperada do recurso.'
    if cat == 'Cabeçalhos':
        if 'hsts' in msg.lower():
            return (
                'HSTS (Strict-Transport-Security) orienta o navegador a usar HTTPS nas próximas visitas. '
                'Sua ausência não significa SQLi, XSS, vazamento ou clickjacking. '
                'Confira uma resposta HTTPS normal (2xx) da aplicação, no mesmo host, com curl -sS -D - -o /dev/null https://SEU_DOMINIO/. '
                'Se houver 403 e server: cloudflare, o acesso foi recusado em uma resposta servida pelo proxy; não é possível atribuir essa configuração à aplicação. '
                'Repita em uma sessão de teste permitida e compare as respostas. Não interprete bloqueio como falha confirmada.',
                'Somente se a ausência for confirmada na resposta normal: configure Strict-Transport-Security no servidor/proxy que entrega HTTPS. '
                'Valide HTTPS e os certificados antes de ativar a política; includeSubDomains e preload exigem avaliar todos os subdomínios. '
                'X-Frame-Options: SAMEORIGIN é um controle separado contra enquadramento por outras origens; não substitui HSTS.')
        return (
            'Avalie cada cabeçalho na resposta normal da página. CSP frame-ancestors e X-Frame-Options controlam enquadramento; '
            'ausência isolada não confirma clickjacking. HSTS orienta uso de HTTPS; X-Content-Type-Options controla MIME sniffing. '
            'Respostas 403 do WAF não representam necessariamente a configuração da aplicação.',
            'Configure somente os controles aplicáveis e valide o comportamento em uma página acessível. '
            'SAMEORIGIN já restringe enquadramento a páginas da mesma origem; evite declarar esse controle ausente quando está presente.')
    key = cat.split(' — ',1)[0]
    return KNOW.get(key,('Compare a evidência com uma requisição de controle no mesmo endpoint e sessão de teste. Registre os pré-requisitos e o comportamento observado.', 'Corrija a causa identificada na implementação; a evidência atual não permite indicar uma alteração específica.'))
def clean(l): return ANSI.sub('', l).rstrip('\r\n')

def pick_font():
    fams=set(tkfont.families())
    for f in ('Inter','SF Pro Text','Segoe UI','Cantarell','Ubuntu','Noto Sans','DejaVu Sans','Helvetica'):
        if f in fams: return f
    return 'Helvetica'

class Cyberpm:
    def __init__(self,root):
        self.root=root; root.title('Cyberpm · v'+APP_VERSION); root.geometry(f'{min(1560,root.winfo_screenwidth()-60)}x{min(980,root.winfo_screenheight()-90)}')
        root.minsize(1000,650); root.configure(bg=BG)
        icon_path=ROOT/'assets'/'cyberpm-icon.png'
        if icon_path.is_file():
            root.iconphoto(True,tk.PhotoImage(master=root,file=str(icon_path)))
        root.option_add('*Text.exportSelection', False)
        self.F=pick_font()
        self.events=queue.Queue(); self.proc=None; self.started=None; self.running=False
        self.paused_process=None; self.execution_paused_at=None; self.execution_paused_seconds=0
        self.phase_messages={n:[] for n,_ in PHASES}
        self.output_dir=None; self.phase_rows={}; self.seen_findings=0; self.find_rows={}; self.finished_phases=set(); self.current_phase=None; self.stop_requested=False; self.total_phases=29
        self.status=tk.StringVar(value='Pronto'); self.elapsed=tk.StringVar(value='00:00:00')
        self.alert_count=tk.StringVar(value='0'); self.alert_banner=tk.StringVar(value='Sem achados ainda')
        self.tool=tk.StringVar(value='—'); self.out_label=tk.StringVar(value='Saída: —')
        self.target=tk.StringVar(); self.script=tk.StringVar(value=str(ROOT/'cyberpm.sh'))
        self.scan_mode=tk.StringVar(value='Completo'); self.install_tools=tk.BooleanVar(value=True)
        self.wordpress=tk.BooleanVar(value=True)
        self.tg_token=tk.StringVar(); self.tg_chat=tk.StringVar(); self.tg_enabled=tk.BooleanVar(value=True)
        self.auth_mode=tk.StringVar(value='Sem login'); self.auth_user=tk.StringVar()
        self.auth_pass=tk.StringVar(); self.auth_secret=tk.StringVar(); self.login_url=tk.StringVar()
        self.login_candidates=[]; self.session_cookie=tk.StringVar(); self.auth_status=tk.StringVar(value='Não autenticado')
        self.anon_iface=tk.StringVar(); self.use_proxychains=tk.BooleanVar(value=False)
        self.brute_url=tk.StringVar(); self.brute_user=tk.StringVar()
        self.use_wordlist=tk.BooleanVar(value=False)
        self.brute_wordlist=tk.StringVar(value=self.detect_wl()); self.brute_workers=tk.StringVar(value='5')
        self.brute_progress=tk.DoubleVar(value=0); self.brute_status=tk.StringVar(value='aguardando')
        self.brute_running=False; self.brute_stop=False
        self.login_format=tk.StringVar(value='json'); self.login_user_field=tk.StringVar(value='email')
        self.login_password_field=tk.StringVar(value='password'); self.login_marker=tk.StringVar()
        self.login_csrf=tk.StringVar(); self.login_extra=tk.StringVar(value='{}')
        self.phase_sel={n for n,_ in PHASES}; self.custom_phases=False; self.phase_codes={}
        self.load_prefs(); self.build()
        root.bind_class('Text','<Control-c>',self.copy_panel)
        root.bind_class('Text','<Control-C>',self.copy_panel)
        root.bind_class('Treeview','<Control-c>',self.copy_panel)
        root.bind_class('Treeview','<Control-C>',self.copy_panel)
        root.bind_all('<Control-d>', self.open_deepseek)
        root.bind_all('<Control-D>', self.open_deepseek)
        root.bind_all('<Control-l>', self.open_deepseek_credentials)
        root.bind_all('<Control-L>', self.open_deepseek_credentials)
        root.bind_all('<F1>', self.open_ctf_manual)
        self.window_visibility = WindowVisibility(root)
        self.refresh_ports()
        self.refresh_result_buttons()
        if self.output_dir: self.report_btn.configure(state='normal')
        root.after(150,self.poll); root.protocol('WM_DELETE_WINDOW',self.close)

    @staticmethod
    def detect_wl():
        for c in ('/usr/share/wordlists/rockyou.txt','/usr/share/wordlists/dirb/common.txt'):
            if Path(c).exists(): return c
        return ''

    def load_prefs(self):
        path = PREFS if PREFS.exists() else LEGACY_CFG / 'preferencias.json'
        data = prefs.carregar(path)
        self.use_proxychains.set(data.get('proxychains', False))
        path = TGCFG if TGCFG.exists() else LEGACY_CFG / 'telegram.json'
        data = prefs.carregar(path)
        if data:
            self.tg_token.set(data.get('token') or '')
            self.tg_chat.set(data.get('chat') or '')
    def save_prefs(self):
        prefs.salvar(PREFS, {'proxychains': self.use_proxychains.get()})
    def save_tg(self):
        try:
            prefs.salvar(TGCFG, {'token': self.tg_token.get(), 'chat': self.tg_chat.get()})
        except OSError as exc:
            messagebox.showerror('Configuração do Telegram', str(exc), parent=self.root)

    # ───────────────────────── tema moderno ─────────────────────────
    def theme(self):
        theme.aplicar(self.root, self.F)

    def card(self, parent, title, color, pady=(0, 12)):
        return widgets.card(parent, title, color, self.F, pady)

    def scrollcol(self, parent):
        return widgets.scrollcol(parent)

    # label que usa GRID (para casar com os campos)
    def lbl(self,parent,text,row,col=0,columnspan=3,muted=False):
        tk.Label(parent,text=text,bg=PANEL,fg=(MUTED if muted else FG),font=(self.F,9)).grid(
            row=row,column=col,columnspan=columnspan,sticky='w',pady=(4,2))

    # ───────────────────────── build ─────────────────────────
    def build(self):
        self.theme()
        self.main_frame=tk.Frame(self.root,bg=BG)
        self.sidebar=tk.Frame(self.main_frame,bg=PANEL,width=180)
        self.sidebar.pack_propagate(False)
        sidebar_menu=self.scrollcol(self.sidebar)
        tk.Label(sidebar_menu,text='AUDITORIA E GUIAS',bg=PANEL,fg=MUTED,font=(self.F,10,'bold')).pack(anchor='w',padx=12,pady=(18,10))
        self.tool_windows={}
        self.content_frame=tk.Frame(self.main_frame,bg=BG)
        self.content_frame.pack(side='left',fill='both',expand=True)
        head=tk.Frame(self.content_frame,bg=BG); head.pack(fill='x',padx=18,pady=(14,8))
        menu_button = ttk.Button(head, text='☰', width=3, style='Toolbar.TButton',
                                 command=self.toggle_sidebar)
        menu_button.pack(side='left', padx=(0, 8))
        HoverTip(menu_button, lambda: 'Fechar menu lateral' if self.sidebar.winfo_manager()
                 else 'Abrir menu lateral')
        assistant = ttk.Button(head, text='✦', width=3, style='Toolbar.TButton', command=self.open_ctf_assistant)
        assistant.pack(side='right', padx=(8, 0))
        HoverTip(assistant, 'Assistente do CTF')
        dot=tk.Canvas(head,width=14,height=14,bg=BG,highlightthickness=0); dot.pack(side='left',pady=2)
        dot.create_oval(2,2,12,12,fill=ACCENT,outline='')
        tk.Label(head,text='Cyberpm',bg=BG,fg=FG,font=(self.F,17,'bold')).pack(side='left',padx=(8,0))
        tk.Label(head,text='v'+APP_VERSION,bg=BG,fg=MUTED,font=(self.F,10)).pack(side='left',padx=(8,0))
        self.status_chip=tk.Label(head,textvariable=self.status,bg=PANEL2,fg=MUTED,font=(self.F,9),padx=10,pady=3)
        self.status_chip.pack(side='left',padx=16)
        tk.Label(head,textvariable=self.alert_count,bg=BG,fg=ORANGE,font=(self.F,12,'bold')).pack(side='right',padx=(6,0))
        tk.Label(head,text='achados',bg=BG,fg=MUTED,font=(self.F,9)).pack(side='right',padx=(0,14))
        tk.Label(head,textvariable=self.elapsed,bg=BG,fg=FG,font=(self.F,11,'bold')).pack(side='right',padx=(0,14))

        actions=tk.Frame(self.content_frame,bg=BG)
        actions.pack(fill='x',padx=18,pady=(0,8))
        self.action_bar=actions
        self.start_btn=ttk.Button(actions,text='▶ Iniciar teste',style='Toolbar.Start.TButton',command=self.start)
        self.start_btn.grid(row=0,column=0,sticky='ew',padx=2,pady=3)
        self.stop_btn=ttk.Button(actions,text='■ Parar',style='Toolbar.Stop.TButton',command=self.stop,state='disabled')
        self.stop_btn.grid(row=0,column=1,sticky='ew',padx=2,pady=3)
        ttk.Button(actions,text='Fases…',style='Toolbar.TButton',command=self.sel_phases).grid(row=0,column=2,sticky='ew',padx=2,pady=3)
        self.findings_btn=ttk.Button(actions,text='Achados',style='Accent.TButton',command=self.open_findings)
        self.findings_btn.grid(row=0,column=3,sticky='ew',padx=2,pady=3)
        self.report_btn=ttk.Button(actions,text='Relatório',command=self.open_report,state='disabled')
        self.report_btn.configure(style='Toolbar.TButton')
        self.report_btn.grid(row=0,column=4,sticky='ew',padx=2,pady=3)
        ttk.Checkbutton(actions,text='WPScan',variable=self.wordpress).grid(row=0,column=5,padx=3,pady=3)
        ttk.Button(actions,text='Terminal',style='Toolbar.TButton',command=self.open_terminal_log).grid(row=0,column=6,sticky='ew',padx=2,pady=3)
        actions.columnconfigure(tuple(range(7)),weight=1,uniform='actions')
        for title, builder in (('Testar métodos HTTP',self.sec_http_methods),
                               ('Brute force',self.sec_brute),('Acesso e sessao',self.sec_auth),
                               ('Rede e anonimato',self.sec_anon),('Telegram',self.sec_tg)):
            window=tk.Toplevel(self.root)
            window.withdraw()
            window.title('Cyberpm - '+title)
            if builder == self.sec_http_methods:
                width = min(960, window.winfo_screenwidth() - 40)
                height = min(920, window.winfo_screenheight() - 100)
                window.geometry(f'{width}x{height}')
                window.minsize(min(600, width), min(560, height))
            else:
                window.geometry('720x780')
                window.minsize(600,560)
            window.configure(bg=BG)
            window.protocol('WM_DELETE_WINDOW',window.withdraw)
            window.transient(self.root)
            builder(self.scrollcol(window))
            self.tool_windows[title]=window
        links=[('CTF',self.open_ctf),
               ('Estudos do CTF',self.open_ctf_study),
               ('Bug Bounty',self.open_bug_bounty),
               ('Guia de ferramentas',self.open_bounty_guide),
               (None,None),
               ('Testar métodos HTTP',lambda:self.open_tool_window('Testar métodos HTTP')),
               ('Gerador de listas',self.open_study_lists),
               ('Scan PHP',self.open_php2shell),
               ('Hydra',self.open_hydra),
               ('John',self.open_john),
               ('Sherlock',self.open_sherlock),
               ('Shodan',self.open_shodan),
               ('Resultados de ferramentas',self.open_local_tool_results),
               ('Metadados',self.open_metadata),
               ('Brute force',lambda:self.open_tool_window('Brute force')),
               ('Acesso e sessao',lambda:self.open_tool_window('Acesso e sessao')),
               ('Login no navegador',self.open_login_modal),
               ('Rede e anonimato',lambda:self.open_tool_window('Rede e anonimato')),
               ('Telegram',lambda:self.open_tool_window('Telegram'))]
        for label, command in links:
            if label is None:
                ttk.Separator(sidebar_menu).pack(fill='x',padx=9,pady=8)
                tk.Label(sidebar_menu,text='UTILITÁRIOS',bg=BG,fg=MUTED,
                         font=(self.F,10,'bold')).pack(anchor='w',padx=12,pady=(2,5))
                continue
            ttk.Button(sidebar_menu,text=label,command=command).pack(fill='x',padx=9,pady=3)

        audit=ttk.Frame(self.content_frame)
        audit.pack(fill='both',expand=True,padx=14,pady=(0,14))
        pw=ttk.Panedwindow(audit,orient='horizontal'); pw.pack(fill='both',expand=True)
        self.main_panes=pw
        left=tk.Frame(pw,bg=BG); right=tk.Frame(pw,bg=BG); pw.add(left,weight=3); pw.add(right,weight=4)

        L=self.scrollcol(left)
        self.sec_alvo(L); self.sec_local_target(L); self.sec_acoes(L)
        self.sec_right(right)
        self.welcome=WelcomeScreen(self.root,self.show_main)
        self.welcome.pack(fill='both',expand=True)

    def toggle_sidebar(self):
        if self.sidebar.winfo_manager():
            self.sidebar.pack_forget()
        else:
            self.sidebar.pack(side='left', fill='y', before=self.content_frame)

    def open_tool_window(self,title):
        window=self.tool_windows[title]
        window.deiconify()
        window.lift()

    def sec_http_methods(self, parent):
        card = self.card(parent, 'REQUISIÇÃO HTTP', ACCENT)
        card.columnconfigure(0, weight=1)
        method = tk.StringVar(value='POST')
        endpoint = tk.StringVar()
        content_type = tk.StringVar(value='application/json')
        body_status = tk.StringVar()
        result = tk.StringVar()
        window = parent.winfo_toplevel()

        self.lbl(card, 'Método HTTP exigido pelo endpoint', 0)
        ttk.Combobox(card, textvariable=method, state='readonly',
                     values=('POST', 'PUT', 'DELETE')).grid(row=1, column=0, sticky='ew')
        self.lbl(card, 'URL da rota, incluindo http:// ou https://', 2)
        ttk.Entry(card, textvariable=endpoint).grid(row=3, column=0, sticky='ew')
        self.lbl(card, 'Formato do corpo (use application/json para JSON)', 4)
        ttk.Entry(card, textvariable=content_type).grid(row=5, column=0, sticky='ew')
        self.lbl(card, 'Corpo da requisição (preencha se a rota exigir)', 6)
        editor = tk.Frame(card, bg=PANEL)
        editor.grid(row=7, column=0, sticky='ew')
        body = tk.Text(editor, height=20, wrap='word', bg=PANEL2, fg=FG, insertbackground=FG)
        scrollbar = ttk.Scrollbar(editor, orient='vertical', command=body.yview)
        body.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        body.pack(side='left', fill='both', expand=True)

        def reject_constant(value):
            raise ValueError(f'{value} não é um valor JSON válido.')

        def parse_body(source):
            return json.loads(source, parse_constant=reject_constant)

        def show_json_error(error):
            if isinstance(error, json.JSONDecodeError):
                body_status.set(f'JSON inválido na linha {error.lineno}, coluna {error.colno}. '
                                'Confira aspas duplas, true/false em minúsculas e vírgulas.')
            elif isinstance(error, RecursionError):
                body_status.set('O JSON tem níveis de aninhamento demais.')
            else:
                body_status.set(str(error))

        def format_json():
            source = body.get('1.0', 'end-1c')
            if not source.strip():
                body_status.set('Cole um JSON ou um dicionário Python no campo Corpo.')
                return
            if len(source.encode('utf-8')) > 65536:
                body_status.set('O corpo da requisição deve ter no máximo 64 KiB.')
                return
            converted = False
            try:
                value = parse_body(source)
            except json.JSONDecodeError as error:
                try:
                    value = ast.literal_eval(source.strip())
                except (SyntaxError, ValueError, RecursionError):
                    show_json_error(error)
                    return
                converted = True
            except (ValueError, RecursionError) as error:
                show_json_error(error)
                return
            try:
                formatted = json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False)
            except (TypeError, ValueError, RecursionError):
                body_status.set('O corpo contém valores que não podem ser representados em JSON.')
                return
            if len(formatted.encode('utf-8')) > 65536:
                body_status.set('O JSON formatado ultrapassa o limite de 64 KiB.')
                return
            body.replace('1.0', 'end-1c', formatted)
            body_status.set('Corpo convertido para JSON.' if converted else 'JSON formatado.')

        def send():
            url = endpoint.get().strip()
            selected = method.get()
            source = body.get('1.0', 'end-1c')
            data = source.encode('utf-8') or None
            media_type = content_type.get().strip()
            body_status.set('')
            result.set('')
            try:
                parsed = urlparse(url)
                valid_url = (parsed.scheme in ('http', 'https') and parsed.hostname
                             and parsed.username is None and not parsed.fragment
                             and (parsed.port is None or parsed.port > 0)
                             and not any(char.isspace() or ord(char) < 32 for char in url))
            except ValueError:
                valid_url = False
            if not valid_url:
                result.set('Informe uma URL HTTP(S) completa, sem credenciais ou fragmento.')
                return
            if data is not None and len(data) > 65536:
                result.set('O corpo da requisição deve ter no máximo 64 KiB.')
                return
            if data and (not media_type or any(not 32 <= ord(char) <= 126 for char in media_type)):
                result.set('Informe um Content-Type válido para o corpo.')
                return
            media_kind = media_type.partition(';')[0].strip().lower()
            if data and (media_kind == 'application/json' or media_kind.endswith('+json')):
                try:
                    parse_body(source)
                except (ValueError, RecursionError) as error:
                    show_json_error(error)
                    return
            if not messagebox.askokcancel('Enviar requisição',
                                          f'{selected} {url}\n\nA requisição pode alterar dados no servidor.',
                                          parent=window):
                return
            headers = {'Content-Type': media_type} if data else {}
            responses = queue.Queue()
            button.configure(state='disabled')
            result.set('Aguardando resposta…')

            def request():
                response = probe(build_opener(NoRedirect()), url, selected, headers, 10, data)
                responses.put(response)

            def poll():
                try:
                    response = responses.get_nowait()
                except queue.Empty:
                    window.after(100, poll)
                    return
                button.configure(state='normal')
                if response['status'] is None:
                    result.set(response['assessment'].capitalize())
                    return
                details = [f"HTTP {response['status']} · {response['elapsed_ms']} ms",
                           response['assessment']]
                if response.get('content_type'):
                    details.append(f"Content-Type · {response['content_type']}")
                if response.get('allow'):
                    details.append(f"Allow · {response['allow']}")
                result.set('\n'.join(details))

            threading.Thread(target=request, daemon=True).start()
            window.after(100, poll)

        actions = tk.Frame(card, bg=PANEL)
        actions.grid(row=8, column=0, sticky='w', pady=8)
        ttk.Button(actions, text='Converter para JSON', command=format_json).pack(side='left', padx=(0, 8))
        button = ttk.Button(actions, text='Enviar requisição…', command=send)
        button.pack(side='left')
        tk.Label(card, textvariable=body_status, bg=PANEL, fg=FG, justify='left',
                 wraplength=540).grid(row=9, column=0, sticky='w')
        tk.Label(card, textvariable=result, bg=PANEL, fg=FG, justify='left',
                 wraplength=540).grid(row=10, column=0, sticky='w')

    def show_main(self):
        self.welcome.pack_forget()
        self.main_frame.pack(fill='both',expand=True)
        self.root.update_idletasks()
        self.main_panes.sashpos(0,max(320,int(self.main_panes.winfo_width()*0.38)))
        self.target_entry.focus_set()

    def show_welcome(self):
        self.main_frame.pack_forget()
        self.welcome.pack(fill='both',expand=True)

    def sec_alvo(self,L):
        c=self.card(L,'ALVO',ACCENT)
        c.columnconfigure(0,weight=1)
        self.lbl(c,'Domínio, URL ou IP',0)
        e=ttk.Entry(c,textvariable=self.target); e.grid(row=1,column=0,columnspan=3,sticky='ew'); e.focus_set()
        self.target_entry=e
        self.lbl(c,'Script',3)
        ttk.Entry(c,textvariable=self.script).grid(row=4,column=0,columnspan=2,sticky='ew')
        ttk.Button(c,text='…',width=3,command=self.browse).grid(row=4,column=2,padx=(6,0))
        r=tk.Frame(c,bg=PANEL); r.grid(row=5,column=0,columnspan=3,sticky='w',pady=(10,0))
        tk.Label(r,text='Modo',bg=PANEL,fg=MUTED,font=(self.F,9)).pack(side='left',padx=(0,8))
        ttk.Combobox(r,textvariable=self.scan_mode,state='readonly',width=12,values=('Rápido','Completo','Profundo')).pack(side='left')
        ttk.Checkbutton(c,text='Instalar ferramentas automaticamente',variable=self.install_tools).grid(row=6,column=0,columnspan=3,sticky='w',pady=(8,0))

    def sec_local_target(self, parent):
        card = self.card(parent, 'ANÁLISE LOCAL', ACCENT)
        card.columnconfigure(0, weight=1)
        self.local_kind = tk.StringVar(self.root, value='Pasta de código')
        self.local_target = tk.StringVar(self.root)
        mode = ttk.Combobox(card, textvariable=self.local_kind, state='readonly',
                            values=('Pasta de código', 'APK'))
        mode.grid(row=0, column=0, sticky='w')
        mode.bind('<<ComboboxSelected>>', lambda event: self.local_target.set(''))
        entry = ttk.Entry(card, textvariable=self.local_target)
        entry.grid(row=1, column=0, sticky='ew', pady=(6, 0))
        entry.bind('<Return>', lambda event: self.start_local_target())
        ttk.Button(card, text='Selecionar…', command=self.choose_local_target).grid(
            row=1, column=1, padx=(6, 0), pady=(6, 0))
        ttk.Button(card, text='▶ Iniciar', command=self.start_local_target).grid(
            row=2, column=0, columnspan=2, sticky='ew', pady=(6, 0))

    def choose_local_target(self):
        from local_analysis import choose_local_target

        selected = choose_local_target(self.root, self.local_kind.get())
        if selected:
            self.local_target.set(selected)

    def start_local_target(self):
        window = self.open_local_analysis()
        window.start(self.local_target.get(), self.local_kind.get())

    def sec_acoes(self,L):
        c=self.card(L,'AÇÕES',GREEN)
        c.columnconfigure((0,1),weight=1,uniform='tools')
        tools = [('JS & Segredos', self.open_secrets), ('Subdomínios', self.open_subdomains)]
        for column, (label, command) in enumerate(tools):
            button=ttk.Button(c,text=label,command=command)
            button.grid(row=0,column=column,sticky='ew',padx=3,pady=3)
            if column==0: self.secrets_btn=button
        self.ports_btn=ttk.Button(c,text='Portas: 0',command=self.open_ports,state='disabled')
        self.ports_btn.grid(row=1,column=0,sticky='ew',padx=3,pady=3)
        ttk.Button(c,text='Limpar resultados…',command=self.clear_results).grid(row=1,column=1,sticky='ew',padx=3,pady=3)
        ttk.Checkbutton(c,text='Usar proxychains na auditoria web',variable=self.use_proxychains,command=self.save_prefs).grid(row=2,column=0,columnspan=2,sticky='w',pady=(8,0))

    def open_ctf(self):
        from ctf_window import CtfWindow

        window = getattr(self, 'ctf_window', None)
        if window is None or not window.winfo_exists():
            window = self.ctf_window = CtfWindow(
                self.root,
                tools={'John': self.open_john, 'Hydra': self.open_hydra},
                telegram_settings=self.ctf_telegram_settings,
            )
        window.deiconify()
        window.lift()
        return window

    def ctf_telegram_settings(self):
        if not self.tg_enabled.get():
            return None
        token = self.tg_token.get().strip()
        chat = self.tg_chat.get().strip()
        return (token, chat) if token and chat else None

    def open_ctf_assistant(self):
        window = self.open_ctf()
        window.after_idle(window.show_assistant_menu)

    def open_ctf_study(self):
        from ctf_offline import OfflineCtfWindow

        window = getattr(self, 'ctf_study_window', None)
        if window is None or not window.winfo_exists():
            window = self.ctf_study_window = OfflineCtfWindow(self.root)
        window.tabs.select(window.study_tab)
        window.deiconify()
        window.lift()
        return window

    def open_ctf_manual(self, _event=None):
        window = getattr(self, 'ctf_manual_window', None)
        if window is not None and window.winfo_exists():
            window.lift()
            return 'break' if _event else window
        self.ctf_manual_window = open_ctf_manual(self.root)
        return 'break' if _event else self.ctf_manual_window

    def deepseek_context(self):
        parts = ['Cyberpm está aberto. Ajude a usar o aplicativo ou interpretar a evidência fornecida.',
                 'Alvo atual: ' + (self.target.get().strip() or '(nenhum)')]
        if self.output_dir:
            parts.append('Pasta de resultados atual: ' + str(self.output_dir))
        try:
            parts.append('Log atual:\n' + self.log.get('1.0', 'end-1c')[-18000:])
        except tk.TclError:
            pass
        return '\n\n'.join(parts)

    def open_deepseek(self, _event=None, *, credentials=False):
        handbook = getattr(self.root, 'ctf_handbook', None)
        if handbook is not None and handbook.winfo_exists():
            return 'break' if _event is not None else None
        window = getattr(self, 'deepseek_window', None)
        if window is None or not window.winfo_exists():
            window = self.deepseek_window = DeepSeekAssistant(self.root, self.deepseek_context)
        if credentials:
            window.focus_api_key()
        else:
            window.focus_prompt()
        return 'break' if _event is not None else window

    def open_deepseek_credentials(self, event=None):
        return self.open_deepseek(event, credentials=True)

    def open_bounty_guide(self):
        from tool_guide.window import BountyWindow

        window = getattr(self, 'bounty_window', None)
        if window is not None and window.winfo_exists():
            window.lift()
            return
        tools = self.script_listing(ROOT/'cyberpm.sh', '--phase-tools')
        if tools is None:
            return
        tool_lists = dict(line.split('\t', 1) for line in tools)
        phases = [(number, name, tool_lists.get(str(number), 'Análise local'))
                  for number, name in PHASES]
        self.bounty_window = BountyWindow(self.root, phases)

    def script_listing(self, script, *args):
        try:
            bash='bash'
            if os.name=='nt':
                git_bash=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Git/bin/bash.exe'
                if git_bash.is_file(): bash=str(git_bash)
            return subprocess.run([bash, str(script), *args], check=True,
                                  capture_output=True, text=True, timeout=5).stdout.splitlines()
        except (OSError, subprocess.SubprocessError) as error:
            messagebox.showerror('CyberPM', f'Não foi possível consultar o executor. {error}', parent=self.root)
            return None

    def open_bug_bounty(self):
        """Start only the curated bounty phases after explicit scope confirmation."""
        if self.running:
            return messagebox.showinfo('Execução','Aguarde a auditoria atual terminar.')
        if not self.target.get().strip():
            return messagebox.showwarning('Bug Bounty','Informe primeiro o domínio, a URL ou o IP autorizado no campo Alvo.')
        w=tk.Toplevel(self.root); w.title('Fluxo Bug Bounty'); w.geometry('580x260'); w.configure(bg=BG)
        w.transient(self.root); w.grab_set()
        tk.Label(w,text='Reconhecimento e verificações focadas',bg=BG,fg=FG,
                 font=(self.F,12,'bold')).pack(anchor='w',padx=18,pady=(18,8))
        tk.Label(w,text='Executa um conjunto reduzido de fases; não inicia o fluxo geral. Confirme que o alvo e as verificações estão autorizados pelas regras do programa.',
                 bg=BG,fg=MUTED,wraplength=475,justify='left').pack(anchor='w',padx=18)
        authorized=tk.BooleanVar(value=False); wordpress=tk.BooleanVar(value=self.wordpress.get())
        ttk.Checkbutton(w,text='Confirmei o escopo e as regras do programa',variable=authorized).pack(anchor='w',padx=18,pady=(12,3))
        ttk.Checkbutton(w,text='O alvo usa WordPress (incluir inventário WPScan)',variable=wordpress).pack(anchor='w',padx=18,pady=3)
        row=tk.Frame(w,bg=BG); row.pack(fill='x',padx=18,pady=14)
        def launch():
            if not authorized.get():
                return messagebox.showwarning('Escopo','Confirme que o alvo e as verificações estão autorizados.',parent=w)
            self.wordpress.set(wordpress.get())
            self.bug_bounty_run=True
            try:
                self.start()
            finally:
                self.bug_bounty_run=False
            if self.running: w.destroy()
        ttk.Button(row,text='Iniciar fluxo',style='Start.TButton',command=launch).pack(side='left')
        def show_inventory_tools():
            from tool_guide.catalog import inventory_tool_status

            messagebox.showinfo('Ferramentas de inventário',
                                '\n'.join(inventory_tool_status()), parent=w)

        ttk.Button(row,text='Ferramentas instaladas',command=show_inventory_tools).pack(side='left',padx=8)
        ttk.Button(row,text='Cancelar',command=w.destroy).pack(side='right')

    def open_study_lists(self):
        from study_lists import open_study_lists
        open_study_lists(self.root)

    def open_shodan(self):
        from shodan_window import ShodanWindow
        window=getattr(self,'shodan_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return
        self.shodan_window=ShodanWindow(self.root)

    def open_metadata(self):
        from metadata_window import MetadataWindow
        window=getattr(self,'metadata_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return
        self.metadata_window=MetadataWindow(self.root)

    def open_hydra(self):
        from hydra_window import HydraWindow
        window=getattr(self,'hydra_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return window
        self.hydra_window=HydraWindow(self.root)
        from urllib.parse import urlsplit
        target=self.target.get().strip()
        if target:
            self.hydra_window.target.set(urlsplit(target if '://' in target else '//'+target).hostname or target)
        return self.hydra_window

    def open_john(self):
        from john_window import JohnWindow
        window=getattr(self,'john_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return window
        self.john_window=JohnWindow(self.root)
        return self.john_window

    def open_sherlock(self):
        from sherlock_window import SherlockWindow
        window=getattr(self,'sherlock_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return
        self.sherlock_window=SherlockWindow(self.root)

    def clear_results(self):
        if self.running or self.brute_running:
            return messagebox.showinfo('Limpar resultados','Aguarde a execução terminar antes de apagar os resultados.')
        if not self.output_dir:
            return messagebox.showinfo('Limpar resultados','Nenhuma auditoria selecionada.')
        try:
            directory=result_directory(ROOT/'cyberpm-out',self.output_dir)
        except ValueError as exc:
            return messagebox.showwarning('Limpar resultados',str(exc))
        if not messagebox.askyesno('Apagar auditoria local',f'Apagar permanentemente a pasta abaixo, incluindo relatórios e arquivos baixados?\n\n{directory}'):
            return
        try:
            shutil.rmtree(directory)
        except OSError as exc:
            return messagebox.showerror('Limpar resultados',f'Não foi possível concluir a exclusão: {exc}')
        self.output_dir=None; self.finished_phases.clear(); self.current_phase=None; self.phase_messages={n:[] for n,_ in PHASES}
        self.seen_findings=0; self.find_rows={}; self.started=None
        self.out_label.set('Saída: —'); self.alert_count.set('0'); self.alert_banner.set('Sem achados ainda')
        self.clear_log(); self.status.set('Pronto'); self.status_chip.configure(fg=MUTED)
        self.progress['value']=0; self.progress_text.set('Resultados locais removidos'); self.elapsed.set('00:00:00')
        self.report_btn.configure(state='disabled'); self.refresh_ports(); self.save_prefs()
        for n in self.phase_rows: self.tree.set(self.phase_rows[n],'s','Pendente')
        if hasattr(self,'ftree') and self.ftree.winfo_exists(): self.ftree.delete(*self.ftree.get_children())
        if hasattr(self,'stree') and self.stree.winfo_exists(): self.stree.delete(*self.stree.get_children())

    def refresh_ports(self):
        path=Path(self.output_dir)/'02_portas'/'portas.json' if self.output_dir else None
        try:
            host,ports=read_port_inventory(path)
        except (OSError,ValueError,KeyError,TypeError):
            host=''; ports=[]
        short_host=host if len(host)<=18 else host[:15]+'…'
        label=f'Portas: {len(ports)} · {short_host}' if host else 'Portas: 0'
        self.ports_btn.configure(text=label,state='normal' if ports else 'disabled')

    def refresh_result_buttons(self):
        """Keep result buttons highlighted while their inventory is nonempty."""
        base=Path(self.output_dir) if self.output_dir else None
        def has_lines(relative, skip=0):
            if base is None: return False
            try:
                with (base/relative).open(encoding='utf-8',errors='replace') as stream:
                    for _ in range(skip): next(stream, None)
                    return any(line.strip() for line in stream)
            except OSError: return False
        self.sync_findings()
        findings=base is not None and bool(collected_findings(base))
        js=any((has_lines(path, skip) for path,skip in (
            ('29_js/manifest.tsv',0), ('29_js/endpoints.tsv',1),
            ('29_js/segredos.tsv',1), ('18_ident/dados_sensiveis_mascarados.tsv',1))))
        if base is not None:
            self.refresh_ports()
        ports='disabled' not in self.ports_btn.state()
        for button,available,normal in ((self.findings_btn,findings,'Accent.TButton'),
                                        (self.secrets_btn,js,'TButton'),
                                        (self.ports_btn,ports,'TButton')):
            button.configure(style='ResultAlert.TButton' if available else normal)
        self.root.after(800,self.refresh_result_buttons)

    def open_ports(self):
        if not self.output_dir: return
        path=Path(self.output_dir)/'02_portas'/'portas.json'
        try:
            host,ports=read_port_inventory(path)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            return messagebox.showwarning('Portas',f'Inventário indisponível: {exc}')
        window=tk.Toplevel(self.root); window.title('Portas descobertas — '+host); window.geometry('700x440'); window.configure(bg=BG)
        tk.Label(window,text='Serviços do alvo salvo: '+host,bg=BG,fg=FG).pack(anchor='w',padx=12,pady=12)
        tk.Label(window,text=f'Inventários salvos em {path.parent}\nAs portas do Naabu são candidatas a revisão.',bg=BG,fg=MUTED,wraplength=660,justify='left').pack(anchor='w',padx=12)
        text=tk.Text(window,bg=PANEL,fg=FG,height=12,wrap='word'); text.pack(fill='both',expand=True,padx=12)
        try: content=(path.parent/'portas.txt').read_text(errors='replace')
        except OSError:
            content=''
        confirmed={int(port) for port in re.findall(r'^(\d+)/tcp[ \t]+open\b(?![ \t]+naabu\b)',content,re.MULTILINE)}
        pending=sorted(set(ports)-confirmed)
        if pending:
            content += '\nCandidatas do Naabu: '+', '.join(map(str,pending))+'\n'
        text.insert('end',content); text.configure(state='disabled')
        selected=tk.StringVar(value=','.join(map(str,sorted(confirmed & set(ports)))))
        tk.Label(window,text='Portas para revisar (separadas por vírgula)',bg=BG,fg=MUTED).pack(anchor='w',padx=12,pady=(10,2))
        ttk.Entry(window,textvariable=selected).pack(fill='x',padx=12)
        def execute():
            if self.running: return messagebox.showinfo('Portas','Aguarde a execução atual terminar.')
            if self.brute_running: return messagebox.showinfo('Portas','Aguarde os testes de login terminarem.')
            try:
                values={int(item.strip()) for item in selected.get().split(',') if item.strip()}
                if not values or not values.issubset(ports): raise ValueError()
            except ValueError:
                return messagebox.showwarning('Portas','Selecione somente portas do inventário, separadas por vírgula.')
            args=[sys.executable,'-u',str(ROOT/'port_review.py'),'--inventory',str(path),'--include-candidates','--ports',','.join(map(str,sorted(values)))]
            if not self.install_tools.get() or (
                not shutil.which('nmap') and not messagebox.askyesno(
                    'Instalar Nmap', 'O CyberPM tentará instalar o Nmap (pacote nmap). Continuar?',
                    parent=window,
                )
            ):
                args.append('--no-install')
            try:
                if self.log_model.paused: self.toggle_log_pause()
                proc=process.start(args, cwd=ROOT)
            except OSError as exc:
                return messagebox.showerror('Portas',str(exc))
            self.proc=proc; self.running=True; self.stop_requested=False; self.current_phase=None; self.started=time.time(); self.execution_paused_seconds=0; self.execution_paused_at=None
            self.start_btn.configure(state='disabled'); self.stop_btn.configure(state='normal'); self.report_btn.configure(state='disabled')
            self.status.set('Revisando portas'); self.status_chip.configure(fg=ACCENT)
            threading.Thread(target=process.read, args=(self.proc, self.events, clean), daemon=True).start(); self.root.after(1000,self.tick)
        ttk.Button(window,text='Testar serviços das portas selecionadas',command=execute,state='disabled' if self.running else 'normal').pack(pady=12)

    def sec_anon(self,L):
        c=self.card(L,'ANONIMATO · IP & MAC',ANON)
        tk.Label(c,text='Opcional — troque identidade antes de varrer.',bg=PANEL,fg=MUTED,font=(self.F,9)).pack(anchor='w')
        r=tk.Frame(c,bg=PANEL); r.pack(fill='x',pady=(8,6))
        tk.Label(r,text='Interface',bg=PANEL,fg=MUTED,font=(self.F,9)).pack(side='left',padx=(0,8))
        ttk.Entry(r,textvariable=self.anon_iface,width=10).pack(side='left')
        ttk.Button(r,text='Detectar',style='Anon.TButton',command=self.anon_detect).pack(side='left',padx=6)
        ttk.Button(r,text='Ver IP/MAC',command=self.anon_check).pack(side='left')
        g=tk.Frame(c,bg=PANEL); g.pack(fill='x',pady=2)
        ttk.Button(g,text='🔄  Trocar MAC',style='Anon.TButton',command=self.anon_mac).pack(side='left')
        ttk.Button(g,text='♻  Renovar IP',style='Anon.TButton',command=self.anon_ip).pack(side='left',padx=6)
        ttk.Button(g,text='↺  MAC original',command=self.anon_mac_restore).pack(side='left')
        g2=tk.Frame(c,bg=PANEL); g2.pack(fill='x',pady=(6,0))
        ttk.Button(g2,text='🧅 Tor ON',style='Anon.TButton',command=lambda:self.anon_run(['bash','-lc','systemctl start tor'],'tor',True)).pack(side='left')
        ttk.Button(g2,text='Tor OFF',command=lambda:self.anon_run(['bash','-lc','systemctl stop tor'],'tor',True)).pack(side='left',padx=6)
        ttk.Button(g2,text='AnonSurf ON',style='Anon.TButton',command=lambda:self.anon_run(['bash','-lc','anonsurf start'],'anonsurf',True)).pack(side='left')
        ttk.Button(g2,text='OFF',command=lambda:self.anon_run(['bash','-lc','anonsurf stop'],'anonsurf',True)).pack(side='left',padx=6)

    def sec_brute(self,L):
        c=self.card(L,'BRUTE FORCE · UMA CONTA',PINK)
        c.columnconfigure(0,weight=1); c.columnconfigure(1,weight=1)
        self.lbl(c,'1. Endpoint que recebe o POST (pode diferir da pagina)',0)
        ttk.Entry(c,textvariable=self.brute_url).grid(row=1,column=0,columnspan=2,sticky='ew')
        ttk.Button(c,text='Ajuda',style='Accent.TButton',command=self.detect_api).grid(row=1,column=2,padx=(6,0))
        self.lbl(c,'2. Usuário ou e-mail da conta de teste',2)
        ttk.Entry(c,textvariable=self.brute_user).grid(row=3,column=0,columnspan=3,sticky='ew')
        self.lbl(c,'3. Senhas candidatas (uma por linha)',4)
        self.brute_pw=tk.Text(c,height=4,bg=PANEL2,fg=FG,insertbackground=ACCENT,font=('Monospace',10),
                              relief='flat',highlightthickness=1,highlightbackground=BORDER,highlightcolor=ACCENT)
        self.brute_pw.grid(row=5,column=0,columnspan=3,sticky='ew')
        r=tk.Frame(c,bg=PANEL); r.grid(row=6,column=0,columnspan=3,sticky='w',pady=(6,0))
        ttk.Button(r,text='Importar',command=self.import_pw).pack(side='left')
        ttk.Button(r,text='Limpar',command=lambda:(self.brute_pw.delete('1.0','end'))).pack(side='left',padx=6)
        tk.Label(r,text='Uma conta · intervalo 1s · até 50 senhas',bg=PANEL,fg=MUTED,font=(self.F,9)).pack(side='left',padx=(12,6))
        r2=tk.Frame(c,bg=PANEL); r2.grid(row=7,column=0,columnspan=3,sticky='ew',pady=(8,0)); r2.columnconfigure(1,weight=1)
        ttk.Checkbutton(r2,text='Usar wordlist',variable=self.use_wordlist,command=self.toggle_wordlist).grid(row=0,column=0,columnspan=3,sticky='w',pady=(0,6))
        self.wordlist_entry=ttk.Entry(r2,textvariable=self.brute_wordlist,state='disabled')
        self.wordlist_entry.grid(row=1,column=0,columnspan=2,sticky='ew')
        self.wordlist_button=ttk.Button(r2,text='…',width=3,command=self.browse_wl,state='disabled')
        self.wordlist_button.grid(row=1,column=2,padx=(6,0))
        rb=tk.Frame(c,bg=PANEL); rb.grid(row=8,column=0,columnspan=3,sticky='ew',pady=(10,4))
        ttk.Button(rb,text='Como usar',command=self.login_help).pack(side='right')
        self.login_validate_btn=ttk.Button(rb,text='Validar envio (1 senha)',style='Accent.TButton',command=lambda:self.brute_force(validation=True))
        self.login_validate_btn.pack(side='left',padx=(0,6))
        self.brute_btn=ttk.Button(rb,text='▶ Iniciar brute force',style='Start.TButton',command=self.brute_force); self.brute_btn.pack(side='left')
        ttk.Button(rb,text='Parar',style='Stop.TButton',command=self.stop_brute).pack(side='left',padx=6)
        ttk.Progressbar(c,variable=self.brute_progress,maximum=100).grid(row=9,column=0,columnspan=3,sticky='ew')
        tk.Label(c,textvariable=self.brute_status,bg=PANEL,fg=MUTED,font=(self.F,9),wraplength=550,justify='left').grid(row=10,column=0,columnspan=3,sticky='w',pady=(4,0))
        settings=tk.Frame(c,bg=PANEL); settings.grid(row=11,column=0,columnspan=3,sticky='ew',pady=8)
        for row,label,var in ((0,'Campo usuário',self.login_user_field),(1,'Campo senha',self.login_password_field),
                              (3,'Marcador de sucesso',self.login_marker),(4,'Campo CSRF (opcional)',self.login_csrf),(5,'Campos extras (JSON)',self.login_extra)):
            tk.Label(settings,text=label,bg=PANEL,fg=MUTED).grid(row=row,column=0,sticky='w',pady=2)
            ttk.Entry(settings,textvariable=var).grid(row=row,column=1,sticky='ew',padx=6)
        settings.columnconfigure(1,weight=1)
        tk.Label(settings,text='Formato',bg=PANEL,fg=MUTED).grid(row=2,column=0,sticky='w')
        ttk.Combobox(settings,textvariable=self.login_format,values=('json','form'),state='readonly',width=12).grid(row=2,column=1,sticky='w',padx=6)
        tk.Label(c,text='Configure os campos acima antes de iniciar. HTTP 200/302 sozinho não confirma login.\nParada em sucesso indicado, bloqueio ou erro. CAPTCHA/MFA exigem login manual.',bg=PANEL,fg=MUTED,justify='left',wraplength=360).grid(row=12,column=0,columnspan=3,sticky='w')

    def login_help(self):
        messagebox.showinfo('Teste de senhas — como usar',
            '1. Informe o Alvo e a URL real do POST de login (veja Rede/Network no navegador).\n'
            '2. Informe uma conta de teste e até 50 senhas, uma por linha. Wordlist é um arquivo de senhas candidatas.\n'
            '3. Copie do POST os nomes dos campos: por exemplo email/password. Selecione json ou form conforme a requisição.\n'
            '4. Para HTML, informe um texto exclusivo da área autenticada no Marcador de sucesso. CSRF e Campos extras são opcionais, conforme o formulário.\n'
            '5. Clique em Testar senhas. O log e 20_brute/login_resultados.json mostram o resultado por tentativa, sem salvar senhas.\n\n'
            'Há intervalo de 1 segundo e parada em bloqueio, erro ou sucesso indicado. Pode bloquear a conta. CAPTCHA e MFA precisam de login manual. A fase 29 da varredura não inicia este teste automaticamente.')

    def sec_auth(self,L):
        c=self.card(L,'ACESSO ÀS PÁGINAS PROTEGIDAS',PURPLE)
        tk.Label(c,text='Opcional: usa uma sessão autorizada DURANTE a varredura.\nNão testa senhas nem descobre contas.',bg=PANEL,fg=MUTED,justify='left',wraplength=360).pack(anchor='w',pady=(0,7))
        r=tk.Frame(c,bg=PANEL); r.pack(fill='x')
        tk.Label(r,text='Método de acesso',bg=PANEL,fg=FG).pack(anchor='w')
        combo=ttk.Combobox(r,textvariable=self.auth_mode,state='readonly',values=('Sem login','HTTP Basic','Bearer','Cookie','Sessão do navegador'))
        combo.pack(fill='x',pady=(3,7))
        self.auth_fields=tk.Frame(c,bg=PANEL); self.auth_fields.pack(fill='x')
        def refresh(*_):
            for w in self.auth_fields.winfo_children(): w.destroy()
            mode=self.auth_mode.get()
            def field(label,var,secret=False):
                tk.Label(self.auth_fields,text=label,bg=PANEL,fg=MUTED).pack(anchor='w',pady=(4,2))
                ttk.Entry(self.auth_fields,textvariable=var,show='•' if secret else '').pack(fill='x')
            if mode=='HTTP Basic':
                field('Usuário da conta autorizada',self.auth_user)
                field('Senha',self.auth_pass,True)
            elif mode in ('Bearer','Cookie'):
                field('Token Bearer' if mode=='Bearer' else 'Cookie de sessão',self.auth_secret,True)
            elif mode=='Sessão do navegador':
                ttk.Button(self.auth_fields,text='Abrir navegador para entrar',command=self.browser_login).pack(anchor='w',pady=5)
                tk.Label(self.auth_fields,textvariable=self.auth_status,bg=PANEL,fg=MUTED,wraplength=350).pack(anchor='w')
            else:
                tk.Label(self.auth_fields,text='A varredura será feita sem autenticação.',bg=PANEL,fg=MUTED).pack(anchor='w')
        combo.bind('<<ComboboxSelected>>',refresh)
        refresh()

    def open_login_modal(self):
        """Single-account login helper; no credential guessing or arbitrary form submission."""
        target=self.target.get().strip()
        host=urlparse(target if '://' in target else 'https://'+target).hostname
        if not host:
            return messagebox.showwarning('Alvo','Informe o domínio antes de testar o login.')
        win=tk.Toplevel(self.root); win.title('Cyberpm — Testar login autorizado')
        win.geometry('620x480'); win.minsize(560,460); win.configure(bg=BG); win.transient(self.root); win.grab_set()
        frame=tk.Frame(win,bg=BG); frame.pack(fill='both',expand=True,padx=20,pady=15)
        tk.Label(frame,text='TESTAR LOGIN',font=(self.F,14,'bold'),bg=BG,fg=FG).pack(anchor='w')
        tk.Label(frame,text='Uma conta de teste, somente no host informado.\nPara formulários web, entre manualmente no navegador.',justify='left',bg=BG,fg=MUTED).pack(anchor='w',pady=(4,12))
        tk.Label(frame,text='URL da página de login',bg=BG,fg=FG).pack(anchor='w')
        if not self.login_url.get(): self.login_url.set(target if '://' in target else 'https://'+target)
        ttk.Entry(frame,textvariable=self.login_url).pack(fill='x',pady=(3,9))
        tk.Label(frame,text='Identificador da conta de teste (CPF, e-mail ou usuário)',bg=BG,fg=FG).pack(anchor='w')
        ttk.Entry(frame,textvariable=self.auth_user).pack(fill='x',pady=(3,9))
        tk.Label(frame,text='Senha (não é salva)',bg=BG,fg=FG).pack(anchor='w')
        ttk.Entry(frame,textvariable=self.auth_pass,show='•').pack(fill='x',pady=(3,9))
        def open_browser():
            url=self.login_url.get().strip(); parsed=urlparse(url)
            if parsed.scheme not in ('http','https') or parsed.hostname!=host:
                return messagebox.showerror('Escopo','A URL deve ser HTTP(S) e pertencer ao host do alvo.',parent=win)
            win.grab_release()
            self.browser_login()
        ttk.Button(frame,text='Abrir login no navegador',style='Accent.TButton',command=open_browser).pack(anchor='w',pady=(8,3))
        tk.Label(frame,text='O login de formulário não é enviado automaticamente.\nA sessão capturada precisa ser validada no próprio site.',bg=BG,fg=MUTED,justify='left').pack(anchor='w',pady=(7,0))

    def discover_logins(self):
        """Read prior crawl results without sending credentials to discovered pages."""
        target=self.target.get().strip()
        host=urlparse(target if '://' in target else 'https://'+target).hostname
        if not host:
            return messagebox.showwarning('Login','Informe o domínio do alvo primeiro.')
        paths=[ROOT/'cyberpm-out'/host/'17_logins'/'logins.txt',ROOT/'cyberpm-out'/host/'04_crawl'/'urls.txt']
        candidates=[]
        for path in paths:
            if not path.exists(): continue
            for line in path.read_text(errors='replace').splitlines():
                url=line.strip().split()[0] if line.strip() else ''
                parsed=urlparse(url)
                if parsed.hostname==host and re.search(r'login|signin|entrar|autentica|acesso',parsed.path,re.I) and url not in candidates:
                    candidates.append(url)
        self.login_candidates=candidates[:100]
        if not candidates:
            return messagebox.showinfo('Login','Nenhuma URL de login identificada no inventário local. Informe a URL manualmente.')
        dlg=tk.Toplevel(self.root); dlg.title('Logins encontrados no escopo'); dlg.geometry('760x360')
        tk.Label(dlg,text='Selecione uma página de login do domínio autorizado:').pack(anchor='w',padx=10,pady=8)
        lb=tk.Listbox(dlg); lb.pack(fill='both',expand=True,padx=10)
        for url in self.login_candidates: lb.insert('end',url)
        def choose():
            if lb.curselection(): self.login_url.set(self.login_candidates[lb.curselection()[0]])
        ttk.Button(dlg,text='Usar URL selecionada',command=choose).pack(pady=8)

    def browser_login(self):
        """Interactive user login, never auto-submit credentials to crawled URLs."""
        target=self.target.get().strip()
        host=urlparse(target if '://' in target else 'https://'+target).hostname
        login=self.login_url.get().strip() or (target if '://' in target else 'https://'+target)
        parsed=urlparse(login)
        if not host or parsed.scheme not in ('https','http') or parsed.hostname!=host:
            return messagebox.showerror('Escopo','A URL de login precisa pertencer ao host do alvo autorizado.')
        if not messagebox.askyesno('Sessão autenticada','Abrir navegador para autenticação manual com CPF/e-mail e senha? A sessão será usada apenas no host informado. Não execute auditorias em sistemas sem autorização.'):
            return
        self.auth_status.set('Navegador abrindo...')
        threading.Thread(target=self._browser_login_worker,args=(login,host),daemon=True).start()

    def _browser_login_worker(self,login,host):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            from browser_runtime import browser_error_message
            self.root.after(0,lambda:messagebox.showerror('Dependencia',browser_error_message('Playwright nao instalado')))
            self.root.after(0,lambda:self.auth_status.set('Playwright não instalado'))
            return
        try:
            with sync_playwright() as pw:
                browser=pw.chromium.launch(headless=False)
                ctx=browser.new_context()
                page=ctx.new_page(); page.goto(login,wait_until='domcontentloaded',timeout=30000)
                done=threading.Event()
                self.root.after(0,lambda:self._confirm_browser_login(done))
                if not done.wait(timeout=300):
                    browser.close(); self.root.after(0,lambda:self.auth_status.set('Login cancelado/expirado')); return
                cookies=[c for c in ctx.cookies() if c.get('domain','').lstrip('.')==host]
                cookie='; '.join(c['name']+'='+c['value'] for c in cookies)
                browser.close()
            self.root.after(0,lambda:self._set_browser_cookie(cookie))
        except Exception as exc:
            from browser_runtime import browser_error_message
            msg=browser_error_message(exc)
            self.root.after(0,lambda message=msg:messagebox.showerror('Navegador',message))
            self.root.after(0,lambda:self.auth_status.set('Erro na autenticação'))

    def _confirm_browser_login(self,done):
        messagebox.showinfo('Login manual','Faça login no navegador com sua conta de teste. Quando concluir, volte aqui e clique OK. Não feche o navegador antes.')
        done.set()

    def _set_browser_cookie(self,cookie):
        if not cookie:
            self.auth_status.set('Nenhum cookie encontrado; sessão não validada')
            return messagebox.showwarning('Sessão','Nenhum cookie de sessão do host foi encontrado. Verifique o login.')
        self.session_cookie.set(cookie); self.auth_mode.set('Sessão do navegador')
        self.auth_status.set('Cookies capturados; confirme acesso autenticado antes da auditoria')

    def sec_tg(self,L):
        c=self.card(L,'TELEGRAM',BLUE)
        c.columnconfigure(0,weight=1); c.columnconfigure(1,weight=1)
        ttk.Checkbutton(c,text='Enviar notificações',variable=self.tg_enabled).grid(row=0,column=0,columnspan=3,sticky='w')
        self.lbl(c, 'Token', 1)
        token_entry = ttk.Entry(c, textvariable=self.tg_token, show='•')
        token_entry.grid(row=2, column=0, columnspan=3, sticky='ew')
        self.lbl(c, 'Chat ID', 3)
        chat_entry = ttk.Entry(c, textvariable=self.tg_chat, show='•')
        chat_entry.grid(row=4, column=0, columnspan=3, sticky='ew')

        def toggle_credentials():
            reveal = bool(token_entry.cget('show'))
            mask = '' if reveal else '•'
            token_entry.configure(show=mask)
            chat_entry.configure(show=mask)
            visibility_button.configure(text='◉ Ocultar dados' if reveal else '👁 Mostrar dados')

        visibility_button = ttk.Button(c, text='👁 Mostrar dados', command=toggle_credentials)
        visibility_button.grid(row=0, column=3, rowspan=5, sticky='ne', padx=(8, 0))
        r=tk.Frame(c,bg=PANEL); r.grid(row=5,column=0,columnspan=3,sticky='w',pady=(8,0))
        ttk.Button(r,text='Salvar',command=self.save_tg).pack(side='left',padx=(0,6)); ttk.Button(r,text='Testar',command=self.test_tg).pack(side='left')

    def sec_right(self,R):
        c=self.card(R,'PROGRESSO',ORANGE,pady=(0,10))
        self.progress=ttk.Progressbar(c,maximum=len(PHASES)); self.progress.pack(fill='x')
        self.progress_text=tk.StringVar(value=f'0 de {len(PHASES)} fases')
        tk.Label(c,textvariable=self.progress_text,bg=PANEL,fg=MUTED,font=(self.F,9)).pack(anchor='w',pady=(5,0))
        tk.Label(c,textvariable=self.out_label,bg=PANEL,fg=MUTED,font=(self.F,9),wraplength=600).pack(anchor='w')
        panels=ttk.Panedwindow(R,orient='vertical'); panels.pack(fill='both',expand=True)
        phases=tk.Frame(panels,bg=BG); logs=tk.Frame(panels,bg=BG)
        panels.add(phases,weight=2); panels.add(logs,weight=5)
        c=self.card(phases,'FASES',ACCENT,pady=(0,5))
        c.master.master.pack_configure(fill='both',expand=True)
        self.tree=ttk.Treeview(c,columns=('n','s','a'),show='headings',height=7)
        self.tree.heading('n',text='Fase'); self.tree.heading('s',text='Situação')
        self.tree.column('n',width=320); self.tree.column('s',width=130)
        self.tree.heading('a',text='Ação'); self.tree.column('a',width=70,stretch=False,anchor='center')
        self.tree.pack(side='left',fill='both',expand=True); self.tree.bind('<Double-1>',self.open_phase_detail)
        sb=ttk.Scrollbar(c,orient='vertical',command=self.tree.yview); sb.pack(side='right',fill='y'); self.tree.configure(yscrollcommand=sb.set)
        for n,nm in PHASES: self.phase_rows[n]=self.tree.insert('','end',values=(f'{n:02d}   {nm}','Pendente','Pular'))
        self.content_phase_row=self.tree.insert('','end',values=('30   Descoberta de conteúdo (Gobuster / Feroxbuster)','Manual','Abrir'))
        self.tree.bind('<ButtonRelease-1>',self.phase_action)
        self.tree.bind('<Motion>',self.phase_hover)
        self.tree.bind('<Leave>',self.hide_phase_tip)
        self.tree.bind('<ButtonPress>',self.hide_phase_tip,add='+')
        self.tree.bind('<MouseWheel>',self.hide_phase_tip,add='+')
        self.tree.bind('<Button-4>',self.hide_phase_tip,add='+')
        self.tree.bind('<Button-5>',self.hide_phase_tip,add='+')
        c=self.card(logs,'TERMINAL',ACCENT,pady=(0,0))
        c.master.master.pack_configure(fill='both',expand=True)
        actions=tk.Frame(c,bg=PANEL); actions.pack(fill='x',pady=(0,6))
        self.log_model = LogModel()
        self.log_pause_label = tk.StringVar(self.root, value='⏸')
        ttk.Button(actions, textvariable=self.log_pause_label, width=3,
                   command=self.toggle_log_pause).pack(side='left')
        ttk.Button(actions,text='Limpar log',command=self.clear_log).pack(side='right',padx=(6,0))
        ttk.Button(actions,text='Copiar log',command=lambda:self.copy_panel(widget=self.log)).pack(side='right')
        body=tk.Frame(c,bg=PANEL); body.pack(fill='both',expand=True)
        body.rowconfigure(0,weight=1); body.columnconfigure(0,weight=1)
        self.log=tk.Text(body,wrap='none',highlightthickness=1,highlightbackground=BORDER)
        configure_terminal(self.log)
        self.log.grid(row=0,column=0,sticky='nsew')
        sb=ttk.Scrollbar(body,orient='vertical',command=self.log.yview)
        sb.grid(row=0,column=1,sticky='ns'); self.log.configure(yscrollcommand=sb.set)
        horizontal=ttk.Scrollbar(body,orient='horizontal',command=self.log.xview)
        horizontal.grid(row=1,column=0,sticky='ew'); self.log.configure(xscrollcommand=horizontal.set)
        self.log_panes=panels
        self.log_split_initialized=False
        panels.bind('<Configure>',self.initialize_log_split)

    def initialize_log_split(self,event=None):
        if self.log_split_initialized: return
        height=self.log_panes.winfo_height()
        if height<200: return
        self.log_panes.sashpos(0,max(100,int(height*0.3)))
        self.log_split_initialized=True

    def copy_panel(self,event=None,widget=None):
        widget=widget if widget is not None else event.widget
        if isinstance(widget,tk.Text):
            # Keep the text selection independent of clipboard ownership on X11.
            widget.configure(exportselection=False)
            text=widget.get('sel.first','sel.last') if widget.tag_ranges('sel') else widget.get('1.0','end-1c')
        elif isinstance(widget,ttk.Treeview):
            text='\n'.join('\t'.join(str(value) for value in (widget.item(item,'text'),*widget.item(item,'values'))) for item in widget.selection())
        else: return
        if text:
            write_text(self.root,text)
        return 'break'

    def hide_phase_tip(self,event=None):
        tip=getattr(self,'phase_tip',None)
        if tip is not None and tip.winfo_exists(): tip.destroy()
        self.phase_tip=None; self.phase_tip_row=None

    def phase_hover(self,event):
        from tool_guide.catalog import phase_guide_summary

        row=self.tree.identify_row(event.y)
        if row==getattr(self,'phase_tip_row',None): return
        self.hide_phase_tip()
        phase=next((n for n,item in self.phase_rows.items() if item==row),None)
        if phase is None: return
        self.phase_tip_row=row
        tip=tk.Toplevel(self.root); self.phase_tip=tip
        tip.overrideredirect(True)
        text=f'Fase {phase:02d} · Ferramentas previstas\n{self.PHASE_TOOLS.get(phase,"Consultar log")}'
        guide=phase_guide_summary(phase)
        if guide:
            text+=f'\n\n{guide}'
        tk.Label(tip,text=text,
                 bg=PANEL2,fg=FG,justify='left',padx=10,pady=7,wraplength=360,
                 relief='solid',borderwidth=1).pack()
        tip.update_idletasks()
        x=max(0,min(event.x_root+14,tip.winfo_screenwidth()-tip.winfo_reqwidth()))
        y=max(0,min(event.y_root+18,tip.winfo_screenheight()-tip.winfo_reqheight()))
        tip.geometry(f'+{x}+{y}')

    # Inventário de cada fase, independente de ser vulnerabilidade.
    PHASE_FILES={
        1:('01_recon',['dominio_resumo.txt','dominio_dados.json','dns_avancado.json','rdap.json','dns.txt','whois.txt','subs.txt','ferramentas.tsv']),
        2:('02_portas',['portas.txt','naabu_portas.json','nmap.txt','resumo.txt','scan_status.json','nmap.exec.txt','nmap.stderr','nmap.stdout','tcp_status.tsv','port_review.txt','port_summary.txt','port_review_status.json','port_review.stderr','database_review.json']),
        3:('03_tech',['whatweb.txt','waf.txt','tech.txt','httpx.jsonl','httpx.stderr','wpscan.stdout','wpscan.stderr']),
        4:('04_crawl',['urls.txt']),
        5:('08_codigo',['coleta_status.txt','curl.stderr','js.txt','comentarios.txt','indicadores.txt']),
        6:('29_js',['endpoints.tsv','segredos.tsv','download_erros.tsv','lista.txt','retire.json','retire.stderr']),
        7:('06_api',['operacoes.tsv','apis.txt','candidatos.txt','api_resultados.tsv','api_resultados.json','api_probe.stderr']), 8:('07_params',['params.txt','com_param.txt','arjun.stdout','arjun.stderr']),
        9:('05_exposicao',['env_keys.txt','status.tsv']),10:('21_takeover',['cnames.txt']),
        11:('17_logins',['logins.txt']),12:('16_privacidade',['headers.txt','curl.stderr']),
        13:('24_metodos',['metodos.txt','curl.stderr']),14:('26_headers',['headers.txt','testssl.json','testssl.stdout','testssl.stderr']),
        15:('09_vulns',['alvos.txt','nuclei.txt','nuclei.exec.txt','nuclei.stderr']),16:('10_cves',['resumo.txt','status.json','ids.txt','cves.txt','vulnx.stdout','vulnx.stderr','vulnx.exec.txt','cve.exec.txt','cve.stderr']),
        17:('11_sqli',['cobertura.tsv','candidatos.txt','selecionados.txt','sqlmap.log','interrupcao.txt']),18:('12_idor',['ids.txt']),19:('13_xss',['cobertura.tsv','xss_candidatos.txt','dalfox.log']),
        20:('14_authz',['admin.txt']),21:('15_zap',['zap.txt']),
        22:('22_cors',['cors.txt']),23:('23_redirect',['candidatos.txt']),
        24:('25_ssrf',['candidatos.txt']),25:('27_injecao',['ssti.txt','curl.stderr']),
        26:('28_hosthdr',['hosthdr.txt','curl.stderr']),27:('18_ident',['dados_sensiveis_mascarados.tsv']),
        28:('19_validacao',['validados.txt']),29:('20_brute',['login_resultados.json']),
    }
    PHASE_TOOLS={1:'whois, RDAP, dig, subfinder, assetfinder, crt.sh',2:'nmap',3:'whatweb, wafw00f, curl',
                 4:'gau, waybackurls, katana, ffuf, curl',5:'curl, grep',6:'js_downloader.py, Retire.js, grep',
                 7:'curl, api_probe.py (GET/OPTIONS)',8:'grep, Arjun',9:'curl',10:'dig',11:'grep',12:'curl',13:'curl',14:'curl, testssl.sh',
                 15:'nuclei',16:'vulnx + inventário local',17:'sqlmap',18:'grep',19:'dalfox',20:'curl',21:'OWASP ZAP',
                 22:'curl',23:'grep',24:'grep',25:'grep',26:'curl',27:'grep',28:'grep',29:'Cyberpm / manual'}

    def phase_data(self,n,limit=150):
        return self.read_phase_data(Path(self.output_dir or ROOT/'cyberpm-out'), n, limit)

    @classmethod
    def read_phase_data(cls, base, n, limit):
        folder,names=cls.PHASE_FILES.get(n,('',[]))
        diagnostic=tool_summary(base,folder) if folder else ''
        base=base/folder
        output=[]
        for name in names:
            path=base/name
            if not path.is_file(): continue
            try:
                lines=path.read_text(encoding='utf-8',errors='replace').splitlines()
                output.append((name,len(lines),'\n'.join(lines if limit is None else lines[:limit])))
            except OSError: pass
        if diagnostic:
            diagnostic_lines=diagnostic.splitlines()
            output.append(('Diagnóstico das ferramentas',len(diagnostic_lines),
                           '\n'.join(diagnostic_lines if limit is None else diagnostic_lines[:limit])))
        return output

    def open_phase_detail(self,_event=None):
        if _event is not None and self.tree.identify_column(_event.x)=='#3':
            return 'break'
        selected=self.tree.selection()
        if not selected: return
        if selected[0] == self.content_phase_row:
            self.open_content_phase()
            return 'break'
        vals=self.tree.item(selected[0],'values')
        if not vals: return
        try: n=int(str(vals[0]).split()[0])
        except (ValueError,IndexError): return
        name=dict(PHASES).get(n,'Fase')
        w=tk.Toplevel(self.root); w.title(f'Fase {n:02d} — {name}'); w.geometry('1000x700'); w.configure(bg=BG)
        tk.Label(w,text=f'FASE {n:02d} — {name}  |  Ferramentas: {self.PHASE_TOOLS.get(n,"Consultar logs")}',
                 bg=PANEL,fg=FG,font=(self.F,11,'bold'),padx=12,pady=12,anchor='w').pack(fill='x')
        txt=tk.Text(w,wrap='none')
        configure_terminal(txt)
        scroll=ttk.Scrollbar(w,orient='vertical',command=txt.yview); txt.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); txt.pack(fill='both',expand=True,padx=10,pady=10)
        def refresh():
            txt.configure(state='normal'); txt.delete('1.0','end')
            messages=getattr(self,'phase_messages',{}).get(n,[])
            insert_terminal(txt,'══ LOG DA FASE ══\n'+'\n'.join(messages)+'\n\n')
            data=self.phase_data(n)
            if not data: txt.insert('end','Ainda não existem arquivos de inventário desta fase.\n')
            for filename,count,content in data:
                insert_terminal(txt,f'\n{filename} ({count} linhas)\n','result')
                insert_terminal(txt,content+'\n')
            txt.configure(state='disabled')
        ttk.Button(w,text='↻ Atualizar detalhes',command=refresh).pack(pady=(0,10))
        refresh()

    # ───────────────────── ações básicas ─────────────────────
    def browse(self):
        p=filedialog.askopenfilename(initialdir=str(ROOT),filetypes=[('Shell','*.sh'),('Todos','*')])
        if p: self.script.set(p)

    def open_subdomains(self):
        default_output = Path(os.environ.get('XDG_DATA_HOME') or Path.home()/'.local'/'share')/'cyberpm'/'out'
        output = os.environ.get('CYBERPM_OUT') or default_output
        try:
            assets = load_assets((ROOT/'cyberpm-out', output), self.output_dir)
            open_asset_inventory(self.root, assets, CFG/'inventario-ativos.sqlite3', self._launch_report)
        except (OSError, ValueError) as exc:
            messagebox.showwarning('Inventário de ativos', str(exc), parent=self.root)

    def toggle_wordlist(self):
        state='normal' if self.use_wordlist.get() else 'disabled'
        self.wordlist_entry.configure(state=state)
        self.wordlist_button.configure(state=state)

    def browse_wl(self):
        parent=self.wordlist_button.winfo_toplevel()
        p=filedialog.askopenfilename(parent=parent,initialdir='/usr/share/wordlists',title='Selecionar wordlist')
        if p:
            self.brute_wordlist.set(p)
            self.use_wordlist.set(True)
            self.toggle_wordlist()
        parent.lift()
    def import_pw(self):
        parent=self.brute_pw.winfo_toplevel()
        p=filedialog.askopenfilename(parent=parent,title='Importar senhas')
        if p:
            try:
                content=Path(p).read_text(encoding='utf-8-sig',errors='replace')[:200000]
            except OSError as exc:
                messagebox.showerror('Importar senhas',str(exc),parent=parent)
            else:
                self.brute_pw.delete('1.0','end'); self.brute_pw.insert('end',content)
        parent.lift()

    def sel_phases(self):
        from tool_guide.catalog import command_candidates, phase_guide_summary, resolve_tool_command

        tools=self.script_listing(ROOT/'cyberpm.sh','--phase-tools') or []
        tool_lists=dict(line.split('\t',1) for line in tools if '\t' in line)
        w=tk.Toplevel(self.root); w.title('Fases'); w.configure(bg=BG); w.geometry('880x620')
        w.minsize(650,420)
        w.transient(self.root)
        panes=ttk.Panedwindow(w,orient='horizontal')
        panes.pack(fill='both',expand=True,padx=14,pady=(14,0))
        selection=ttk.Frame(panes)
        details=ttk.Frame(panes,padding=(12,0,0,0))
        panes.add(selection,weight=3)
        panes.add(details,weight=2)
        rows=self.scrollcol(selection)
        heading=tk.StringVar(master=w,value='Detalhes da fase')
        ttk.Label(details,textvariable=heading,wraplength=270).pack(anchor='w',pady=(0,8))
        info=scrolledtext.ScrolledText(details,wrap='word',width=28,state='disabled',
                                      bg=PANEL,fg=FG,font=(self.F,10))
        info.pack(fill='both',expand=True)
        def show_details(number,name):
            heading.set(f'Fase {number:02d} — {name}')
            entries=tool_lists.get(str(number),'')
            commands={}
            for tool in entries.split(', '):
                candidates=command_candidates(tool)
                if candidates:
                    command,_=resolve_tool_command(tool)
                    commands[command or candidates[0]]=None
            info.configure(state='normal')
            info.delete('1.0','end')
            text='\n'.join(commands) or 'Sem comandos no catálogo desta fase.'
            guide=phase_guide_summary(number)
            if guide:
                text+=f'\n\n{guide}'
            info.insert('1.0',text)
            info.configure(state='disabled')

        vs={}
        selected=self.selected_phases()
        for n,nm in PHASES:
            row=tk.Frame(rows,bg=BG)
            row.pack(fill='x',pady=1)
            v=tk.BooleanVar(master=w,value=n in selected); vs[n]=v
            ttk.Button(row,text='Detalhes',command=lambda n=n,nm=nm:show_details(n,nm)).pack(side='right')
            tk.Checkbutton(row,text=f'{n:02d}   {nm}',variable=v,bg=BG,fg=FG,activebackground=BG,
                           selectcolor=PANEL,anchor='w',font=(self.F,9),
                           command=lambda n=n,nm=nm:show_details(n,nm)).pack(side='left',fill='x',expand=True)
        content_row=tk.Frame(rows,bg=BG)
        content_row.pack(fill='x',pady=1)
        ttk.Label(content_row,text='30   Descoberta de conteúdo (Gobuster / Feroxbuster)').pack(side='left')
        ttk.Button(content_row,text='Abrir',command=self.open_content_phase).pack(side='right')
        show_details(*PHASES[0])
        r=tk.Frame(w,bg=BG); r.pack(fill='x',pady=10,padx=14)
        ttk.Button(r,text='Essenciais',command=lambda:[v.set(n in ESSENTIAL) for n,v in vs.items()]).pack(side='left')
        ttk.Button(r,text='Todas',command=lambda:[v.set(True) for v in vs.values()]).pack(side='left',padx=6)
        def apply():
            selected={n for n,v in vs.items() if v.get()}
            if not selected: return messagebox.showwarning('Fases','Selecione ao menos uma fase.',parent=w)
            self.phase_sel=selected; self.custom_phases=True
            for n in self.phase_rows: self.tree.set(self.phase_rows[n],'s','Selecionada' if n in self.phase_sel else 'Ignorada')
            w.title('Fases - selecao aplicada')
        ttk.Button(r,text='Aplicar',command=apply).pack(side='right')

    def selected_phases(self):
        selected=set(self.phase_sel) if self.custom_phases else set(ESSENTIAL) if self.scan_mode.get()=='Rápido' else {n for n,_ in PHASES}
        if 16 in selected: selected.add(2)
        return selected

    # ───────────────────── start/stop/poll ─────────────────────
    def start(self):
        if self.running: return
        if self.brute_running: return messagebox.showinfo('Execução','Aguarde os testes de login terminarem.')
        tgt=self.target.get().strip()
        if not tgt: return messagebox.showwarning('Alvo','Informe o domínio, a URL ou o IP do site.')
        try:
            origin=target_origin(tgt if '://' in tgt else 'https://'+tgt)
        except ValueError as exc:
            return messagebox.showwarning('Alvo',str(exc))
        sc=self.script.get()
        if not Path(sc).exists(): return messagebox.showerror('Script',f'Não encontrado: {sc}')
        tools = self.script_listing(sc, '--phase-tools') or []
        tool_lists = dict(line.split('\t', 1) for line in tools if '\t' in line)
        self.PHASE_TOOLS = {
            number: tool_lists.get(str(number), type(self).PHASE_TOOLS[number])
            for number, _ in PHASES
        }
        phases=BUG_BOUNTY_PHASES if getattr(self,'bug_bounty_run',False) else self.selected_phases()
        args=['bash',sc,tgt,'--mode',{'Rápido':'rapido','Completo':'completo','Profundo':'profundo'}[self.scan_mode.get()]]
        if self.auth_mode.get()=='Sessão do navegador' and not self.session_cookie.get():
            return messagebox.showwarning('Autenticação','Primeiro abra o login no navegador e conclua a autenticação.')
        if self.install_tools.get():
            options = ['--wordpress'] if self.wordpress.get() else []
            missing = self.script_listing(sc, '--missing-installations', *options)
            if missing is None:
                return
            if missing and not messagebox.askyesno(
                'Instalar ferramentas',
                'O CyberPM tentará instalar os seguintes programas antes da auditoria.\n\n'
                + '\n'.join(missing) + '\n\nContinuar com a instalação?',
                parent=self.root,
            ):
                args.append('--no-install')
        else:
            args.append('--no-install')
        if self.wordpress.get(): args.append('--wordpress')
        if getattr(self,'bug_bounty_run',False) or self.custom_phases:
            args+=['--phases',' '.join(str(n) for n in sorted(phases))]
        m={'HTTP Basic':'basic','Bearer':'bearer','Cookie':'cookie','Sessão do navegador':'cookie'}.get(self.auth_mode.get())
        if m: args+=['--auth',m]
        if m=='basic':
            if self.auth_user.get(): args+=['--user',self.auth_user.get()]
            if self.auth_pass.get(): args+=['--pass',self.auth_pass.get()]
        elif m in ('bearer','cookie'):
            secret=self.session_cookie.get() if self.auth_mode.get()=='Sessão do navegador' else self.auth_secret.get()
            if secret: args+=['--secret',secret]
        if self.tg_enabled.get() and self.tg_token.get(): args+=['--telegram',self.tg_token.get(),'--chat',self.tg_chat.get()]
        # A seleção de wordlist é apenas visual; não é enviada ao executor.
        # Testes de autenticação devem usar contas e casos de teste controlados.
        if self.use_proxychains.get():
            proxy=shutil.which('proxychains4')
            if not proxy:
                return messagebox.showerror('Proxychains ausente','proxychains está selecionado, mas proxychains4 não está instalado. A execução não foi iniciada.')
            args=[proxy]+args
        self.output_dir=str((ROOT/'cyberpm-out'/re.sub(r':\d+$','',re.sub(r'^https?://','',tgt).split('/')[0])).resolve())
        self.out_label.set('Saída: '+self.output_dir)
        self.finished_phases.clear(); self.phase_codes={}; self.current_phase=None; self.stop_requested=False; self.seen_findings=0; self.find_rows={}; self.phase_messages={n:[] for n,_ in PHASES}
        self.skipped_by_user=set(); self.scan_finished=False
        self.total_phases=len(phases)
        self.progress.configure(maximum=max(self.total_phases,1)); self.progress['value']=0
        self.progress_text.set(f'Preparando execução | 0 de {self.total_phases} fases processadas')
        self.alert_count.set('0'); self.report_btn.configure(state='disabled')
        if hasattr(self,'ftree') and self.ftree.winfo_exists(): self.ftree.delete(*self.ftree.get_children())
        self.clear_log()
        for n in self.phase_rows: self.tree.set(self.phase_rows[n],'s','Selecionada' if n in phases else 'Ignorada')
        self.running=True; self.started=time.time(); self.execution_paused_seconds=0; self.execution_paused_at=None; self.stop_btn.configure(state='normal'); self.start_btn.configure(state='disabled')
        from tool_guide.catalog import startup_tool_status

        phase_plan = [
            f'Fase {number:02d} · {name} — {self.PHASE_TOOLS[number]}'
            for number, name in PHASES if number in phases
        ]
        self.append_log('\n'.join([
            f'Origem do alvo: {origin}',
            'Fases selecionadas na interface',
            *phase_plan,
            'Disponibilidade das ferramentas do guia',
            *startup_tool_status(),
            '',
        ]))
        self.ports_btn.configure(state='disabled',text='Portas: coletando')
        self.status.set('Executando'); self.status_chip.configure(fg=ACCENT)
        if self.log_model.paused: self.toggle_log_pause()
        self.proc=process.start(args, cwd=ROOT)
        threading.Thread(target=process.read, args=(self.proc, self.events, clean), daemon=True).start(); self.root.after(1000,self.tick)

    def open_content_phase(self):
        from content_window import abrir

        window=abrir(self.root)
        window.alvo.set(self.target.get().strip())

    def phase_action(self,event):
        if self.tree.identify_region(event.x,event.y)!='cell' or self.tree.identify_column(event.x)!='#3':
            return
        row=self.tree.identify_row(event.y)
        if row == self.content_phase_row:
            self.open_content_phase()
            return 'break'
        phase=next((n for n,item in self.phase_rows.items() if item==row),None)
        if phase is not None:
            self.skip_phase(phase)
        return 'break'

    def skip_phase(self,phase):
        if phase not in self.phase_rows or phase in self.finished_phases:
            return
        if not self.running:
            self.phase_sel=set(self.selected_phases())
            self.phase_sel.discard(phase)
            self.custom_phases=True
            self.tree.set(self.phase_rows[phase],'s','Ignorada na próxima execução')
            return
        control=Path(self.output_dir or '')/'controle'
        if not control.is_dir():
            self.append_log('[AVISO] Aguarde o início das fases para pular.\n')
            return
        try:
            (control/f'pular_{phase}').touch()
        except OSError as exc:
            self.append_log(f'[AVISO] Não foi possível solicitar pulo da fase {phase}: {exc}\n')
            return
        self.tree.set(self.phase_rows[phase],'s','Pulo solicitado')
        self.append_log(f'[·] Pulo solicitado para a fase {phase}; demais fases continuam.\n')

    def stop(self):
        if not self.proc or self.proc.poll() is not None: return
        if getattr(getattr(self,'log_model',None),'paused',False):
            self.toggle_log_pause()
        self.stop_requested=True
        self.interrupted_phase=self.current_phase
        self.stop_brute()
        self.status.set('Interrompendo…')
        self.stop_btn.configure(state='disabled')
        self.progress_text.set('Interrompendo processos…')
        process.stop_in_background(self.proc, self.events)

    def poll(self):
        try:
            while True:
                k,v=self.events.get_nowait()
                if k in ('process_line', 'process_done'):
                    proc, v = v
                    if not self.running or proc is not self.proc:
                        continue
                    k = 'line' if k == 'process_line' else 'done'
                if k=='line':
                    try: self.on_line(v)
                    except Exception as exc:
                        self.append_log(f'[AVISO] Evento ignorado: {exc}\n')
                elif k=='done':
                    try: self.on_done(v)
                    except Exception as exc:
                        self.append_log(f'[AVISO] Atualização após execução falhou: {exc}\n')
                elif k=='login_progress':
                    index,total,result=v
                    self.brute_progress.set(index*100/max(total,1))
                    self.brute_status.set(f"{index}/{total} · {result['result']}")
                elif k=='login_done':
                    self.brute_running=False; self.brute_btn.configure(state='normal')
                    self.login_validate_btn.configure(state='normal')
                    self.brute_status.set('interrompido pelo usuario' if self.brute_stop else (v or 'Encerrado - consulte o log'))
                    try:
                        if self.output_dir:
                            self.report_btn.configure(state='normal')
                            self.open_report(open_browser=False)
                    finally:
                        self.notify_finished('Teste de senhas encerrado',
                            'Interrompido pelo usuário.' if self.brute_stop else (v or 'Tentativas encerradas. Consulte o log.'))
        except queue.Empty: pass
        except Exception as exc:
            self.append_log(f'[AVISO] Evento da interface falhou: {exc}\n')
        self.root.after(120,self.poll)

    def tick(self):
        if self.running and self.started:
            now=getattr(self,'execution_paused_at',None) or time.time()
            e=max(0,int(now-self.started-getattr(self,'execution_paused_seconds',0)))
            self.elapsed.set(f'{e//3600:02d}:{(e%3600)//60:02d}:{e%60:02d}')
            self.root.after(1000,self.tick)

    def open_terminal_log(self):
        window = getattr(self, 'terminal_log_window', None)
        if window is not None and window.winfo_exists():
            window.deiconify()
            window.lift()
            return
        window = self.terminal_log_window = tk.Toplevel(self.root)
        window.title('CyberPM — Terminal da execução')
        window.geometry('1080x680')
        window.minsize(600, 360)
        actions = ttk.Frame(window, padding=6)
        actions.pack(fill='x')
        ttk.Button(actions, textvariable=self.log_pause_label, width=3,
                   command=self.toggle_log_pause).pack(side='left')
        view = self.terminal_log = scrolledtext.ScrolledText(
            window, wrap='word', bg=self.log.cget('bg'), fg=self.log.cget('fg'),
            font=('Monospace', 11), padx=12, pady=10)
        view.pack(fill='both', expand=True)
        view.insert('1.0', self.log.get('1.0', 'end-1c'))
        for tag in self.log.tag_names():
            if tag == 'sel':
                continue
            style = {
                option: settings[-1]
                for option, settings in self.log.tag_configure(tag).items()
                if settings[-1] != ''
            }
            view.tag_configure(tag, **style)
            ranges = self.log.tag_ranges(tag)
            if ranges:
                view.tag_add(tag, *ranges)
        view.configure(state='disabled')
        view.see('end')

    def toggle_log_pause(self):
        if self.log_model.paused:
            paused_proc=getattr(self,'paused_process',None)
            if paused_proc is not None:
                try:
                    process.resume(paused_proc)
                except OSError as exc:
                    messagebox.showerror('Retomar execução',str(exc),parent=self.root)
                    return
            paused_at=getattr(self,'execution_paused_at',None)
            if paused_at is not None:
                self.execution_paused_seconds=getattr(self,'execution_paused_seconds',0)+time.time()-paused_at
            self.execution_paused_at=None; self.paused_process=None
            self.log_pause_label.set('⏸')
            self.render_log_lines(self.log_model.resume())
            if getattr(self,'running',False) and hasattr(self,'status'):
                self.status.set('Executando')
        else:
            proc=getattr(self,'proc',None)
            if getattr(self,'running',False) and proc is not None and proc.poll() is None:
                try:
                    if not process.suspend(proc): return
                except (OSError,ValueError) as exc:
                    messagebox.showerror('Pausar execução',str(exc),parent=self.root)
                    return
                self.paused_process=proc
                self.execution_paused_at=time.time()
                if hasattr(self,'status'): self.status.set('Execução pausada')
            self.log_model.paused = True
            self.log_pause_label.set('▶')

    def clear_log(self):
        if hasattr(self, 'log_model'):
            self.log_model.pending.clear()
        self.log.delete('1.0', 'end')
        self.update_terminal_log()

    def update_terminal_log(self, lines=None):
        view = getattr(self, 'terminal_log', None)
        if view is None or not view.winfo_exists():
            return
        follow = view.yview()[1] >= 0.99
        view.configure(state='normal')
        if lines is None:
            view.delete('1.0', 'end')
        else:
            for line, tag in lines:
                view.insert('end', line, tag)
            self.trim_log(view)
        view.configure(state='disabled')
        if follow:
            view.see('end')

    def append_log(self, text, tag=None):
        self.render_log_lines(self.log_model.submit(text, tag))

    def render_log_lines(self, lines):
        if not lines:
            return
        for line, line_tag in lines:
            self.log.insert('end', line, line_tag)
        self.trim_log(self.log)
        self.log.see('end')
        self.update_terminal_log(lines)

    @staticmethod
    def trim_log(widget):
        excess = int(widget.index('end-1c').split('.')[0]) - MAX_LINHAS - 1
        if excess > 0:
            widget.delete('1.0', f'{excess + 1}.0')

    def open_local_analysis(self):
        from local_analysis import LocalAnalysisWindow

        title='Analisar app ou site local'
        if title not in self.tool_windows:
            self.tool_windows[title]=LocalAnalysisWindow(self.root)
        self.open_tool_window(title)
        return self.tool_windows[title]

    def open_local_tool_results(self):
        from tool_guide.catalog import LEVELS, level_tools, resolve_tool_command

        title='Resultados de ferramentas'
        if title in self.tool_windows:
            self.open_tool_window(title)
            return

        window=tk.Toplevel(self.root)
        window.title('Cyberpm - '+title)
        window.geometry('900x560')
        window.transient(self.root)
        window.protocol('WM_DELETE_WINDOW',window.withdraw)
        self.tool_windows[title]=window

        level_bar=ttk.Frame(window,padding=8)
        level_bar.pack(fill='x')
        level_name=tk.StringVar()
        ttk.Label(window,textvariable=level_name,padding=(8,0,8,0)).pack(fill='x')
        toolbar=ttk.Frame(window,padding=8)
        toolbar.pack(fill='x')
        ttk.Label(toolbar,text='Ferramenta').pack(side='left',padx=(0,6))
        selection=ttk.Combobox(toolbar,state='readonly',width=20)
        selection.pack(side='left',padx=(0,8))
        availability=tk.StringVar()
        ttk.Label(toolbar,textvariable=availability).pack(side='right')
        status=tk.StringVar(value='Selecione um arquivo de resultados em texto.')
        ttk.Label(window,textvariable=status,padding=(8,0,8,8)).pack(fill='x')
        preview=scrolledtext.ScrolledText(window,wrap='none',state='disabled')
        configure_terminal(preview)
        preview.pack(fill='both',expand=True,padx=8,pady=(0,8))

        def show_availability(event=None):
            _, path=resolve_tool_command(selection.get())
            availability.set('Comando no PATH' if path else 'Comando fora do PATH')

        def select_level(index):
            name,_=LEVELS[index]
            level_name.set(name)
            selection.configure(values=level_tools(index))
            selection.current(0)
            show_availability()

        for index in range(len(LEVELS)):
            ttk.Button(level_bar,text=f'Nível {index+1}',
                       command=lambda index=index:select_level(index)).pack(side='left',padx=(0,6))
        selection.bind('<<ComboboxSelected>>',show_availability)
        select_level(0)

        def open_results():
            tool=selection.get()
            path=filedialog.askopenfilename(parent=window,title=f'Abrir resultados de {tool}')
            if not path:
                return
            limit=1024*1024
            try:
                with open(path,encoding='utf-8-sig',errors='replace') as source:
                    contents=source.read(limit+1)
            except OSError as exc:
                messagebox.showerror(title,f'Falha ao ler o arquivo.\n{exc}',parent=window)
                return
            preview.configure(state='normal')
            preview.delete('1.0','end')
            insert_terminal(preview, f'{tool} · {os.path.basename(path)}\n\n', 'result')
            insert_terminal(preview, contents[:limit])
            preview.configure(state='disabled')
            label=f'{tool} · {os.path.basename(path)}'
            if len(contents)>limit:
                label+=' · Prévia limitada ao primeiro milhão de caracteres'
            status.set(label)

        ttk.Button(toolbar,text='Abrir arquivo…',command=open_results).pack(side='left')

    def phase_timed_out(self,number):
        code=self.phase_codes.get(number)
        return code==124 or (code==1 and any(
            re.match(r'^\[!\] [\w.-]+: limite de \d+s atingido; saída parcial:',line)
            for line in self.phase_messages.get(number,())
        ))

    def phase_progress_summary(self):
        skipped=getattr(self,'skipped_by_user',set())
        completed=sum(self.phase_codes.get(n)==0 for n in self.finished_phases-skipped)
        total=self.total_phases
        processed=min(len(self.finished_phases),total)
        percent=100*processed//max(total,1)
        summary=f'{processed} de {total} fases processadas ({percent}%) | {completed} com sucesso'
        if any(self.phase_timed_out(n) for n in self.finished_phases-skipped):
            summary+=' | Tempo limite atingido'
        return processed,summary

    def on_line(self,l):
        event = ui_events.parse(l)
        if event.kind != 'LINE':
            getattr(self, f'_ev_{event.kind.lower()}')(event.value)
            return
        l = event.value
        self.append_log(l+'\n',log_tag(l))
        if self.current_phase in self.phase_messages:
            messages=self.phase_messages[self.current_phase]
            messages.append(l)
        if FIND_RE.search(l): self.alert_banner.set(l.strip()[:300])
        self.sync_findings()

    def _ev_output(self, value):
        self.output_dir=value; self.out_label.set('Saída: '+value)
        self.save_prefs()

    def _ev_total(self, value):
        if not value.strip().isdigit(): return
        self.total_phases=int(value); self.progress.configure(maximum=max(self.total_phases,1))
        _,summary=self.phase_progress_summary()
        self.progress_text.set(summary)

    def _ev_start(self, value):
        if not value.strip().isdigit(): return
        n=int(value); self.current_phase=n
        _,summary=self.phase_progress_summary()
        self.progress_text.set(f'Fase {n} em execução | {summary}')
        if n in self.phase_rows:
            self.tree.set(self.phase_rows[n],'s','Executando…'); self.tree.see(self.phase_rows[n])

    def _ev_status(self, value):
        fields=value.split('|')
        if len(fields)==2 and all(field.isdigit() for field in fields):
            self.phase_codes[int(fields[0])]=int(fields[1])

    def _ev_skipped(self, value):
        if value.strip().isdigit():
            if not hasattr(self,'skipped_by_user'): self.skipped_by_user=set()
            self.skipped_by_user.add(int(value))

    def _ev_end(self, value):
        if not value.strip().isdigit():
            self.append_log(f'[AVISO] END inválido ignorado: {value}\n')
            return
        n=int(value); self.finished_phases.add(n); self.current_phase=None
        if n==2: self.refresh_ports()
        self.sync_findings(inventory=True)
        self.notify_collection_telegram()
        if n in (6,27): self.secrets_refresh()
        code=self.phase_codes.get(n)
        if n in self.phase_rows: self.tree.set(self.phase_rows[n],'s','Pulada pelo usuário' if n in getattr(self,'skipped_by_user',set()) else 'Executada' if code==0 else 'Parcial — tempo limite' if self.phase_timed_out(n) else 'Não executada' if code==3 else 'Parcial — crt.sh' if n==1 and code==4 else 'Sem status' if code is None else f'Falha/parcial ({code})')
        processed,summary=self.phase_progress_summary()
        self.progress['value']=processed
        self.progress_text.set(summary)

    def _ev_finish(self, value):
        if value.strip() in ('0','1'): self.scan_finished=True

    def _ev_js_progress(self, value):
        _,summary=self.phase_progress_summary()
        self.progress_text.set(f'Fase 6 — JavaScript {value} | {summary}')

    def _ev_finding(self, value):
        self.sync_findings()

    def on_done(self,code):
        if not self.running: return
        if getattr(getattr(self,'log_model',None),'paused',False):
            self.toggle_log_pause()
        self.notify_collection_telegram()
        self.running=False; self.start_btn.configure(state='normal'); self.stop_btn.configure(state='disabled')
        self.refresh_ports()
        stopped=self.stop_requested
        if stopped and getattr(self, 'output_dir', None):
            try:
                (Path(self.output_dir)/'interrupcao.json').write_text(json.dumps({
                    'fase':getattr(self,'interrupted_phase',None),
                    'codigo':code,
                }),encoding='utf-8')
            except OSError as exc:
                self.append_log(f'[AVISO] Falha ao salvar o estado da interrupção: {exc}\n')
        label,title,warning=execution_outcome(code,getattr(self,'scan_finished',False),stopped)
        _,summary=self.phase_progress_summary()
        self.progress_text.set(f'{label} | {summary}')
        self.status.set(label)
        self.status_chip.configure(fg=ORANGE if stopped or (code==1 and getattr(self,'scan_finished',False)) else GREEN if code==0 else RED)
        if self.current_phase in self.phase_rows:
            self.tree.set(self.phase_rows[self.current_phase],'s','Interrompida' if stopped else 'Erro')
        self.sync_findings(inventory=True); self.report_btn.configure(state='normal')
        try:
            report_path=self.open_report(open_browser=False)
            self.append_log( '[RELATÓRIO] Gerado automaticamente: '+str(report_path)+'\n')
            self.send_report_telegram(report_path)
        except Exception as exc:
            self.append_log( f'[ERRO] Não foi possível gerar relatório: {exc}\n')
        try:
            if hasattr(self,'secrets_refresh'): self.secrets_refresh()
        except Exception as exc:
            self.append_log(f'[ERRO] Falha ao atualizar segredos: {exc}\n')
        detail=('A execução foi interrompida. Há resultados parciais.' if stopped else
                    'O processamento terminou. Revise os achados e os diagnósticos das fases.' if code==0 else
                    'A execução terminou, com fases parciais ou não executadas. Consulte os diagnósticos e resultados preservados.' if getattr(self,'scan_finished',False) and code==1 else
                    f'O processo terminou com código {code}. Consulte o log e os resultados parciais.')
        if not stopped and (code==0 or (code==1 and getattr(self,'scan_finished',False))):
            detail+='\n\nPara usar o Gobuster, clique em Abrir na Fase 30 — Descoberta de conteúdo, na tabela da tela principal.'
        self.notify_finished(title,detail,warning=warning)

    def notify_finished(self,title,detail,warning=False):
        try: self.root.bell()
        except tk.TclError: pass
        source='\n\nResultados: '+str(self.output_dir) if self.output_dir else ''
        show=messagebox.showwarning if warning else messagebox.showinfo
        show(title,detail+source,parent=self.root)

    def open_report(self, open_browser=True):
        if not self.output_dir:
            return messagebox.showinfo('Relatório','Nenhuma execução disponível.')
        dest = self.write_report(
            self.output_dir, self.target.get(), self.status.get(),
            stop_requested=self.stop_requested,
            interrupted_phase=getattr(self, 'interrupted_phase', None),
            phase_codes=getattr(self, 'phase_codes', {}),
            finished_count=len(self.finished_phases), total_phases=self.total_phases,
            phase_messages=getattr(self, 'phase_messages', {}),
            phase_tools=self.PHASE_TOOLS,
        )
        if open_browser:
            self._launch_report(dest)
        return dest

    @classmethod
    def write_report(cls, output_dir, target, status, *, stop_requested=False, interrupted_phase=None,
                     phase_codes=None, finished_count=None, total_phases=None,
                     phase_messages=None, phase_tools=None):
        base=Path(output_dir); base.mkdir(parents=True,exist_ok=True)
        phase_messages = phase_messages or {}
        phase_tools = cls.PHASE_TOOLS if phase_tools is None else phase_tools
        rows=[]; f=base/'achados.tsv'
        if f.exists():
            for line in f.read_text(errors='replace').splitlines():
                p=line.split('\t',4)
                if len(p)==5: rows.append(p)
        interruption_path=base/'interrupcao.json'
        interrupted=stop_requested or interruption_path.is_file()
        if interrupted:
            status='Interrompida pelo usuário'
            try:
                interrupted_phase=json.loads(interruption_path.read_text(encoding='utf-8')).get('fase')
            except (OSError,ValueError,AttributeError):
                if not stop_requested:
                    interrupted_phase=None
            if type(interrupted_phase) is int and interrupted_phase in dict(PHASES):
                status+=f' na fase {interrupted_phase:02d}'
            else:
                interrupted_phase=None
        from collections import Counter
        counts=Counter(sev for sev,_,_,_,_ in rows)
        saved_states={}
        status_path=base/'fases_status.tsv'
        if status_path.is_file():
            with status_path.open(encoding='utf-8',errors='replace',newline='') as stream:
                for record in csv.DictReader(stream,delimiter='\t'):
                    if str(record.get('Fase','')).isdigit():
                        saved_states[int(record['Fase'])]=record
        open_phases=set()
        event_path=base/'events.jsonl'
        if event_path.is_file():
            with event_path.open(encoding='utf-8', errors='replace') as stream:
                for line in stream:
                    try:
                        event=json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(event,dict) or type(event.get('phase')) is not int:
                        continue
                    phase=event['phase']
                    if event.get('kind')=='fase_inicio':
                        open_phases.add(phase)
                    elif event.get('kind')=='fase_fim':
                        open_phases.discard(phase)
                        if type(event.get('exit_code')) is int and type(event.get('duration_ms')) is int and isinstance(event.get('class'),str):
                            saved_states[phase]={
                                'Codigo': str(event['exit_code']),
                                'Estado': event['class'],
                                'Duracao_segundos': str(event['duration_ms']//1000),
                            }
        for phase in open_phases:
            saved_states.pop(phase,None)
        planned_path=base/'fases_planejadas.txt'
        planned = set()
        if planned_path.is_file():
            planned = {int(line) for line in planned_path.read_text(encoding='utf-8').splitlines()
                       if line.isdecimal()}
        if phase_codes is None or saved_states or open_phases:
            phase_codes = {
                **{phase: code for phase, code in (phase_codes or {}).items() if phase not in open_phases},
                **{phase: int(row['Codigo']) for phase, row in saved_states.items()
                   if str(row.get('Codigo', '')).lstrip('-').isdecimal()},
            }
        if finished_count is None or open_phases:
            finished_count = len(phase_codes)
        if total_phases is None:
            total_phases = len(planned)
        successful=sum(code==0 for code in phase_codes.values())
        skipped=sum(code==3 for code in phase_codes.values())
        failed=sum(code not in (0,3) for code in phase_codes.values())
        metrics=[
            ('Fases encerradas',f'{finished_count}/{total_phases}'),
            ('Fases processadas sem erro',successful),('Não executadas',skipped),('Falhas/parciais',failed),
            ('Fases sem registro de término',len(open_phases)),
            ('Achados registrados',len(rows)),('Críticos',counts.get('CRÍTICO',0)),('Altos',counts.get('ALTO',0)),
        ]
        for label, folder, filename in (
            ('URLs com tentativa de SQLi', '11_sqli', 'candidatos.txt'),
            ('URLs com tentativa de XSS', '13_xss', 'xss_candidatos.txt'),
        ):
            candidates=base/folder/filename
            if not candidates.is_file():
                continue
            total=sum(bool(line.strip()) for line in candidates.read_text(encoding='utf-8',errors='replace').splitlines())
            ledger=base/folder/'cobertura.tsv'
            attempted=0
            if ledger.is_file():
                with ledger.open(encoding='utf-8',errors='replace',newline='') as stream:
                    attempted=len({row['url'] for row in csv.DictReader(stream,delimiter='\t')
                                   if row.get('url') and row.get('codigo')})
            metrics.append((label, f'{attempted}/{total}'))
        cards=''.join(f'<div class="metric"><span>{html.escape(label)}</span><strong>{number}</strong></div>'
                      for label,number in metrics)
        doc=("""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Relatório de varredura</title>
<style>
:root{color-scheme:dark;--bg:#0b0f15;--panel:#151b24;--line:#303846;--text:#e8edf4;--muted:#9ba7b8;--blue:#67a6ff}
*{box-sizing:border-box}body{font:14px/1.6 system-ui,Arial,sans-serif;background:var(--bg);color:var(--text);margin:0}
main{max-width:1120px;margin:auto;padding:32px clamp(14px,3vw,32px) 72px}header{padding:clamp(16px,4vw,32px);background:#151e2c;border:1px solid var(--line);border-radius:16px;margin-bottom:22px}
h1{margin:0 0 8px;font-size:28px;color:#fff}h2{font-size:19px;margin:32px 0 12px;border-bottom:1px solid var(--line);padding-bottom:8px}
h3{font-size:16px;color:var(--blue);margin:24px 0 8px}h4{font-size:13px;color:#c6d3e5}
.sub{color:var(--muted);margin:0}.target{font-size:17px;overflow-wrap:anywhere;margin:0 0 6px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(132px,1fr));gap:8px;margin:18px 0}
.metric{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px}.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{display:block;font-size:22px;margin-top:2px}
nav{display:flex;flex-wrap:wrap;gap:6px 16px;padding:10px 0}nav a{text-underline-offset:4px}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:12px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#202b39;color:#bcd0e9}tr:nth-child(even){background:#111923}
pre{background:#101722;border:1px solid var(--line);padding:16px;border-radius:10px;white-space:pre-wrap;overflow-wrap:anywhere;max-height:400px;overflow:auto;font-size:12px}
a{color:var(--blue)}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:8px 0;min-width:0}
summary{cursor:pointer;padding:12px 14px;overflow-wrap:anywhere}summary::marker{color:var(--blue)}summary:hover{background:#202b39}
details[open]>summary{border-bottom:1px solid var(--line)}.detail{padding:4px 14px 12px;overflow-wrap:anywhere}
.case-meta,.note{color:var(--muted);font-size:12px}.case-meta{display:block;padding-left:16px}.severity{font-weight:700}.severity-high{color:#ffab91}
dl{margin:12px 0}dt{font-weight:700}dd{margin:2px 0 12px}
@media (max-width:480px){main{padding-top:14px}h1{font-size:23px}h2{margin-top:24px}td,th{padding:8px;font-size:13px}pre{padding:10px}}
@media print{:root{color-scheme:light;--text:#111;--muted:#444;--line:#ccc;--blue:#174f92;--panel:#fff}body,header,.metric,pre,details,th,tr:nth-child(even){background:#fff;color:#111}h1,h4,.severity-high{color:#111}nav{display:none}main{padding:0}}
</style></head><body><main><header><h1>Relatório de varredura</h1>
<p class="target">__TARGET__</p><p class="sub">__STATUS__ · __DATE__</p></header>
<nav aria-label="Seções do relatório"><a href="#achados">Achados</a><a href="#cobertura">Cobertura</a><a href="#inventario">Inventário</a><a href="#diagnostico">Diagnóstico</a></nav>
<div class="metrics">__CARDS__</div>
<h2 id="achados">Achados e observações</h2>
""").replace('__STATUS__',html.escape(status)).replace('__TARGET__',html.escape(target)).replace('__DATE__',time.strftime('%d/%m/%Y %H:%M:%S')).replace('__CARDS__',cards)
        severity_order={'CRÍTICO': 0, 'ALTO': 1, 'MÉDIO': 2, 'BAIXO': 3, 'INFORMATIVO': 5}
        if not rows:
            doc+='<p class="note">Nenhum achado registrado nesta execução.</p>'
        for sev,asset,category,message,evidence in sorted(rows, key=lambda row: severity_order.get(row[0],4)):
            item=finding_explanation(sev,category,message,evidence)
            severity_class='severity severity-high' if sev in ('CRÍTICO','ALTO') else 'severity'
            tool=TOOLS_BY_CATEGORY.get(category,TOOLS_BY_CATEGORY.get(category.split(' — ',1)[0],''))
            doc+=(f'<details class="case"><summary><strong>{html.escape(category)}</strong> · {html.escape(message)}'
                  f'<span class="case-meta"><span class="{severity_class}">{html.escape(sev)}</span>'
                  f' · {html.escape(item["status"])}</span></summary><div class="detail"><dl>')
            for label,value in (
                ('Ativo', asset), ('Ferramenta', tool), ('Classificação', item['reason']),
                ('Impacto', item['impact']), ('Validação', item['validate']),
                ('Correção', item['fix']), ('Reteste', item['retest'])
            ):
                if value:
                    doc+=f'<dt>{label}</dt><dd>{report_links(value)}</dd>'
            if evidence:
                doc+=f'<dt>Evidência</dt><dd>{report_path_link(evidence,base)}</dd>'
            doc+='</dl>'
            if category=='CVE potencial':
                doc+='<h4>Contexto da CVE</h4><pre>'+html.escape(cve_guidance(message,base))+'</pre>'
            doc+='</div></details>'
        connection_section=''
        # Quadro estruturado de registro do domínio, incluído também em relatórios parciais.
        connection=base/'00_conexao'/'estado.json'
        if connection.is_file():
            try:
                health=json.loads(connection.read_text(encoding='utf-8'))
                connection_section='<h2>Conectividade antes da varredura</h2><p>'+html.escape(health.get('message',''))+'</p>'
            except (ValueError,OSError):
                connection_section='<p>Diagnóstico de conexão indisponível.</p>'
        domain_path=base/'01_recon'/'dominio_dados.json'
        domain_section=['<details><summary>Informações do domínio · WHOIS, RDAP e DNS</summary><div class="detail">']
        if domain_path.is_file():
            try:
                domain_info=json.loads(domain_path.read_text(encoding='utf-8'))
                fields=domain_info.get('campos',{})
                domain_section.append('<p class="note">Alvo: '+html.escape(str(domain_info.get('alvo','')))+' · Domínio consultado: '+html.escape(str(domain_info.get('dominio_consultado','')) )+'</p>')
                domain_section.append('<div class="table-wrap"><table style="min-width:0"><thead><tr><th>Campo</th><th>Informação disponível</th></tr></thead><tbody>')
                labels=('Nome do titular','Titular / organização','Organização','E-mail cadastrado','E-mail administrativo','E-mail técnico','Telefone cadastrado','Contato de abuso','Contato da registradora','Registradora','País','Criação','Atualização','Expiração','Situação','Nameservers','DNS A','DNS AAAA','DNS MX','DNS NS','DNS TXT','DNS SOA','DNS CNAME','DNS CAA','DNS DS','DNS DNSKEY','DNS HTTPS','DNS TLSA','SPF','DMARC','MTA-STS','TLS-RPT','SOA primário','SOA responsável','IPs públicos','RDAP')
                for label in labels:
                    value=str(fields.get(label,'Não divulgado / não encontrado'))
                    domain_section.append('<tr><td>'+html.escape(label)+'</td><td>'+html.escape(value)+'</td></tr>')
                for label in sorted(k for k in fields if k.startswith('Rede ')):
                    domain_section.append('<tr><td>'+html.escape(label)+'</td><td>'+html.escape(str(fields[label]))+'</td></tr>')
                domain_section.append('</tbody></table></div>')
            except (OSError,ValueError,TypeError) as exc:
                domain_section.append('<p>Não foi possível ler o inventário: '+html.escape(str(exc))+'</p>')
        else:
            domain_section.append('<p class="note">Dados ainda não disponíveis. Execute a Fase 1 para coletar WHOIS, RDAP e DNS.</p>')
        inventory=['<h2 id="inventario">Inventário por fase</h2>', *domain_section, '</div></details>']
        pending=set()
        if interrupted:
            pending = planned.copy()
            pending.difference_update(saved_states)
            if isinstance(interrupted_phase,int):
                pending.discard(interrupted_phase)
        coverage=[]
        state_labels={
            'processada':'Processada',
            'inventario':'Inventário concluído',
            'heuristica':'Revisão heurística',
            'manual':'Orientação para etapa manual',
            'evidencia_ausente':'Inconclusiva por falta de evidência',
            'erro_ou_parcial':'Falha ou resultado parcial',
            'parcial_limite_tempo':'Resultado parcial por limite de tempo',
            'parcial_fonte_externa':'Cobertura parcial — crt.sh',
            'parcial_evidencias':'Cobertura parcial — evidências de CVE',
            'nao_executada':'Não executada',
            'nao_executada_sem_conexao':'Sem resposta HTTP',
            'pulada_pelo_usuario':'Pulada pelo usuário',
        }
        for n,name in PHASES:
            data=cls.read_phase_data(base,n,limit=None)
            logs=phase_messages.get(n,[])
            record=saved_states.get(n)
            limit_file=base/'controle'/f'limite_{n}.txt'
            skipped_phase=(base/'controle'/f'pular_{n}').is_file()
            if not (data or logs or record or limit_file.is_file() or skipped_phase or
                    n in pending or n==interrupted_phase or n in open_phases):
                continue
            inventory.append(f'<details><summary><strong>Fase {n:02d} · {html.escape(name)}</strong></summary>'
                             f'<div class="detail" id="fase-{n}"><p>Ferramentas · {html.escape(phase_tools.get(n,"Consultar logs"))}</p>')
            if n==interrupted_phase or n in pending or n in open_phases:
                if n==interrupted_phase:
                    label='Interrompida pelo usuário'
                elif n in open_phases:
                    label='Interrompida sem registro de término'
                else:
                    label='Pendente após interrupção'
                inventory.append(f'<p><strong>Situação</strong> {label}</p>')
                coverage.append(f'<tr><td><a href="#fase-{n}">{n:02d} — {html.escape(name)}</a></td><td>{label}</td><td>—</td></tr>')
            elif record:
                state=record.get('Estado','')
                label=html.escape(state_labels.get(state,state))
                duration=html.escape(record.get('Duracao_segundos','?'))
                inventory.append(f'<p><strong>Situação</strong> {label} · {duration} s</p>')
                coverage.append(f'<tr><td><a href="#fase-{n}">{n:02d} — {html.escape(name)}</a></td>'
                                f'<td>{label}</td><td>{duration} s</td></tr>')
            if limit_file.is_file():
                inventory.append('<p class="note">'+html.escape(limit_file.read_text(encoding='utf-8',errors='replace'))+'</p>')
            if skipped_phase:
                inventory.append('<p class="note">Pulo solicitado pelo usuário. Evidências existentes podem ser parciais.</p>')
            folder=cls.PHASE_FILES.get(n,('',[]))[0]
            if folder and (base/folder).is_dir():
                inventory.append('<p>'+report_path_link(folder,base,'Abrir pasta da fase')+'</p>')
                tool_runs=[]
                for execution in sorted((base/folder).glob('*.exec.txt')):
                    try:
                        fields=dict(line.split('=',1) for line in
                                    execution.read_text(encoding='utf-8',errors='replace').splitlines()
                                    if '=' in line)
                    except OSError:
                        continue
                    code=fields.get('codigo')
                    if fields.get('estado') != 'encerrado':
                        tool_state='Sem registro de encerramento'
                    elif code in ('124','137'):
                        tool_state='Encerrada por limite de tempo ou sinal'
                    elif code == '0':
                        tool_state='Encerrada com código 0'
                    elif code is None:
                        tool_state='Encerrada sem código registrado'
                    else:
                        tool_state=f'Encerrada com código {code}'
                    name=html.escape(fields.get('ferramenta') or execution.name.removesuffix('.exec.txt'))
                    tool_runs.append(f'<li>{name} · {html.escape(tool_state)}</li>')
                if tool_runs:
                    inventory.append('<h4>Execuções registradas</h4><ul>'+''.join(tool_runs)+'</ul>')
            for filename,count,content in data:
                preview = len(content) > 32000
                if preview:
                    content = content[:16000].rsplit('\n', 1)[0]
                target_url = target.strip()
                if not target_url.startswith(('http://', 'https://')):
                    target_url = 'https://' + target_url
                formatted=report_links(content,base_url=target_url if filename=='endpoints.tsv' else None)
                file_link=report_path_link(Path(folder)/filename,base,filename)
                inventory.append(f'<h4>{file_link} — {count} linhas</h4><pre style="white-space:pre-wrap;overflow-wrap:anywhere">{formatted}</pre>')
                if preview:
                    inventory.append('<p class="note">Prévia. Use o link acima para baixar o arquivo completo.</p>')
            if not data:
                inventory.append('<p class="note">Sem resultados salvos para esta fase nesta execução. Isso não comprova ausência de falhas.</p>')
            if logs:
                inventory.append('<details><summary>Log da fase</summary><div class="detail"><pre>'+report_links('\n'.join(logs))+'</pre></div></details>')
            inventory.append('</div></details>')
        coverage_section='<h2 id="cobertura">Cobertura por fase</h2>'
        if coverage:
            coverage_section+=('<div class="table-wrap"><table style="min-width:0"><thead>'
                               '<tr><th>Fase</th><th>Situação</th><th>Duração</th></tr>'
                               '</thead><tbody>'+''.join(coverage)+'</tbody></table></div>')
        else:
            coverage_section+='<p>Sem status de fases registrado.</p>'
        doc+=coverage_section+connection_section
        diagnostics=['<h2 id="diagnostico">Diagnóstico de execução</h2>',
                     '<details><summary>Arquivos e verificações da execução</summary><div class="detail">']
        for check in sorted((base/'00_conexao').glob('rechecagem_fase_*')):
            if not check.is_dir():
                continue
            diagnostics.append('<h3>Reavaliação da conexão: '+report_path_link(check,base,check.name)+'</h3>')
            for filename in ('estado.json','curl.stderr','curl.exec.txt'):
                path=check/filename
                if path.is_file():
                    diagnostics.append('<h4>'+report_path_link(path,base,filename)+'</h4><pre>'+report_links(path.read_text(encoding='utf-8',errors='replace'))+'</pre>')
        for relative in ('00_conexao/estado.json','00_conexao/curl.stderr','fases_status.tsv','ferramentas.tsv','00_dependencias/status.tsv','20_brute/login_resultados.json','validacao_achados.json'):
            path=base/relative
            if path.is_file():
                diagnostics.append('<h3>'+report_path_link(relative,base)+'</h3><pre style="white-space:pre-wrap">'+report_links(path.read_text(encoding='utf-8',errors='replace'))+'</pre>')
        if (base/'events.jsonl').is_file():
            diagnostics.append('<p>'+report_path_link('events.jsonl',base)+'</p>')
        if (base/'target.json').is_file():
            diagnostics.append('<p>'+report_path_link('target.json',base)+'</p>')
        if len(diagnostics)==2:
            diagnostics.append('<p class="note">Nenhum arquivo de diagnóstico disponível.</p>')
        doc += ''.join(inventory) + ''.join(diagnostics) + '</div></details></main></body></html>'
        dest = base / 'relatorio.html'
        prefs.salvar_texto(dest, doc)
        return dest

    def send_report_telegram(self, path):
        """Send the generated HTML without blocking the Tkinter event loop."""
        if not self.tg_enabled.get():
            return
        token=self.tg_token.get().strip(); chat=self.tg_chat.get().strip()
        if not token or not chat:
            self.append_log('[TG] Relatório não enviado: configure token e chat ID.\n')
            return
        path=Path(path)
        state='interrompida' if self.stop_requested else 'concluída'
        target=self.target.get().strip()
        def worker():
            try:
                import urllib.request as urlrequest
                import json as jsonlib
                boundary='----PentestReportBoundary'
                def field(name,value):
                    return (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n').encode('utf-8')
                data=(field('chat_id',chat)+field('caption',f'Relatório da varredura {state} — {target}')+
                      f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="relatorio.html"\r\nContent-Type: text/html\r\n\r\n'.encode('utf-8')+
                      path.read_bytes()+f'\r\n--{boundary}--\r\n'.encode('utf-8'))
                request=urlrequest.Request(f'https://api.telegram.org/bot{token}/sendDocument',data=data,
                    headers={'Content-Type':f'multipart/form-data; boundary={boundary}'},method='POST')
                with urlrequest.urlopen(request,timeout=25) as response:
                    result=jsonlib.loads(response.read().decode('utf-8'))
                if not result.get('ok'):
                    raise RuntimeError('API do Telegram não confirmou o envio')
                self.events.put(('line','[TG] Relatório HTML enviado com sucesso.'))
            except Exception as exc:
                detail=str(exc).replace(token, '[token oculto]')
                self.events.put(('line',f'[TG] Falha ao enviar relatório HTML: {detail}. Relatório salvo em {path}'))
        threading.Thread(target=worker,daemon=True).start()

    def _launch_report(self, dest):
        """Open the HTML report without blocking Tkinter; report failures visibly."""
        import webbrowser
        uri = dest.resolve().as_uri()
        try:
            # xdg-open uses the configured Linux desktop browser.
            if os.name == 'posix' and shutil.which('xdg-open'):
                subprocess.Popen(['xdg-open', uri], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
                self.status.set('Relatório aberto no navegador')
                return
            if webbrowser.open(uri, new=2):
                self.status.set('Relatório aberto no navegador')
                return
        except Exception as exc:
            detail = str(exc)
        else:
            detail = 'Nenhum navegador padrão respondeu ao comando.'
        messagebox.showwarning('Relatório HTML',
            f'O relatório foi salvo, mas não foi possível abrir o navegador.\n\n'
            f'Arquivo: {dest}\n\nDetalhes: {detail}\n\n'
            'Abra o arquivo manualmente no navegador.')

    # ───────────────────── achados ─────────────────────
    def open_findings(self):
        if getattr(self,'find_win',None) and self.find_win.winfo_exists(): self.find_win.lift(); return
        w=tk.Toplevel(self.root); w.title('Achados'); w.geometry('1040x660'); w.configure(bg=BG); self.find_win=w
        tk.Label(w,textvariable=self.alert_banner,bg=PANEL2,fg=FG,font=(self.F,10,'bold'),anchor='w',padx=14,pady=10).pack(fill='x')
        pw=ttk.Panedwindow(w,orient='vertical'); pw.pack(fill='both',expand=True,padx=10,pady=10)
        top=tk.Frame(pw,bg=BG); bot=tk.Frame(pw,bg=BG); pw.add(top,weight=3); pw.add(bot,weight=3)
        self.ftree=ttk.Treeview(top,columns=('sev','cat','msg'),show='tree headings')
        self.ftree.heading('#0',text='Grupo'); self.ftree.column('#0',width=220)
        for col,t,wd in (('sev','Gravidade',100),('cat','Informação',170),('msg','Resultado no escopo',640)):
            self.ftree.heading(col,text=t); self.ftree.column(col,width=wd)
        for s,c in SEV_COLOR.items(): self.ftree.tag_configure(s,foreground=c)
        self.ftree.tag_configure('asset',foreground=ACCENT,font=(self.F,10,'bold'))
        sb=ttk.Scrollbar(top,orient='vertical',command=self.ftree.yview); self.ftree.configure(yscrollcommand=sb.set); sb.pack(side='right',fill='y')
        self.ftree.pack(side='left',fill='both',expand=True); self.ftree.bind('<<TreeviewSelect>>',self.show_detail)
        self.detail=tk.Text(bot,wrap='word',bg='#0b0e13',fg=FG,font=('Monospace',10),relief='flat',
                            highlightthickness=1,highlightbackground=BORDER)
        ds=ttk.Scrollbar(bot,orient='vertical',command=self.detail.yview); self.detail.configure(yscrollcommand=ds.set); ds.pack(side='right',fill='y')
        self.detail.pack(side='left',fill='both',expand=True)
        self.sync_findings(force=True)

    def sync_findings(self,force=False,inventory=False):
        if not getattr(self,'output_dir',None): return
        base=Path(self.output_dir)
        rows=collected_findings(base)
        total=len(rows)
        confirmed=sum(group_for(row[2])=='Achados confirmados' for row in rows)
        pending=sum(group_for(row[2])=='A validar' for row in rows)
        if hasattr(self,'alert_count'): self.alert_count.set(str(headline_count(rows)))
        if hasattr(self,'alert_banner'):
            self.alert_banner.set(f'{headline_count(rows)} achados no painel · {total} registros nos grupos · {confirmed} vulnerabilidades confirmadas · {pending} a validar')
        if not hasattr(self,'ftree') or not self.ftree.winfo_exists(): return
        snapshot=(str(base),tuple(rows))
        if not force and getattr(self,'_findings_snapshot',None)==snapshot: return
        self.ftree.delete(*self.ftree.get_children())
        self.find_rows={}
        self._finding_group_counts={group:sum(group_for(row[2])==group for row in rows) for group in GROUPS}
        for row in rows:
            self.insert_finding(*row)
        self.seen_findings=len(rows)
        self._findings_snapshot=snapshot

    def insert_finding(self,sev,asset,cat,msg,evid):
        group=group_for(cat)
        key=('group',group)
        node=self.find_rows.get(key)
        if not node:
            count=getattr(self,'_finding_group_counts',{}).get(group,0)
            node=self.ftree.insert('','end',text=f'{group} ({count})',values=('','',''),tags=('asset',),open=group in ('Achados confirmados','A validar'))
            self.find_rows[key]=node
        item=self.ftree.insert(node,'end',values=(sev,cat,msg),tags=(sev,))
        self.find_rows[item]=evid
        return item

    def show_detail(self,_e=None):
        sel=self.ftree.selection()
        if not sel: return
        it=sel[0]
        if self.ftree.get_children(it): return
        sev,cat,msg=self.ftree.item(it,'values'); evid=self.find_rows.get(it,''); ex,fix=know(cat,msg)
        self.detail.delete('1.0','end')
        if group_for(cat) not in ('Achados confirmados','A validar'):
            self.detail.insert('end',f'ALVO: {target_for(Path(self.output_dir))}\nGRUPO: {group_for(cat)}\nINFORMAÇÃO: {msg}\n\nEVIDÊNCIAS DA COLETA\n')
            if group_for(cat)=='Informações do alvo':
                self.detail.insert('end',information_evidence(evid.splitlines(),msg,target_for(Path(self.output_dir))))
            else:
                for path in evid.splitlines():
                    self.detail.insert('end',f'\nArquivo: {path}\n'+self.observation_evidence(path,msg)+'\n')
            return
        item=finding_explanation(sev,cat,msg,evid)
        status,explanation=item['status'],item['reason']
        tool_key=cat.split(' — ',1)[0]
        self.detail.insert('end',f'CLASSIFICAÇÃO: {status}\nMOTIVO: {explanation}\nGRAVIDADE ORIGINAL: {sev}\nCATEGORIA: {cat}\nACHADO: {msg}\nFERRAMENTA: {TOOLS_BY_CATEGORY.get(tool_key,"Consultar log da fase")}\nEVIDÊNCIA: {evid}\n')
        self.detail.insert('end','\n── O QUE PODE ACONTECER ──\n'+item['impact']+'\n')
        self.detail.insert('end','\n── COMO VERIFICAR / FERRAMENTA ──\n'+ex+'\n\n── COMO CORRIGIR ──\n'+fix+'\n\n── CONTEÚDO DA EVIDÊNCIA ──\n'+'\n'.join(f'{path}\n{self.observation_evidence(path,msg)}' for path in evid.splitlines()))
        if cat=='CVE potencial':
            context=cve_guidance(msg,self.output_dir)
            self.detail.insert('1.0',context+'\n')

    def observation_evidence(self,path,message):
        return observation_evidence(path,message)

    def notify_collection_telegram(self):
        if not getattr(self,'running',False) or not getattr(self,'output_dir',None): return
        if not hasattr(self,'tg_enabled') or not self.tg_enabled.get(): return
        token=self.tg_token.get().strip(); chat=self.tg_chat.get().strip()
        if not token or not chat: return
        base=Path(self.output_dir); rows=collected_findings(base)
        def worker():
            delivered,failed=send_collection(base,rows,token,chat,telegram_client.enviar)
            if delivered or failed:
                self.events.put(('line',f'[TG] Coleta: {delivered} mensagem(ns) enviada(s); {failed} pendência(s).'))
        threading.Thread(target=worker,daemon=True).start()

    def preview(self,path):
        if not path: return '(sem arquivo)'
        p=Path(path)
        if p.is_dir():
            try: return '\n'.join(sorted(x.name for x in p.iterdir())[:100])
            except Exception: return '(pasta)'
        if p.is_file():
            try: return clean(p.read_text(errors='ignore')[:20000])
            except Exception: return '(não legível)'
        return '(não encontrado)'

    # ───────────────────── JS & segredos ─────────────────────
    def open_php_scan(self):
        from php_cve_window import open_window
        window=getattr(self,'php_scan_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return
        self.php_scan_window=open_window(self.root)

    def open_php2shell(self):
        from php2shell import open_window
        window=getattr(self,'php2shell_window',None)
        if window is not None and window.winfo_exists():
            window.lift(); return
        self.php2shell_window=open_window(self.root,self.target.get().strip())

    def open_secrets(self):
        if getattr(self,'sec_win',None) and self.sec_win.winfo_exists(): self.sec_win.lift(); self.secrets_refresh(); return
        w=tk.Toplevel(self.root); w.title('JS & Segredos'); w.geometry('1040x640'); w.configure(bg=BG); self.sec_win=w
        bar=tk.Frame(w,bg=BG); bar.pack(fill='x',pady=8,padx=10)
        ttk.Button(bar,text='↻ Atualizar',style='Accent.TButton',command=self.secrets_refresh).pack(side='left')
        ttk.Button(bar,text='Copiar valor',command=self.copy_secret_value).pack(side='left',padx=6)
        ttk.Button(bar,text='Copiar detalhes',command=lambda:self.copy_panel(widget=self.sdetail)).pack(side='left')
        self.secrets_count=tk.StringVar(value='Aguardando resultados')
        tk.Label(bar,textvariable=self.secrets_count,bg=BG,fg=FG).pack(side='left',padx=12)
        pw=ttk.Panedwindow(w,orient='horizontal'); pw.pack(fill='both',expand=True,padx=10,pady=(0,10))
        left=tk.Frame(pw,bg=BG); right=tk.Frame(pw,bg=BG); pw.add(left,weight=2); pw.add(right,weight=3)
        self.stree=ttk.Treeview(left,columns=('t','v'),show='headings'); self.stree.heading('t',text='Tipo'); self.stree.heading('v',text='Valor / Arquivo')
        self.stree.column('t',width=160); self.stree.column('v',width=400)
        self.stree.tag_configure('sec',foreground=ORANGE); self.stree.tag_configure('ep',foreground=BLUE)
        sb=ttk.Scrollbar(left,orient='vertical',command=self.stree.yview); self.stree.configure(yscrollcommand=sb.set); sb.pack(side='right',fill='y')
        self.stree.pack(side='left',fill='both',expand=True); self.stree.bind('<<TreeviewSelect>>',self.show_secret)
        self.sdetail=tk.Text(right,wrap='word',exportselection=False,bg='#0b0e13',fg=FG,font=('Monospace',10),relief='flat',
                             highlightthickness=1,highlightbackground=BORDER)
        ds=ttk.Scrollbar(right,orient='vertical',command=self.sdetail.yview); self.sdetail.configure(yscrollcommand=ds.set); ds.pack(side='right',fill='y')
        self.sdetail.pack(side='left',fill='both',expand=True)
        self.secrets_refresh()

    def secrets_refresh(self):
        if not hasattr(self,'stree'): return
        if not self.stree.winfo_exists(): return
        self.stree.delete(*self.stree.get_children())
        self.secret_locations={}; self.secret_values={}
        if hasattr(self,'secrets_count'): self.secrets_count.set('Nenhuma execução atual selecionada')
        if hasattr(self,'sdetail') and self.sdetail.winfo_exists(): self.sdetail.delete('1.0','end')
        if not self.output_dir: return
        base=Path(self.output_dir)
        self.secret_values={}
        rows=secret_rows(base)
        for row in rows:
            filename,line,column,url=(row[key] for key in ('source','line','column','url'))
            location=filename+(':'+line if line else '')+(':'+column if column else '')
            item=self.stree.insert('','end',values=(f"CANDIDATO {row['type']}",row['value']+' · '+location),tags=('sec',))
            self.secret_locations[item]=(filename,line,column,url)
            self.secret_values[item]=row['value']
        if hasattr(self,'secrets_count'):
            self.secrets_count.set(f'{len(rows)} candidato(s) encontrado(s) na execução atual')
        ep=base/'29_js'/'endpoints.tsv'
        if ep.exists():
            for l in ep.read_text(errors='ignore').splitlines()[1:]:
                p=l.split('\t')
                if len(p)>=2: self.stree.insert('','end',values=('ENDPOINT',p[0]),tags=('ep',))
        cont=base/'05_exposicao'/'conteudo'
        if cont.exists():
            for x in sorted(cont.iterdir()): self.stree.insert('','end',values=('ARQUIVO',str(x)))

    def copy_secret_value(self):
        selected=self.stree.selection()
        if not selected: return
        item=selected[0]
        value=getattr(self,'secret_values',{}).get(item)
        if value is None:
            values=self.stree.item(item,'values')
            value=values[1] if len(values)>1 else ''
        if value:
            write_text(self.root,value)
        return 'break'

    def show_secret(self,_e=None):
        if not hasattr(self,'stree') or not self.stree.winfo_exists(): return
        if not hasattr(self,'sdetail') or not self.sdetail.winfo_exists(): return
        sel=self.stree.selection()
        if not sel: return
        v=self.stree.item(sel[0],'values'); self.sdetail.delete('1.0','end')
        location=getattr(self,'secret_locations',{}).get(sel[0])
        if location:
            filename,line,column,url=location
            path=Path(self.output_dir)/filename
            value=getattr(self,'secret_values',{}).get(sel[0],v[1])
            self.sdetail.insert('end',f'{v[0]}\n\nArquivo coletado: {path}\nLinha: {line or "não disponível"}\nColuna: {column or "não disponível em auditorias antigas"}\nURL de origem: {url or "consulte 29_js/manifest.tsv"}\n\nValor encontrado: {value}\n\nOs valores são exibidos completos nas novas coletas. Abra o arquivo coletado no editor e vá à linha/coluna indicada para revisar o candidato.\n\nPara corrigir, altere o código-fonte ou a configuração que gerou esse arquivo e publique novamente o site. Apagar a cópia baixada não remove a exposição no servidor. Se for uma credencial real exposta, revogue/substitua também a credencial. Nomes de campos, exemplos e textos de formulário podem ser falsos positivos.')
            return
        self.sdetail.insert('end', self.preview(v[1]) if v[0]=='ARQUIVO' else f'{v[0]}\n{v[1]}')

    # ───────────────────── anonimato (métodos) ─────────────────────
    def _root(self): return ['pkexec'] if shutil.which('pkexec') else ['sudo']
    def anon_detect(self):
        try:
            o=subprocess.run(['ip','route','get','1.1.1.1'],capture_output=True,text=True).stdout
            m=re.search(r'dev (\S+)',o)
            if m: self.anon_iface.set(m.group(1))
        except Exception: pass
    def iface(self):
        if not self.anon_iface.get().strip(): self.anon_detect()
        value=self.anon_iface.get().strip()
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',value) or value=='lo':
            raise ValueError('Informe uma interface válida, diferente de lo.')
        return value
    def anon_run(self,cmd,label,root=False):
        if root and (self.running or self.brute_running):
            return messagebox.showinfo('Rede em uso','Aguarde ou interrompa a auditoria antes de alterar Tor, AnonSurf ou a interface de rede.')
        full=(self._root() if root else [])+cmd
        self.append_log(f'\n[ANON] {label}: $ {" ".join(full)}\n')
        def w():
            try:
                p=subprocess.run(full,capture_output=True,text=True,timeout=180)
                for ln in ((p.stdout or '')+(p.stderr or '')).splitlines(): self.events.put(('line',f'[ANON] {ln}'))
                self.events.put(('line',f'[ANON] {label}: código de saída {p.returncode}'))
            except Exception as e: self.events.put(('line',f'[ANON] erro: {e}'))
        threading.Thread(target=w,daemon=True).start()
    def anon_check(self):
        try: i=shlex.quote(self.iface())
        except ValueError as exc: return messagebox.showwarning('Rede',str(exc))
        self.anon_run(['bash','-lc',f'ip -br addr show {i}; echo; curl -s --max-time 10 https://ifconfig.me; echo'],'IP/MAC')
    def network_action(self,action,label):
        try: interface=self.iface()
        except ValueError as exc: return messagebox.showwarning('Rede',str(exc))
        self.anon_run([sys.executable,str(ROOT/'network_review.py'),action,interface],label,True)
    def anon_mac(self):
        self.network_action('random','trocar MAC')
    def anon_mac_restore(self):
        self.network_action('restore','MAC original')
    def anon_ip(self):
        self.network_action('renew','renovar IP local por DHCP')

    # ───────────────────── força bruta ─────────────────────
    def detect_api(self):
        self.login_help()

    def brute_force(self,validation=False):
        parent=self.brute_btn.winfo_toplevel()
        if self.brute_running: return
        if self.running: return messagebox.showinfo('Login','Aguarde a varredura atual terminar.',parent=parent)
        url=self.brute_url.get().strip()
        if not url: return messagebox.showwarning('Força bruta','Informe a URL de login.',parent=parent)
        username=self.brute_user.get().strip()
        if not username: return messagebox.showwarning('Login','Informe a conta de teste.',parent=parent)
        try:
            target=self.target.get().strip()
            base=target if target.startswith(('http://','https://')) else 'https://'+target
            if target_host(url)!=target_host(base): raise ValueError('URL de login deve pertencer ao host informado em Alvo.')
            extra=json.loads(self.login_extra.get())
            if not isinstance(extra,dict): raise ValueError('Campos extras devem ser um objeto JSON.')
            if not self.login_user_field.get().strip() or not self.login_password_field.get().strip(): raise ValueError('Informe os nomes dos campos de usuário e senha.')
        except (ValueError,TypeError) as exc:
            return messagebox.showwarning('Configuração de login',str(exc),parent=parent)
        pws=[] if self.use_wordlist.get() else [p for p in self.brute_pw.get('1.0','end').splitlines() if p.strip()]
        if self.use_wordlist.get():
            try:
                with Path(self.brute_wordlist.get()).open(encoding='utf-8-sig',errors='replace') as stream:
                    for line_number,line in enumerate(stream):
                        if len(pws)>=50 or line_number>=500: break
                        value=line.rstrip('\r\n')
                        if value and value not in pws: pws.append(value)
            except OSError as exc:
                return messagebox.showwarning('Wordlist',str(exc),parent=parent)
        if not pws: return messagebox.showwarning('Força bruta','Informe ao menos uma senha.',parent=parent)
        if validation: pws=pws[:1]
        if len(pws)>50: return messagebox.showwarning('Login','Use até 50 senhas da conta de teste por execução.',parent=parent)
        config={'user_field':self.login_user_field.get().strip(),'password_field':self.login_password_field.get().strip(),
                'fmt':self.login_format.get(),'marker':self.login_marker.get(),'csrf_field':self.login_csrf.get().strip(),'extra':extra}
        scan_directory=ROOT/'cyberpm-out'/target_host(base)
        if not self.output_dir or Path(self.output_dir).name!=target_host(base):
            self.output_dir=str(scan_directory); self.finished_phases.clear(); self.current_phase=None
            self.save_prefs(); self.out_label.set('Saída: '+self.output_dir)
        output=Path(self.output_dir)/'20_brute'
        self.brute_running=True; self.brute_stop=False; self.brute_btn.configure(state='disabled')
        self.brute_progress.set(0)
        self.brute_status.set('Validando envio com 1 senha...' if validation else f'{len(pws)} senhas carregadas. Iniciando...')
        self.login_validate_btn.configure(state='disabled')
        threading.Thread(target=self._brute_worker,args=(url,username,pws,config,output,validation),daemon=True).start()

    def _brute_worker(self,url,username,pws,config,output,validation=False):
        rows=[]; total=len(pws); summary='Nenhuma tentativa executada'
        try:
            for index,password in enumerate(pws,1):
                if self.brute_stop: break
                result=check_login(url,username,password,**config)
                rows.append({'attempt':index,**result})
                self.events.put(('login_progress',(index,total,result)))
                self.events.put(('line',f"[LOGIN] Tentativa {index}: HTTP {result['status']} · {result['result']} · {result['detail']}"))
                if output:
                    output.mkdir(parents=True,exist_ok=True)
                    (output/'login_resultados.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
                summary=f"{index}/{total} tentativas - {result['result']}"
                if result['result'] in ('sucesso indicado','bloqueado','erro','revisar configuração'):
                    summary += ' - lista interrompida: '+result['detail']
                    self.events.put(('line',f"[LOGIN] Parada apos {index}/{total}: {result['detail']}"))
                    break
                for _ in range(10):
                    if self.brute_stop: break
                    time.sleep(0.1)
        except Exception as e:
            summary='Falha interna; configuracao ou gravacao indisponivel'
            self.events.put(('line','[LOGIN] '+summary))
        if validation: summary='Validacao (1 senha): '+summary
        self.events.put(('login_done',summary))

    def stop_brute(self): self.brute_stop=True

    def test_tg(self):
        t,c=self.tg_token.get(),self.tg_chat.get()
        if not t or not c: return messagebox.showinfo('Telegram','Informe token e chat id.')
        def w():
            ok, reason = telegram_client.enviar(t, c, 'Cyberpm v'+APP_VERSION+' — teste Telegram ✓')
            self.events.put(('line', '[TG] enviado ✓' if ok else f'[TG] erro: {reason}'))
        threading.Thread(target=w,daemon=True).start()

    def close(self):
        self.brute_stop=True
        if self.proc:
            process.interrupt(self.proc)
        self.root.destroy()

if __name__=='__main__':
    if sys.argv[1:2] == ['--gerar-relatorio']:
        output_dir, target, code = sys.argv[2:]
        status, _, _ = execution_outcome(int(code), finished=True)
        tools = dict(line.rstrip('\n').split('\t', 1) for line in sys.stdin if '\t' in line)
        phase_tools = {number: tools.get(str(number), Cyberpm.PHASE_TOOLS[number]) for number, _ in PHASES}
        path = Cyberpm.write_report(output_dir, target, status, phase_tools=phase_tools)
        print(f'[RELATÓRIO] Gerado automaticamente: {path}')
    else:
        root=tk.Tk(className='Cyberpm'); Cyberpm(root); root.mainloop()
