#!/usr/bin/env python3
"""Liga RCE, descoberta de endpoints e matriz de métodos. Idempotente."""
from __future__ import annotations

import re
import sys
from pathlib import Path

VERIFY = Path('verify.py')
FINDINGS = Path('findings.py')
SH = Path('cyberpm.sh')
CLI = Path('cyberpm')
GUI = Path('cyberpm_gui.py')

CLASSES = """
    'rce':           ('Execução remota de comando', 'CWE-78',  'A03:2021', 9.8,  'critico'),
    'log4shell':     ('Log4Shell (JNDI)',           'CWE-502', 'A08:2021', 10.0, 'critico'),
    'lfi_rce':       ('LFI para RCE',               'CWE-94',  'A03:2021', 9.0,  'critico'),
"""
ALIASES = """    'cmdi': 'rce', 'command_injection': 'rce', 'os_command_injection': 'rce',
    'log4j': 'log4shell', 'jndi': 'log4shell', 'lfi_to_rce': 'lfi_rce',
"""

FASES = '''
phase_30(){
  hdr "FASE 30 · Descoberta de endpoints e matriz de métodos"
  local f="$OUT/31_api_matriz"; mkdir -p "$f"
  if ! have python3; then warn "python3 ausente"; return 1; fi
  local args=(--url "$BASE" --out "$f/endpoints" --workers "$THREADS"
              --max "${DISCOVERY_MAX:-1500}" --verify-out "$f/candidatos.json")
  [[ -n "${WORDLIST:-}" ]] && args+=(--wordlist "$WORDLIST")
  [[ "${WAYBACK:-1}" == 0 ]] && args+=(--no-wayback)
  bounded_tool "$API_TIMEOUT" "$f/descoberta" python3 "$SCRIPT_DIR/endpoint_discovery.py" \\
    "${args[@]}" || true
  if [[ ! -s "$f/endpoints.json" ]]; then
    warn "nenhum endpoint descoberto"; return 1
  fi
  local perfil=leitura
  [[ "${MATRIZ_PERFIL:-}" == completo ]] && perfil=completo
  bounded_tool "$API_TIMEOUT" "$f/matriz" python3 "$SCRIPT_DIR/api_matrix.py" \\
    --input "$f/endpoints.json" --perfil "$perfil" --out "$f/matriz" \\
    --findings-tsv "$FIND_FILE" --workers 4 || true
  return 0
}

phase_31(){
  hdr "FASE 31 · Superfícies de execução e RCE"
  local f="$OUT/32_rce"; mkdir -p "$f"
  if ! have python3; then warn "python3 ausente"; return 1; fi
  bounded_tool 120 "$f/superficies" python3 "$SCRIPT_DIR/rce_surfaces.py" \\
    --url "$BASE" --out "$f/superficies" --workers 6 || true
  local candidatos="$OUT/31_api_matriz/candidatos.json"
  if [[ -s "$candidatos" ]]; then
    local extra=(--only cmdi,log4shell,lfi --deep --workers 4 --out "$f/verify")
    [[ -n "${OOB:-}" ]] && extra+=(--oob "$OOB")
    [[ -n "${SCOPE_FILE:-}" ]] && extra+=(--scope "$SCOPE_FILE")
    bounded_tool "$XSS_TIMEOUT" "$f/verify_rce" python3 "$SCRIPT_DIR/verify.py" \\
      --input "$candidatos" "${extra[@]}" || true
  else
    warn "sem candidatos de parâmetro para o teste de RCE"
  fi
  return 0
}

'''


def ler(caminho: Path) -> str:
    return caminho.read_text(encoding='utf-8') if caminho.is_file() else ''


def gravar(caminho: Path, antes: str, depois: str) -> None:
    if depois != antes:
        caminho.write_text(depois, encoding='utf-8')
        print(f'[+] {caminho} atualizado')


def patch_findings() -> None:
    texto = ler(FINDINGS)
    if not texto:
        print('[!] findings.py ausente', file=sys.stderr)
        return
    if "'rce':" not in texto:
        novo = texto.replace("    'headers':       ('Cabecalhos de seguranca'",
                             CLASSES.strip('\n') + "\n    'headers':       ('Cabecalhos de seguranca'", 1)
        if novo == texto:
            novo = texto.replace('CLASS_META = {\n', 'CLASS_META = {\n' + CLASSES, 1)
        gravar(FINDINGS, texto, novo)
        texto = novo
    if "'cmdi':" not in texto:
        gravar(FINDINGS, texto, texto.replace('_ALIASES = {\n', '_ALIASES = {\n' + ALIASES, 1))


def patch_verify() -> None:
    texto = ler(VERIFY)
    if not texto:
        print('[!] verify.py ausente', file=sys.stderr)
        return
    if 'import verify_rce' not in texto:
        for ancora in ('# ----------------------------------------------------------------- entrada',
                       'def main():'):
            if ancora in texto:
                texto = texto.replace(ancora, 'import verify_rce  # noqa: E402\n\n' + ancora, 1)
                print('[+] verify.py: import de verify_rce')
                break
        else:
            print('[!] âncora não encontrada em verify.py', file=sys.stderr)
    if 'cmdi,log4shell' not in texto:
        texto = re.sub(r"(--classes', default=')([^']*)'", r"\1\2,cmdi,log4shell'", texto, count=1)
        print('[+] verify.py: classes padrão ampliadas')
    gravar(VERIFY, ler(VERIFY), texto)


def patch_sh() -> None:
    texto = ler(SH)
    if not texto:
        print('[!] cyberpm.sh ausente', file=sys.stderr)
        return
    original = texto

    if 'OOB=' not in texto:
        texto = texto.replace('PHASE_LIST="${PHASE_LIST:-}"',
                              'PHASE_LIST="${PHASE_LIST:-}"\nOOB="${OOB:-}"', 1)

    if ' 30 31' not in texto:
        texto = re.sub(r'(LEGACY_BY_NEW=\([^)]*?)\)', r'\1 30 31)', texto, count=1)
    if 'seq 1 31' not in texto:
        texto = texto.replace('seq 1 29', 'seq 1 31', 1)

    if "'python3, endpoint_discovery.py" not in texto and 'endpoint_discovery.py' not in texto:
        texto = re.sub(r"(PHASE_TOOLS=\()", r"\1", texto, count=1)
        texto = re.sub(r"('Cyberpm / manual')\)",
                       r"\1\n  'endpoint_discovery.py, api_matrix.py'\n  "
                       r"'rce_surfaces.py, verify.py (cmdi, log4shell, lfi), OOB opcional')", texto, 1)
        texto = re.sub(r"('Indica a área da interface para testes manuais de senhas\.')\)",
                       r"\1\n  'Descobre endpoints e executa matriz de métodos HTTP.'\n  "
                       r"'Inventaria superfícies de execução e verifica RCE.'\)", texto, 1)

    if 'phase_30()' not in texto:
        for ancora in ('run_target(){', 'choose_phases(){'):
            if ancora in texto:
                texto = texto.replace(ancora, FASES + ancora, 1)
                print('[+] cyberpm.sh: fases 30 e 31')
                break
        else:
            print('[!] âncora para as fases não encontrada', file=sys.stderr)

    texto = texto.replace('1..29', '1..31')
    gravar(SH, original, texto)


def patch_cli() -> None:
    texto = ler(CLI)
    if not texto:
        return
    novo = texto.replace('1 a 29', '1 a 31').replace('<= 29', '<= 31')
    gravar(CLI, texto, novo)


def patch_gui() -> None:
    texto = ler(GUI)
    if not texto or '(30,' in texto:
        return
    novo = texto.replace("(29, 'Teste de senhas'),",
                         "(29, 'Teste de senhas'),\n"
                         "    (30, 'Descoberta de endpoints e matriz de métodos'),\n"
                         "    (31, 'Superfícies de execução e RCE'),", 1)
    gravar(GUI, texto, novo)


def main() -> int:
    for arquivo in (VERIFY, FINDINGS, SH):
        if not arquivo.is_file():
            print(f'{arquivo} não encontrado; rode da raiz', file=sys.stderr)
            return 2
    patch_findings()
    patch_verify()
    patch_sh()
    patch_cli()
    patch_gui()
    print('\n[·] pronto. Verifique com:')
    print('    bash -n cyberpm.sh && ruff check . && python3 -B -m pytest tests -q')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
