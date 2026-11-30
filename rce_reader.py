#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rce_reader - leitor de evidencias de execucao remota de comandos (RCE)
======================================================================

Leitor OFFLINE. Nao envia requisicao: recebe um corpo de resposta (ou uma
pasta de evidencias ja coletada) e decide se houve execucao de comando.

O QUE FAZ
  1. Remove a reflexao do payload do corpo, para que o marcador presente no
     eco do proprio payload nao vire falso positivo.
  2. Procura marcador de execucao fora da reflexao (prova direta).
  3. Reconhece assinaturas estruturais de saida de comando (id, /etc/passwd,
     uname, nt authority, Directory of C:) como prova forte.
  4. Reconhece artefatos de shell e de wrappers (sh: not found, PHP Warning
     de system(), Traceback com subprocess, Runtime.exec) como sinal fraco.
  5. Classifica em RCE_CONFIRMED, RCE_LIKELY_BLIND, EXECUTION_LIKELY,
     REFLECTION, NO_SIGNAL ou INCONCLUSIVE.

O QUE NAO FAZ
  Nao executa payload, nao segue redirecionamento e nao confirma exploracao
  sozinho: o veredito e sobre a evidencia lida. Reflexao nao e execucao.

USO
  python3 rce_reader.py resposta.txt --payload ';echo CYBERPMABC;' --marker CYBERPMABC
  python3 rce_reader.py --dir cyberpm-out/site/06_api --glob '*.body' --json
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

__all__ = [
    "read", "classify", "strip_payload", "marker_hits", "to_rows",
    "write_evidence", "headline", "read_file", "read_dir", "MODULE_META",
]

VERSION = "1.0.0"
MAX_BODY = 262144
BLIND_SECONDS = 2.5

MODULE_META: Dict[str, Any] = {
    "id": "rce_reader",
    "name": "Leitor de RCE (evidencia de execucao de comando)",
    "phase": "leitura",
    "severity_max": "critical",
    "needs_network": False,
    "fast_mode": True,
    "destructive": False,
}

VERDICTS = (
    "RCE_CONFIRMED", "RCE_LIKELY_BLIND", "EXECUTION_LIKELY",
    "REFLECTION", "NO_SIGNAL", "INCONCLUSIVE",
)

SEVERITY = {
    "RCE_CONFIRMED": "critical",
    "RCE_LIKELY_BLIND": "high",
    "EXECUTION_LIKELY": "high",
    "REFLECTION": "info",
    "NO_SIGNAL": "info",
    "INCONCLUSIVE": "info",
}

HEADLINE = {
    "RCE_CONFIRMED": ("EXECUCAO DE COMANDO CONFIRMADA",
                      "o marcador do comando voltou fora da reflexao do payload",
                      "tratar como RCE: identificar o usuario do processo e rotacionar segredos"),
    "RCE_LIKELY_BLIND": ("PROVAVEL RCE AS CEGAS",
                         "o tempo de resposta cresceu como o atraso pedido, sem saida no corpo",
                         "confirmar com canal de saida (arquivo, DNS ou callback HTTP)"),
    "EXECUTION_LIKELY": ("INDICIO FORTE DE EXECUCAO",
                         "o shell ou o wrapper respondeu com erro proprio, nao com o payload",
                         "repetir com um marcador de saida para confirmar"),
    "REFLECTION": ("APENAS REFLEXAO",
                   "o payload voltou no corpo, sem sinal de que foi interpretado",
                   "tentar outra familia de payload e outra codificacao"),
    "NO_SIGNAL": ("SEM SINAL",
                  "nada do payload apareceu no corpo lido",
                  "revisar o parametro, o metodo e a codificacao"),
    "INCONCLUSIVE": ("INCONCLUSIVO",
                     "resposta vazia, bloqueada ou nao lida",
                     "repetir com sessao valida e conferir status/conteudo"),
}

# id, regex, peso, rotulo, tipo
RULES: Tuple[Tuple[str, re.Pattern, int, str, str], ...] = (
    ("id", re.compile(r"\buid=\d+\([\w.\-]+\)\s+gid=\d+\([\w.\-]+\)"), 40,
     "saida de 'id' (uid/gid de processo)", "strong"),
    ("passwd", re.compile(r"^root:[x*!]?:0:0:", re.M), 40,
     "conteudo de /etc/passwd", "strong"),
    ("passwd2", re.compile(r"^(?:daemon|bin|www-data|nobody|apache):[x*!]:\d+:\d+:", re.M), 28,
     "linhas de contas em /etc/passwd", "strong"),
    ("uname", re.compile(r"^Linux [\w.\-]+ \d+\.\d+\.\d+", re.M), 30,
     "saida de 'uname -a'", "strong"),
    ("whoami-nix", re.compile(r"^(?:root|www-data|nobody|apache|nginx)$", re.M), 14,
     "nome de usuario isolado na resposta", "strong"),
    ("win-whoami", re.compile(r"\bnt authority\\(?:system|network service|local service)", re.I), 36,
     "saida de 'whoami' no Windows", "strong"),
    ("win-dir", re.compile(r"Volume in drive [A-Z] has no label|Directory of [A-Z]:\\", re.I), 30,
     "listagem de diretorio do Windows", "strong"),
    ("win-ini", re.compile(r"^\[fonts\]\s*$", re.I | re.M), 18,
     "conteudo de win.ini", "strong"),
    ("sh-notfound", re.compile(r"^(?:/bin/)?(?:ba|z|da)?sh: (?:\d+: )?[\w./\-]+: not found", re.M), 22,
     "shell respondeu 'not found'", "artifact"),
    ("cmd-notfound", re.compile(r"is not recognized as an internal or external command", re.I), 22,
     "cmd.exe respondeu 'not recognized'", "artifact"),
    ("syntax", re.compile(r"syntax error near unexpected token|unexpected EOF while looking for matching", re.I), 16,
     "erro de sintaxe do shell", "artifact"),
    ("php-shell", re.compile(r"PHP (?:Warning|Fatal error|Notice):.*(?:shell_exec|system|exec|passthru|popen|proc_open)\s*\(", re.I), 24,
     "PHP reclamou da funcao de shell", "artifact"),
    ("py-sub", re.compile(r"Traceback \(most recent call last\)[\s\S]{0,500}?(?:subprocess|os\.system|FileNotFoundError: \[Errno 2\][^\n]*'sh')", re.I), 18,
     "Traceback do Python em chamada de subprocesso", "artifact"),
    ("java", re.compile(r"java\.lang\.Runtime|Whitelabel Error Page", re.I), 12,
     "execucao Java exposta no erro", "artifact"),
    ("tpl", re.compile(r"TemplateSyntaxError|jinja2\.exceptions\.\w+", re.I), 10,
     "erro de template durante avaliacao", "artifact"),
    ("proc", re.compile(r"PID TTY\s+TIME CMD|^ *PID ", re.M), 16,
     "saida de 'ps'", "strong"),
)

REMEDIATION = [
    "Nao concatenar entrada em shell: usar lista de argumentos (exec/argv) ou escapar com shlex.",
    "Aplicar lista de permissao no parametro (host, arquivo, comando) em vez de confiar na filtragem.",
    "Rodar o servico com usuario sem privilegio, sem shell interativo e com diretorio de trabalho restrito.",
    "Remover do PATH binarios auxiliares e desativar wrappers nao usados (eval, system, Runtime.exec).",
    "Limitar tempo e saida do comando executado para nao derrubar o worker.",
]

REFERENCES = [
    "https://owasp.org/www-community/attacks/Command_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/78.html",
]

BLOCKED = {0, 401, 403, 407, 429}


def _variants(value: str) -> Iterable[str]:
    yield value
    yield value.replace(" ", "+")
    yield urllib.parse.quote(value, safe="")
    yield urllib.parse.quote(urllib.parse.quote(value, safe=""), safe="")
    yield html.escape(value)
    yield html.escape(value).replace(" ", "&#43;")


def strip_payload(body: str, payload: Optional[str]) -> str:
    """Remove o eco do payload (cru, codificado, escapado) antes de julgar."""
    if not payload:
        return body
    for variant in _variants(payload):
        if variant:
            body = body.replace(variant, " ")
    return body


def _positions(text: str, needle: str, limit: int = 5) -> List[Tuple[int, int, int]]:
    hits: List[Tuple[int, int, int]] = []
    start = 0
    while len(hits) < limit:
        index = text.find(needle, start)
        if index < 0:
            break
        line = text.count("\n", 0, index) + 1
        column = index - (text.rfind("\n", 0, index) + 1) + 1
        hits.append((index, line, column))
        start = index + len(needle)
    return hits


def marker_hits(body: str, marker: Optional[str]) -> List[Dict[str, Any]]:
    if not marker:
        return []
    return [
        {"line": line, "column": column, "snippet": _snippet(body, index)}
        for index, line, column in _positions(body, marker)
    ]


def _snippet(text: str, index: int, width: int = 60) -> str:
    start = max(0, index - width)
    end = min(len(text), index + width)
    return " ".join(text[start:end].split())


def classify(hits: Dict[str, List[Dict[str, Any]]], *, reflected: bool,
             blind: bool, blocked: bool, empty: bool) -> Tuple[str, str]:
    strong = sum(1 for name in hits.get("strong", []) and hits["strong"])
    if empty or blocked:
        return "INCONCLUSIVE", "resposta vazia ou bloqueada (HTTP 401/403/407/429/sem resposta)"
    if hits.get("marker"):
        return "RCE_CONFIRMED", f"marcador de execucao presente {len(hits['marker'])}x fora da reflexao"
    if hits.get("strong"):
        return "RCE_CONFIRMED", f"saida estrutural de comando: {', '.join(h['label'] for h in hits['strong'][:3])}"
    if blind:
        return "RCE_LIKELY_BLIND", "atraso compativel com o comando pedido e nenhuma saida no corpo"
    if hits.get("artifact"):
        return "EXECUTION_LIKELY", f"artefato de shell/wrapper: {', '.join(h['label'] for h in hits['artifact'][:3])}"
    if reflected:
        return "REFLECTION", "o payload voltou integralmente no corpo"
    return "NO_SIGNAL", "nenhum sinal do payload ou do shell na evidencia"


def read(body: str, payload: Optional[str] = None, marker: Optional[str] = None,
         status: int = 200, content_type: str = "", elapsed: float = 0.0,
         source: str = "", blind_after: float = BLIND_SECONDS) -> Dict[str, Any]:
    """Le uma evidencia e devolve o achado pronto para relatorio."""
    raw = (body or "")[:MAX_BODY]
    clean = html.unescape(raw)
    stripped = strip_payload(clean, payload)

    hits: Dict[str, List[Dict[str, Any]]] = {"marker": [], "strong": [], "artifact": []}
    hits["marker"] = marker_hits(stripped, marker)
    for name, pattern, weight, label, kind in RULES:
        found = pattern.search(stripped)
        if found:
            hits[kind].append({
                "id": name, "label": label, "weight": weight,
                "line": stripped.count("\n", 0, found.start()) + 1,
                "snippet": _snippet(stripped, found.start()),
            })

    reflected = bool(payload) and payload in clean
    blocked = status in BLOCKED
    empty = not clean.strip()
    blind = bool(payload) and elapsed >= blind_after and not hits["marker"] and not hits["strong"]

    verdict, reason = classify(hits, reflected=reflected, blind=blind,
                               blocked=blocked, empty=empty)
    head = HEADLINE[verdict]

    evidence: List[str] = []
    if payload:
        evidence.append(f"payload enviado: {payload!r}")
    evidence.append(f"status lido: {status} · content-type: {content_type or 'nao informado'} · {elapsed:.2f}s")
    for group in ("marker", "strong", "artifact"):
        for item in hits[group]:
            evidence.append(f"[{group}] linha {item['line']}: {item['snippet']}")
    if reflected:
        evidence.append("o payload foi ecoado no corpo (reflexao confirmada, execucao nao)")

    return {
        "module": MODULE_META["id"],
        "title": "Leitura de evidencia de execucao remota de comando",
        "source": source,
        "verdict": verdict,
        "severity": SEVERITY[verdict],
        "confidence": "alta" if verdict == "RCE_CONFIRMED" else
                      "media" if verdict in ("RCE_LIKELY_BLIND", "EXECUTION_LIKELY") else "baixa",
        "headline": head[0],
        "headline_reason": reason,
        "headline_action": head[2],
        "marker": marker,
        "payload": payload,
        "reflected": reflected,
        "hits": hits,
        "evidence": evidence,
        "remediation": REMEDIATION,
        "references": REFERENCES,
        "read_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def headline(finding: Dict[str, Any]) -> Tuple[str, str, str]:
    return (finding.get("headline", ""), finding.get("headline_reason", ""),
            finding.get("headline_action", ""))


def to_rows(finding: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [
        ("Origem", finding.get("source", "")),
        ("Veredito direto", finding.get("headline", "")),
        ("Veredito", finding.get("verdict", "")),
        ("Severidade", finding.get("severity", "")),
        ("Confianca", finding.get("confidence", "")),
        ("Marcador", finding.get("marker") or "nao informado"),
        ("Payload", finding.get("payload") or "nao informado"),
        ("Reflexao", "sim" if finding.get("reflected") else "nao"),
        ("Evidencias", str(len(finding.get("evidence", [])))),
    ]


def write_evidence(out_dir: str, finding: Dict[str, Any], name: str = "rce_reader.json") -> str:
    path = Path(out_dir)
    path.mkdir(parents=True, exist_ok=True)
    destination = path / name
    destination.write_text(json.dumps(finding, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(destination)


def read_file(path: Path, **kwargs: Any) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")[:MAX_BODY]
    return read(text, source=str(path), **kwargs)


def read_dir(folder: Path, pattern: str = "*") -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for path in sorted(folder.rglob(pattern)):
        if not path.is_file() or path.stat().st_size > MAX_BODY * 4:
            continue
        findings.append(read_file(path))
    return findings


def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="rce_reader",
        description="Le evidencias de RCE e classifica execucao real, reflexao ou silencio.",
    )
    ap.add_argument("file", nargs="?", help="arquivo de resposta/evidencia")
    ap.add_argument("--dir", help="pasta de evidencias para leitura em lote")
    ap.add_argument("--glob", default="*", help="padrao de arquivo no modo --dir")
    ap.add_argument("--payload", default="", help="payload que estava sendo testado")
    ap.add_argument("--marker", default="", help="marcador esperado na saida do comando")
    ap.add_argument("--status", type=int, default=200)
    ap.add_argument("--elapsed", type=float, default=0.0)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--evidence-dir", help="pasta para gravar o JSON do achado")
    args = ap.parse_args(argv)

    options = dict(payload=args.payload or None, marker=args.marker or None,
                   status=args.status, elapsed=args.elapsed)

    if args.dir:
        findings = read_dir(Path(args.dir), args.glob)
        if not findings:
            print("nenhuma evidencia legivel na pasta", file=sys.stderr)
            return 1
        confirmed = [f for f in findings if f["verdict"] == "RCE_CONFIRMED"]
        if args.json:
            print(json.dumps(findings, ensure_ascii=False, indent=2))
        else:
            for finding in findings:
                print(f"{finding['verdict']:<18} {finding['source']} - {finding['headline_reason']}")
            print(f"\n{len(confirmed)} confirmado(s) de {len(findings)} arquivo(s)")
        if args.evidence_dir:
            write_evidence(args.evidence_dir, {"findings": findings}, "rce_reader_lote.json")
        return 2 if confirmed else 0

    if not args.file:
        ap.error("informe um arquivo ou --dir")
    finding = read_file(Path(args.file), **options)
    if args.evidence_dir:
        finding["evidence_file"] = write_evidence(args.evidence_dir, finding)

    if args.json:
        print(json.dumps(finding, ensure_ascii=False, indent=2))
    else:
        print(f"VEREDITO: {finding['headline']}")
        print(f"Por que: {finding['headline_reason']}")
        print(f"Proximo passo: {finding['headline_action']}")
        for label, value in to_rows(finding):
            print(f"{label:<16}: {value}")
        print("\nEvidencias:")
        for item in finding["evidence"]:
            print(f"  * {item}")
    return 2 if finding["verdict"] == "RCE_CONFIRMED" else 0


if __name__ == "__main__":
    raise SystemExit(_main())
