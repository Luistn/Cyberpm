"""Offline adapters and execution diagnostics for saved tool outputs. No network."""

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from gui_helpers import scoped_subdomains

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
URL_TOOLS = {"gau", "waybackurls", "katana", "waymore"}
HOST_TOOLS = {"subfinder", "assetfinder"}


def read_lines(path):
    try:
        return Path(path).read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return []


def target_for(base):
    try:
        data = json.loads("\n".join(read_lines(base / "01_recon/dominio_dados.json")))
        target = data.get("alvo")
        if isinstance(target, str) and target:
            return target.lower().rstrip(".")
    except (ValueError, AttributeError):
        pass
    return re.sub(r"_\d{8}T\d{6}Z_\d+$", "", base.name).lower().rstrip(".")


def parse_output(tool, path, target):
    """Count nonempty input records; reject unknown schemas instead of guessing."""
    lines = [ANSI.sub("", line).strip() for line in read_lines(path) if line.strip()]
    rows, invalid = [], 0
    supported = tool in URL_TOOLS | HOST_TOOLS | {"httpx", "httpx-toolkit", "whatweb"}
    for line in lines if supported else []:
        if tool in HOST_TOOLS:
            hosts = scoped_subdomains([line], target)
            if line.lower().rstrip(".") == target:
                rows.append(("Domínio", target))
            elif hosts:
                rows.append(("Subdomínios", hosts[0]))
            else:
                invalid += 1
        elif tool in URL_TOOLS:
            try:
                url = urlsplit(line)
                valid = (
                    url.scheme in ("http", "https")
                    and url.hostname == target
                    and not url.username
                    and not url.password
                    and not re.search(r"\s", line)
                )
            except ValueError:
                valid = False
            if valid:
                rows.append(("URLs", line))
            else:
                invalid += 1
        elif tool in {"httpx", "httpx-toolkit"}:
            try:
                data = json.loads(line)
                url = data.get("url")
                tech = data.get("tech", [])
                if (
                    not isinstance(url, str)
                    or urlsplit(url).hostname != target
                    or not isinstance(tech, list)
                    or not all(isinstance(t, str) for t in tech)
                ):
                    raise ValueError("schema")
                status = data.get("status_code", data.get("status-code"))
                title = data.get("title", "")
                if status is not None and (type(status) is not int or not 100 <= status <= 599):
                    raise ValueError("status")
                if not isinstance(title, str):
                    raise ValueError("title")
                details = [url]
                if status is not None:
                    details.append(f"HTTP {status}")
                if title:
                    details.append(title)
                details.extend(tech)
                rows.append(("Tecnologias / WAF", " · ".join(details)))
            except (ValueError, AttributeError, TypeError):
                invalid += 1
        else:
            # WhatWeb's text format starts with the observed URL and HTTP status.
            if re.match(r"^https?://\S+\s+\[\d{3}\b", line):
                rows.append(("Tecnologias / WAF", line))
            else:
                invalid += 1
    unique = list(dict.fromkeys(rows))
    return {
        "raw": len(lines),
        "accepted": len(unique) if supported else None,
        "duplicates": len(rows) - len(unique),
        "invalid": invalid if supported else None,
        "rows": unique,
        "supported": supported,
    }


def diagnostics(base, folder=None):
    """Use explicit saved completion metadata; stderr alone never implies failure."""
    base = Path(base)
    root = base / folder if folder else base
    records = []
    pattern = "*.exec.txt" if folder else "[0-9][0-9]_*/*.exec.txt"
    for path in sorted(root.glob(pattern)):
        meta = dict(line.split("=", 1) for line in read_lines(path) if "=" in line)
        prefix = path.with_name(path.name.removesuffix(".exec.txt"))
        tool = meta.get("ferramenta", prefix.name)
        output = prefix.with_name(prefix.name + ".stdout")
        parsed = parse_output(tool, output, target_for(base))
        try:
            code = int(meta["codigo"])
        except (KeyError, ValueError):
            code = None
        if meta.get("estado") != "encerrado":
            state = "Em execução / término não registrado"
        elif code is None:
            state = "Inconclusivo — código de saída ausente"
        elif code == 127:
            state = "Ferramenta ausente / comando não encontrado"
        elif code == 124 or (tool == "curl" and code == 28):
            state = "Tempo limite — cobertura parcial"
        elif code:
            state = f"Falha ({code}) — cobertura parcial"
        elif parsed["invalid"]:
            state = "Concluída — registros rejeitados; revisar formato ou escopo"
        elif parsed["accepted"] == 0 or parsed["raw"] == 0:
            state = "Concluída sem resultados aproveitáveis"
        else:
            state = "Concluída"
        if path.parent.name == "01_recon" and prefix.name == "curl":
            statuses = [
                match[1]
                for line in read_lines(path.parent / "crt.headers")
                if (match := re.match(r"^HTTP/\S+\s+(\d{3})", line))
            ]
            if statuses and int(statuses[-1]) >= 400:
                state = f"crt.sh HTTP {statuses[-1]} — cobertura parcial de certificados"
        records.append(
            dict(
                tool=tool,
                state=state,
                code=code,
                evidence=path,
                output=output,
                stderr=prefix.with_name(prefix.name + ".stderr"),
                **parsed,
            )
        )
    # Recon also records tools that were absent or replaced before execution.
    manifest = base / "01_recon/ferramentas.tsv"
    if folder in (None, "01_recon"):
        for line in read_lines(manifest):
            parts = line.split("\t")
            if len(parts) >= 2 and parts[1] in {"AUSENTE", "SUBSTITUÍDO_POR_RDAP"}:
                records.append(
                    {
                        "tool": parts[0],
                        "state": "Ferramenta ausente" if parts[1] == "AUSENTE" else "Substituída por RDAP",
                        "code": None,
                        "evidence": manifest,
                        "raw": 0,
                        "accepted": None,
                        "duplicates": 0,
                        "invalid": None,
                        "rows": [],
                        "supported": False,
                    }
                )
    return records


def imported_rows(base):
    base = Path(base)
    for record in diagnostics(base):
        for category, message in record["rows"]:
            yield category, message, record["output"]
    # Older runs retain normalized files without execution metadata.
    for relative, tool in (
        ("03_tech/whatweb.txt", "whatweb"),
        ("03_tech/httpx.jsonl", "httpx"),
        ("01_recon/subfinder.txt", "subfinder"),
        ("01_recon/assetfinder.txt", "assetfinder"),
    ):
        path = base / relative
        for category, message in parse_output(tool, path, target_for(base))["rows"]:
            yield category, message, path


def summary(base, folder):
    output = []
    for record in diagnostics(base, folder):
        count = "não aferido (sem adaptador)" if record["accepted"] is None else str(record["accepted"])
        rejected = "não aferido" if record["invalid"] is None else str(record["invalid"])
        output.append(
            f"{record['tool']}: {record['state']}\n"
            f"  Registros de saída: {record['raw']}; aproveitados: {count}; "
            f"duplicados: {record['duplicates']}; rejeitados: {rejected}\n"
            f"  Evidência: {record['evidence']}"
        )
        if record.get("stderr") and read_lines(record["stderr"]):
            output.append(f"  Diagnóstico: {record['stderr']}")
    return "\n".join(output)
