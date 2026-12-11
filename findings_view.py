"""Organize saved observations for display, retaining their evidence paths."""

import re
import json
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

GROUPS = ("Achados confirmados", "A validar", "URLs", "APIs", "Informações e evidências")
URL_CATEGORIES = {"URLs", "URLs com parâmetros", "Páginas de login", "Crawl"}
API_CATEGORIES = {"Inventário de API", "Resultado de API", "Inventário de endpoints JS"}
INFO_CATEGORIES = {
    "Domínio",
    "Subdomínios",
    "Registro do domínio / DNS",
    "Portas e serviços",
    "Tecnologias / WAF",
    "Identificadores",
}
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+')


def group_for(category):
    if category.startswith("Confirmado — "):
        return "Achados confirmados"
    if category == "URLs":
        return "URLs"
    if category == "APIs":
        return "APIs"
    if category in INFO_CATEGORIES:
        return "Informações e evidências"
    return "A validar"


def scoped_url(value, target):
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.hostname.lower().rstrip(".") != target.lower().rstrip(".")
            or parts.username
            or parts.password
            or re.search(r"[\s\x00-\x1f\x7f]", value)
        ):
            return None
        _ = parts.port  # reject malformed port values
        return urlunsplit(parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower(), fragment=""))
    except ValueError:
        return None


def saved_vulnerabilities(base, target):
    """Read existing CVE/RCE artifacts; never run a scanner or verifier."""
    base = Path(base)
    try:
        data = json.loads((base / "10_cves/status.json").read_text(encoding="utf-8"))
        applicability = {
            row["cve"]: row for row in data.get("aplicabilidade", []) if isinstance(row, dict) and row.get("cve")
        }
        for item in data.get("evidence", []):
            if not isinstance(item, list) or len(item) != 2:
                continue
            cve, relative = item
            if not isinstance(cve, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
                continue
            path = (base / relative).resolve()
            if not path.is_relative_to(base.resolve()) or not path.is_file() or path.stat().st_size > 8_000_000:
                continue
            assessment = applicability.get(cve, {})
            if assessment.get("status") == "não aplicável":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            matching = [line for line in text.splitlines() if cve in line]
            if not matching:
                continue
            if path.name.startswith("vulnx") and assessment.get("status") != "aplicável":
                continue  # a catalog result alone does not associate a CVE with this target
            urls = [url for line in matching for url in URL_PATTERN.findall(line)]
            if urls and not any(scoped_url(url, target) for url in urls):
                continue
            component = " · ".join(str(assessment[key]) for key in ("produto", "versao") if assessment.get(key))
            message = f"{cve} · alvo {target}" + (f" · {component}" if component else "")
            yield "INFORMATIVO", target, "CVE potencial", message, str(path)
    except (OSError, ValueError, TypeError, AttributeError, KeyError):
        pass
    paths = set(base.glob("[0-9][0-9]_*/*rce_reader*.json"))
    paths.update(base.glob("reports/*rce_reader*.json"))
    paths.update(base.glob("[0-9][0-9]_*/php2shell.json"))
    paths.update(base.glob("reports/php2shell.json"))
    for path in sorted(paths):
        try:
            if path.stat().st_size > 8_000_000:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            records = data.get("findings", [data])
            for item in records:
                url = item.get("target") or item.get("url") or item.get("source")
                if not isinstance(url, str) or not scoped_url(url, target) or not item.get("evidence"):
                    continue
                verdict = item.get("verdict")
                if verdict not in {"RCE_CONFIRMED", "RCE_LIKELY_BLIND", "EXECUTION_LIKELY"}:
                    continue
                yield "INFORMATIVO", target, "RCE — evidência a validar", f"{url} · leitura salva: {verdict}", str(path)
        except (OSError, ValueError, TypeError, AttributeError):
            continue


def organize(rows, target):
    """One URL/endpoint per row, with all source files retained."""
    result = {}
    for severity, asset, category, message, evidence in rows:
        if not evidence or not message.strip():
            continue
        # A saved finding for another host must not become an in-scope finding.
        asset_host = urlsplit(asset).hostname if "://" in asset else asset
        if asset_host.lower().rstrip(".") != target.lower().rstrip("."):
            continue
        urls = URL_PATTERN.findall(message)
        if category in URL_CATEGORIES | API_CATEGORIES:
            if not urls:
                continue  # summary lines and progress messages belong in phase logs
            url = scoped_url(urls[0], target)
            if not url:
                continue
            section = "APIs" if category in API_CATEGORIES else "URLs"
            # JS calls to ordinary pages belong with the other URLs.
            if category == "Inventário de endpoints JS" and not re.search(r"/(api|graphql|v\d+)(/|\?|$)", url, re.I):
                section = "URLs"
            key = (section, url)
            entry = result.setdefault(
                key,
                {"severity": "INFORMATIVO", "category": section, "message": url, "evidence": set(), "details": set()},
            )
            if section == "APIs":
                method = re.search(r"(?:método\s+|^)(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|UNKNOWN)\b", message, re.I)
                if method:
                    entry["details"].add(method[1].upper())
                status = re.search(r"\bHTTP\s+([1-5]\d{2})\b", message)
                if status:
                    entry["details"].add("HTTP " + status[1])
        else:
            if category in {"Recon", "JavaScript / segredos"}:
                continue  # aggregate counts are not individual observations
            if category in {"Identificadores", "Possíveis segredos (não confirmados)"} and re.match(
                r"^\d+\s+(?:exposi|padr)", message, re.I
            ):
                continue
            if category == "IDOR / BOLA" and message.startswith("IDs numéricos candidatos"):
                continue
            if category not in INFO_CATEGORIES and any(not scoped_url(url, target) for url in urls):
                continue
            if category == "Tecnologias / WAF" and (not urls or not scoped_url(urls[0], target)):
                continue
            if category == "Registro do domínio / DNS":
                label, separator, value = message.partition(": ")
                if not separator or label in {"RDAP", "DNS DNSKEY", "DNS DS"}:
                    continue
                if label in {"DNS A", "DNS AAAA", "IPs públicos"}:
                    for address in value.split(";"):
                        address = address.strip()
                        try:
                            ipaddress.ip_address(address)
                        except ValueError:
                            continue
                        # These are DNS observations, not proof of the origin server.
                        ip_message = f"IP observado para {target}: {address}"
                        ip_key = (category, ip_message)
                        ip_entry = result.setdefault(
                            ip_key,
                            {
                                "severity": "INFORMATIVO",
                                "category": category,
                                "message": ip_message,
                                "evidence": set(),
                                "details": set(),
                            },
                        )
                        ip_entry["evidence"].update(str(evidence).splitlines())
                    continue
                message = f"{target} — {label}: {value}"
            key = (category, message.strip())
            entry = result.setdefault(
                key,
                {
                    "severity": severity,
                    "category": category,
                    "message": message.strip(),
                    "evidence": set(),
                    "details": set(),
                },
            )
        entry["evidence"].update(path for path in str(evidence).splitlines() if path.strip())
    # An API endpoint gets one entry in APIs, even when the crawler found it too.
    for key in list(result):
        if key[0] == "URLs" and ("APIs", key[1]) in result:
            result["APIs", key[1]]["evidence"].update(result[key]["evidence"])
            del result[key]
    rows = []
    for entry in result.values():
        message = entry["message"]
        if entry["details"]:
            message += " · " + ", ".join(sorted(entry["details"]))
        rows.append((entry["severity"], target, entry["category"], message, "\n".join(sorted(entry["evidence"]))))
    return sorted(rows, key=lambda row: (GROUPS.index(group_for(row[2])), row[2], row[3]))


def observation_evidence(path, message):
    """Show the matching saved record, not unrelated banners or whole logs."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except (OSError, ValueError):
        return "Arquivo de evidência indisponível."
    if path.name == "headers.txt":
        return "\n".join(
            f"Linha {number}: {line}"
            for number, line in enumerate(text.splitlines(), 1)
            if number <= 80 and not line.lower().startswith(("set-cookie:", "authorization:"))
        )[:12000]
    if path.name == "dominio_dados.json":
        try:
            data = json.loads(text)
            fields = data.get("campos", {})
            if not isinstance(fields, dict):
                raise ValueError("campos")
            lines = [
                f"Alvo consultado: {data.get('alvo', '')}",
                f"Domínio registrado: {data.get('dominio_consultado', '')}",
            ]
            for label, value in fields.items():
                if f"{label}: " in message or (
                    message.startswith("IP observado para ") and label in {"DNS A", "DNS AAAA", "IPs públicos"}
                ):
                    lines.append(f"{label}: {value}")
            return "\n".join(lines)
        except (ValueError, AttributeError):
            return "Inventário de domínio inválido; não foi possível extrair a evidência."
    if path.name == "portas.json":
        try:
            data = json.loads(text)
            port = int(message.split("/", 1)[0])
            matches = [row for row in data.get("ports", []) if row.get("port") == port]
            return (
                json.dumps({"alvo": data.get("host"), "portas": matches}, ensure_ascii=False, indent=2)
                if matches
                else "Porta não encontrada na evidência."
            )
        except (ValueError, AttributeError, TypeError):
            return "Inventário de portas inválido."
    if path.name == "verify_out.json":
        try:
            data = json.loads(text)
            matches = [
                row
                for row in data.get("achados", [])
                if row.get("url") == message and row.get("veredito") == "confirmado"
            ]
            return (
                json.dumps(matches, ensure_ascii=False, indent=2)
                if matches
                else "Registro confirmado não encontrado na evidência."
            )
        except (ValueError, AttributeError, TypeError):
            return "Exportação do verificador inválida."
    if path.name.startswith("rce_reader") or path.name == "php2shell.json":
        try:
            data = json.loads(text)
            records = data.get("findings", [data])
            urls = URL_PATTERN.findall(message)
            matches = [
                row for row in records if urls and (row.get("target") or row.get("url") or row.get("source")) == urls[0]
            ]
            return (
                json.dumps(matches, ensure_ascii=False, indent=2)
                if matches
                else "Registro de RCE não encontrado na evidência."
            )
        except (ValueError, AttributeError, TypeError):
            return "Evidência de RCE inválida."
    urls = URL_PATTERN.findall(message)
    needle = urls[0] if urls else message
    if cve := re.search(r"\bCVE-\d{4}-\d{4,}\b", message):
        needle = cve[0]
    if " — " in needle:
        needle = needle.split(" — ", 1)[-1]
    matches = [(number, line) for number, line in enumerate(text.splitlines(), 1) if needle in line]
    if not matches and ": " in message:
        value = message.split(": ", 1)[1].split(" · ", 1)[0]
        matches = [(number, line) for number, line in enumerate(text.splitlines(), 1) if value in line]
    if not matches:
        return "Nenhum trecho correspondente encontrado neste arquivo; consulte a origem antes de validar."
    return "\n".join(f"Linha {number}: {line}" for number, line in matches[:20])[:12000]
