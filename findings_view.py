"""Organize saved observations for display, retaining their evidence paths."""

import re
import json
import ipaddress
import csv
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, unquote

GROUPS = ("Achados confirmados", "A validar", "URLs", "APIs", "Informações do alvo")
URL_CATEGORIES = {"URLs", "URLs com parâmetros", "Páginas de login", "Crawl"}
API_CATEGORIES = {"Inventário de API", "Resultado de API", "Inventário de endpoints JS"}
INFO_CATEGORIES = {
    "WHOIS / RDAP",
    "Domínio",
    "Subdomínios",
    "Registro do domínio / DNS",
    "Portas e serviços",
    "Tecnologias / WAF",
    "Identificadores",
    "DNS / IPs",
}
URL_PATTERN = re.compile(r'https?://[^\s<>"\']+')
STATIC_PATH = re.compile(
    r"\.(?:css|m?js|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp[34]|webm|wav)(?:/)?$", re.I
)
WHOIS_LABELS = {
    "Nome do titular": "Titular",
    "Titular / organização": "Titular",
    "Organização": "Organização",
    "E-mail cadastrado": "E-mail cadastrado",
    "E-mail administrativo": "E-mail administrativo",
    "E-mail técnico": "E-mail técnico",
    "Telefone cadastrado": "Telefone",
    "Endereço": "Endereço",
    "Endereço cadastrado": "Endereço",
    "País": "País",
    "Registradora": "Registradora",
    "Contato de abuso": "Contato de abuso",
    "Contato da registradora": "Contato da registradora",
    "Criação": "Criação",
    "Atualização": "Atualização",
    "Expiração": "Expiração",
    "Situação": "Situação",
}


def whois_fields(fields):
    unique = {}
    for label, canonical in WHOIS_LABELS.items():
        value = " ".join(str(fields.get(label) or "").split())
        if not value or value.lower().startswith(("não divulgado", "não encontrado", "não informado")):
            continue
        key = value.casefold()
        if key not in unique:
            unique[key] = ([canonical], value)
        elif canonical not in unique[key][0]:
            unique[key][0].append(canonical)
    return [(" / ".join(labels), value) for labels, value in unique.values()]


def dns_facts(fields):
    facts = set()
    for label, value in fields.items():
        if label not in {
            "DNS A",
            "DNS AAAA",
            "IPs públicos",
            "DNS NS",
            "Nameservers",
            "DNS MX",
            "DNS CNAME",
            "DNS CAA",
        }:
            continue
        for record in str(value).split(";"):
            record = record.strip().rstrip(".")
            if not record or record.lower().startswith(("não ", "nao ")):
                continue
            if label in {"DNS A", "DNS AAAA", "IPs públicos"}:
                try:
                    facts.add("IP: " + str(ipaddress.ip_address(record)))
                except ValueError:
                    continue
            else:
                kind = label.removeprefix("DNS ") if label != "Nameservers" else "NS"
                facts.add(kind + ": " + record)
    return sorted(facts)


def technology_facts(path, target):
    facts = set()
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            data = json.loads(line)
            if not isinstance(data, dict) or not scoped_url(data.get("url", ""), target):
                continue
            tech = data.get("tech", [])
            if isinstance(tech, list):
                facts.update(value for value in tech if isinstance(value, str))
            server = data.get("webserver")
            if isinstance(server, str) and server:
                facts.add("Servidor: " + server)
        except (ValueError, TypeError):
            urls = URL_PATTERN.findall(line)
            if not urls or not scoped_url(urls[0], target):
                continue
            for name, value in re.findall(
                r"\b(HTTPServer|X-Powered-By|JQuery|WordPress|PHP|Apache|nginx)\[([^\]]+)\]", line, re.I
            ):
                facts.add(name + ": " + value)
            if re.search(r"\bHTML5\b", line):
                facts.add("HTML5")
    return sorted(facts, key=str.casefold)


def information_evidence(paths, message, target):
    """Combine factual content once, then list its distinct source files."""
    paths = sorted(set(paths))
    facts = []
    for path in paths:
        if message.startswith("Tecnologias observadas em "):
            facts.extend(technology_facts(path, target))
            continue
        try:
            text = Path(path).read_text(encoding="utf-8-sig", errors="replace")
            if message.startswith("DNS e IPs observados para "):
                facts.extend(dns_facts(json.loads(text).get("campos", {})))
            elif message.startswith("Subdomínios de "):
                facts.extend(
                    host
                    for line in text.splitlines()
                    if (host := line.strip().lower().rstrip(".")).endswith("." + target)
                    and re.fullmatch(r"[a-z0-9.-]+", host)
                )
            elif message.startswith("Serviços observados em "):
                data = json.loads(text)
                facts.extend(
                    f"{row['port']}/tcp · {row.get('service') or 'serviço não identificado'}"
                    for row in data.get("ports", [])
                    if isinstance(row, dict) and type(row.get("port")) is int
                )
            elif message.startswith("Contatos e identificadores observados em "):
                registered = set()
                try:
                    registry = json.loads(
                        (Path(path).parent.parent / "01_recon/dominio_dados.json").read_text(encoding="utf-8")
                    )
                    registered = {
                        str(value).strip().casefold()
                        for label, value in registry.get("campos", {}).items()
                        if label.startswith(("E-mail", "Telefone"))
                    }
                except (OSError, ValueError, AttributeError):
                    pass
                facts.extend(
                    f"{row['Tipo']}: {row['Valor']}"
                    for row in csv.DictReader(text.splitlines(), delimiter="\t")
                    if row.get("Tipo") and row.get("Valor") and row["Valor"].strip().casefold() not in registered
                )
            else:
                facts.extend(observation_evidence(path, message).splitlines())
        except (OSError, ValueError, AttributeError, TypeError):
            continue
    unique = {fact.casefold(): fact for fact in facts}
    content = "\n".join(unique.values()) or "Nenhuma informação correspondente disponível nas evidências."
    return content + "\n\nArquivos de evidência:\n" + "\n".join(paths)


def group_for(category):
    if category.startswith("Confirmado — "):
        return "Achados confirmados"
    if category == "URLs":
        return "URLs"
    if category == "APIs":
        return "APIs"
    if category in INFO_CATEGORIES:
        return "Informações do alvo"
    return "A validar"


def headline_count(rows):
    """Count collection groups once; retain individual security findings."""
    collection = set()
    findings = set()
    for _, asset, category, message, _ in rows:
        group = group_for(category)
        if group in {"URLs", "APIs", "Informações do alvo"}:
            collection.add(group)
        else:
            findings.add((asset, category, message))
    return len(collection) + len(findings)


def scoped_url(value, target):
    if not isinstance(value, str):
        return None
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
        port = parts.port  # reject malformed port values
        host = parts.hostname.lower().rstrip(".")
        if ":" in host:
            host = f"[{host}]"
        authority = host if port is None or (parts.scheme, port) in {("http", 80), ("https", 443)} else f"{host}:{port}"
        return urlunsplit(
            parts._replace(scheme=parts.scheme.lower(), netloc=authority, path=parts.path or "/", fragment="")
        )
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
    rows = list(rows)
    result = {}
    contact_values = {
        message.partition(": ")[2].strip().casefold()
        for _, _, category, message, _ in rows
        if category == "Registro do domínio / DNS" and message.partition(": ")[0].startswith(("E-mail", "Telefone"))
    }

    def block(category, title, fact, evidence):
        entry = result.setdefault(
            (category, title),
            {"severity": "INFORMATIVO", "category": category, "message": title, "evidence": set(), "details": set()},
        )
        if fact.casefold() not in {value.casefold() for value in entry["details"]}:
            entry["details"].add(fact)
        entry["evidence"].update(str(evidence).splitlines())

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
            if STATIC_PATH.search(unquote(urlsplit(url).path)):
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
                status = re.search(r"\bHTTP\s+([1-5]\d{2})\b", message)
                if method:
                    entry["details"].add(method[1].upper() + (f" HTTP {status[1]}" if status else ""))
                elif status:
                    entry["details"].add("HTTP " + status[1])
        else:
            if category == "Domínio":
                continue
            if category == "Subdomínios":
                host = message.strip().lower().rstrip(".")
                if host.endswith("." + target) and re.fullmatch(r"[a-z0-9.-]+", host):
                    block(category, f"Subdomínios de {target}", host, evidence)
                continue
            if category == "Portas e serviços":
                if re.match(r"^\d+/(?:tcp|udp)\b", message):
                    block(category, f"Serviços observados em {target}", message.strip(), evidence)
                continue
            if category == "Tecnologias / WAF":
                if urls and scoped_url(urls[0], target):
                    for fact in technology_facts(str(evidence).splitlines()[0], target):
                        block(category, f"Tecnologias observadas em {target}", fact, evidence)
                continue
            if category in {"Recon", "JavaScript / segredos"}:
                continue  # aggregate counts are not individual observations
            if category in {"Identificadores", "Possíveis segredos (não confirmados)"} and re.match(
                r"^\d+\s+(?:exposi|padr)", message, re.I
            ):
                continue
            if category == "IDOR / BOLA" and message.startswith("IDs numéricos candidatos"):
                continue
            if category == "Identificadores":
                fact = message.split(" · ", 1)[0].strip()
                value = fact.partition(": ")[2].strip()
                if value and value.casefold() not in contact_values:
                    block(category, f"Contatos e identificadores observados em {target}", fact, evidence)
                continue
            if category not in INFO_CATEGORIES and any(not scoped_url(url, target) for url in urls):
                continue
            if category == "Tecnologias / WAF" and (not urls or not scoped_url(urls[0], target)):
                continue
            if category == "Registro do domínio / DNS":
                label, separator, value = message.partition(": ")
                if label in {
                    "DNS A",
                    "DNS AAAA",
                    "IPs públicos",
                    "DNS NS",
                    "Nameservers",
                    "DNS MX",
                    "DNS CNAME",
                    "DNS CAA",
                }:
                    for fact in dns_facts({label: value}):
                        block("DNS / IPs", f"DNS e IPs observados para {target}", fact, evidence)
                    continue
                if not separator or label not in WHOIS_LABELS or not whois_fields({label: value}):
                    continue
                category = "WHOIS / RDAP"
                message = f"Registro do domínio: {target}"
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
        if entry["category"] == "APIs":
            entry["details"] = {
                value
                for value in entry["details"]
                if not any(other.startswith(value + " HTTP ") for other in entry["details"])
            }
        if entry["category"] in INFO_CATEGORIES and entry["details"]:
            message += f" · {len(entry['details'])} registros únicos"
        elif entry["details"]:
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
    if path.name in {"api_resultados.tsv", "api_resultados.json"}:
        urls = URL_PATTERN.findall(message)
        if not urls:
            return "Endpoint não identificado no registro."
        target = urlsplit(urls[0]).hostname or ""
        endpoint = scoped_url(urls[0], target)
        try:
            json_path = path.with_suffix(".json")
            records = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            records = list(csv.DictReader(text.splitlines(), delimiter="\t")) if path.suffix == ".tsv" else []
        output = []
        for row in records if isinstance(records, list) else []:
            if not isinstance(row, dict) or scoped_url(row.get("url", ""), target) != endpoint:
                continue
            output.append(
                f"Método: {row.get('method', 'não registrado')}\nURL: {row.get('url')}\nHTTP: {row.get('status') or 'sem resposta registrada'}"
            )
            for key, label in (
                ("content_type", "Content-Type"),
                ("allow", "Allow"),
                ("acao", "Access-Control-Allow-Origin"),
                ("acac", "Access-Control-Allow-Credentials"),
                ("structure", "Estrutura da resposta"),
                ("bytes_sampled", "Bytes examinados"),
                ("elapsed_ms", "Tempo (ms)"),
                ("assessment", "Avaliação"),
                ("validation", "Validação do plano"),
            ):
                if row.get(key) is not None and row.get(key) != "":
                    output.append(f"{label}: {row[key]}")
            output.append("Corpo completo: não armazenado nesta coleta.")
            output.append("")
        return "\n".join(output) or "Nenhuma resposta registrada para este endpoint."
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
            if message.startswith("Registro do domínio: "):
                lines.extend(f"{label}: {value}" for label, value in whois_fields(fields))
                return "\n".join(lines)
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
    if not matches and urls:
        target = urlsplit(urls[0]).hostname or ""
        canonical = scoped_url(urls[0], target)
        matches = [
            (number, line)
            for number, line in enumerate(text.splitlines(), 1)
            if any(scoped_url(candidate, target) == canonical for candidate in URL_PATTERN.findall(line))
        ]
    if not matches and ": " in message:
        value = message.split(": ", 1)[1].split(" · ", 1)[0]
        matches = [(number, line) for number, line in enumerate(text.splitlines(), 1) if value in line]
    if not matches:
        return "Nenhum trecho correspondente encontrado neste arquivo; consulte a origem antes de validar."
    return "\n".join(f"Linha {number}: {line}" for number, line in matches[:20])[:12000]
