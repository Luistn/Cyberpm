"""Build an asset inventory from saved audit evidence."""
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from gui_helpers import scoped_subdomains


@dataclass
class Asset:
    name: str
    kind: str
    sources: set[str] = field(default_factory=set)
    related: set[str] = field(default_factory=set)
    reports: dict[Path, float] = field(default_factory=dict)
    last_seen: float = 0


def asset_key(value):
    value = value.strip().lower().rstrip('.')
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if len(value) <= 253 and all(
            re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in value.split('.')
        ):
            return value
    return ''


def read_json(path):
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except (ValueError, OSError):
        return {}
    return value if isinstance(value, dict) else {}


def load_assets(roots, current=None):
    runs = set()
    for root in roots:
        try:
            runs.update(folder.resolve() for folder in Path(root).iterdir()
                        if not folder.is_symlink() and folder.is_dir())
        except OSError:
            continue
    if current and Path(current).is_dir():
        runs.add(Path(current).resolve())

    assets = {}

    def record(name, kind, source, observed):
        asset = assets.setdefault(name, Asset(name, kind))
        asset.sources.add(source)
        asset.last_seen = max(asset.last_seen, observed)
        return asset

    for run in sorted(runs):
        recon = run/'01_recon'
        report = run/'relatorio.html'
        if not (recon.is_dir() or report.is_file() or (run/'fases_status.tsv').is_file()):
            continue
        metadata = read_json(recon/'dominio_dados.json')
        name = re.sub(r'_\d{8}T\d{6}Z_\d+$', '', run.name)
        target = asset_key(str(metadata.get('alvo') or name))
        if not target:
            continue
        try:
            observed = run.stat().st_mtime
        except OSError:
            continue
        try:
            ipaddress.ip_address(target)
            kind = 'IP'
        except ValueError:
            kind = 'Host'
        owner = record(target, kind, 'Alvo da análise', observed)
        if not report.is_symlink() and report.is_file():
            try:
                owner.reports[report] = report.stat().st_mtime
            except OSError:
                pass

        for filename, source in (
            ('subs.txt', 'Fase 1'), ('subfinder.txt', 'Subfinder'),
            ('assetfinder.txt', 'Assetfinder'), ('crt_subs.txt', 'crt.sh'),
        ):
            path = recon/filename
            try:
                hosts = scoped_subdomains(path.read_text(encoding='utf-8', errors='replace').splitlines(), target)
                seen = path.stat().st_mtime
            except OSError:
                continue
            if kind == 'Host':
                for host in hosts:
                    record(host, 'Host', source, seen)

        fields = metadata.get('campos')
        if kind != 'Host' or not isinstance(fields, dict):
            continue
        for label in ('DNS A', 'DNS AAAA'):
            for value in str(fields.get(label, '')).split(';'):
                try:
                    address = str(ipaddress.ip_address(value.strip()))
                except ValueError:
                    continue
                ip = record(address, 'IP', label, observed)
                owner.related.add(address)
                ip.related.add(target)
    return assets
