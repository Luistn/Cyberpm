#!/usr/bin/env python3
"""Classifica superfícies administrativas a partir de capturas HTTP locais."""

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

SURFACES = {
    '/actuator/env': ('Spring Actuator /env', r'"propertySources"\s*:'),
    '/actuator/gateway/routes': ('Spring Cloud Gateway', r'"route_id"\s*:'),
    '/actuator/jolokia/version': ('Jolokia JMX', r'"agent"\s*:'),
    '/manager/html': ('Tomcat Manager', r'Tomcat (?:Web Application )?Manager'),
    '/jmx-console': ('JBoss JMX', r'JBoss.*JMX'),
    '/script': ('Jenkins Script Console', r'Script Console'),
    '/_ignition/health-check': ('Laravel Ignition', r'"can_execute_commands"\s*:'),
    '/phpinfo.php': ('phpinfo', r'PHP Version'),
    '/server-status': ('Apache status', r'Apache Server Status'),
    '/nginx_status': ('Nginx status', r'Active connections:\s*\d+'),
    '/debug/pprof': ('Go pprof', r'(?:Types of profiles|/debug/pprof/goroutine)'),
    '/solr/admin/cores': ('Solr admin', r'"responseHeader"\s*:'),
    '/h2-console': ('Console H2', r'H2 Console'),
}
MAX_INPUT = 8 * 1024 * 1024


def inventory(captures: list[dict]) -> list[dict]:
    found = {}
    for capture in captures:
        if not isinstance(capture, dict):
            raise ValueError('cada captura deve ser um objeto')
        url, status, body = (capture.get(key) for key in ('url', 'status', 'body'))
        if not isinstance(url, str) or not isinstance(status, int) or not isinstance(body, str):
            raise ValueError('cada captura exige url e body como texto e status como inteiro')
        parsed = urlsplit(url)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname or not 200 <= status < 300:
            continue
        path = parsed.path.rstrip('/')
        surface = SURFACES.get(path)
        if surface is None:
            continue
        label, pattern = surface
        if not re.search(pattern, body, re.IGNORECASE):
            continue
        # Exclui credenciais, query, fragmento e conteúdo bruto da captura.
        host = parsed.hostname
        if ':' in host:
            host = f'[{host}]'
        authority = f'{host}:{parsed.port}' if parsed.port else host
        safe_url = f'{parsed.scheme}://{authority}{path}'
        found[safe_url] = {
            'url': safe_url, 'rotulo': label, 'status': status, 'severidade': 'info',
            'nota': 'Superfície observada na captura. Revise exposição e controle de acesso.',
        }
    return [found[url] for url in sorted(found)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', '-i', required=True, type=Path,
                        help='arquivo JSON com uma lista de capturas contendo url, status e body')
    parser.add_argument('--out', '-o', type=Path, default=Path('rce_surfaces'))
    args = parser.parse_args()
    try:
        with args.input.open('rb') as stream:
            raw = stream.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError('entrada excede 8 MiB')
        captures = json.loads(raw)
        if not isinstance(captures, list):
            raise ValueError('a entrada deve ser uma lista de capturas')
        rows = inventory(captures)
        json_path = args.out.with_suffix('.json')
        tsv_path = args.out.with_suffix('.tsv')
        if args.input.resolve() in (json_path.resolve(), tsv_path.resolve()):
            raise ValueError('use um caminho de saída diferente do arquivo de capturas')
        args.out.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps({'superficies': rows}, ensure_ascii=False, indent=2) + '\n',
                             encoding='utf-8')
        tsv_path.write_text(''.join(
            f'{row["severidade"]}\t{row["url"]}\t{row["rotulo"]}\t{row["nota"]}\t{row["status"]}\n'
            for row in rows
        ), encoding='utf-8')
    except (OSError, ValueError) as exc:
        print(f'Falha ao gerar inventário: {exc}', file=sys.stderr)
        return 2
    print(f'{len(rows)} superfície(s) registradas em {json_path} e {tsv_path}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
