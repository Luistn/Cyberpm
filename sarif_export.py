#!/usr/bin/env python3
"""Converte o TSV de achados do Cyberpm em SARIF 2.1.0."""

import argparse
import json
import sys
import unicodedata
from pathlib import Path

from findings import to_sarif

LEVELS = {'CRITICO': 'error', 'ALTO': 'error', 'MEDIO': 'warning', 'BAIXO': 'note'}


def origin(value: str) -> str:
    return value if '://' in value else f'https://{value}/'


def export(tsv: Path, target: str) -> dict:
    target_uri = origin(target)
    document = json.loads(to_sarif([], target_uri))
    run = document['runs'][0]
    rules: dict[str, dict[str, str | dict[str, str]]] = {}
    with tsv.open(encoding='utf-8', errors='replace', newline='') as stream:
        for number, line in enumerate(stream, 1):
            row = line.rstrip('\r\n').split('\t', 4)
            if len(row) < 4:
                continue
            severity, asset, category, message = row[:4]
            category = category.strip() or 'Geral'
            rule = f'cyberpm/{category}'
            rules.setdefault(rule, {'id': rule, 'shortDescription': {'text': category}})
            severity = unicodedata.normalize('NFKD', severity.upper()).encode('ascii', 'ignore').decode()
            run['results'].append({
                'ruleId': rule,
                'level': LEVELS.get(severity.strip(), 'note'),
                'message': {'text': message or category},
                'locations': [{'physicalLocation': {
                    'artifactLocation': {'uri': origin(asset.strip()) if asset.strip() else target_uri},
                }}],
                'properties': {'asset': asset, 'evidencia': row[4] if len(row) > 4 else '', 'linhaTsv': number},
            })
    run['tool']['driver']['rules'] = list(rules.values())
    return document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tsv', type=Path)
    parser.add_argument('--target', required=True)
    parser.add_argument('-o', '--out', type=Path, default=Path('cyberpm.sarif'))
    args = parser.parse_args()
    try:
        document = export(args.tsv, args.target)
        args.out.write_text(json.dumps(document, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    except OSError as exc:
        print(f'Falha ao exportar SARIF: {exc}', file=sys.stderr)
        return 2
    print(f'{len(document["runs"][0]["results"])} resultado(s) em {args.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
