"""Preferências da interface com gravação atômica."""

import json
import os
import tempfile
from pathlib import Path


def carregar(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def salvar(path: Path, data: dict) -> None:
    salvar_texto(path, json.dumps(data, ensure_ascii=False, indent=2))


def salvar_texto(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.')
    temp = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(text)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
