"""Grouped notifications for existing, scoped collection results."""

import hashlib
import json
import threading
from pathlib import Path

from findings_view import group_for, information_evidence

_LOCK = threading.Lock()


def messages(rows, sent):
    groups = {}
    for _, target, category, message, evidence in rows:
        group = group_for(category)
        if group not in {"URLs", "APIs", "Informações do alvo"}:
            continue
        if group == "Informações do alvo":
            content = information_evidence(evidence.splitlines(), message, target).split(
                "\n\nArquivos de evidência:", 1
            )[0]
            facts = [line for line in content.splitlines() if line.strip()]
        else:
            facts = [message]
        for fact in facts:
            # Split very long values without silently dropping the URL or evidence.
            for index in range(0, len(fact), 2600):
                fragment = fact[index : index + 2600]
                identity = fact.casefold() if group == "Informações do alvo" else fact
                key = hashlib.sha256(f"{target}\0{group}\0{identity}\0{index}".encode()).hexdigest()
                if key not in sent:
                    groups.setdefault((group, target), {})[key] = fragment
    result = []
    for (group, target), facts in groups.items():
        heading = f"Cyberpm · Achados de coleta · {group}\nAlvo: {target}\n"
        text, keys = heading, []
        for key, fact in facts.items():
            line = "\n• " + fact
            if keys and len(text) + len(line) > 3700:
                result.append((keys, text))
                text, keys = heading, []
            text += line
            keys.append(key)
        if keys:
            result.append((keys, text))
    return result


def send_collection(base, rows, token, chat, sender):
    """Persist only successfully delivered facts; retries do not repeat successes."""
    if not token or not chat:
        return 0, 0
    path = Path(base) / ".telegram_coleta.json"
    chat_key = hashlib.sha256(chat.encode()).hexdigest()
    with _LOCK:
        try:
            ledger = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(ledger, dict):
                ledger = {}
        except (OSError, ValueError):
            ledger = {}
        saved = ledger.get(chat_key, [])
        sent = set(saved) if isinstance(saved, list) and all(isinstance(key, str) for key in saved) else set()
        delivered = failed = 0
        for keys, text in messages(rows, sent):
            ok, _reason = sender(token, chat, text)
            if not ok:
                failed += 1
                continue
            sent.update(keys)
            delivered += 1
            ledger[chat_key] = sorted(sent)
            try:
                temporary = path.with_suffix(".tmp")
                temporary.write_text(json.dumps(ledger), encoding="utf-8")
                temporary.replace(path)
            except OSError:
                failed += 1
                break
        return delivered, failed
