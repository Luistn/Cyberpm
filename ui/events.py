"""Parser do protocolo de eventos da interface."""

from dataclasses import dataclass

MAX_VALUE = 4000
KINDS = frozenset({
    'OUTPUT', 'TOTAL', 'START', 'STATUS', 'SKIPPED', 'END',
    'FINISH', 'JS_PROGRESS', 'FINDING',
})


@dataclass(frozen=True)
class Event:
    kind: str
    value: str
    raw: str


def parse(line: str) -> Event:
    text = line.rstrip('\r\n')
    if text.startswith('EVENT|'):
        kind, _, value = text[6:].partition('|')
        kind = kind.strip().upper()
        if kind in KINDS:
            return Event(kind, value[:MAX_VALUE], text)
    return Event('LINE', text[:MAX_VALUE], text)
