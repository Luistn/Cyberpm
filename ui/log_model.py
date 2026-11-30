"""Mantém os registros pausados com limite de memória."""

from collections import deque

from gui_helpers import log_tag

MAX_LINHAS = 20_000


class LogModel:
    def __init__(self, max_linhas: int = MAX_LINHAS):
        self.pending: deque[tuple[str, str]] = deque(maxlen=max_linhas)
        self.paused = False

    def submit(self, text: str, tag: str | None = None) -> list[tuple[str, str]]:
        lines = [(line, tag or log_tag(line)) for line in text.splitlines(keepends=True)]
        if self.paused:
            self.pending.extend(lines)
            return []
        return lines

    def resume(self) -> list[tuple[str, str]]:
        self.paused = False
        lines = list(self.pending)
        self.pending.clear()
        return lines
