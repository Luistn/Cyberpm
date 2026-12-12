"""Processos da GUI e comunicação com a fila de eventos."""

import os
import signal
import subprocess
from contextlib import suppress
from threading import Thread

from ui.process_pause import resume
from ui.process_pause import suspend as suspend


def start(args, cwd):
    return subprocess.Popen(
        args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors='replace', bufsize=1, start_new_session=True,
    )


def read(proc, events, clean):
    with proc.stdout as stream:
        for line in stream:
            events.put(('process_line', (proc, clean(line))))
    events.put(('process_done', (proc, proc.wait())))


def _signal_group(proc, sig):
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, sig)


def interrupt(proc):
    if proc.poll() is None:
        resume(proc)
        _signal_group(proc, signal.SIGINT)


def _stop(proc, events):
    with suppress(OSError):
        resume(proc)
    _signal_group(proc, signal.SIGTERM)
    with suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=1.5)
    _signal_group(proc, signal.SIGKILL)
    try:
        code = proc.wait(timeout=1.5)
    except subprocess.TimeoutExpired:
        proc.kill()
        code = -signal.SIGTERM
    events.put(('process_done', (proc, code)))


def stop_in_background(proc, events):
    Thread(target=_stop, args=(proc, events), daemon=True).start()
