"""Suspend and resume only a locally launched process and its descendants."""

import os
import signal
import subprocess
from contextlib import suppress
from pathlib import Path


def _windows_api():
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    native = ctypes.WinDLL("ntdll")

    class Entry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("pid", wintypes.DWORD),
            ("heap", ctypes.c_size_t),
            ("module", wintypes.DWORD),
            ("threads", wintypes.DWORD),
            ("parent", wintypes.DWORD),
            ("priority", wintypes.LONG),
            ("flags", wintypes.DWORD),
            ("name", wintypes.WCHAR * 260),
        ]

    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for name in ("Process32FirstW", "Process32NextW"):
        function = getattr(kernel, name)
        function.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        function.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel.GetExitCodeProcess.restype = wintypes.BOOL
    for name in ("NtSuspendProcess", "NtResumeProcess"):
        function = getattr(native, name)
        function.argtypes = [wintypes.HANDLE]
        function.restype = ctypes.c_long
    return ctypes, kernel, native, Entry


def _snapshot():
    if os.name == "nt":
        ctypes, kernel, _native, entry_type = _windows_api()
        handle = kernel.CreateToolhelp32Snapshot(2, 0)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        parents = {}
        try:
            entry = entry_type()
            entry.dwSize = ctypes.sizeof(entry)
            available = kernel.Process32FirstW(handle, ctypes.byref(entry))
            while available:
                parents[entry.pid] = entry.parent
                available = kernel.Process32NextW(handle, ctypes.byref(entry))
        finally:
            kernel.CloseHandle(handle)
        return parents
    if Path("/proc").is_dir():
        parents = {}
        for path in Path("/proc").glob("[0-9]*/stat"):
            try:
                fields = path.read_text().rsplit(")", 1)[1].split()
                parents[int(path.parent.name)] = int(fields[1])
            except (OSError, ValueError, IndexError):
                continue
        return parents
    result = subprocess.run(["ps", "-eo", "pid=,ppid="], check=True, capture_output=True, text=True, timeout=2)
    return {int(fields[0]): int(fields[1]) for line in result.stdout.splitlines() if len(fields := line.split()) == 2}


def _identity(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _suspend(pid):
    if os.name == "nt":
        ctypes, kernel, native, _entry = _windows_api()
        handle = kernel.OpenProcess(0x0800 | 0x1000, False, pid)
        if not handle:
            code = ctypes.get_last_error()
            if code == 87:
                raise ProcessLookupError(pid)
            raise ctypes.WinError(code)
        if native.NtSuspendProcess(handle) < 0:
            kernel.CloseHandle(handle)
            raise OSError(f"Não foi possível suspender o processo {pid}.")
        return handle
    identity = _identity(pid)
    os.kill(pid, signal.SIGSTOP)
    return identity


def _resume(pid, reference):
    if os.name == "nt":
        ctypes, kernel, native, _entry = _windows_api()
        from ctypes import wintypes

        code = wintypes.DWORD()
        exited = kernel.GetExitCodeProcess(reference, ctypes.byref(code)) and code.value != 259
        if not exited and native.NtResumeProcess(reference) < 0:
            raise OSError(f"Não foi possível retomar o processo {pid}.")
        kernel.CloseHandle(reference)
    elif reference is None or _identity(pid) == reference:
        with suppress(ProcessLookupError):
            os.kill(pid, signal.SIGCONT)


def resume(proc):
    stopped = getattr(proc, "_cyberpm_suspended", {})
    for pid, reference in reversed(list(stopped.items())):
        _resume(pid, reference)
        del stopped[pid]
    return not stopped


def suspend(proc):
    if proc.poll() is not None:
        return False
    if proc.pid == os.getpid() or proc.pid <= 0:
        raise ValueError("A pausa exige um processo filho da execução.")
    stopped = getattr(proc, "_cyberpm_suspended", {})
    if stopped:
        return True
    proc._cyberpm_suspended = stopped
    try:
        # Stop parents before discovering another generation of children. This
        # also covers timeout wrappers and children in separate process groups.
        known = {proc.pid}
        for _attempt in range(8):
            parents = _snapshot()
            pending = [proc.pid]
            discovered = set(known)
            while pending:
                parent = pending.pop(0)
                for pid, ppid in parents.items():
                    if ppid == parent and pid not in discovered:
                        discovered.add(pid)
                        pending.append(pid)
            # Include children of all previously identified processes too.
            for pid, parent in parents.items():
                if parent in known:
                    discovered.add(pid)
            new = sorted(discovered - stopped.keys(), key=lambda pid: pid != proc.pid)
            if not new:
                return True
            for pid in new:
                try:
                    stopped[pid] = _suspend(pid)
                except ProcessLookupError:
                    continue
            known.update(discovered)
        raise OSError("A árvore de processos mudou durante a pausa; tente novamente.")
    except OSError:
        resume(proc)
        raise
