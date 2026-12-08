"""Win32 process allowlist checks, termination, suspension, and recovery."""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass

PROCESS_TERMINATE = 0x0001
PROCESS_SUSPEND_RESUME = 0x0800
STATUS_SUCCESS = 0

CRITICAL_WINDOWS_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
    }
)


@dataclass(frozen=True, slots=True)
class ActionResult:
    """Outcome of attempting to neutralize a suspicious process."""

    action: str
    pid: int
    error_code: int
    detail: str


def _kernel32() -> ctypes.WinDLL:
    lib = ctypes.WinDLL("kernel32", use_last_error=True)
    lib.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    lib.OpenProcess.restype = wintypes.HANDLE
    lib.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    lib.TerminateProcess.restype = wintypes.BOOL
    lib.CloseHandle.argtypes = [wintypes.HANDLE]
    lib.CloseHandle.restype = wintypes.BOOL
    return lib


def _ntdll() -> ctypes.WinDLL:
    lib = ctypes.WinDLL("ntdll")
    lib.NtSuspendProcess.argtypes = [wintypes.HANDLE]
    lib.NtSuspendProcess.restype = ctypes.c_long
    lib.NtResumeProcess.argtypes = [wintypes.HANDLE]
    lib.NtResumeProcess.restype = ctypes.c_long
    return lib


def is_allowed_process(
    pid: int,
    process_path: str,
    allowlist: set[str] | frozenset[str],
    self_pid: int | None = None,
) -> bool:
    """Return True if the process is critical, self, or explicitly allowlisted."""
    if pid <= 4:
        return True
    current_pid = os.getpid() if self_pid is None else self_pid
    if pid == current_pid:
        return True

    norm_path = process_path.strip().lower()
    if not norm_path:
        return False
    exe_name = os.path.basename(norm_path)
    if exe_name in CRITICAL_WINDOWS_PROCESSES:
        return True
    return exe_name in allowlist or norm_path in allowlist


def terminate_process(pid: int) -> tuple[bool, int]:
    """Attempt to terminate a process by PID via kernel32.TerminateProcess."""
    k32 = _kernel32()
    handle = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        return False, ctypes.get_last_error()
    try:
        ok = bool(k32.TerminateProcess(handle, 1))
        err = 0 if ok else ctypes.get_last_error()
        return ok, err
    finally:
        k32.CloseHandle(handle)


def suspend_process(pid: int) -> tuple[bool, int]:
    """Attempt to suspend all threads of a process via ntdll.NtSuspendProcess."""
    k32 = _kernel32()
    nt = _ntdll()
    handle = k32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        return False, ctypes.get_last_error()
    try:
        status = int(nt.NtSuspendProcess(handle))
        return status == STATUS_SUCCESS, status
    finally:
        k32.CloseHandle(handle)


def resume_process(pid: int) -> tuple[bool, int]:
    """Resume a previously suspended process via ntdll.NtResumeProcess."""
    k32 = _kernel32()
    nt = _ntdll()
    handle = k32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not handle:
        return False, ctypes.get_last_error()
    try:
        status = int(nt.NtResumeProcess(handle))
        return status == STATUS_SUCCESS, status
    finally:
        k32.CloseHandle(handle)


def neutralize_process(pid: int) -> ActionResult:
    """Try terminating the target PID first; fall back to suspending if kill fails."""
    if pid <= 4 or pid == os.getpid():
        return ActionResult(
            action="failed",
            pid=pid,
            error_code=5,
            detail="Refused to target critical or self PID",
        )

    killed, kill_err = terminate_process(pid)
    if killed:
        return ActionResult(
            action="killed",
            pid=pid,
            error_code=0,
            detail="Process terminated",
        )

    suspended, susp_err = suspend_process(pid)
    if suspended:
        return ActionResult(
            action="suspended",
            pid=pid,
            error_code=kill_err,
            detail=f"Terminate failed (err={kill_err}); process suspended",
        )

    return ActionResult(
        action="failed",
        pid=pid,
        error_code=susp_err,
        detail=f"Terminate failed (err={kill_err}); suspend failed (status={susp_err})",
    )
