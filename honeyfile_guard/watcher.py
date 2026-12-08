"""Real-time Windows Security Event 4663 watcher via wevtapi.dll."""

from __future__ import annotations

import ctypes
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from typing import Callable

from .config import GuardConfig
from .event_parser import AccessEvent, normalize_path, parse_event_4663, should_trigger
from .notifier import log_alert, send_windows_notification
from .process_control import ActionResult, is_allowed_process, neutralize_process

EVT_SUBSCRIBE_TO_FUTURE_EVENTS = 1
EVT_RENDER_EVENT_XML = 1
EVT_SUBSCRIBE_ACTION_DELIVER = 1
ERROR_INSUFFICIENT_BUFFER = 122

EVT_SUBSCRIBE_CALLBACK = ctypes.WINFUNCTYPE(
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.HANDLE,
)


def _wevtapi() -> ctypes.WinDLL:
    lib = ctypes.WinDLL("wevtapi", use_last_error=True)
    lib.EvtSubscribe.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.HANDLE,
        ctypes.c_void_p,
        EVT_SUBSCRIBE_CALLBACK,
        wintypes.DWORD,
    ]
    lib.EvtSubscribe.restype = wintypes.HANDLE
    lib.EvtRender.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    lib.EvtRender.restype = wintypes.BOOL
    lib.EvtClose.argtypes = [wintypes.HANDLE]
    lib.EvtClose.restype = wintypes.BOOL
    return lib


def render_event_xml(lib: ctypes.WinDLL, event_handle: int) -> str:
    """Render an EVTLOG event handle to its XML representation."""
    used = wintypes.DWORD(0)
    prop_count = wintypes.DWORD(0)
    lib.EvtRender(
        None,
        event_handle,
        EVT_RENDER_EVENT_XML,
        0,
        None,
        ctypes.byref(used),
        ctypes.byref(prop_count),
    )
    err = ctypes.get_last_error()
    if err != ERROR_INSUFFICIENT_BUFFER or used.value == 0:
        raise ctypes.WinError(err)

    wchar_count = (used.value // 2) + 2
    buf = ctypes.create_unicode_buffer(wchar_count)
    ok = lib.EvtRender(
        None,
        event_handle,
        EVT_RENDER_EVENT_XML,
        used.value,
        buf,
        ctypes.byref(used),
        ctypes.byref(prop_count),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    return buf.value


class RecentAccessDeduplicator:
    """Suppress repeated alerts for the same (pid, object_name) within a short window."""

    def __init__(self, window_seconds: float) -> None:
        self._window = window_seconds
        self._seen: dict[tuple[int, str], float] = {}
        self._lock = threading.Lock()

    def is_duplicate(self, pid: int, object_name: str, now: float | None = None) -> bool:
        """Return True if (pid, object_name) was seen inside the cooldown window."""
        ts = time.monotonic() if now is None else now
        key = (pid, normalize_path(object_name))
        with self._lock:
            self._prune(ts)
            prev = self._seen.get(key)
            if prev is not None and (ts - prev) < self._window:
                return True
            self._seen[key] = ts
            return False

    def _prune(self, now: float) -> None:
        expired = [k for k, ts in self._seen.items() if (now - ts) >= self._window]
        for key in expired:
            del self._seen[key]


class HoneyfileWatcher:
    """Subscribes to Windows Security 4663 events and neutralizes unauthorized readers."""

    def __init__(
        self,
        config: GuardConfig,
        neutralizer: Callable[[int], ActionResult] = neutralize_process,
        notifier: Callable[[str, str], bool] = send_windows_notification,
    ) -> None:
        self._config = config
        self._honeyfiles = config.normalized_honeyfiles()
        self._allowlist = config.normalized_allowlist()
        self._dedup = RecentAccessDeduplicator(config.dedup_seconds)
        self._neutralizer = neutralizer
        self._notifier = notifier
        self._lib: ctypes.WinDLL | None = None
        self._sub_handle: int | None = None
        self._callback_ref: EVT_SUBSCRIBE_CALLBACK | None = None

    def handle_xml_event(self, xml_str: str) -> ActionResult | None:
        """Inspect one raw event XML string and neutralize if it touches a honeyfile."""
        event = parse_event_4663(xml_str)
        if event is None or not should_trigger(event, self._honeyfiles):
            return None
        if is_allowed_process(event.process_id, event.process_name, self._allowlist):
            return None
        if self._dedup.is_duplicate(event.process_id, event.object_name):
            return None

        result = self._neutralizer(event.process_id)
        self._record_and_notify(event, result)
        return result

    def _record_and_notify(self, event: AccessEvent, result: ActionResult) -> None:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_time": event.time_created,
            "pid": event.process_id,
            "process_name": event.process_name,
            "object_name": event.object_name,
            "access_mask": hex(event.access_mask),
            "action": result.action,
            "error_code": result.error_code,
            "detail": result.detail,
        }
        log_alert(self._config.log_dir, payload)
        if self._config.notify:
            title = f"Honeyfile Guard: {result.action.upper()}"
            msg = f"PID {event.process_id} ({event.process_name}) leu {event.object_name}"
            self._notifier(title, msg)

    def start(self) -> None:
        """Start real-time EvtSubscribe listener on the Windows Security channel."""
        if self._sub_handle:
            return
        lib = _wevtapi()
        self._lib = lib

        def _on_event(action: int, _ctx: int | None, event_handle: int) -> int:
            if action == EVT_SUBSCRIBE_ACTION_DELIVER and event_handle:
                try:
                    xml_str = render_event_xml(lib, event_handle)
                    self.handle_xml_event(xml_str)
                except Exception:
                    pass
            return 0

        self._callback_ref = EVT_SUBSCRIBE_CALLBACK(_on_event)
        handle = lib.EvtSubscribe(
            None,
            None,
            "Security",
            "*[System[(EventID=4663)]]",
            None,
            None,
            self._callback_ref,
            EVT_SUBSCRIBE_TO_FUTURE_EVENTS,
        )
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        self._sub_handle = handle

    def stop(self) -> None:
        """Close the active EvtSubscribe handle."""
        if self._lib and self._sub_handle:
            self._lib.EvtClose(self._sub_handle)
        self._sub_handle = None
        self._callback_ref = None

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        """Start listening and block until interrupted or stop_event is set."""
        self.start()
        waiter = stop_event or threading.Event()
        try:
            while not waiter.is_set():
                waiter.wait(timeout=1.0)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
