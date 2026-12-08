"""Unit and process-control integration tests for Honeyfile Guard."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from honeyfile_guard.canary import create_honeyfiles
from honeyfile_guard.config import DEFAULT_ALLOWLIST, GuardConfig
from honeyfile_guard.event_parser import normalize_path, parse_event_4663, should_trigger
from honeyfile_guard.process_control import (
    ActionResult,
    is_allowed_process,
    neutralize_process,
    resume_process,
    suspend_process,
)
from honeyfile_guard.watcher import HoneyfileWatcher

SAMPLE_4663_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{{54849625-5478-4994-A5BA-3E3B0328C30D}}"/>
    <EventID>4663</EventID>
    <TimeCreated SystemTime="2026-12-08T20:00:00.1234567Z"/>
  </System>
  <EventData>
    <Data Name="ObjectName">{object_name}</Data>
    <Data Name="AccessMask">{access_mask}</Data>
    <Data Name="ProcessId">{process_id}</Data>
    <Data Name="ProcessName">{process_name}</Data>
  </EventData>
</Event>"""


class TestEventParser(unittest.TestCase):
    """Tests for Event 4663 XML parsing and trigger filtering."""

    def test_parse_and_trigger_read_data(self) -> None:
        target = r"C:\Users\Test\Documents\00_passwords_backup.txt"
        xml = SAMPLE_4663_XML.format(
            object_name=target,
            access_mask="0x1",
            process_id="0x1a2b",
            process_name=r"C:\Temp\stealer.exe",
        )
        event = parse_event_4663(xml)
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.process_id, 0x1A2B)
        self.assertEqual(event.access_mask, 0x1)
        self.assertEqual(event.process_name, r"C:\Temp\stealer.exe")

        honey = {normalize_path(target)}
        self.assertTrue(should_trigger(event, honey))

    def test_ignore_metadata_only_access_mask(self) -> None:
        target = r"C:\Users\Test\Documents\00_passwords_backup.txt"
        xml = SAMPLE_4663_XML.format(
            object_name=target,
            access_mask="0x80",
            process_id="0x100",
            process_name=r"C:\Temp\scanner.exe",
        )
        event = parse_event_4663(xml)
        self.assertIsNotNone(event)
        assert event is not None
        self.assertFalse(should_trigger(event, {normalize_path(target)}))


class TestProcessControl(unittest.TestCase):
    """Tests for allowlist protection and live process neutralization."""

    def test_allowlist_and_critical_protection(self) -> None:
        self.assertTrue(is_allowed_process(4, "", DEFAULT_ALLOWLIST))
        self.assertTrue(is_allowed_process(os.getpid(), r"C:\Python\python.exe", DEFAULT_ALLOWLIST))
        self.assertTrue(
            is_allowed_process(1234, r"C:\Windows\System32\svchost.exe", DEFAULT_ALLOWLIST)
        )
        self.assertTrue(is_allowed_process(1234, r"C:\Windows\explorer.exe", DEFAULT_ALLOWLIST))
        self.assertFalse(is_allowed_process(9999, r"C:\Temp\evil.exe", DEFAULT_ALLOWLIST))

    def test_neutralize_kills_dummy_process(self) -> None:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            creationflags=creation_flags,
        )
        try:
            self.assertIsNone(proc.poll())
            result = neutralize_process(proc.pid)
            self.assertEqual(result.action, "killed")
            exit_code = proc.wait(timeout=5)
            self.assertNotEqual(exit_code, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_suspend_and_resume_dummy_process(self) -> None:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            creationflags=creation_flags,
        )
        try:
            ok_susp, _ = suspend_process(proc.pid)
            self.assertTrue(ok_susp)
            ok_res, _ = resume_process(proc.pid)
            self.assertTrue(ok_res)
        finally:
            proc.kill()
            proc.wait(timeout=5)


class TestCanaryAndWatcher(unittest.TestCase):
    """Tests for idempotent honeyfile creation and watcher handling."""

    def test_canary_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            targets = [
                base / "00_passwords_backup.txt",
                base / "00_wallet_seed_phrase.txt",
                base / "00_credentials_export.csv",
            ]
            created = create_honeyfiles(targets)
            self.assertEqual(len(created), 3)

            targets[0].write_text("custom", encoding="utf-8")
            created_again = create_honeyfiles(targets, force=False)
            self.assertEqual(created_again, [])
            self.assertEqual(targets[0].read_text(encoding="utf-8"), "custom")

            forced = create_honeyfiles(targets, force=True)
            self.assertEqual(len(forced), 3)
            self.assertNotEqual(targets[0].read_text(encoding="utf-8"), "custom")

    def test_watcher_handles_event_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            honey = base / "00_passwords_backup.txt"
            log_dir = base / "logs"
            cfg = GuardConfig(
                honeyfiles=[honey],
                log_dir=log_dir,
                dedup_seconds=10.0,
                notify=False,
            )
            calls: list[int] = []

            def fake_neutralizer(pid: int) -> ActionResult:
                calls.append(pid)
                return ActionResult("killed", pid, 0, "mock killed")

            watcher = HoneyfileWatcher(
                cfg,
                neutralizer=fake_neutralizer,
                notifier=lambda _t, _m: True,
            )

            allowed_xml = SAMPLE_4663_XML.format(
                object_name=str(honey),
                access_mask="0x1",
                process_id="0x555",
                process_name=r"C:\Windows\explorer.exe",
            )
            self.assertIsNone(watcher.handle_xml_event(allowed_xml))
            self.assertEqual(calls, [])

            evil_xml = SAMPLE_4663_XML.format(
                object_name=str(honey),
                access_mask="0x1",
                process_id="0x777",
                process_name=r"C:\Temp\stealer.exe",
            )
            res = watcher.handle_xml_event(evil_xml)
            self.assertIsNotNone(res)
            self.assertEqual(calls, [0x777])

            # Duplicate within cooldown should be ignored
            self.assertIsNone(watcher.handle_xml_event(evil_xml))
            self.assertEqual(calls, [0x777])

            alerts = (log_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(alerts), 1)
            entry = json.loads(alerts[0])
            self.assertEqual(entry["pid"], 0x777)
            self.assertEqual(entry["action"], "killed")


if __name__ == "__main__":
    unittest.main()
