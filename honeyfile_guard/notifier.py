"""JSONL alert logging and hidden Windows desktop notifications."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

_NOTIFY_PS_SCRIPT = r"""
$title = $env:HONEYFILE_TITLE
$msg = $env:HONEYFILE_MSG
try {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $escTitle = [System.Security.SecurityElement]::Escape($title)
    $escMsg = [System.Security.SecurityElement]::Escape($msg)
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml("<toast><visual><binding template='ToastText02'><text id='1'>$escTitle</text><text id='2'>$escMsg</text></binding></visual></toast>")
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
    $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
} catch {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    $icon.Icon = [System.Drawing.SystemIcons]::Warning
    $icon.Visible = $true
    $icon.ShowBalloonTip(7000, $title, $msg, [System.Windows.Forms.ToolTipIcon]::Warning)
    Start-Sleep -Milliseconds 7500
    $icon.Dispose()
}
"""


def alerts_file(log_dir: Path) -> Path:
    """Return the path to the alerts JSONL file."""
    return log_dir / "alerts.jsonl"


def log_alert(log_dir: Path, payload: dict[str, Any]) -> Path:
    """Append a structured alert entry to alerts.jsonl."""
    log_dir.mkdir(parents=True, exist_ok=True)
    target = alerts_file(log_dir)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return target


def read_recent_alerts(log_dir: Path, limit: int = 10) -> list[dict[str, Any]]:
    """Read up to the last `limit` alert entries from alerts.jsonl."""
    target = alerts_file(log_dir)
    if not target.exists():
        return []
    lines = target.read_text(encoding="utf-8").splitlines()
    recent: list[dict[str, Any]] = []
    for line in lines[-limit:]:
        if not line.strip():
            continue
        try:
            recent.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return recent


def send_windows_notification(title: str, message: str, wait: bool = False) -> bool:
    """Send a Windows toast/balloon notification without showing a console window."""
    env = os.environ.copy()
    env["HONEYFILE_TITLE"] = title
    env["HONEYFILE_MSG"] = message
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        _NOTIFY_PS_SCRIPT,
    ]
    if not wait:
        subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags,
        )
        return True

    res = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        creationflags=creation_flags,
        timeout=12,
    )
    return res.returncode == 0
