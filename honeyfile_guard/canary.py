"""Honeyfile content generation and Windows SACL audit rule helpers."""

from __future__ import annotations

import subprocess
from collections.abc import Iterable
from pathlib import Path

_TEXT_PASSWORD_CANARY = """# Backup Credentials (Internal Vault Export)
# Do not share

[Portal]
url=https://vault.example.invalid/login
username=canary_admin
password=Honeyfile-Trap-9942-Invalid!

[Exchange]
server=mail.example.invalid
account=backup.canary@example.invalid
secret=Trapped-Canary-Token-0011
"""

_SEED_CANARY = """# Recovery Phrase Backup
# Hardware Wallet Vault #1

canary abandon ability able about above absent absorb abstract absurd abuse access
"""

_CSV_CANARY = """name,url,username,password,note
Primary Bank,https://bank.example.invalid/auth,canary_user,Canary-Trap-Pass-4821!,honeyfile
Cloud Root,https://cloud.example.invalid/console,canary_root,Canary-Trap-Pass-7739!,honeyfile
"""


def render_canary_content(target: Path) -> str:
    """Select synthetic decoy content matching the target file name."""
    name = target.name.lower()
    if name.endswith(".csv"):
        return _CSV_CANARY
    if "seed" in name or "wallet" in name:
        return _SEED_CANARY
    return _TEXT_PASSWORD_CANARY


def create_honeyfiles(paths: Iterable[Path], force: bool = False) -> list[Path]:
    """Create decoy honeyfiles idempotently without overwriting existing files unless forced."""
    created: list[Path] = []
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and not force:
            continue
        path.write_text(render_canary_content(path), encoding="utf-8")
        created.append(path)
    return created


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def apply_sacl_powershell_command(paths: Iterable[Path]) -> str:
    """Build a PowerShell command that enables ReadData Success auditing for Everyone."""
    quoted_paths = ", ".join(_ps_quote(str(p)) for p in paths)
    return (
        "$ErrorActionPreference = 'Stop'; "
        f"$targets = @({quoted_paths}); "
        "$rule = New-Object System.Security.AccessControl.FileSystemAuditRule("
        "'Everyone', 'ReadData', 'Success'); "
        "foreach ($p in $targets) { "
        "if (Test-Path -LiteralPath $p) { "
        "$acl = Get-Acl -LiteralPath $p -Audit; "
        "$acl.SetAuditRule($rule); "
        "Set-Acl -LiteralPath $p -AclObject $acl "
        "} }"
    )


def apply_sacl(paths: Iterable[Path]) -> tuple[bool, str]:
    """Execute the SACL audit rule script via hidden PowerShell (requires Administrator)."""
    path_list = list(paths)
    if not path_list:
        return True, "No honeyfiles specified."

    cmd = apply_sacl_powershell_command(path_list)
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", cmd],
        capture_output=True,
        text=True,
        creationflags=creation_flags,
        timeout=15,
    )
    if result.returncode == 0:
        return True, "SACL audit rules applied."
    detail = (result.stderr or result.stdout).strip() or f"exit code {result.returncode}"
    return False, detail
