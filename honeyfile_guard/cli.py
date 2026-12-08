"""Command-line interface for Honeyfile Guard."""

from __future__ import annotations

import argparse
import ctypes
import sys
from pathlib import Path

from .canary import apply_sacl, create_honeyfiles
from .config import GuardConfig, load_config
from .notifier import alerts_file, read_recent_alerts
from .process_control import resume_process
from .watcher import HoneyfileWatcher


def is_admin() -> bool:
    """Return True if the current Windows process has Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _cmd_setup(cfg: GuardConfig, force: bool) -> int:
    created = create_honeyfiles(cfg.honeyfiles, force=force)
    print(f"Honeyfiles configured ({len(created)} created, {len(cfg.honeyfiles)} total):")
    for path in cfg.honeyfiles:
        print(f"  - {path}")

    if not is_admin():
        print(
            "Note: Not running as Administrator; SACL audit rules were not applied.\n"
            "Run scripts\\install.ps1 from an elevated PowerShell prompt to enable "
            "auditing and register the background task."
        )
        return 0

    ok, detail = apply_sacl(cfg.honeyfiles)
    if not ok:
        print(f"Failed to apply SACL audit rules: {detail}", file=sys.stderr)
        return 1
    print(detail)
    return 0


def _cmd_watch(cfg: GuardConfig) -> int:
    watcher = HoneyfileWatcher(cfg)
    print(f"Watching {len(cfg.honeyfiles)} honeyfiles via Security Event 4663...")
    try:
        watcher.run_forever()
    except PermissionError as exc:
        print(
            f"Access denied subscribing to Security log ({exc}). "
            "Run as Administrator or via the HoneyfileGuard scheduled task.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"Failed to start watcher: {exc}", file=sys.stderr)
        return 1
    return 0


def _cmd_status(cfg: GuardConfig) -> int:
    print(f"Admin privileges: {'yes' if is_admin() else 'no'}")
    print("Honeyfiles:")
    for path in cfg.honeyfiles:
        state = f"present ({path.stat().st_size} bytes)" if path.exists() else "missing"
        print(f"  - {path} [{state}]")

    log_path = alerts_file(cfg.log_dir)
    print(f"Alert log: {log_path}")
    recent = read_recent_alerts(cfg.log_dir, limit=10)
    if not recent:
        print("Recent alerts: none")
        return 0

    print(f"Recent alerts (last {len(recent)}):")
    for item in recent:
        print(
            f"  [{item.get('timestamp', '?')}] "
            f"action={item.get('action')} pid={item.get('pid')} "
            f"proc={item.get('process_name')} file={item.get('object_name')}"
        )
    return 0


def _cmd_resume(pid: int) -> int:
    ok, status = resume_process(pid)
    if ok:
        print(f"Resumed PID {pid}.")
        return 0
    print(f"Failed to resume PID {pid} (code={status}).", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="honeyfile-guard",
        description="Windows honeyfile canary monitor backed by Security Event 4663.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Optional path to a JSON configuration file.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    setup_p = sub.add_parser("setup", help="Create honeyfiles and apply SACLs if elevated.")
    setup_p.add_argument("--force", action="store_true", help="Overwrite existing honeyfiles.")

    sub.add_parser("watch", help="Run the real-time Security Event 4663 watcher.")
    sub.add_parser("status", help="Show honeyfile status and recent alerts.")

    resume_p = sub.add_parser("resume", help="Resume a suspended process by PID.")
    resume_p.add_argument("pid", type=int, help="Target process ID to resume.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(args.config)

    if args.command == "setup":
        return _cmd_setup(cfg, force=args.force)
    if args.command == "watch":
        return _cmd_watch(cfg)
    if args.command == "status":
        return _cmd_status(cfg)
    if args.command == "resume":
        return _cmd_resume(args.pid)
    return 1
