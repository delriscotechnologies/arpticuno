from __future__ import annotations

import argparse
import ctypes
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

from arpticuno import __version__
from arpticuno.reporting import branding, build_payload, render, scan_status
from arpticuno.scanner import discover, parse_ports, scan, validate_scan_options

DEFAULT_PORTS, DEFAULT_TIMEOUT, DEFAULT_WORKERS, INCONCLUSIVE_EXIT = range(1, 10001), 0.2, 256, 3
AUTH_NOTICE = "Use only on systems and networks you own or have explicit permission to test."
DESCRIPTION = "Windows CLI that resolves IPv4 neighbors on private or link-local LANs and checks selected TCP ports."
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arpticuno", description=DESCRIPTION,
        epilog=f"Authorization notice: {AUTH_NOTICE}",
    )
    parser.add_argument("--version", action="version", version=f"Arpticuno {__version__}")
    command = parser.add_subparsers(dest="command", required=True).add_parser("scan", help="Discover LAN hosts and scan selected TCP ports")
    command.add_argument("target", help="IPv4 host, CIDR, or comma-separated targets")
    command.add_argument("--iface", metavar="SOURCE_IP", help="Local IPv4 address to send ARP requests and TCP connections from")
    command.add_argument("--retries", type=int, default=0, help="Retries after an unsuccessful address resolution")
    command.add_argument("--ports", help="TCP ports or ranges (default: 1-10000)")
    command.add_argument("--connect-timeout", type=float, default=DEFAULT_TIMEOUT, help=f"TCP connect timeout in seconds, up to 10 (default: {DEFAULT_TIMEOUT})")
    command.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help=f"Concurrent TCP connections, 1-512 (default: {DEFAULT_WORKERS})")
    command.add_argument("--format", choices=("table", "json", "csv"), default="table")
    command.add_argument("--output", help="Write the report to a UTF-8 file")
    command.add_argument("--no-banner", action="store_true", help="Hide table-mode branding")
    command.add_argument("--fail-on-inconclusive", action="store_true", help=f"Return exit code {INCONCLUSIVE_EXIT} when every TCP probe fails")
    return parser
def _write(path_text: str, content: str) -> None:
    if path_text.startswith(("\\\\", "//")):
        raise ValueError(f"Output path must be a local file: {path_text}")
    path = Path(path_text).expanduser()
    abs_path = Path(os.path.abspath(path))
    if sys.platform == "win32" and abs_path.drive:
        if ctypes.windll.kernel32.GetDriveTypeW(abs_path.drive + "\\") == 4:
            raise ValueError(f"Output path must be a local file: {path_text}")
    for candidate in (abs_path, *abs_path.parents):
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or (getattr(info, "st_file_attributes", 0) & 0x400):
            raise ValueError(f"Output path cannot traverse symlinks or junctions: {path}")
        if candidate == abs_path and not stat.S_ISREG(info.st_mode):
            raise ValueError(f"Output path is not a regular file: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or (getattr(opened, "st_file_attributes", 0) & 0x400):
            raise ValueError(f"Output path is not a regular file: {path}")
    except BaseException:
        os.close(descriptor)
        raise
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
        stream.write(content)
def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        ports = parse_ports(args.ports) if args.ports is not None else DEFAULT_PORTS
        ports, _, _ = validate_scan_options(ports, args.connect_timeout, args.workers, args.iface)
        started = datetime.now(timezone.utc).isoformat()
        hosts = discover(args.target, args.iface, args.retries)
        open_ports, summaries = scan([host.ip for host in hosts], ports, args.connect_timeout, args.workers, args.iface)
        payload = build_payload(
            args.target, args.ports or "1-10000", args.iface, args.retries,
            args.connect_timeout, args.workers, hosts, open_ports, summaries, started,
        )
        output = render(payload, args.format)
        if args.output:
            _write(args.output, output)
        else:
            if args.format == "table" and not args.no_banner:
                print(branding(), end="")
            print(output, end="")
        return INCONCLUSIVE_EXIT if args.fail_on_inconclusive and scan_status(payload) == "inconclusive" else 0
    except (TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ImportError, OSError, RuntimeError) as exc:
        print(f"error: {str(exc).strip() or exc.__class__.__name__}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
