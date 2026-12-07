"""Launch the interactive interface or run a read-only scan."""

import argparse
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from syspulse.scanners.dev_junk import scan_dev_junk
from syspulse.scanners.disk_hog import scan_directory, scan_quick_bloat
from syspulse.scanners.processes import snapshot_processes


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch SysPulse or run a read-only scan.")
    parser.add_argument("scan", nargs="?",
                        choices=("dev-junk", "disk", "quick-bloat", "processes"))
    parser.add_argument("--path", type=Path, action="append", help="Directory to scan. Repeat for more roots.")
    parser.add_argument("--no-global-caches", action="store_true", help="Skip global caches in the dev junk scan.")
    args = parser.parse_args()
    if args.scan is None:
        from syspulse.app import SysPulseApp

        SysPulseApp(args.path, include_global_caches=not args.no_global_caches).run()
        return
    table = Table()
    if args.scan == "processes":
        if args.path:
            parser.error("--path applies only to filesystem scans")
        for header in ("PID", "Name", "RAM (MB)", "CPU (%)", "Status", "Listening ports", "Flags"):
            table.add_column(header)
        for item in snapshot_processes():
            flags = []
            if item.is_orphaned_or_zombie_dev:
                flags.append("Orphaned/zombie dev")
            if item.is_memory_hog:
                flags.append("Memory hog")
            table.add_row(
                str(item.pid), Text(item.name), f"{item.rss_mb:.1f}" if item.rss_mb is not None else "?",
                f"{item.cpu_pct:.1f}" if item.cpu_pct is not None else "?", item.status,
                ", ".join(map(str, item.listening_ports)) if item.listening_ports is not None else "?",
                ", ".join(flags),
            )
    else:
        for header in ("Kind", "Bytes", "Path"):
            table.add_column(header)
        try:
            if args.scan == "dev-junk":
                items = scan_dev_junk(args.path, include_global_caches=not args.no_global_caches)
            elif args.scan == "quick-bloat":
                items = scan_quick_bloat(logs_under=args.path)
            else:
                if args.path and len(args.path) != 1:
                    parser.error("disk accepts one --path")
                items = scan_directory(args.path[0] if args.path else Path.cwd())
        except (OSError, ValueError) as error:
            parser.error(str(error))
        for file_item in items:
            table.add_row(file_item.kind, f"{file_item.size_bytes:,}", Text(str(file_item.path)))
    Console().print(table)


if __name__ == "__main__":
    main()
