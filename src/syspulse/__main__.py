"""Launch SysPulse, run a read-only scan, or trash verified stale caches."""

import argparse
import time
from pathlib import Path

import psutil

from rich.console import Console
from rich.table import Table
from rich.text import Text

from syspulse.cleaner import apply_cleanup, cleanup, is_bulk_candidate
from syspulse.scanners.dev_junk import STALE_DAYS, scan_dev_junk
from syspulse.scanners.disk_hog import scan_directory, scan_quick_bloat
from syspulse.scanners.processes import snapshot_processes


def _clean_stale_caches(paths: list[Path] | None, *, dry_run: bool) -> int:
    console = Console()
    errors = Console(stderr=True)
    count = total = skipped = failed = 0
    items = scan_dev_junk(paths, include_global_caches=False, kinds=frozenset({"__pycache__"}))
    cutoff = time.time() - STALE_DAYS * 86400
    verb = "Would trash" if dry_run else "Trashed"
    for item in items:
        if not (item.is_stale and is_bulk_candidate(item.path)):
            continue
        path = str(item.path)
        path = path if path.isprintable() else repr(path)
        try:
            plan = cleanup([item.path], dry_run=True)
            if item.path.lstat().st_mtime >= cutoff:
                raise ValueError("Cache was recently modified")
        except (OSError, ValueError, RuntimeError, psutil.Error) as error:
            skipped += 1
            errors.print(f"Skipped {path} · {error}", markup=False, highlight=False)
            continue
        if not dry_run:
            try:
                apply_cleanup(plan, confirmed=True)
            except (OSError, ValueError, RuntimeError, psutil.Error) as error:
                failed += 1
                errors.print(f"Could not trash {path} · {error}", markup=False, highlight=False)
                continue
        count += 1
        total += plan.size_bytes
        console.print(f"{verb} {path}", markup=False, highlight=False)
    verb = "Would trash" if dry_run else "Moved to Trash"
    console.print(f"{verb} · {count:,} caches · {total:,} bytes · {skipped:,} skipped · {failed:,} failed")
    return int(failed > 0)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Launch SysPulse, inspect resources, or run maintenance.",
        epilog="'clean' removes eligible project artifacts, global caches, Temp files and Docker data. "
               "'optimize' also handles Windows memory compression. Use --dry-run to preview or "
               "--path to limit either command to the selected project directories.",
    )
    parser.add_argument("scan", nargs="?",
                        choices=("scan", "dev-junk", "disk", "quick-bloat", "processes", "clean", "optimize"))
    parser.add_argument("--bazooka", "--all", "--force", action="store_true", help="Use zero-day cache age and prune all unused Docker images.")
    parser.add_argument("--empty-trash", action="store_true", help="Permanently empty the existing Windows Recycle Bin.")
    parser.add_argument("--yes", action="store_true", help="Confirm cache cleanup. Downloads require separate approval.")
    parser.add_argument("--path", type=Path, action="append", help="Directory to scan. Repeat for more roots.")
    parser.add_argument("--no-global-caches", action="store_true", help="Skip global package caches and Temp cleanup.")
    parser.add_argument("--dry-run", action="store_true", help="Preview clean or optimize without applying changes.")
    parser.add_argument("--python-only", action="store_true", help="Limit clean to verified stale Python bytecode.")
    parser.add_argument("--stale-days", type=int, default=3, help="Minimum cache age in days (default 3).")
    parser.add_argument("--include-downloads", action="store_true", help="Review duplicates and old installers in Downloads.")
    args = parser.parse_args()
    if args.stale_days < 0:
        parser.error("--stale-days must be nonnegative")
    if args.python_only and args.scan != "clean":
        parser.error("--python-only requires clean")
    if (args.bazooka or args.empty_trash or args.yes) and args.scan not in ("scan", "clean", "optimize"):
        parser.error("Sweep options require scan, clean or optimize")
    if args.empty_trash and (args.path or args.python_only):
        parser.error("--empty-trash requires a global sweep")
    if args.dry_run and args.scan not in ("scan", "clean", "optimize"):
        parser.error("--dry-run requires clean or optimize")
    if args.scan in ("scan", "clean", "optimize"):
        for path in args.path or ():
            if not path.expanduser().is_dir():
                parser.error(f"Directory not found: {path}")
        if args.python_only:
            status = _clean_stale_caches(args.path, dry_run=args.dry_run)
        else:
            from syspulse.optimizer import optimize

            status = optimize(args.path, dry_run=args.dry_run or args.scan == "scan",
                              global_caches=not args.no_global_caches, tune_memory=args.scan == "optimize",
                              extended=True, include_downloads=args.include_downloads,
                              stale_days=0 if args.bazooka else args.stale_days, all_images=args.bazooka, empty_trash=args.empty_trash,
                              confirmed=args.yes, overview=args.scan == "scan")
        if status:
            raise SystemExit(1)
        return
    if args.scan is None:
        from syspulse.app import SysPulseApp

        SysPulseApp(args.path, include_downloads=args.include_downloads, include_global_caches=not args.no_global_caches).run()
        return
    table = Table()
    if args.scan == "processes":
        if args.path:
            parser.error("--path applies only to filesystem scans")
        for header in ("PID", "Name", "RAM (MB)", "CPU (%)", "Status", "Listening ports", "Flags"):
            table.add_column(header)
        try:
            sample = snapshot_processes(include_cmdline=False)
        except psutil.AccessDenied:
            parser.error("Process inspection requires permission")
        except (psutil.Error, OSError) as error:
            parser.error(str(error))
        for item in sample:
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
                items = scan_quick_bloat(logs_under=args.path, include_downloads=args.include_downloads)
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
