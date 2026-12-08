"""Keyboard-first interface for the SysPulse scanners and controls."""

import os
from pathlib import Path
from typing import Literal

import psutil
from rich.cells import cell_len, set_cell_size
from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import DataTable, LoadingIndicator, Static, TabbedContent, TabPane
from textual.worker import Worker, get_current_worker

from syspulse.cleaner import CleanupResult, apply_cleanup, cleanup, is_bulk_candidate, is_cleanup_candidate
from syspulse.scanners import processes
from syspulse.scanners.dev_junk import DevJunk, scan_dev_junk
from syspulse.scanners.disk_hog import DiskItem, scan_directory, scan_quick_bloat

ACCENT = "#38bdf8"
GB = 1_000_000_000
TABS = ("dev", "disk", "ram")
FILTERS = ("All", "Dev Zombies", "High RAM")
SHORTCUTS = {
    "dev": (("Space", "Select"), ("a", "Stale Pyc"), ("d", "Review Trash"), ("r", "Rescan")),
    "disk": (("Enter", "Open Folder"), ("Backspace", "Up"), ("t", "Temp & Giant Files"), ("r", "Rescan")),
    "ram": (("f", "Filter"), ("x", "Kill"), ("z", "Freeze / Resume"), ("w", "Whitelist")),
}
Choice = Literal["confirm", "preview", "cancel"]


def _size(byte_count: int) -> str:
    if byte_count >= GB:
        return f"{byte_count / GB:,.2f} GB"
    if byte_count >= 1_000_000:
        return f"{byte_count / 1_000_000:,.1f} MB"
    if byte_count >= 1_000:
        return f"{byte_count / 1_000:,.1f} KB"
    return f"{byte_count:,} B"


def _number(value: str) -> Text:
    return Text(value, justify="right")


def _fit(value: str, width: int) -> Text:
    value = " ".join(value.splitlines()).expandtabs(1)
    width = max(5, width)
    if cell_len(value) > width:
        separator = chr(92) if chr(92) in value else "/"
        parts = value.split(separator)
        if len(parts) > 2:
            prefix = parts[0]
            for part in parts[1:-1]:
                candidate = separator.join((prefix, part, "...", parts[-1]))
                if cell_len(candidate) > width:
                    break
                prefix += separator + part
            compact = separator.join((prefix, "...", parts[-1]))
            if cell_len(compact) <= width:
                return Text(compact, no_wrap=True)
        leaf = parts[-1]
        tail = min(width - 4, max(width // 2, cell_len(leaf) + 1))
        prefix = set_cell_size(value, width - tail - 3).rstrip()
        suffix = set_cell_size(value[::-1], tail).rstrip()[::-1]
        value = prefix + "..." + suffix
    return Text(value, no_wrap=True)


def _keys(*bindings: tuple[str, str]) -> Text:
    line = Text()
    for key, label in bindings:
        if line:
            line.append(" · ")
        line.append(key, style=ACCENT)
        line.append(f" {label}")
    return line


def _plan_listing(plan: CleanupResult) -> str:
    lines = []
    for item in plan.items:
        path = str(item.path)
        if not path.isprintable():
            path = repr(path)
        lines.append(f"{_size(item.size_bytes):>12}  {path}")
    return "\n".join(lines)


class DecisionScreen(ModalScreen[Choice]):
    BINDINGS = [
        Binding("enter", "choose('confirm')"),
        Binding("n", "choose('preview')"),
        Binding("escape", "choose('cancel')"),
    ]

    def __init__(self, title: str, body: str, *, plan: CleanupResult | None = None, danger: bool = False) -> None:
        super().__init__()
        self.title_text = title
        self.body = body
        self.plan = plan
        self.danger = danger

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(self.title_text, classes="dialog-title danger" if self.danger else "dialog-title")
            yield Static(self.body, markup=False, classes="dialog-body")
            if self.plan is not None:
                with VerticalScroll(id="confirm-targets"):
                    yield Static(_plan_listing(self.plan), markup=False)
                yield Static(_keys(("Enter", "Move to Trash"), ("n", "Dry-Run Preview"), ("Esc", "Cancel")))
            else:
                yield Static(_keys(("Enter", "Terminate"), ("Esc", "Cancel")))

    def action_choose(self, choice: Choice) -> None:
        if choice != "preview" or self.plan is not None:
            self.dismiss(choice)


class PreviewScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,enter", "close")]

    def __init__(self, plan: CleanupResult) -> None:
        super().__init__()
        self.plan = plan

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog preview"):
            yield Static("DRY-RUN PREVIEW", classes="dialog-title")
            yield Static(f"{self.plan.size_bytes:,} bytes · {len(self.plan.items)} targets · No files changed",
                         classes="dialog-body")
            with VerticalScroll(id="preview-items"):
                yield Static(_plan_listing(self.plan), markup=False)
            yield Static(_keys(("Esc", "Close")))

    def action_close(self) -> None:
        self.dismiss()


class SysPulseApp(App[None]):
    CSS_PATH = "styles.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("1", "tab('dev')"), Binding("2", "tab('disk')"), Binding("3", "tab('ram')"),
        Binding("space", "select"), Binding("a", "select_stale"), Binding("d", "clean"),
        Binding("backspace", "up"), Binding("t", "quick_bloat"),
        Binding("f", "filter_processes"), Binding("x", "kill_process"),
        Binding("z", "freeze_process"), Binding("w", "whitelist_process"),
        Binding("r", "rescan"), Binding("q", "quit"),
    ]

    def __init__(self, paths: list[Path] | None = None, *, include_downloads: bool = False, include_global_caches: bool = True,
                 whitelist_path: Path | None = None) -> None:
        super().__init__()
        self.include_downloads = include_downloads
        self.paths = paths
        self.include_global_caches = include_global_caches
        self.whitelist_path = whitelist_path
        self.disk_root = (paths[0].expanduser() if paths else Path.cwd()).absolute()
        self.disk_path = self.disk_root
        self.disk_started = False
        self.quick_bloat = False
        self.dev_items: dict[str, DevJunk] = {}
        self.selection: set[str] = set()
        self.selected_bytes = 0
        self.disk_items: dict[str, DiskItem] = {}
        self.process_items: dict[str, processes.ProcessInfo] = {}
        self.process_filter = 0
        self.sampling_system = False
        self.sampling_processes = False
        self.cleaning = False
        self.process_action_running = False
        self.dashboard: Screen

    def compose(self) -> ComposeResult:
        with Horizontal(id="status-strip"):
            yield Static("SYSPULSE", id="brand")
            yield Static("CPU —% · RAM — / — GB · SSD FREE — GB", id="system-status")
        with TabbedContent(initial="dev", id="tabs"):
            with TabPane("[1] Dev Junk", id="dev"):
                with Horizontal(classes="pane-status"):
                    yield LoadingIndicator(id="dev-spinner")
                    yield Static("Scanning…", id="dev-status", markup=False)
                yield DataTable(id="dev-table", cursor_type="row", show_row_labels=False)
            with TabPane("[2] Disk Explorer", id="disk"):
                yield Static("", id="disk-status", classes="pane-status", markup=False)
                yield DataTable(id="disk-table", cursor_type="row", show_row_labels=False)
            with TabPane("[3] Live RAM", id="ram"):
                yield Static("", id="ram-status", classes="pane-status", markup=False)
                yield DataTable(id="ram-table", cursor_type="row", show_row_labels=False)
        yield Static("Selected: 0 items · 0.00 GB", id="selection-summary")
        yield Static(id="keybar")

    def on_mount(self) -> None:
        self.dashboard = self.screen
        for tab, columns in (
            ("dev", (("SEL", "selected", 3), ("KIND", "kind", 14), ("PROJECT / PATH", "path", None),
                     ("AGE", "age", 7), ("SIZE", "size", 12))),
            ("disk", (("NAME", "name", None), ("SIZE", "size", 12), ("SHARE", "share", 20))),
            ("ram", (("PID", "pid", 7), ("NAME", "name", 22), ("RAM MB", "ram", 10),
                     ("CPU %", "cpu", 8), ("STATE", "state", 11), ("PORTS", "ports", 9),
                     ("FLAGS", "flags", 13))),
        ):
            table = self._table(tab)
            for label, key, width in columns:
                if width is None:
                    width = max(5, self.size.width - (50 if tab == "dev" else 42))
                table.add_column(_number(label) if key in {"pid", "age", "size", "ram", "cpu"} else label, key=key, width=width)
        self._activate("dev")
        self._start_dev_scan()
        self._poll()
        self.set_interval(1.5, self._poll)

    @property
    def active_tab(self) -> str:
        return self.dashboard.query_one("#tabs", TabbedContent).active

    def _table(self, tab: str) -> DataTable:
        return self.dashboard.query_one(f"#{tab}-table", DataTable)

    def _set_status(self, tab: str, text: str) -> None:
        self.dashboard.query_one(f"#{tab}-status", Static).update(text)

    def _activate(self, tab: str) -> None:
        if tab != "ram" and self.sampling_processes:
            self.workers.cancel_group(self, "process-sample")
            self.sampling_processes = False
        self.query_one("#keybar", Static).update(_keys(("1-3", "Tabs"), *SHORTCUTS[tab], ("q", "Quit")))
        self.dashboard.query_one("#selection-summary").display = tab == "dev"
        self._table(tab).focus()

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        tab = event.pane.id
        if tab not in TABS:
            return
        self._activate(tab)
        if tab == "disk" and not self.disk_started:
            self._start_disk_scan()
        elif tab == "ram":
            self._poll()

    def action_tab(self, tab: str) -> None:
        self.query_one("#tabs", TabbedContent).active = tab

    @staticmethod
    def _current_key(table: DataTable) -> str | None:
        if table.row_count:
            return table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
        return None

    def _start_dev_scan(self) -> None:
        self.dashboard.query_one("#dev-spinner", LoadingIndicator).display = True
        self._set_status("dev", "Scanning…")
        self._scan_dev()

    @work(thread=True, exclusive=True, group="dev-scan")
    def _scan_dev(self) -> None:
        worker = get_current_worker()
        items = scan_dev_junk(self.paths, include_global_caches=self.include_global_caches,
                              cancelled=lambda: worker.is_cancelled)
        if not worker.is_cancelled:
            self.call_from_thread(lambda: None if worker.is_cancelled else self._show_dev(items))

    def _dev_path(self, item: DevJunk) -> Text:
        path = item.path
        if self.paths and path.is_relative_to(self.disk_root):
            display = os.path.relpath(path, self.disk_root.parent)
        elif path.is_relative_to(Path.home()):
            display = str(Path("~") / path.relative_to(Path.home()))
        else:
            display = str(path)
        return _fit(display, self.size.width - 50)

    def _disk_name(self, item: DiskItem) -> Text:
        name = (f"{item.kind} · {item.path}" if self.quick_bloat
                else item.name + (os.sep if item.kind == "directory" else ""))
        return _fit(name, self.size.width - 42)

    def on_resize(self) -> None:
        self.call_after_refresh(self._resize_columns)

    def _resize_columns(self) -> None:
        if not hasattr(self, "dashboard"):
            return
        for tab, key, items, render, reserved in (
            ("dev", "path", self.dev_items, self._dev_path, 50),
            ("disk", "name", self.disk_items, self._disk_name, 42),
        ):
            table = self._table(tab)
            new_width = max(5, self.size.width - reserved)
            if key in table.columns and table.columns[key].width != new_width:
                table.columns[key].width = new_width
                for row, item in items.items():
                    table.update_cell(row, key, render(item))
                width = sum(column.get_render_width(table) for column in table.columns.values())
                table.virtual_size = table.virtual_size._replace(width=width)
                table.refresh(layout=True)

    def _show_dev(self, items: list[DevJunk]) -> None:
        table = self._table("dev")
        cursor = self._current_key(table)
        table.clear()
        self.dev_items = {str(item.path): item for item in items}
        self.selection.intersection_update(self.dev_items)
        self.selected_bytes = sum(self.dev_items[key].size_bytes for key in self.selection)
        for key, item in self.dev_items.items():
            marker = "[x]" if key in self.selection else "[ ]"
            table.add_row(marker if is_cleanup_candidate(item.path) else "—", item.kind,
                          self._dev_path(item),
                          _number(f"{item.last_modified_days:.0f}d"),
                          _number(_size(item.size_bytes)), key=key)
        if cursor in self.dev_items:
            table.move_cursor(row=table.get_row_index(cursor), animate=False)
        self.dashboard.query_one("#dev-spinner", LoadingIndicator).display = False
        self._dev_summary()

    def _dev_summary(self) -> None:
        count = len(self.selection)
        noun = "item" if count == 1 else "items"
        self.dashboard.query_one("#selection-summary", Static).update(
            f"Selected: {count} {noun} · {self.selected_bytes / GB:,.2f} GB")
        self._set_status("dev", f"{len(self.dev_items)} artifacts")

    def action_select(self) -> None:
        if self.active_tab != "dev" or self.cleaning:
            return
        table = self._table("dev")
        key = self._current_key(table)
        if key is not None:
            item = self.dev_items[key]
            if not is_cleanup_candidate(item.path):
                self._set_status("dev", f"{item.kind} is inspection only.")
                return
            if key in self.selection:
                self.selection.remove(key)
                self.selected_bytes -= item.size_bytes
            else:
                self.selection.add(key)
                self.selected_bytes += item.size_bytes
            table.update_cell(key, "selected", "[x]" if key in self.selection else "[ ]")
            self._dev_summary()

    def action_select_stale(self) -> None:
        if self.active_tab == "dev" and not self.cleaning:
            table = self._table("dev")
            for key, item in self.dev_items.items():
                if item.is_stale and is_bulk_candidate(item.path) and key not in self.selection:
                    self.selection.add(key)
                    self.selected_bytes += item.size_bytes
                    table.update_cell(key, "selected", "[x]")
            self._dev_summary()

    def action_clean(self) -> None:
        if self.active_tab != "dev" or self.cleaning:
            return
        if not self.selection:
            self._set_status("dev", "Select an artifact first.")
            return
        self.cleaning = True
        paths = tuple(item.path for key, item in self.dev_items.items() if key in self.selection)
        self._plan_cleanup(paths)

    @work(thread=True)
    def _plan_cleanup(self, paths: tuple[Path, ...]) -> None:
        try:
            plan = cleanup(paths, dry_run=True)
        except (OSError, ValueError, RuntimeError) as error:
            self.call_from_thread(self._cleanup_failed, str(error))
        else:
            self.call_from_thread(self._confirm_cleanup, plan)

    def _cleanup_failed(self, message: str) -> None:
        self.cleaning = False
        self._set_status("dev", message)

    def _confirm_cleanup(self, plan: CleanupResult) -> None:
        def on_choice(choice: Choice | None) -> None:
            if choice == "confirm":
                self._trash(plan)
            else:
                self.cleaning = False
                if choice == "preview":
                    self.push_screen(PreviewScreen(plan))

        self.push_screen(DecisionScreen(
            "MOVE TO TRASH?",
            f"{len(plan.items)} selected · {_size(plan.size_bytes)}"
            + (" · Includes all local edits inside these folders"
               if any(not is_bulk_candidate(item.path) for item in plan.items) else ""),
            plan=plan, danger=True,
        ), on_choice)

    @work(thread=True)
    def _trash(self, plan: CleanupResult) -> None:
        try:
            result = apply_cleanup(plan, confirmed=True, permanent=False)
        except (OSError, ValueError, RuntimeError) as error:
            self.call_from_thread(self._finish_trash, str(error), True)
        else:
            self.call_from_thread(self._finish_trash, f"Moved {_size(result.size_bytes)} to Trash", False)

    def _finish_trash(self, message: str, failed: bool) -> None:
        self.cleaning = False
        self.selection.clear()
        self.selected_bytes = 0
        self._dev_summary()
        self.notify(message, severity="error" if failed else "information")
        self._start_dev_scan()

    def _start_disk_scan(self) -> None:
        self.disk_started = True
        self._table("disk").clear()
        self.disk_items.clear()
        title = "Temp & Giant Files" if self.quick_bloat else str(self.disk_path)
        self._set_status("disk", f"{title} · Scanning…")
        self._scan_disk(self.disk_path, self.quick_bloat)

    @work(thread=True, exclusive=True, group="disk-scan")
    def _scan_disk(self, path: Path, quick: bool) -> None:
        worker = get_current_worker()
        try:
            def cancelled():
                return worker.is_cancelled

            items = (scan_quick_bloat(logs_under=self.paths, cancelled=cancelled) if quick
                     else scan_directory(path, cancelled=cancelled))
            if quick and self.paths is None and not cancelled():
                from syspulse.cache_cleanup import discover_sweep
                from syspulse.scanners.disk_hog import download_candidates

                roots, _ = discover_sweep(True, cancelled)
                items.extend(DiskItem(root.path.name, root.path, root.category, root.size_bytes) for root in roots)
                existing = {item.path for item in items}
                for candidate in (download_candidates(Path.home() / "Downloads", cancelled) if self.include_downloads else []):
                    if candidate.path not in existing:
                        kind = "Duplicate" if candidate.keeper else "Old installer / archive"
                        items.append(DiskItem(candidate.path.name, candidate.path, kind, candidate.size))
                items.sort(key=lambda item: -item.size_bytes)
        except (OSError, ValueError, RuntimeError) as error:
            if not worker.is_cancelled:
                self.call_from_thread(lambda message=str(error): None if worker.is_cancelled
                                      else self._set_status("disk", message))
        else:
            if not worker.is_cancelled:
                self.call_from_thread(lambda: None if worker.is_cancelled else self._show_disk(items))

    def _show_disk(self, items: list[DiskItem]) -> None:
        self.disk_items = {str(item.path): item for item in items}
        total = sum(item.size_bytes for item in items)
        title = "Temp & Giant Files" if self.quick_bloat else str(self.disk_path)
        table = self._table("disk")
        table.clear()
        for key, item in self.disk_items.items():
            fraction = item.size_bytes / total if total else 0.0
            fill = round(fraction * 10)
            bar = Text("█" * fill, style=ACCENT)
            bar.append("░" * (10 - fill), style="#30363d")
            bar.append(f" {fraction:>7.1%}")
            table.add_row(self._disk_name(item), _number(_size(item.size_bytes)), bar, key=key)
        self._set_status("disk", f"{title} · {len(items)} entries · {_size(total)}")

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "disk-table" and not self.quick_bloat:
            item = self.disk_items.get(event.row_key.value)
            if item is not None and item.kind == "directory":
                self.disk_path = item.path
                self._start_disk_scan()

    def action_up(self) -> None:
        if self.active_tab == "disk":
            if self.quick_bloat:
                self.quick_bloat = False
            elif self.disk_path == self.disk_path.parent:
                return
            else:
                self.disk_path = self.disk_path.parent
            self._start_disk_scan()

    def action_quick_bloat(self) -> None:
        if self.active_tab == "disk":
            self.quick_bloat = not self.quick_bloat
            self._start_disk_scan()

    def action_rescan(self) -> None:
        if self.active_tab == "dev" and not self.cleaning:
            self._start_dev_scan()
        elif self.active_tab == "disk":
            self._start_disk_scan()

    def _poll(self) -> None:
        if not self.sampling_system:
            self.sampling_system = True
            self._sample_system(self.disk_path)
        if (self.active_tab == "ram" and not isinstance(self.screen, ModalScreen)
                and not self.process_action_running and not self.sampling_processes):
            self.sampling_processes = True
            if not self.process_items:
                self._set_status("ram", "Sampling processes…")
            self._sample_processes()

    @work(thread=True, group="system-sample")
    def _sample_system(self, path: Path) -> None:
        try:
            memory = psutil.virtual_memory()
            try:
                free = f"{psutil.disk_usage(str(path)).free / GB:,.1f}"
            except OSError:
                free = "—"
            cpu = psutil.cpu_percent()
            strip = f"CPU {cpu:5.1f}% · RAM {memory.used / GB:,.1f} / {memory.total / GB:,.1f} GB · SSD FREE {free} GB"
        except (OSError, psutil.Error):
            strip = "System metrics unavailable"
        self.call_from_thread(self._show_system, strip)

    def _show_system(self, strip: str) -> None:
        self.sampling_system = False
        status = self.dashboard.query_one_optional("#system-status", Static)
        if status is not None and status.content != strip:
            status.update(strip)

    @work(thread=True, group="process-sample")
    def _sample_processes(self) -> None:
        worker = get_current_worker()
        try:
            items = processes.snapshot_processes(include_cmdline=False, cancelled=lambda: worker.is_cancelled)
        except (OSError, psutil.Error) as error:
            denied = isinstance(error, psutil.AccessDenied)
            message = "Process inspection requires permission" if denied else str(error)
            if not worker.is_cancelled:
                self.call_from_thread(self._show_process_sample, None, message, denied, worker)
        else:
            if not worker.is_cancelled:
                self.call_from_thread(self._show_process_sample, items, worker=worker)

    def _show_process_sample(self, items: list[processes.ProcessInfo] | None,
                             error: str = "", denied: bool = False, worker: Worker | None = None) -> None:
        if worker is not None and worker.is_cancelled:
            return
        self.sampling_processes = False
        if (not self.is_running or isinstance(self.screen, ModalScreen) or self.active_tab != "ram"
                or self.process_action_running):
            return
        if items is None:
            self._set_status("ram", error)
            if denied:
                self.notify(error, severity="warning")
            return
        previous = self.process_items
        self.process_items = {f"{item.pid}:{item.create_time}": item for item in items}
        self._show_processes(previous)

    def _show_processes(self, previous: dict[str, processes.ProcessInfo] | None = None) -> None:
        table = self._table("ram")
        cursor = self._current_key(table)
        offset = table.scroll_offset
        cursor_row = table.cursor_row
        ordered = sorted(self.process_items.items(), key=lambda pair: (-(pair[1].rss_mb or 0), pair[1].pid))
        with self.batch_update():
            shown = {}
            for key, item in ordered:
                if self.process_filter == 1 and not item.is_orphaned_or_zombie_dev:
                    continue
                if self.process_filter == 2 and not item.is_memory_hog:
                    continue
                shown[key] = len(shown)
                if previous is not None and item == previous.get(key) and key in table.rows:
                    continue
                flags = ", ".join(flag for enabled, flag in (
                    (item.is_orphaned_or_zombie_dev, "Dev orphan/zombie"), (item.is_memory_hog, "High RAM"),
                ) if enabled)
                cells = (
                    _number(str(item.pid)), _fit(item.name, 22),
                    _number(f"{item.rss_mb:,.1f}" if item.rss_mb is not None else "—"),
                    _number(f"{item.cpu_pct:.1f}" if item.cpu_pct is not None else "—"),
                    _fit(item.status, 11), _fit(", ".join(map(str, item.listening_ports))
                                            if item.listening_ports is not None else "—", 9),
                    _fit(flags, 13),
                )
                if key in table.rows:
                    for column, old_cell, value in zip(table.columns, table.get_row(key), cells):
                        if old_cell != value:
                            table.update_cell(key, column, value)
                else:
                    table.add_row(*cells, key=key)
            for old in list(table.rows):
                if old.value not in shown:
                    table.remove_row(old)
            if table.row_count:
                if any(table.get_row_index(key) != rank for key, rank in shown.items()):
                    ranks_by_pid = {self.process_items[key].pid: rank for key, rank in shown.items()}
                    table.sort("pid", key=lambda value: ranks_by_pid[int(value.plain)])
                row = table.get_row_index(cursor) if cursor in shown else min(cursor_row, table.row_count - 1)
                table.move_cursor(row=row, animate=False, scroll=False)
                table.scroll_to(offset.x, offset.y, animate=False, force=True)
        self._set_status("ram", f"{FILTERS[self.process_filter]} · {table.row_count} processes")

    def action_filter_processes(self) -> None:
        if self.active_tab == "ram":
            self.process_filter = (self.process_filter + 1) % len(FILTERS)
            self._show_processes()

    def _focused_process(self) -> processes.ProcessInfo | None:
        if self.active_tab == "ram" and not self.process_action_running and not self.cleaning:
            key = self._current_key(self._table("ram"))
            if key is not None:
                return self.process_items.get(key)
        return None

    def action_kill_process(self) -> None:
        item = self._focused_process()
        if item is not None:
            self.push_screen(DecisionScreen("TERMINATE PROCESS", f"{item.name} · PID {item.pid}",
                                            danger=True),
                             lambda choice: self._start_process_action(item, "terminate")
                             if choice == "confirm" else None)

    def action_freeze_process(self) -> None:
        item = self._focused_process()
        if item is not None:
            self._start_process_action(item, "resume" if item.status == psutil.STATUS_STOPPED else "suspend")

    def action_whitelist_process(self) -> None:
        item = self._focused_process()
        if item is not None:
            self._start_process_action(item, "whitelist")

    def _start_process_action(self, item: processes.ProcessInfo, action: str) -> None:
        self.process_action_running = True
        self._run_process_action(item, action)

    @work(thread=True, group="process-action")
    def _run_process_action(self, item: processes.ProcessInfo, action: str) -> None:
        try:
            if action == "whitelist":
                processes.add_to_whitelist(item.name, self.whitelist_path)
            else:
                operation = {"suspend": processes.suspend, "resume": processes.resume,
                             "terminate": processes.terminate}[action]
                operation(item, whitelist_path=self.whitelist_path)
        except psutil.AccessDenied:
            self.call_from_thread(self._process_action_done, f"Permission required for PID {item.pid}", True)
        except psutil.NoSuchProcess:
            self.call_from_thread(self._process_action_done, f"PID {item.pid} is no longer available", True)
        except (OSError, ValueError, psutil.Error) as error:
            self.call_from_thread(self._process_action_done, str(error), True)
        else:
            label = {"suspend": "Suspended", "resume": "Resumed",
                     "terminate": "Termination requested for", "whitelist": "Whitelisted"}[action]
            self.call_from_thread(self._process_action_done, f"{label} {item.name}", False)

    def _process_action_done(self, message: str, failed: bool) -> None:
        self.process_action_running = False
        self.notify(message, severity="error" if failed else "information")
        self._poll()
