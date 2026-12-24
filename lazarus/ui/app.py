"""Responsive Tkinter GUI for Lazarus — matte monochrome engineering minimalism."""

from collections import deque
import datetime
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox, ttk

from ..checkpoint import clear_checkpoint, load_disk_checkpoint, load_phone_checkpoint
from ..classify import empty_counts, top_folder_to_metric_bucket
from ..constants import ALL_KNOWN_EXTS, MIN_FREE_SPACE_BYTES, VERSION
from ..devices import list_all_sources, list_fast_local_sources
from ..disk_engine import run_disk_worker
from ..phone_engine import process_phone_file, run_phone_worker, run_win_mtp_worker
from ..utils import (
    apply_win_dark_titlebar,
    atomic_write_text,
    clean_linux_subproc_env,
    format_size,
    get_windows_logical_bitmask,
    is_admin,
    is_same_or_nested_storage,
    is_same_storage,
    pick_safe_default_output_dir,
    relaunch_as_admin,
)
from ..wpd import get_wpd_errors
from .theme import THEME_LABELS, THEME_ORDER, THEMES

MAX_TREE_ROWS = 5000
MAX_RECOVERED_MEMORY = 25000


def _pick_font(candidates: tuple, fallback: str) -> str:
    try:
        avail = {f.lower(): f for f in tkfont.families()}
        for name in candidates:
            if name.lower() in avail:
                return avail[name.lower()]
    except Exception:
        pass
    return fallback


class LazarusApp:
    """Offline data recovery desktop UI with matte monochrome design & coalesced rendering."""

    def __init__(self, root: tk.Tk):
        self.root = root
        self._theme_mode = "dark"
        self._apply_theme_tokens("dark")

        self.root.title(f"Лазарь v{VERSION} — локальное восстановление данных")
        self.root.geometry("1060x740")
        self.root.minsize(920, 620)
        self.root.configure(bg=self.BG_CANVAS)

        if sys.platform.startswith("win"):
            self.mono_font = _pick_font(("JetBrains Mono", "IBM Plex Mono", "Cascadia Mono", "Consolas"), "Consolas")
            self.sans_font = _pick_font(("Inter", "Onest", "Segoe UI"), "Segoe UI")
        elif sys.platform == "darwin":
            self.mono_font = _pick_font(("JetBrains Mono", "IBM Plex Mono", "SF Mono", "Menlo"), "Menlo")
            self.sans_font = _pick_font(("Inter", "Onest", "SF Pro Text", "Helvetica Neue"), "Helvetica Neue")
        else:
            self.mono_font = _pick_font(
                ("JetBrains Mono", "IBM Plex Mono", "Fira Code", "DejaVu Sans Mono", "Liberation Mono"),
                "DejaVu Sans Mono",
            )
            self.sans_font = _pick_font(("Inter", "Onest", "Noto Sans", "DejaVu Sans"), "DejaVu Sans")

        self._is_elevated = is_admin()
        self.sources = []
        self._manual_sources = []
        self.selected_source = None
        self._active_screen = "home"
        self._filters_open = False
        self._last_drive_mask = get_windows_logical_bitmask()
        self._refresh_lock = threading.Lock()
        self._refresh_in_flight = False
        self._refresh_gen = 0
        self._last_sources_sig = None

        # Thread-safe scan state
        self._state_lock = threading.Lock()
        self.stop_flag = threading.Event()
        self.pause_event = threading.Event()
        self.is_scanning = False
        self.worker_thread = None
        self.found_count = 0
        self.recovered_bytes = 0
        self.skipped_broken = 0
        self.file_seq = 0
        self.counts = empty_counts()

        # Cached dir creation + throttled disk space checks
        self._created_dirs = set()
        self._last_space_check_ts = -10.0
        self._last_free_bytes = 1024 ** 4
        self._chip_traces = []

        # Coalesced UI slots (16 Hz pump — zero queue flooding)
        self._ui_slot_lock = threading.Lock()
        self._pending_progress = None
        self._metrics_dirty = False
        self._pending_rows = deque()
        self._ui_actions = queue.Queue()
        self._open_btn_active = False

        # Treeview state (O(1) row counting)
        self._recovered_items = deque(maxlen=MAX_RECOVERED_MEMORY)
        self._iid_to_path = {}
        self._tree_row_count = 0
        self._row_index = 0
        self._active_filter_cat = "Все"
        self._rebuild_gen = 0
        self._progress_pct = 0.0
        self._pb_track = None
        self._pb_fill = None
        self._pb_last_w = -1
        self._pb_last_fill = -1

        self._init_vars()
        self._set_custom_icon()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close)
        apply_win_dark_titlebar(self.root, dark=True)

        self.root.after(60, self._ui_tick)
        self.root.after(20, self._on_first_paint)
        self.root.after(3000, self._schedule_silent_hotplug_watch)

    def _apply_theme_tokens(self, mode: str):
        self._theme_mode = mode if mode in THEMES else "dark"
        for k, v in THEMES[self._theme_mode].items():
            setattr(self, k, v)

    def _init_vars(self):
        self.out_var = tk.StringVar(value=pick_safe_default_output_dir())
        self.status_var = tk.StringVar(value="Готов к восстановлению")
        self.pct_var = tk.StringVar(value="0%")
        self.summary_var = tk.StringVar(value="НАЙДЕНО: 0")
        self.home_status_var = tk.StringVar(value="поиск носителей...")
        self.ws_title_var = tk.StringVar(value="")

        self.opt_photos = tk.BooleanVar(value=True)
        self.opt_videos = tk.BooleanVar(value=True)
        self.opt_docs = tk.BooleanVar(value=True)
        self.opt_archives = tk.BooleanVar(value=True)
        self.opt_audio = tk.BooleanVar(value=True)
        self.opt_deep = tk.BooleanVar(value=True)
        self.opt_partials = tk.BooleanVar(value=True)

        self.opt_zone_messengers = tk.BooleanVar(value=True)
        self.opt_zone_camera = tk.BooleanVar(value=True)
        self.opt_zone_media = tk.BooleanVar(value=True)
        self.opt_zone_other_android = tk.BooleanVar(value=True)

    # ---------- THREAD-SAFE WORKER -> UI BRIDGE ----------

    def post_progress(self, pct: float, text: str):
        with self._ui_slot_lock:
            self._pending_progress = (max(0.0, min(100.0, float(pct))), str(text))

    def post_action(self, fn, *args, **kwargs):
        self._ui_actions.put((fn, args, kwargs))

    def post_finish(self, scanned: int, completed_cleanly: bool, reason: str = ""):
        self.post_action(self._finish_scan, scanned, completed_cleanly, reason)

    def inc_skipped_broken(self):
        with self._state_lock:
            self.skipped_broken += 1

    def get_metrics_snapshot(self):
        with self._state_lock:
            return dict(self.counts), self.found_count, self.recovered_bytes, self.file_seq

    def seed_existing_metrics(self, counts: dict, total_count: int, total_bytes: int, rows: list):
        with self._state_lock:
            self.counts = dict(counts)
            self.found_count = total_count
            self.recovered_bytes = total_bytes
        with self._ui_slot_lock:
            self._metrics_dirty = True
            for r in rows[:2000]:
                self._pending_rows.append(r)

    def record_found(self, out_dir: str, dest_path: str, ext_upper: str, fsize: int, metric_bucket: str):
        with self._state_lock:
            self.found_count += 1
            self.recovered_bytes += int(fsize or 0)
            bucket = metric_bucket
            if bucket in self.counts:
                self.counts[bucket] += 1
            else:
                mapped = top_folder_to_metric_bucket(bucket)
                if mapped and mapped in self.counts:
                    self.counts[mapped] += 1
                    bucket = mapped
        rel_folder = os.path.relpath(os.path.dirname(dest_path), out_dir)
        row = (dest_path, rel_folder, os.path.basename(dest_path), format_size(fsize), bucket)
        with self._ui_slot_lock:
            self._metrics_dirty = True
            self._pending_rows.append(row)

    def process_phone_file(self, *args, **kwargs):
        return process_phone_file(self, *args, **kwargs)

    def _ui_tick(self):
        """Coalesced 16 Hz UI frame pump — smooth rendering at any file rate."""
        try:
            prog = None
            dirty_metrics = False
            batch_rows = []
            with self._ui_slot_lock:
                prog = self._pending_progress
                self._pending_progress = None
                dirty_metrics = self._metrics_dirty
                self._metrics_dirty = False
                for _ in range(50):
                    if not self._pending_rows:
                        break
                    batch_rows.append(self._pending_rows.popleft())

            if prog is not None:
                pct, txt = prog
                self._progress_pct = pct
                self.pct_var.set(f"{pct:.0f}%")
                self.status_var.set(txt)
                self._draw_progress_bar()

            if dirty_metrics:
                self._refresh_metrics_label()

            if batch_rows:
                for row in batch_rows:
                    self._add_row(*row)

            for _ in range(16):
                try:
                    fn, args, kwargs = self._ui_actions.get_nowait()
                except queue.Empty:
                    break
                try:
                    fn(*args, **kwargs)
                except Exception:
                    pass
        finally:
            try:
                if self.root.winfo_exists():
                    self.root.after(60, self._ui_tick)
            except Exception:
                pass

    # ---------- STARTUP & THEME ----------

    def _on_first_paint(self):
        fast = list_fast_local_sources()
        if fast:
            self._apply_sources(fast, is_partial=True)
        self.refresh_sources_async(silent=bool(fast))

    def _set_custom_icon(self):
        """Draw crisp 32x32 matte monochrome Lazarus sector-recovery icon."""
        try:
            ico = tk.PhotoImage(width=32, height=32)
            bg = "#131416"
            brd = "#2B2E33"
            fg = "#F2F2F4"
            muted = "#686C74"
            ico.put(bg, to=(0, 0, 32, 32))
            ico.put(brd, to=(0, 0, 32, 2))
            ico.put(brd, to=(0, 30, 32, 32))
            ico.put(brd, to=(0, 0, 2, 32))
            ico.put(brd, to=(30, 0, 32, 32))
            # Geometric L
            ico.put(fg, to=(7, 7, 12, 25))
            ico.put(fg, to=(7, 20, 25, 25))
            # Detached sector outline + rising recovered block
            ico.put(muted, to=(14, 13, 19, 18))
            ico.put(bg, to=(15, 14, 18, 17))
            ico.put(fg, to=(19, 7, 25, 13))
            self.root.iconphoto(True, ico)
            self._app_icon = ico
        except Exception:
            pass

    def _toggle_theme(self):
        if self.is_scanning:
            messagebox.showinfo("Лазарь", "Переключение темы доступно после остановки сканирования.")
            return
        self._unbind_home_wheel()
        self._rebuild_gen += 1
        for var, tid in self._chip_traces:
            try:
                var.trace_remove("write", tid)
            except Exception:
                pass
        self._chip_traces.clear()

        idx = THEME_ORDER.index(self._theme_mode) if self._theme_mode in THEME_ORDER else 0
        next_mode = THEME_ORDER[(idx + 1) % len(THEME_ORDER)]
        was_screen = self._active_screen
        was_filters = self._filters_open
        was_src = self.selected_source
        was_done_visible = bool(getattr(self, "done_banner", None) and self.done_banner.winfo_ismapped())
        was_done_text = self.done_label.cget("text") if getattr(self, "done_label", None) else ""

        self._apply_theme_tokens(next_mode)
        self.root.configure(bg=self.BG_CANVAS)
        apply_win_dark_titlebar(self.root, dark=(next_mode == "dark"))

        if hasattr(self, "shell") and self.shell.winfo_exists():
            self.shell.destroy()

        self._filters_open = False
        self._pb_track = None
        self._pb_fill = None
        self._pb_last_w = -1
        self._pb_last_fill = -1
        self._open_btn_active = False

        self._build_ui()
        self._last_sources_sig = None
        self._render_device_cards()

        if was_screen == "workspace" and was_src is not None:
            self._open_workspace(was_src, reset_results=False)
            if was_filters:
                self._toggle_filters()
            if was_done_visible and was_done_text:
                self.done_label.config(text=was_done_text)
                self.done_banner.pack(fill=tk.X, pady=(0, 14), before=self.setup_card)
            self._select_result_filter(self._active_filter_cat)
            self._refresh_metrics_label()
            self._draw_progress_bar(force=True)

    # ---------- WIDGET BUILDERS ----------

    def _make_btn(self, parent, text, command, variant="secondary", padx=14, pady=7):
        if variant == "primary":
            bg, fg, border = self.ACCENT_BG, self.ACCENT_FG, self.ACCENT_BG
            hbg, hfg, hbrd = self.ACCENT_HOVER, self.ACCENT_FG, self.ACCENT_HOVER
            font = (self.mono_font, 9, "bold")
        elif variant == "danger":
            bg, fg, border = self.DANGER_BG, self.DANGER_FG, self.DANGER_BORDER
            hbg, hfg, hbrd = self.DANGER_HOVER_BG, self.DANGER_HOVER_FG, self.DANGER_HOVER_BORDER
            font = (self.mono_font, 9, "bold")
        elif variant == "ghost":
            bg, fg, border = self.BG_SUBTLE, self.TEXT_SECONDARY, self.BORDER_DEFAULT
            hbg, hfg, hbrd = self.BG_ELEVATED, self.TEXT_PRIMARY, self.BORDER_STRONG
            font = (self.mono_font, 8, "bold")
        else:
            bg, fg, border = self.BG_SURFACE, self.TEXT_PRIMARY, self.BORDER_DEFAULT
            hbg, hfg, hbrd = self.BG_ELEVATED, self.TEXT_PRIMARY, self.BORDER_STRONG
            font = (self.mono_font, 9)

        wrap = tk.Frame(parent, bg=border, padx=1, pady=1)
        btn = tk.Button(
            wrap, text=text, command=command,
            bg=bg, fg=fg, activebackground=hbg, activeforeground=hfg,
            disabledforeground=self.DISABLED_FG, relief="flat", bd=0,
            highlightthickness=0, font=font, padx=padx, pady=pady, cursor="hand2",
        )
        btn.pack(fill=tk.BOTH, expand=True)
        btn._wrap = wrap
        btn._cfg_normal = (bg, fg, border)
        btn._cfg_hover = (hbg, hfg, hbrd)
        btn._cfg_disabled = (self.DISABLED_BG, self.DISABLED_FG, self.DISABLED_BORDER)
        btn._is_enabled = True

        def _enter(_e):
            if btn._is_enabled:
                btn.config(bg=btn._cfg_hover[0], fg=btn._cfg_hover[1])
                wrap.config(bg=btn._cfg_hover[2])

        def _leave(_e):
            if btn._is_enabled:
                btn.config(bg=btn._cfg_normal[0], fg=btn._cfg_normal[1])
                wrap.config(bg=btn._cfg_normal[2])

        btn.bind("<Enter>", _enter)
        btn.bind("<Leave>", _leave)
        return wrap, btn

    def _set_btn_enabled(self, btn, enabled: bool):
        if getattr(btn, "_is_enabled", None) is enabled:
            return
        btn._is_enabled = enabled
        bg, fg, brd = btn._cfg_normal if enabled else btn._cfg_disabled
        btn.config(state=tk.NORMAL if enabled else tk.DISABLED, bg=bg, fg=fg, cursor="hand2" if enabled else "arrow")
        if hasattr(btn, "_wrap"):
            btn._wrap.config(bg=brd)

    def _make_toggle_chip(self, parent, text, var):
        wrap = tk.Frame(parent, bg=self.BORDER_DEFAULT, padx=1, pady=1)
        lbl = tk.Label(wrap, text=text, font=(self.mono_font, 8), padx=10, pady=4, cursor="hand2")
        lbl.pack()

        def _sync(*_):
            if not wrap.winfo_exists() or not lbl.winfo_exists():
                return
            if var.get():
                wrap.config(bg=self.BORDER_STRONG)
                lbl.config(bg=self.ACCENT_BG, fg=self.ACCENT_FG, text=f"[x] {text}")
            else:
                wrap.config(bg=self.BORDER_DEFAULT)
                lbl.config(bg=self.BG_SURFACE, fg=self.TEXT_MUTED, text=f"[ ] {text}")

        def _toggle(_e=None):
            if not self.is_scanning:
                var.set(not var.get())

        lbl.bind("<Button-1>", _toggle)
        wrap.bind("<Button-1>", _toggle)
        tid = var.trace_add("write", _sync)
        self._chip_traces.append((var, tid))
        _sync()
        return wrap

    # ---------- MAIN UI LAYOUT ----------

    def _build_ui(self):
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")

        style.configure(
            "Lazarus.Treeview",
            background=self.BG_SURFACE, foreground=self.TEXT_PRIMARY, fieldbackground=self.BG_SURFACE,
            bordercolor=self.BORDER_DEFAULT, borderwidth=0, rowheight=30, font=(self.mono_font, 9),
        )
        style.configure(
            "Lazarus.Treeview.Heading",
            background=self.BG_SUBTLE, foreground=self.TEXT_MUTED, relief="flat",
            borderwidth=0, padding=(12, 8), font=(self.mono_font, 8, "bold"),
        )
        style.map(
            "Lazarus.Treeview.Heading",
            background=[("active", self.BG_ELEVATED), ("pressed", self.BG_ELEVATED)],
            foreground=[("active", self.TEXT_PRIMARY), ("pressed", self.TEXT_PRIMARY)],
        )
        style.map(
            "Lazarus.Treeview",
            background=[("selected", self.ACCENT_BG)],
            foreground=[("selected", self.ACCENT_FG)],
        )
        style.configure(
            "Lazarus.Vertical.TScrollbar",
            background=self.BORDER_DEFAULT, troughcolor=self.BG_CANVAS, bordercolor=self.BG_CANVAS,
            arrowcolor=self.TEXT_MUTED, relief="flat",
        )

        self.shell = tk.Frame(self.root, bg=self.BG_CANVAS)
        self.shell.pack(fill=tk.BOTH, expand=True)

        # Signature 42px Terminal Status Bar (full width, 1px subtle divider)
        status_bar = tk.Frame(self.shell, bg=self.BG_SUBTLE, height=42, padx=22)
        status_bar.pack(fill=tk.X)
        status_bar.pack_propagate(False)

        left_bar = tk.Frame(status_bar, bg=self.BG_SUBTLE)
        left_bar.pack(side=tk.LEFT, fill=tk.Y)

        dots = tk.Canvas(left_bar, width=48, height=16, bg=self.BG_SUBTLE, highlightthickness=0, bd=0)
        dots.pack(side=tk.LEFT, pady=13)
        dots.create_oval(2, 4, 10, 12, fill=self.DOT_1, outline="")
        dots.create_oval(16, 4, 24, 12, fill=self.DOT_2, outline="")
        dots.create_oval(30, 4, 38, 12, fill=self.DOT_3, outline="")

        tk.Label(
            left_bar, text="~/lazarus", bg=self.BG_SUBTLE, fg=self.TEXT_SECONDARY,
            font=(self.mono_font, 9, "bold"),
        ).pack(side=tk.LEFT, padx=(6, 0))
        tk.Label(
            left_bar, text=f"v{VERSION}", bg=self.BG_SUBTLE, fg=self.TEXT_MUTED,
            font=(self.mono_font, 8),
        ).pack(side=tk.LEFT, padx=(10, 0))

        right_bar = tk.Frame(status_bar, bg=self.BG_SUBTLE)
        right_bar.pack(side=tk.RIGHT, fill=tk.Y)

        theme_w, _ = self._make_btn(
            right_bar, THEME_LABELS.get(self._theme_mode, "◐ DARK"), self._toggle_theme,
            variant="ghost", padx=9, pady=2,
        )
        theme_w.pack(side=tk.RIGHT, pady=8)

        if sys.platform.startswith("win") and not self._is_elevated:
            adm_w, _ = self._make_btn(
                right_bar, "АДМИН", self._on_request_admin, variant="ghost", padx=9, pady=2
            )
            adm_w.pack(side=tk.RIGHT, padx=(0, 8), pady=8)

        tk.Label(
            right_bar, text="LOCAL-FIRST  /  OFFLINE  /  READ-ONLY",
            bg=self.BG_SUBTLE, fg=self.TEXT_MUTED, font=(self.mono_font, 8),
        ).pack(side=tk.RIGHT, padx=(0, 14))

        tk.Frame(self.shell, bg=self.BORDER_SUBTLE, height=1).pack(fill=tk.X)

        # Main padded canvas area
        body = tk.Frame(self.shell, bg=self.BG_CANVAS, padx=28, pady=22)
        body.pack(fill=tk.BOTH, expand=True)

        self.screen_container = tk.Frame(body, bg=self.BG_CANVAS)
        self.screen_container.pack(fill=tk.BOTH, expand=True)

        self._build_home_screen()
        self._build_workspace_screen()
        self._show_home_screen()

    def _unbind_home_wheel(self, _e=None):
        try:
            self.root.unbind_all("<MouseWheel>")
            self.root.unbind_all("<Button-4>")
            self.root.unbind_all("<Button-5>")
        except Exception:
            pass

    def _build_home_screen(self):
        self.home_frame = tk.Frame(self.screen_container, bg=self.BG_CANVAS)

        # Clean editorial header block
        header = tk.Frame(self.home_frame, bg=self.BG_CANVAS)
        header.pack(fill=tk.X, pady=(0, 18))

        title_row = tk.Frame(header, bg=self.BG_CANVAS)
        title_row.pack(fill=tk.X)
        tk.Label(
            title_row, text="ЛАЗАРЬ_", bg=self.BG_CANVAS, fg=self.TEXT_PRIMARY,
            font=(self.mono_font, 20, "bold"),
        ).pack(side=tk.LEFT)
        tk.Label(
            title_row, textvariable=self.home_status_var, bg=self.BG_CANVAS, fg=self.TEXT_MUTED,
            font=(self.mono_font, 9),
        ).pack(side=tk.RIGHT, pady=(6, 0))

        tk.Label(
            header,
            text="$ автономное восстановление удалённых файлов с дисков, флешек и Android (MTP)",
            bg=self.BG_CANVAS, fg=self.TEXT_SECONDARY, font=(self.sans_font, 10), anchor="w",
        ).pack(fill=tk.X, pady=(4, 0))

        # Section divider `// носители`
        sec_row = tk.Frame(self.home_frame, bg=self.BG_CANVAS)
        sec_row.pack(fill=tk.X, pady=(0, 10))
        tk.Label(
            sec_row, text="// НОСИТЕЛИ", bg=self.BG_CANVAS, fg=self.TEXT_MUTED,
            font=(self.mono_font, 8, "bold"),
        ).pack(side=tk.LEFT)
        tk.Frame(sec_row, bg=self.BORDER_SUBTLE, height=1).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(12, 0), pady=6)

        cards_outer = tk.Frame(self.home_frame, bg=self.BG_CANVAS)
        cards_outer.pack(fill=tk.BOTH, expand=True)

        self.cards_canvas = tk.Canvas(cards_outer, bg=self.BG_CANVAS, highlightthickness=0, bd=0)
        cards_sb = ttk.Scrollbar(cards_outer, orient="vertical", command=self.cards_canvas.yview, style="Lazarus.Vertical.TScrollbar")
        self.cards_canvas.configure(yscrollcommand=cards_sb.set)
        self.cards_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        cards_sb.pack(side=tk.RIGHT, fill=tk.Y)

        self.cards_inner = tk.Frame(self.cards_canvas, bg=self.BG_CANVAS)
        self.cards_win_id = self.cards_canvas.create_window((0, 0), window=self.cards_inner, anchor="nw")

        self.cards_inner.bind("<Configure>", lambda _e: self.cards_canvas.configure(scrollregion=self.cards_canvas.bbox("all")))
        self.cards_canvas.bind("<Configure>", lambda e: self.cards_canvas.itemconfigure(self.cards_win_id, width=e.width))

        def _on_wheel(e):
            if self._active_screen != "home":
                return
            try:
                if getattr(e, "num", None) == 4:
                    delta = -3
                elif getattr(e, "num", None) == 5:
                    delta = 3
                elif getattr(e, "delta", 0):
                    delta = -1 * int(e.delta / 120) if abs(e.delta) >= 120 else (-1 if e.delta > 0 else 1)
                else:
                    delta = 0
                if delta:
                    self.cards_canvas.yview_scroll(delta, "units")
            except Exception:
                pass

        def _bind_wheel(_e=None):
            if self._active_screen == "home":
                self.root.bind_all("<MouseWheel>", _on_wheel)
                self.root.bind_all("<Button-4>", _on_wheel)
                self.root.bind_all("<Button-5>", _on_wheel)

        self.cards_canvas.bind("<Enter>", _bind_wheel)
        self.cards_canvas.bind("<Leave>", self._unbind_home_wheel)

        tk.Frame(self.home_frame, bg=self.BORDER_SUBTLE, height=1).pack(fill=tk.X, pady=(14, 14))
        bottom_bar = tk.Frame(self.home_frame, bg=self.BG_CANVAS)
        bottom_bar.pack(fill=tk.X)

        ref_w, _ = self._make_btn(bottom_bar, "↻ ОБНОВИТЬ СПИСОК", self.refresh_sources_async, variant="primary", padx=14, pady=7)
        ref_w.pack(side=tk.LEFT, padx=(0, 8))
        fld_w, _ = self._make_btn(bottom_bar, "./ВЫБРАТЬ ПАПКУ", self.pick_phone_folder, padx=14, pady=7)
        fld_w.pack(side=tk.LEFT, padx=(0, 8))
        img_w, _ = self._make_btn(bottom_bar, "./ОБРАЗ ДИСКА", self.pick_image_file, padx=14, pady=7)
        img_w.pack(side=tk.LEFT)

        tk.Label(
            bottom_bar, text="0x00 // EOF", bg=self.BG_CANVAS, fg=self.TEXT_MUTED,
            font=(self.mono_font, 8),
        ).pack(side=tk.RIGHT, pady=(6, 0))

    def _source_visual_meta(self, src: dict):
        kind = src.get("kind", "disk")
        lbl = src.get("label", "")
        size_val = int(src.get("size") or 0)
        fs = (src.get("fs") or "").upper()

        if kind == "win_mtp":
            title = src.get("mtp_name") or lbl.replace("[Телефон Android / MTP]", "").strip() or "Телефон Android"
            return "MTP", True, title, "Windows WPD · фото, видео, скриншоты, кэш мессенджеров"
        if kind == "phone":
            raw_name = os.path.basename(src.get("device", "")) or lbl
            if fs == "MTP":
                clean_mtp = re.sub(r"^(?:mtp|gphoto2):host=", "", raw_name, flags=re.IGNORECASE)
                parts = [p for p in clean_mtp.split("_") if p]
                title = " ".join(parts[:-1]) if (len(parts) >= 3 and len(parts[-1]) >= 10 and any(c.isdigit() for c in parts[-1])) else (clean_mtp.replace("_", " ").strip() or raw_name)
                return "MTP", True, title, "Android MTP (D-Bus) · фото, видео, скриншоты, кэш мессенджеров"
            if fs == "IOS_BACKUP":
                return "IOS", True, raw_name, "Локальная резервная копия iPhone"
            if fs == "HISUITE_BACKUP":
                return "BACKUP", True, raw_name, "Локальная резервная копия Huawei HiSuite"
            return "DIR", False, raw_name, "Выбранная папка или локальная копия"
        if src.get("is_usb"):
            clean = re.sub(r"^\[[^\]]+\]\s*", "", lbl)
            sub = " · ".join(p for p in [format_size(size_val) if size_val else "", fs, "корзина + глубокий поиск"] if p)
            return "USB", True, clean, sub
        clean = re.sub(r"^\[[^\]]+\]\s*", "", lbl)
        badge = "SSD" if src.get("is_ssd") else "DISK"
        sub = " · ".join(p for p in [format_size(size_val) if size_val else "", fs, "корзина + NTFS $MFT + глубокий поиск"] if p)
        return badge, False, clean, sub

    def _render_device_cards(self):
        sig = tuple((s.get("kind"), s.get("device"), s.get("label")) for s in self.sources)
        if sig == self._last_sources_sig:
            return
        self._last_sources_sig = sig

        for w in self.cards_inner.winfo_children():
            w.destroy()

        if not self.sources:
            empty = tk.Frame(
                self.cards_inner, bg=self.BG_SURFACE, highlightbackground=self.BORDER_DEFAULT,
                highlightthickness=1, padx=24, pady=28,
            )
            empty.pack(fill=tk.X, pady=6)
            tk.Label(empty, text="[0] НОСИТЕЛИ НЕ НАЙДЕНЫ", bg=self.BG_SURFACE, fg=self.TEXT_PRIMARY, font=(self.mono_font, 10, "bold")).pack(anchor="w")
            tk.Label(
                empty,
                text="Подключите телефон (разблокируйте экран и выберите «Передача файлов») или флешку, затем нажмите «ОБНОВИТЬ СПИСОК».",
                bg=self.BG_SURFACE, fg=self.TEXT_SECONDARY, font=(self.sans_font, 9), wraplength=780, justify="left",
            ).pack(anchor="w", pady=(8, 0))
            return

        for idx_s, src in enumerate(self.sources):
            badge_txt, is_accent_badge, title, subtitle = self._source_visual_meta(src)
            card = tk.Frame(
                self.cards_inner, bg=self.BG_SURFACE, highlightbackground=self.BORDER_DEFAULT,
                highlightthickness=1, padx=16, pady=13, cursor="hand2",
            )
            card.pack(fill=tk.X, pady=(0, 8))

            row = tk.Frame(card, bg=self.BG_SURFACE, cursor="hand2")
            row.pack(fill=tk.X)

            idx_lbl = tk.Label(
                row, text=f"{idx_s + 1:02d}", bg=self.BG_SURFACE, fg=self.TEXT_MUTED,
                font=(self.mono_font, 8), width=3, anchor="w", cursor="hand2",
            )
            idx_lbl.pack(side=tk.LEFT, padx=(0, 6))

            badge_bg = self.ACCENT_BG if is_accent_badge else self.BG_ELEVATED
            badge_fg = self.ACCENT_FG if is_accent_badge else self.TEXT_SECONDARY
            badge_brd = self.ACCENT_BG if is_accent_badge else self.BORDER_DEFAULT
            badge_wrap = tk.Frame(row, bg=badge_brd, padx=1, pady=1, cursor="hand2")
            badge_wrap.pack(side=tk.LEFT, padx=(0, 14))
            badge = tk.Label(
                badge_wrap, text=badge_txt, bg=badge_bg, fg=badge_fg,
                font=(self.mono_font, 8, "bold"), width=7, pady=4, cursor="hand2",
            )
            badge.pack()

            text_col = tk.Frame(row, bg=self.BG_SURFACE, cursor="hand2")
            text_col.pack(side=tk.LEFT, fill=tk.X, expand=True)
            t_lbl = tk.Label(text_col, text=title, bg=self.BG_SURFACE, fg=self.TEXT_PRIMARY, font=(self.mono_font, 10, "bold"), anchor="w", cursor="hand2")
            t_lbl.pack(fill=tk.X)
            s_lbl = tk.Label(text_col, text=subtitle, bg=self.BG_SURFACE, fg=self.TEXT_SECONDARY, font=(self.sans_font, 9), anchor="w", cursor="hand2")
            s_lbl.pack(fill=tk.X, pady=(2, 0))

            arrow = tk.Label(row, text="→", bg=self.BG_SURFACE, fg=self.TEXT_MUTED, font=(self.mono_font, 12), cursor="hand2")
            arrow.pack(side=tk.RIGHT, padx=(10, 2))

            self._bind_card_events(card, row, idx_lbl, text_col, t_lbl, s_lbl, arrow, badge_wrap, badge, src)

    def _bind_card_events(self, card, row, idx_lbl, text_col, t_lbl, s_lbl, arrow, badge_wrap, badge, src):
        def _set_hover(on: bool):
            bg = self.BG_ELEVATED if on else self.BG_SURFACE
            brd = self.BORDER_STRONG if on else self.BORDER_DEFAULT
            arr_fg = self.TEXT_PRIMARY if on else self.TEXT_MUTED
            card.config(bg=bg, highlightbackground=brd)
            row.config(bg=bg)
            idx_lbl.config(bg=bg)
            text_col.config(bg=bg)
            t_lbl.config(bg=bg)
            s_lbl.config(bg=bg)
            arrow.config(bg=bg, fg=arr_fg)

        card.bind("<Enter>", lambda _e: _set_hover(True))
        card.bind("<Leave>", lambda _e: _set_hover(False))
        for w in (card, row, idx_lbl, badge_wrap, badge, text_col, t_lbl, s_lbl, arrow):
            w.bind("<Button-1>", lambda _e, s=src: self._open_workspace(s))

    def _build_workspace_screen(self):
        self.work_frame = tk.Frame(self.screen_container, bg=self.BG_CANVAS)

        # Navigation & Selected Device Header
        nav_row = tk.Frame(self.work_frame, bg=self.BG_CANVAS)
        nav_row.pack(fill=tk.X, pady=(0, 14))

        back_w, self.back_btn = self._make_btn(nav_row, "← НОСИТЕЛИ", self._go_back_home, padx=11, pady=5)
        back_w.pack(side=tk.LEFT, padx=(0, 14))

        ws_badge_wrap = tk.Frame(nav_row, bg=self.ACCENT_BG, padx=1, pady=1)
        ws_badge_wrap.pack(side=tk.LEFT, padx=(0, 10))
        self.ws_badge = tk.Label(ws_badge_wrap, text="DISK", bg=self.ACCENT_BG, fg=self.ACCENT_FG, font=(self.mono_font, 8, "bold"), padx=9, pady=4)
        self.ws_badge.pack()

        tk.Label(nav_row, textvariable=self.ws_title_var, bg=self.BG_CANVAS, fg=self.TEXT_PRIMARY, font=(self.mono_font, 12, "bold")).pack(side=tk.LEFT)

        flt_w, self.filters_btn = self._make_btn(nav_row, "ФИЛЬТРЫ ▸", self._toggle_filters, padx=11, pady=5)
        flt_w.pack(side=tk.RIGHT)

        # Monochrome Completion Banner
        self.done_banner = tk.Frame(self.work_frame, bg=self.ACCENT_BG, highlightbackground=self.ACCENT_BG, highlightthickness=1)
        self.done_label = tk.Label(self.done_banner, text="", bg=self.ACCENT_BG, fg=self.ACCENT_FG, font=(self.mono_font, 9, "bold"), padx=14, pady=10, anchor="w")
        self.done_label.pack(side=tk.LEFT, fill=tk.X, expand=True)
        done_open_w, _ = self._make_btn(self.done_banner, "ОТКРЫТЬ ПАПКУ", self.open_output_dir, padx=12, pady=5)
        done_open_w.pack(side=tk.RIGHT, padx=12, pady=6)

        # Destination & Collapsible Filters Surface Card
        self.setup_card = tk.Frame(self.work_frame, bg=self.BG_SURFACE, highlightbackground=self.BORDER_DEFAULT, highlightthickness=1)
        self.setup_card.pack(fill=tk.X, pady=(0, 14))
        s_in = tk.Frame(self.setup_card, bg=self.BG_SURFACE, padx=16, pady=12)
        s_in.pack(fill=tk.X)

        dest_row = tk.Frame(s_in, bg=self.BG_SURFACE)
        dest_row.pack(fill=tk.X)
        tk.Label(dest_row, text="СОХРАНИТЬ В", bg=self.BG_SURFACE, fg=self.TEXT_MUTED, font=(self.mono_font, 8, "bold")).pack(side=tk.LEFT, padx=(0, 12))
        out_border = tk.Frame(dest_row, bg=self.BORDER_DEFAULT, padx=1, pady=1)
        out_border.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        tk.Entry(
            out_border, textvariable=self.out_var, bg=self.BG_CANVAS, fg=self.TEXT_PRIMARY,
            relief="flat", bd=0, font=(self.mono_font, 9), insertbackground=self.TEXT_PRIMARY,
        ).pack(fill=tk.BOTH, expand=True, padx=10, pady=6)
        pick_out_w, _ = self._make_btn(dest_row, "ИЗМЕНИТЬ", self.pick_output_dir, padx=12, pady=5)
        pick_out_w.pack(side=tk.LEFT)

        self.filters_panel = tk.Frame(s_in, bg=self.BG_SURFACE)
        tk.Frame(self.filters_panel, bg=self.BORDER_SUBTLE, height=1).pack(fill=tk.X, pady=(12, 10))

        types_row = tk.Frame(self.filters_panel, bg=self.BG_SURFACE)
        types_row.pack(fill=tk.X)
        for lbl, var in [
            ("Фото", self.opt_photos), ("Видео", self.opt_videos), ("Документы", self.opt_docs),
            ("Архивы", self.opt_archives), ("Аудио", self.opt_audio),
        ]:
            self._make_toggle_chip(types_row, lbl, var).pack(side=tk.LEFT, padx=(0, 6))
        self._make_toggle_chip(types_row, "Глубокий поиск", self.opt_deep).pack(side=tk.RIGHT)
        self._make_toggle_chip(types_row, "Превью", self.opt_partials).pack(side=tk.RIGHT, padx=(0, 6))

        self.phone_zones_frame = tk.Frame(self.filters_panel, bg=self.BG_SURFACE)
        tk.Label(self.phone_zones_frame, text="ЗОНЫ:", bg=self.BG_SURFACE, fg=self.TEXT_MUTED, font=(self.mono_font, 8, "bold")).pack(side=tk.LEFT, padx=(0, 8))
        for lbl, var in [
            ("Камера", self.opt_zone_camera),
            ("Скриншоты и загрузки", self.opt_zone_media),
            ("Мессенджеры и кэш", self.opt_zone_messengers),
            ("Остальные папки", self.opt_zone_other_android),
        ]:
            self._make_toggle_chip(self.phone_zones_frame, lbl, var).pack(side=tk.LEFT, padx=(0, 6))

        # Action Controls + Live Counter
        ctrl_row = tk.Frame(self.work_frame, bg=self.BG_CANVAS)
        ctrl_row.pack(fill=tk.X, pady=(0, 14))
        start_w, self.start_btn = self._make_btn(ctrl_row, "НАЧАТЬ ВОССТАНОВЛЕНИЕ", self.start_scan, variant="primary", padx=18, pady=9)
        start_w.pack(side=tk.LEFT, padx=(0, 8))
        pause_w, self.pause_btn = self._make_btn(ctrl_row, "ПАУЗА", self.toggle_pause, padx=13, pady=9)
        pause_w.pack(side=tk.LEFT, padx=(0, 8))
        stop_w, self.stop_btn = self._make_btn(ctrl_row, "СТОП", self.stop_scan, variant="danger", padx=13, pady=9)
        stop_w.pack(side=tk.LEFT, padx=(0, 8))
        open_w, self.open_btn = self._make_btn(ctrl_row, "ОТКРЫТЬ ПАПКУ", self.open_output_dir, padx=13, pady=9)
        open_w.pack(side=tk.LEFT)

        self._set_btn_enabled(self.pause_btn, False)
        self._set_btn_enabled(self.stop_btn, False)
        self._set_btn_enabled(self.open_btn, False)

        tk.Label(ctrl_row, textvariable=self.summary_var, bg=self.BG_CANVAS, fg=self.TEXT_PRIMARY, font=(self.mono_font, 9, "bold")).pack(side=tk.RIGHT, padx=(10, 2))

        # Progress Surface Card (crisp flat 3px progress bar)
        prog_card = tk.Frame(self.work_frame, bg=self.BG_SURFACE, highlightbackground=self.BORDER_DEFAULT, highlightthickness=1)
        prog_card.pack(fill=tk.X, pady=(0, 14))
        p_in = tk.Frame(prog_card, bg=self.BG_SURFACE, padx=16, pady=12)
        p_in.pack(fill=tk.X)

        p_top = tk.Frame(p_in, bg=self.BG_SURFACE)
        p_top.pack(fill=tk.X, pady=(0, 8))
        tk.Label(p_top, textvariable=self.status_var, bg=self.BG_SURFACE, fg=self.TEXT_SECONDARY, font=(self.mono_font, 9), anchor="w").pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(p_top, textvariable=self.pct_var, bg=self.BG_SURFACE, fg=self.TEXT_PRIMARY, font=(self.mono_font, 9, "bold")).pack(side=tk.RIGHT, padx=(10, 0))

        self.progress_canvas = tk.Canvas(p_in, height=3, bg=self.BORDER_SUBTLE, highlightthickness=0, bd=0)
        self.progress_canvas.pack(fill=tk.X)
        self.progress_canvas.bind("<Configure>", lambda _e: self._draw_progress_bar(force=True))

        # Category Filter Strip
        self.cat_bar = tk.Frame(self.work_frame, bg=self.BG_CANVAS)
        self.cat_bar.pack(fill=tk.X, pady=(0, 8))
        self._cat_tab_btns = {}
        self._cat_tab_wraps = {}
        for c_name in ("Все", "Фото", "Скриншоты", "Картинки", "Видео", "Мессенджеры", "Документы"):
            is_act = c_name == self._active_filter_cat
            tw = tk.Frame(self.cat_bar, bg=self.BORDER_STRONG if is_act else self.BORDER_DEFAULT, padx=1, pady=1)
            tw.pack(side=tk.LEFT, padx=(0, 4))
            btn = tk.Button(
                tw, text=c_name.upper(), command=lambda n=c_name: self._select_result_filter(n),
                bg=self.ACCENT_BG if is_act else self.BG_SURFACE,
                fg=self.ACCENT_FG if is_act else self.TEXT_MUTED,
                activebackground=self.ACCENT_BG, activeforeground=self.ACCENT_FG,
                relief="flat", bd=0, highlightthickness=0,
                font=(self.mono_font, 8, "bold" if is_act else "normal"),
                padx=9, pady=4, cursor="hand2",
            )
            btn.pack()
            self._cat_tab_btns[c_name] = btn
            self._cat_tab_wraps[c_name] = tw

        tk.Label(self.cat_bar, text="2x клик — открыть файл", bg=self.BG_CANVAS, fg=self.TEXT_MUTED, font=(self.mono_font, 8)).pack(side=tk.RIGHT, pady=(4, 0))

        # Results Table
        table_card = tk.Frame(self.work_frame, bg=self.BG_SURFACE, highlightbackground=self.BORDER_DEFAULT, highlightthickness=1)
        table_card.pack(fill=tk.BOTH, expand=True)

        self.tree = ttk.Treeview(table_card, columns=("folder", "file", "size"), show="headings", style="Lazarus.Treeview")
        self.tree.heading("folder", text="ПАПКА", anchor="w")
        self.tree.heading("file", text="ФАЙЛ", anchor="w")
        self.tree.heading("size", text="РАЗМЕР", anchor="e")
        self.tree.column("folder", width=260, anchor="w")
        self.tree.column("file", width=490, anchor="w")
        self.tree.column("size", width=110, anchor="e")
        self.tree.tag_configure("even", background=self.BG_SURFACE, foreground=self.TEXT_PRIMARY)
        self.tree.tag_configure("odd", background=self.BG_SUBTLE, foreground=self.TEXT_PRIMARY)
        self.tree.bind("<Double-1>", self._open_selected_tree_file)

        sb = ttk.Scrollbar(table_card, orient="vertical", command=self.tree.yview, style="Lazarus.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

    # ---------- NAVIGATION ----------

    def _show_home_screen(self):
        self._active_screen = "home"
        self.work_frame.pack_forget()
        self.home_frame.pack(fill=tk.BOTH, expand=True)

    def _reset_workspace_results(self):
        self._clear_tree_fast()
        self._recovered_items.clear()
        with self._state_lock:
            self.found_count = 0
            self.recovered_bytes = 0
            self.skipped_broken = 0
            self.file_seq = 0
            self.counts = empty_counts()
        with self._ui_slot_lock:
            self._pending_rows.clear()
            self._pending_progress = None
            self._metrics_dirty = False
        self._open_btn_active = False
        self._set_btn_enabled(self.open_btn, False)
        self.done_banner.pack_forget()
        self._progress_pct = 0.0
        self.pct_var.set("0%")
        self.status_var.set("Готов к восстановлению")
        self.summary_var.set("НАЙДЕНО: 0")
        self._draw_progress_bar(force=True)

    def _open_workspace(self, src: dict, reset_results: bool = True):
        self._unbind_home_wheel()
        prev_dev = self.selected_source.get("device") if isinstance(self.selected_source, dict) else None
        self.selected_source = src
        self._active_screen = "workspace"
        if reset_results and prev_dev != src.get("device"):
            self._reset_workspace_results()

        badge_txt, is_accent, title, _ = self._source_visual_meta(src)
        self.ws_badge.config(
            text=badge_txt,
            bg=self.ACCENT_BG if is_accent else self.BG_ELEVATED,
            fg=self.ACCENT_FG if is_accent else self.TEXT_PRIMARY,
        )
        self.ws_title_var.set(title)

        all_mounts = []
        if src.get("mount"):
            all_mounts.append(src["mount"])
        for m in src.get("mounts") or ():
            if m and m not in all_mounts:
                all_mounts.append(m)
        cur_out = self.out_var.get().strip()
        if src.get("kind") == "disk" and all_mounts:
            if (not cur_out) or is_same_or_nested_storage(cur_out, src):
                self.out_var.set(pick_safe_default_output_dir(avoid_mount=all_mounts))

        if src.get("kind") in ("phone", "win_mtp"):
            self.phone_zones_frame.pack(fill=tk.X, pady=(10, 0))
        else:
            self.phone_zones_frame.pack_forget()

        self.home_frame.pack_forget()
        self.work_frame.pack(fill=tk.BOTH, expand=True)

    def _go_back_home(self):
        if self.is_scanning:
            return
        self.done_banner.pack_forget()
        self._show_home_screen()
        self.refresh_sources_async(silent=True)

    def _toggle_filters(self):
        self._filters_open = not self._filters_open
        if self._filters_open:
            self.filters_panel.pack(fill=tk.X)
            self.filters_btn.config(text="ФИЛЬТРЫ ▾")
        else:
            self.filters_panel.pack_forget()
            self.filters_btn.config(text="ФИЛЬТРЫ ▸")

    def _draw_progress_bar(self, force: bool = False):
        c = self.progress_canvas
        w = max(1, c.winfo_width())
        h = max(3, c.winfo_height())
        fill_w = int(w * (self._progress_pct / 100.0))
        if not force and w == self._pb_last_w and fill_w == self._pb_last_fill and self._pb_track is not None:
            return
        self._pb_last_w = w
        self._pb_last_fill = fill_w
        if self._pb_track is None:
            self._pb_track = c.create_rectangle(0, 0, w, h, fill=self.BORDER_SUBTLE, width=0)
            self._pb_fill = c.create_rectangle(0, 0, fill_w, h, fill=self.TEXT_PRIMARY, width=0)
        else:
            c.coords(self._pb_track, 0, 0, w, h)
            c.coords(self._pb_fill, 0, 0, fill_w, h)

    # ---------- DEVICE REFRESH & HOTPLUG ----------

    def _on_request_admin(self):
        if relaunch_as_admin():
            self.root.destroy()
        else:
            messagebox.showwarning("Права администратора", "Не удалось перезапустить с правами администратора.")

    def _prompt_admin_elevation(self, title: str, detail: str) -> bool:
        if sys.platform.startswith("win"):
            if messagebox.askyesno(title, f"{detail}\n\nПерезапустить Лазарь от имени администратора?"):
                if relaunch_as_admin():
                    self.root.destroy()
                    return True
        else:
            if getattr(sys, "frozen", False):
                cmd_hint = f"sudo ./{os.path.basename(sys.executable) or 'Lazarus_v8_Linux'}"
            elif sys.argv and sys.argv[0].endswith("__main__.py"):
                cmd_hint = "sudo python3 -m lazarus"
            else:
                cmd_hint = f"sudo python3 {os.path.basename(sys.argv[0]) if sys.argv else '-m lazarus'}"
            messagebox.showwarning(title, f"{detail}\n\nЗапустите с правами root:\n{cmd_hint}")
        return False

    def _schedule_silent_hotplug_watch(self):
        try:
            if not self.is_scanning and self._active_screen == "home" and sys.platform.startswith("win"):
                cur_mask = get_windows_logical_bitmask()
                if cur_mask != self._last_drive_mask:
                    self._last_drive_mask = cur_mask
                    self.refresh_sources_async(silent=True)
        finally:
            try:
                if self.root.winfo_exists():
                    self.root.after(3000, self._schedule_silent_hotplug_watch)
            except Exception:
                pass

    def refresh_sources_async(self, silent: bool = False):
        with self._refresh_lock:
            if self._refresh_in_flight:
                return
            self._refresh_in_flight = True
            self._refresh_gen += 1
            gen = self._refresh_gen
        if not silent:
            self.home_status_var.set("поиск носителей...")

        def _worker():
            try:
                found = list_all_sources()
                self.post_action(self._apply_sources, found, False, gen)
            except Exception as exc:
                self.post_action(self._apply_sources_error, str(exc), gen)
            finally:
                with self._refresh_lock:
                    self._refresh_in_flight = False

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_sources(self, found: list, is_partial: bool = False, gen: int = None):
        if gen is not None and gen != self._refresh_gen:
            return
        seen_devs = {s.get("device") for s in found}
        merged = list(found) + [m for m in self._manual_sources if m.get("device") not in seen_devs]
        self.sources = merged
        self._render_device_cards()
        self.home_status_var.set(
            "поиск устройств..." if is_partial else f"найдено: {len(self.sources)}"
        )

    def _apply_sources_error(self, err_text: str, gen: int = None):
        if gen is not None and gen != self._refresh_gen:
            return
        self.home_status_var.set(f"[ERR] {err_text[:56]}")

    def pick_phone_folder(self):
        d = filedialog.askdirectory(title="Выберите папку телефона, карты памяти или резервной копии")
        if not d:
            return
        src = {
            "kind": "phone",
            "label": f"[Папка] {os.path.basename(d) or d}",
            "device": d,
            "mount": d,
            "size": 0,
            "fs": "FOLDER",
            "is_usb": True,
            "is_ssd": False,
        }
        self._manual_sources = [m for m in self._manual_sources if m.get("device") != d]
        self._manual_sources.insert(0, src)
        self.sources.insert(0, src)
        self._last_sources_sig = None
        self._render_device_cards()
        self._open_workspace(src)

    def pick_image_file(self):
        p = filedialog.askopenfilename(
            title="Выберите образ диска (.img, .dd, .raw)",
            filetypes=[("Образы дисков", "*.img *.dd *.raw *.bin"), ("Все файлы", "*.*")],
        )
        if not p:
            return
        sz = os.path.getsize(p)
        src = {
            "kind": "disk",
            "label": f"[Образ] {os.path.basename(p)} ({format_size(sz)})",
            "device": p,
            "mount": "",
            "size": sz,
            "fs": "IMG",
            "is_usb": False,
            "is_ssd": True,
        }
        self._manual_sources = [m for m in self._manual_sources if m.get("device") != p]
        self._manual_sources.insert(0, src)
        self._open_workspace(src)

    def pick_output_dir(self):
        d = filedialog.askdirectory(title="Выберите папку для сохранения (на другом диске)")
        if d:
            self.out_var.set(d)

    def open_output_dir(self):
        d = self.out_var.get().strip()
        if d and os.path.isdir(d):
            self._open_path_in_os(d)

    def _on_window_close(self):
        if self.is_scanning:
            if not messagebox.askyesno("Закрыть Лазарь?", "Восстановление ещё идёт. Остановить, сохранить прогресс и выйти?"):
                return
            self.stop_flag.set()
            self.pause_event.clear()
            self.status_var.set("Сохранение прогресса и выход...")
            self._wait_close_step(0)
            return
        self.stop_flag.set()
        self.root.destroy()

    def _wait_close_step(self, step: int):
        wt = self.worker_thread
        if wt is None or not wt.is_alive() or step >= 60:
            try:
                self.root.destroy()
            except Exception:
                pass
            return
        self.root.after(100, lambda: self._wait_close_step(step + 1))

    def _open_path_in_os(self, target_path: str):
        abs_path = os.path.abspath(target_path)
        if not os.path.isdir(abs_path):
            ext = os.path.splitext(abs_path)[1].lower()
            if ext not in ALL_KNOWN_EXTS and ext != ".txt":
                messagebox.showwarning(
                    "Безопасность",
                    f"Запуск потенциально исполняемых файлов ({ext or 'без расширения'}) из таблицы отключён.",
                )
                return
            if is_admin():
                # Avoid launching external media/document viewers with root/Administrator privileges
                abs_path = os.path.dirname(abs_path) or abs_path
        try:
            if sys.platform.startswith("win"):
                os.startfile(abs_path)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", "--", abs_path])
            else:
                subprocess.Popen(
                    ["xdg-open", abs_path],
                    env=clean_linux_subproc_env(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        except Exception as exc:
            messagebox.showerror("Не удалось открыть", f"Ошибка открытия:\n{abs_path}\n\n{exc}")

    def _open_selected_tree_file(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        fpath = self._iid_to_path.get(sel[0], "")
        if fpath and os.path.exists(fpath):
            self._open_path_in_os(fpath)

    # ---------- FAST TREEVIEW & FILTERING ----------

    def _clear_tree_fast(self):
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        self._iid_to_path.clear()
        self._tree_row_count = 0
        self._row_index = 0

    def _matches_filter(self, bucket: str) -> bool:
        f = self._active_filter_cat
        if f == "Все":
            return True
        if f == "Документы":
            return bucket in ("Документы", "Архивы", "Аудио", "")
        return bucket == f

    def _select_result_filter(self, cat: str):
        self._active_filter_cat = cat
        for c_name, btn in self._cat_tab_btns.items():
            is_act = c_name == cat
            btn.config(
                bg=self.ACCENT_BG if is_act else self.BG_SURFACE,
                fg=self.ACCENT_FG if is_act else self.TEXT_MUTED,
                font=(self.mono_font, 8, "bold" if is_act else "normal"),
            )
            self._cat_tab_wraps[c_name].config(bg=self.BORDER_STRONG if is_act else self.BORDER_DEFAULT)
        self._rebuild_tree_filtered()

    def _rebuild_tree_filtered(self):
        """Non-blocking chunked Treeview filter rebuild."""
        self._rebuild_gen += 1
        gen = self._rebuild_gen
        self._clear_tree_fast()
        matched = [row for row in self._recovered_items if self._matches_filter(row[4])]
        rows_to_show = matched[-MAX_TREE_ROWS:]

        def _insert_chunk(idx: int):
            if gen != self._rebuild_gen or not self.tree.winfo_exists():
                return
            end = min(len(rows_to_show), idx + 150)
            for i in range(idx, end):
                full_path, folder, fname, size_str, _ = rows_to_show[i]
                tag = "even" if (self._row_index % 2 == 0) else "odd"
                self._row_index += 1
                iid = self.tree.insert("", tk.END, values=(folder, fname, size_str), tags=(tag,))
                self._iid_to_path[iid] = full_path
                self._tree_row_count += 1
            if end < len(rows_to_show):
                self.root.after(15, lambda: _insert_chunk(end))

        if rows_to_show:
            _insert_chunk(0)

    def _add_row(self, full_path: str, folder: str, fname: str, size_str: str, bucket: str = ""):
        self._recovered_items.append((full_path, folder, fname, size_str, bucket))
        if self._matches_filter(bucket) and self._tree_row_count < MAX_TREE_ROWS:
            tag = "even" if (self._row_index % 2 == 0) else "odd"
            self._row_index += 1
            iid = self.tree.insert("", tk.END, values=(folder, fname, size_str), tags=(tag,))
            self._iid_to_path[iid] = full_path
            self._tree_row_count += 1

    def _refresh_metrics_label(self):
        _, f_cnt, r_bytes, _ = self.get_metrics_snapshot()
        if f_cnt > 0:
            self.summary_var.set(f"НАЙДЕНО: {f_cnt} · {format_size(r_bytes)}")
            if not self._open_btn_active:
                self._open_btn_active = True
                self._set_btn_enabled(self.open_btn, True)
        else:
            self.summary_var.set("НАЙДЕНО: 0")

    # ---------- FILE PATHS, SPACE & REPORT ----------

    def make_sorted_path(self, out_dir: str, cat: str, sub: str, ext_no_dot: str, orig_name: str = "") -> str:
        """Build a strictly contained, collision-free output path inside `out_dir`."""
        def _clean_rel_segments(val: str) -> list:
            parts = []
            for seg in str(val or "").replace("\\", "/").split("/"):
                s = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", seg).strip(" .")
                if not s or s in (".", ".."):
                    continue
                parts.append(s[:64])
            return parts

        rel_parts = _clean_rel_segments(cat) + _clean_rel_segments(sub)
        out_real = os.path.realpath(out_dir)
        target_dir = os.path.realpath(os.path.join(out_real, *rel_parts)) if rel_parts else out_real
        try:
            if os.path.commonpath([out_real, target_dir]) != out_real:
                target_dir = out_real
        except ValueError:
            target_dir = out_real

        if target_dir not in self._created_dirs:
            os.makedirs(target_dir, exist_ok=True)
            self._created_dirs.add(target_dir)

        with self._state_lock:
            self.file_seq += 1
            seq = self.file_seq

        clean_ext = re.sub(r"[^a-zA-Z0-9]", "", str(ext_no_dot or ""))[:10] or "bin"
        win_reserved = {
            "con", "prn", "aux", "nul",
            *(f"com{i}" for i in range(1, 10)),
            *(f"lpt{i}" for i in range(1, 10)),
        }

        if orig_name:
            safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", os.path.basename(orig_name)).strip(" .")
            base_no_ext = os.path.splitext(safe)[0][:80].strip(" .")
            if base_no_ext.lower() in win_reserved:
                base_no_ext = f"file_{base_no_ext}"
            if base_no_ext:
                candidate = os.path.join(target_dir, f"{base_no_ext}.{clean_ext}")
                if not os.path.lexists(candidate):
                    return candidate
                for n in range(1, 10000):
                    alt = os.path.join(target_dir, f"{base_no_ext}_{seq + n - 1:04d}.{clean_ext}")
                    if not os.path.lexists(alt):
                        return alt

        prefix = {
            "Фото": "photo", "Фото с камеры": "photo", "Скриншоты": "screenshot",
            "Картинки": "image", "Превью и кэш": "preview", "Видео": "video",
            "Видео с камеры": "video", "Видео и ролики": "video", "Записи экрана": "screenrec",
            "Мессенджеры": "msg", "Документы": "doc", "Архивы": "archive", "Аудио": "audio",
        }.get(cat, "file")
        candidate = os.path.join(target_dir, f"{prefix}_{seq:06d}.{clean_ext}")
        while os.path.lexists(candidate):
            seq += 1
            candidate = os.path.join(target_dir, f"{prefix}_{seq:06d}.{clean_ext}")
        return candidate

    def check_dest_free_space(self, out_dir: str, need_bytes: int) -> bool:
        now = time.monotonic()
        if need_bytes < 50 * 1024 * 1024 and (now - self._last_space_check_ts) < 2.0:
            ok = self._last_free_bytes > (need_bytes + MIN_FREE_SPACE_BYTES)
            if ok and need_bytes > 0:
                self._last_free_bytes = max(0, self._last_free_bytes - need_bytes)
            return ok
        try:
            free = shutil.disk_usage(out_dir).free
            self._last_free_bytes = free
            self._last_space_check_ts = now
            return free > (need_bytes + MIN_FREE_SPACE_BYTES)
        except OSError:
            return True

    def get_phone_zones(self) -> dict:
        return {
            "messengers": bool(self.opt_zone_messengers.get()),
            "camera": bool(self.opt_zone_camera.get()),
            "media": bool(self.opt_zone_media.get()),
            "other_android": bool(self.opt_zone_other_android.get()),
        }

    def write_report(self, out_dir: str, src_name: str, scanned_bytes: int, completed: bool):
        counts_snap, found_snap, rec_bytes_snap, _ = self.get_metrics_snapshot()
        with self._state_lock:
            broken_snap = self.skipped_broken
        try:
            report_path = os.path.join(out_dir, "Отчёт_восстановления.txt")
            lines = [
                f"ЛАЗАРЬ v{VERSION} — отчёт о восстановлении данных (100% оффлайн)",
                "=" * 64,
                f"Дата: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                f"Носитель: {src_name}",
                f"Прочитано: {format_size(scanned_bytes)}",
                f"Статус: {'[OK] Завершено' if completed else '[STOP] Остановлено / сохранён чекпоинт'}",
                f"Всего сохранено файлов: {found_snap} ({format_size(rec_bytes_snap)})",
                f"Пропущено битых фрагментов: {broken_snap}",
                "",
                "Разбивка по категориям:",
            ]
            for k, v in counts_snap.items():
                if v > 0:
                    lines.append(f"  - {k}: {v}")
            if "Windows MTP" in src_name:
                wpd_load_err, wpd_last_err = get_wpd_errors()
                if wpd_load_err:
                    lines.extend(["", f"WPD diag: {wpd_load_err}"])
                if wpd_last_err:
                    lines.append(f"WPD last: {wpd_last_err}")
            atomic_write_text(report_path, "\n".join(lines) + "\n", encoding="utf-8")
        except OSError:
            pass

    # ---------- SCAN LIFECYCLE ----------

    def toggle_pause(self):
        if not self.is_scanning:
            return
        if self.pause_event.is_set():
            self.pause_event.clear()
            self.pause_btn.config(text="ПАУЗА")
            self.status_var.set("Продолжение восстановления...")
        else:
            self.pause_event.set()
            self.pause_btn.config(text="ПРОДОЛЖИТЬ")
            self.status_var.set("[PAUSE] Пауза — можно продолжить в любой момент")

    def stop_scan(self):
        if not self.is_scanning:
            return
        self.stop_flag.set()
        self.pause_event.clear()
        self.status_var.set("Остановка и сохранение чекпоинта...")

    def start_scan(self):
        if self.is_scanning:
            return
        if not self.selected_source:
            messagebox.showwarning("Не выбран носитель", "Выберите носитель на главном экране.")
            return

        src = self.selected_source
        out_dir = self.out_var.get().strip()
        if not out_dir:
            messagebox.showwarning("Не выбрана папка", "Выберите папку для сохранения файлов.")
            return

        if is_same_or_nested_storage(out_dir, src):
            messagebox.showerror(
                "Опасно: тот же носитель",
                "Папка сохранения находится на том же диске или внутри исходной папки.\n\n"
                "Запись туда может перезаписать удалённые данные. Выберите папку на другом диске.",
            )
            return

        want_cats = set()
        if self.opt_photos.get():
            want_cats.add("Фото")
        if self.opt_videos.get():
            want_cats.add("Видео")
        if self.opt_docs.get():
            want_cats.add("Документы")
        if self.opt_archives.get():
            want_cats.add("Архивы")
        if self.opt_audio.get():
            want_cats.add("Аудио")
        if not want_cats:
            messagebox.showwarning("Ничего не выбрано", "Отметьте хотя бы один тип файлов в фильтрах.")
            return

        zones_snap = self.get_phone_zones()
        if src.get("kind") in ("phone", "win_mtp") and not any(zones_snap.values()):
            messagebox.showwarning("Зоны телефона", "В фильтрах выберите хотя бы одну зону телефона.")
            return

        if src.get("kind") == "disk" and not os.path.isfile(src["device"]) and not is_admin():
            self._prompt_admin_elevation(
                "Нужны права администратора",
                "Для прямого чтения секторов диска или флешки требуются права администратора.",
            )
            return

        try:
            os.makedirs(out_dir, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("Недоступная папка", f"Не удалось создать папку сохранения:\n{out_dir}\n\n{exc}")
            return
        self._created_dirs.clear()
        self._created_dirs.add(out_dir)

        start_offset = 0
        skip_mft = False
        resume_phone_cp = None

        if src.get("kind") == "disk":
            cp = load_disk_checkpoint(out_dir, src["device"])
            if cp:
                resume = messagebox.askyesno(
                    "Продолжить восстановление?",
                    f"Найден чекпоинт ({format_size(cp.get('offset', 0))}, найдено: {cp.get('found_count', 0)}).\n\n"
                    "Да — продолжить с места остановки\nНет — начать с начала",
                )
                if resume:
                    start_offset = int(cp.get("offset", 0))
                    skip_mft = True
                else:
                    clear_checkpoint(out_dir)
        elif src.get("kind") in ("win_mtp", "phone"):
            cp = load_phone_checkpoint(
                out_dir,
                kind=src.get("kind", ""),
                mtp_name=src.get("mtp_name", ""),
                device=src.get("device", ""),
            )
            if cp:
                n_done = len(cp.get("done_files") or [])
                n_dirs = len(cp.get("done_dirs") or [])
                resume = messagebox.askyesno(
                    "Продолжить копирование телефона?",
                    f"Найден чекпоинт (папок: {n_dirs}, файлов: {n_done}, сохранено: {cp.get('found_count', 0)}).\n\n"
                    "Да — продолжить с места остановки\nНет — начать заново",
                )
                if resume:
                    resume_phone_cp = cp
                else:
                    clear_checkpoint(out_dir)

        self._reset_workspace_results()
        if src.get("kind") == "disk" and start_offset > 0 and cp:
            with self._state_lock:
                self.found_count = int(cp.get("found_count", 0))
                self.recovered_bytes = int(cp.get("recovered_bytes", 0))
                self.file_seq = int(cp.get("file_seq", 0))
                if isinstance(cp.get("counts"), dict):
                    self.counts.update(cp["counts"])
            self._refresh_metrics_label()

        self.is_scanning = True
        self.stop_flag.clear()
        self.pause_event.clear()
        self._set_btn_enabled(self.start_btn, False)
        self._set_btn_enabled(self.back_btn, False)
        self._set_btn_enabled(self.pause_btn, True)
        self._set_btn_enabled(self.stop_btn, True)
        self.pause_btn.config(text="ПАУЗА")

        kind = src.get("kind")
        if kind == "win_mtp":
            target_fn = run_win_mtp_worker
            args = (self, src, out_dir, want_cats, resume_phone_cp, zones_snap)
        elif kind == "phone":
            target_fn = run_phone_worker
            args = (self, src, out_dir, want_cats, resume_phone_cp, zones_snap)
        else:
            target_fn = run_disk_worker
            args = (self, src, out_dir, want_cats, start_offset, skip_mft, bool(self.opt_deep.get()), bool(self.opt_partials.get()))

        self.worker_thread = threading.Thread(target=target_fn, args=args, daemon=True)
        self.worker_thread.start()

    def _finish_scan(self, _scanned: int, completed_cleanly: bool, reason: str = ""):
        self.is_scanning = False
        self.pause_event.clear()
        self._set_btn_enabled(self.start_btn, True)
        self._set_btn_enabled(self.back_btn, True)
        self._set_btn_enabled(self.pause_btn, False)
        self._set_btn_enabled(self.stop_btn, False)
        self.pause_btn.config(text="ПАУЗА")
        self._refresh_metrics_label()

        _, f_cnt, r_bytes, _ = self.get_metrics_snapshot()
        if completed_cleanly:
            self._progress_pct = 100.0
            self.pct_var.set("100%")
            self._draw_progress_bar(force=True)
            self.status_var.set(f"[OK] Готово · сохранено файлов: {f_cnt} ({format_size(r_bytes)})")
            self.done_label.config(text=f"[OK] ГОТОВО · СОХРАНЕНО: {f_cnt} ({format_size(r_bytes)})")
            self.done_banner.pack(fill=tk.X, pady=(0, 14), before=self.setup_card)
        else:
            msg = reason or "[STOP] Остановлено · прогресс сохранён в чекпоинт"
            self.status_var.set(msg)
            if f_cnt > 0:
                self.done_label.config(text=f"[STOP] СОХРАНЕНО: {f_cnt} ({format_size(r_bytes)})")
                self.done_banner.pack(fill=tk.X, pady=(0, 14), before=self.setup_card)
