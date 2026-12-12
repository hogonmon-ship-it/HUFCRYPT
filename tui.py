import curses
import os
import sys
import time
import shlex
import shutil
import threading
import subprocess
import argparse
import io
import re
from collections import deque

import utils
import huf8


MENU_ITEMS = [
    ("enc",     "Encrypt File",     "Encrypt a single file (HUF6..HUF8PRO)"),
    ("dec",     "Decrypt File",     "Decrypt an encrypted file (auto-detect)"),
    ("arch",    "Create Archive",   "Pack directory/file to .tzam / .tzam.enc"),
    ("unarch",  "Extract Archive",  "Extract .tzam / .tzam.enc archive"),
    ("huf",     "Compress File",    "Compress without encryption (huf/xz/gz/zst/7z)"),
    ("unhuf",   "Decompress File",  "Decompress file (auto-detect format)"),
    ("convert", "Convert Archive",  "Re-pack / re-encrypt .tzam archive"),
    ("tests",   "Run Test Suite",   "Execute built-in self-tests (131 checks)"),
    ("console", "Built-in Console", "Open embedded terminal console inside TUI"),
    ("quit",    "Exit",             "Close HUFCRYPT TUI"),
]

COMP_ALGOS = ["xz", "zst", "gz", "huf", "7z"]

_TEST_PROGRESS_RE = re.compile(r"\((\d+)\)\s*$")
_ANSI_SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
_NON_SGR_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-LN-Za-ln-z]")
_EXPECTED_TESTS = 158


def _resolve_app_module(app_mod=None):
    if app_mod is not None:
        return app_mod
    mod = sys.modules.get("hufcrypt")
    if mod is not None:
        return mod
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and hasattr(main_mod, "DISPLAY_VERSION"):
        return main_mod
    import hufcrypt as _hc
    return _hc


def _find_cli_script():
    module_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(module_dir, "hufcrypt.py"),
        os.path.join(module_dir, "hufcrypt"),
        os.path.abspath(sys.argv[0]) if sys.argv else "",
    ]
    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return shutil.which("hufcrypt") or "hufcrypt"


class HufcryptTUI:
    def __init__(self, stdscr, app_mod=None):
        self.stdscr = stdscr
        self.app = _resolve_app_module(app_mod)
        self.running = True
        self._quit_confirm = False
        self.menu_idx = 0
        self.cwd = os.getcwd()

        # Logs & Embedded Console
        self.logs = deque(maxlen=600)
        self.log_scroll = 0
        self.console_open = False
        self.console_input = ""
        self.console_history = []
        self.console_hist_idx = -1
        self.console_output = deque(maxlen=600)
        self.console_scroll = 0
        self.console_proc = None

        # Active background task & progress
        self.task_lock = threading.Lock()
        self.task_running = False
        self.task_title = ""
        self.task_stage = "Idle"
        self.task_pct = 0
        self.task_current = 0
        self.task_total = 0
        self.task_unit = "bytes"
        self.task_start = 0.0
        self.task_last_elapsed = 0.0
        self.task_status = "Ready"
        self.task_thread = None

        # Live system telemetry
        self.sys_cpu = 0.0
        self.proc_cpu = 0.0
        self.sys_ram_gb = 0.0
        self.sys_ram_total_gb = 1.0
        self.proc_ram_mb = 0.0
        self._last_mon_t = time.time()
        self._last_proc_t = time.process_time()
        utils._get_cpu_usage()

        # Form state
        self.form_active = False
        self.form_action = None
        self.form_fields = []
        self.form_idx = 0

        # File browser modal state
        self.browser_active = False
        self.browser_dir = self.cwd
        self.browser_entries = []
        self.browser_idx = 0
        self.browser_scroll = 0
        self.browser_target_field = None

        # Help overlay
        self.help_open = False

        self._init_colors()
        self._add_log("INFO", f"HUFCRYPT {self.app.DISPLAY_VERSION} TUI started in {self.cwd}")
        self._add_log("INFO", "Up/Down + Enter: menu | ':' or F2: Built-in Console | '!' : External $SHELL")
        self._add_console_line("OK", f"HUFCRYPT Embedded Console ({self.cwd})")
        self._add_console_line("OUT", "Type 'hufcrypt --help', 'ls', 'cd <dir>', 'clear', 'exit', or any command.")

    def _init_colors(self):
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except Exception:
            bg = curses.COLOR_BLACK

        curses.init_pair(1, curses.COLOR_CYAN, bg)       # Accent / headers
        curses.init_pair(2, curses.COLOR_GREEN, bg)      # OK / progress fill
        curses.init_pair(3, curses.COLOR_YELLOW, bg)     # Warning / active border
        curses.init_pair(4, curses.COLOR_RED, bg)        # Error
        curses.init_pair(5, curses.COLOR_BLACK, curses.COLOR_CYAN)  # Selected menu / button
        curses.init_pair(6, curses.COLOR_WHITE, curses.COLOR_BLUE)  # Top/bottom bar
        curses.init_pair(7, curses.COLOR_MAGENTA, bg)    # Console prompt
        curses.init_pair(8, curses.COLOR_WHITE, bg)      # Normal bright

    def _add_log(self, level, msg):
        ts = time.strftime("%H:%M:%S")
        clean = _NON_SGR_ANSI_RE.sub("", str(msg)).replace("\r", "").replace("\t", "    ")
        with self.task_lock:
            for line in clean.splitlines() or [""]:
                self.logs.append((ts, level, line))

    def _add_console_line(self, level, text):
        clean = _NON_SGR_ANSI_RE.sub("", str(text)).replace("\r", "").replace("\t", "    ")
        with self.task_lock:
            for line in clean.splitlines() or [""]:
                self.console_output.append((level, line))

    def _on_progress(self, label, current, total, pct):
        with self.task_lock:
            self.task_stage = str(label)
            self.task_current = current
            self.task_total = total
            self.task_pct = pct

    def _update_telemetry(self):
        now = time.time()
        dt = now - self._last_mon_t
        if dt < 0.45:
            return
        pnow = time.process_time()
        sys_cpu = utils._get_cpu_usage()
        proc_cpu = ((pnow - self._last_proc_t) / dt) * 100.0 if dt > 0 else 0.0
        if proc_cpu > sys_cpu:
            proc_cpu = sys_cpu
        _, sys_ram_gb, total_ram_gb = utils._get_ram_usage()
        proc_ram_mb = utils._get_process_ram_mb()

        self.sys_cpu = sys_cpu
        self.proc_cpu = proc_cpu
        self.sys_ram_gb = sys_ram_gb
        self.sys_ram_total_gb = total_ram_gb if total_ram_gb > 0 else 1.0
        self.proc_ram_mb = proc_ram_mb
        self._last_mon_t = now
        self._last_proc_t = pnow

    # ------------------------------------------------------------------
    # Drawing helpers
    # ------------------------------------------------------------------
    def _safe_addstr(self, y, x, text, attr=0):
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        max_len = w - x
        if y == h - 1:
            max_len = max(0, w - x - 1)
        if max_len <= 0:
            return
        # Strip non-printable control chars that could corrupt curses cursor state
        s = "".join(ch if ch >= " " else " " for ch in str(text))
        try:
            self.stdscr.addstr(y, x, s[:max_len], attr)
        except curses.error:
            pass

    def _safe_addstr_ansi(self, y, x, text, base_attr=0, max_width=None):
        """Render a string containing ANSI SGR color codes using curses attributes."""
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        limit = w - x
        if y == h - 1:
            limit = max(0, w - x - 1)
        if max_width is not None:
            limit = min(limit, max_width)
        if limit <= 0:
            return

        cur_x = x
        remaining = limit
        cur_attr = base_attr
        pos = 0
        s = str(text)

        for m in _ANSI_SGR_RE.finditer(s):
            chunk = s[pos:m.start()]
            if chunk and remaining > 0:
                clean = "".join(ch if ch >= " " else " " for ch in chunk)[:remaining]
                try:
                    self.stdscr.addstr(y, cur_x, clean, cur_attr)
                except curses.error:
                    pass
                cur_x += len(clean)
                remaining -= len(clean)
            if remaining <= 0:
                break

            codes = [c for c in m.group(1).split(";") if c != ""]
            if not codes:
                codes = ["0"]
            for c in codes:
                try:
                    n = int(c)
                except ValueError:
                    continue
                if n == 0:
                    cur_attr = base_attr
                elif n == 1:
                    cur_attr |= curses.A_BOLD
                elif n == 2:
                    cur_attr |= curses.A_DIM
                elif n == 31:
                    cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(4)
                elif n == 32:
                    cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(2)
                elif n == 33:
                    cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(3)
                elif n == 35:
                    cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(7)
                elif n == 36:
                    cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(1)
                elif n == 37:
                    cur_attr = curses.color_pair(8) | curses.A_DIM
                elif n == 97:
                    cur_attr = curses.color_pair(8) | curses.A_BOLD
            pos = m.end()

        if remaining > 0 and pos < len(s):
            tail = "".join(ch if ch >= " " else " " for ch in s[pos:])[:remaining]
            if tail:
                try:
                    self.stdscr.addstr(y, cur_x, tail, cur_attr)
                except curses.error:
                    pass

    def _draw_box(self, y, x, h, w, title="", attr=0, title_attr=0):
        if h < 2 or w < 4:
            return
        self._safe_addstr(y, x, "┌" + "─" * (w - 2) + "┐", attr)
        for row in range(y + 1, y + h - 1):
            self._safe_addstr(row, x, "│", attr)
            self._safe_addstr(row, x + w - 1, "│", attr)
        self._safe_addstr(y + h - 1, x, "└" + "─" * (w - 2) + "┘", attr)
        if title:
            t = f" {title} "
            if len(t) < w - 2:
                self._safe_addstr(y, x + 2, t, title_attr or attr)

    def _draw_bar(self, y, x, width, pct, label="", right_text="", color_pair=2):
        if width < 12:
            return
        pct = max(0.0, min(100.0, float(pct)))
        prefix = f"{label} " if label else ""
        suffix = f" {right_text}" if right_text else f" {pct:5.1f}%"
        bar_w = max(4, width - len(prefix) - len(suffix) - 2)
        filled = int(round(bar_w * pct / 100.0))
        filled = max(0, min(bar_w, filled))

        cur_x = x
        if prefix:
            self._safe_addstr(y, cur_x, prefix, curses.color_pair(1) | curses.A_BOLD)
            cur_x += len(prefix)
        self._safe_addstr(y, cur_x, "[", curses.A_DIM)
        cur_x += 1
        if filled > 0:
            self._safe_addstr(y, cur_x, "█" * filled, curses.color_pair(color_pair) | curses.A_BOLD)
        if bar_w - filled > 0:
            self._safe_addstr(y, cur_x + filled, "░" * (bar_w - filled), curses.A_DIM)
        cur_x += bar_w
        self._safe_addstr(y, cur_x, "]", curses.A_DIM)
        cur_x += 1
        self._safe_addstr(y, cur_x, suffix, curses.color_pair(8))

    # ------------------------------------------------------------------
    # Main layout rendering
    # ------------------------------------------------------------------
    def _draw(self):
        self.stdscr.erase()
        h, w = self.stdscr.getmaxyx()
        if h < 18 or w < 64:
            self._safe_addstr(0, 0, "Terminal too small (need >= 64x18)", curses.color_pair(4) | curses.A_BOLD)
            self._safe_addstr(1, 0, f"Current: {w}x{h}. Resize or press q to quit.")
            self.stdscr.refresh()
            return

        # Top header bar
        header_left = f" HUFCRYPT {self.app.DISPLAY_VERSION}  │  CWD: {self.cwd}"
        header_right = time.strftime(" %H:%M:%S ")
        avail_left = max(0, w - len(header_right))
        top_line = header_left[:avail_left].ljust(avail_left) + header_right
        self._safe_addstr(0, 0, top_line[:w], curses.color_pair(6) | curses.A_BOLD)

        # Layout dimensions
        body_y = 1
        body_h = h - 2
        left_w = min(30, max(24, w // 4))
        right_x = left_w
        right_w = w - left_w

        # Left panel: Menu + System Telemetry
        mon_h = 6
        menu_h = body_h - mon_h
        menu_focus = (not self.form_active and not self.console_open and not self.browser_active and not self.help_open)
        self._draw_box(
            body_y, 0, menu_h, left_w,
            title="MENU",
            attr=curses.color_pair(3 if menu_focus else 1),
            title_attr=curses.color_pair(3 if menu_focus else 1) | curses.A_BOLD,
        )

        for idx, (act_id, label, _desc) in enumerate(MENU_ITEMS):
            row = body_y + 1 + idx
            if row >= body_y + menu_h - 1:
                break
            is_sel = (idx == self.menu_idx)
            marker = "▸ " if is_sel else "  "
            text = f"{marker}{label}"[:left_w - 2].ljust(left_w - 2)
            if is_sel:
                attr = curses.color_pair(5) | curses.A_BOLD
            elif act_id == "quit":
                attr = curses.color_pair(4)
            elif act_id == "console":
                attr = curses.color_pair(7) | curses.A_BOLD
            else:
                attr = curses.color_pair(8)
            self._safe_addstr(row, 1, text, attr)

        # Left bottom: Telemetry
        mon_y = body_y + menu_h
        self._draw_box(mon_y, 0, mon_h, left_w, title="SYSTEM", attr=curses.color_pair(1), title_attr=curses.color_pair(1) | curses.A_BOLD)
        cpu_color = 2 if self.sys_cpu < 60 else (3 if self.sys_cpu < 85 else 4)
        ram_pct = (self.sys_ram_gb / self.sys_ram_total_gb) * 100.0
        ram_color = 2 if ram_pct < 65 else (3 if ram_pct < 85 else 4)
        self._draw_bar(mon_y + 1, 2, left_w - 4, self.sys_cpu, "CPU", f"{self.sys_cpu:4.0f}%", cpu_color)
        self._draw_bar(mon_y + 2, 2, left_w - 4, ram_pct, "RAM", f"{self.sys_ram_gb:3.1f}G", ram_color)
        proc_info = f"Proc: {self.proc_cpu:4.1f}% | {self.proc_ram_mb:5.1f} MB"
        self._safe_addstr(mon_y + 3, 2, proc_info[:left_w - 4], curses.A_DIM)
        self._safe_addstr(mon_y + 4, 2, f"Formats: {len(self.app.ALL_FORMATS)} | Algos: 5"[:left_w - 4], curses.A_DIM)

        # Right panel split:
        prog_h = 5
        if self.console_open:
            work_h = max(7, int((body_h - prog_h) * 0.35))
        else:
            work_h = max(9, int((body_h - prog_h) * 0.54))
        log_h = body_h - work_h - prog_h
        if log_h < 6:
            work_h = max(6, body_h - prog_h - 6)
            log_h = body_h - work_h - prog_h

        self._draw_workspace(body_y, right_x, work_h, right_w)
        self._draw_progress_panel(body_y + work_h, right_x, prog_h, right_w)
        if self.console_open:
            self._draw_console_panel(body_y + work_h + prog_h, right_x, log_h, right_w)
        else:
            self._draw_log_panel(body_y + work_h + prog_h, right_x, log_h, right_w)

        # Footer hotkey bar
        if self.browser_active:
            footer = " [↑/↓] Move  [Enter] Open/Select  [Space] Pick Dir  [Backspace] Up  [Esc] Cancel "
        elif self.console_open:
            footer = " [Enter] Run  [↑/↓] History  [PgUp/PgDn] Scroll  [Ctrl+C] Stop Cmd  [F2/Esc] Close Console  [!] $SHELL "
        elif self.form_active:
            footer = " [↑/↓/Tab] Field  [←/→/Space] Toggle  [F3] Browse  [F5/Enter] Execute  [F2] Console  [Esc] Back "
        else:
            footer = " [↑/↓] Menu  [Enter] Open  [:/F2] Console  [!] External $SHELL  [Ctrl+R] Redraw  [F1/?] Help  [q] Quit "
        self._safe_addstr(h - 1, 0, footer.ljust(w - 1)[:w - 1], curses.color_pair(6))

        # Modals
        if self.browser_active:
            self._draw_file_browser(h, w)
        elif self.help_open:
            self._draw_help_modal(h, w)

        self.stdscr.refresh()

    def _draw_workspace(self, y, x, h, w):
        if self.form_active:
            action_title = dict((a, t) for a, t, _ in MENU_ITEMS).get(self.form_action, self.form_action)
            active = not self.console_open and not self.browser_active and not self.help_open
            self._draw_box(
                y, x, h, w,
                title=f"OPERATION: {action_title.upper()}",
                attr=curses.color_pair(3 if active else 1),
                title_attr=curses.color_pair(3 if active else 1) | curses.A_BOLD,
            )
            label_w = 18
            val_w = max(10, w - label_w - 6)
            for idx, field in enumerate(self.form_fields):
                row = y + 2 + idx
                if row >= y + h - 2:
                    break
                is_sel = (idx == self.form_idx) and active
                lbl = f"{field['label']}:".ljust(label_w)
                self._safe_addstr(row, x + 2, lbl[:label_w], curses.color_pair(3 if is_sel else 1) | (curses.A_BOLD if is_sel else 0))

                ftype = field["type"]
                val = field.get("value", "")
                if ftype == "text":
                    disp = val if val else f"<{field.get('placeholder', '')}>"
                    attr = (curses.color_pair(5) | curses.A_BOLD) if is_sel else (curses.A_DIM if not val else curses.color_pair(8))
                    if is_sel:
                        show = val[-(val_w - 1):] if len(val) > val_w - 1 else val
                        disp_str = (show + "█").ljust(val_w)
                    else:
                        disp_str = disp[:val_w].ljust(val_w)
                    self._safe_addstr(row, x + 2 + label_w, disp_str, attr)
                elif ftype == "password":
                    masked = "•" * len(val)
                    if is_sel:
                        show = masked[-(val_w - 1):] if len(masked) > val_w - 1 else masked
                        disp_str = (show + "█").ljust(val_w)
                        attr = curses.color_pair(5) | curses.A_BOLD
                    else:
                        disp_str = (masked or f"<{field.get('placeholder', 'hidden')}>")[:val_w].ljust(val_w)
                        attr = curses.A_DIM if not val else curses.color_pair(8)
                    self._safe_addstr(row, x + 2 + label_w, disp_str, attr)
                elif ftype == "choice":
                    opts = field["options"]
                    cur = opts[field["index"]]
                    disp_str = f"◂ {cur.upper()} ▸  ({field['index'] + 1}/{len(opts)})"
                    attr = (curses.color_pair(5) | curses.A_BOLD) if is_sel else (curses.color_pair(2) | curses.A_BOLD)
                    self._safe_addstr(row, x + 2 + label_w, disp_str[:val_w].ljust(val_w), attr)
                elif ftype == "bool":
                    box = "[X] Enabled" if val else "[ ] Disabled"
                    attr = (curses.color_pair(5) | curses.A_BOLD) if is_sel else (curses.color_pair(2) if val else curses.A_DIM)
                    self._safe_addstr(row, x + 2 + label_w, box[:val_w].ljust(val_w), attr)
                elif ftype == "button":
                    btn = f"  ▶ {field['button_text']}  "
                    attr = (curses.color_pair(5) | curses.A_BOLD) if is_sel else (curses.color_pair(2) | curses.A_BOLD)
                    self._safe_addstr(row, x + 2 + label_w, btn[:val_w], attr)

            hint = "Tip: Press F3 on path fields to open File Browser, Enter/F5 to run."
            self._safe_addstr(y + h - 2, x + 2, hint[:w - 4], curses.A_DIM)
        else:
            _act_id, label, desc = MENU_ITEMS[self.menu_idx]
            self._draw_box(y, x, h, w, title="OVERVIEW", attr=curses.color_pair(1), title_attr=curses.color_pair(1) | curses.A_BOLD)
            self._safe_addstr(y + 1, x + 3, f"Selected: {label}", curses.color_pair(3) | curses.A_BOLD)
            self._safe_addstr(y + 2, x + 3, desc[:w - 6], curses.color_pair(8))

            if h >= 8:
                self._safe_addstr(y + 4, x + 3, "Available Crypto & Compression Engines:", curses.color_pair(1) | curses.A_BOLD)
                rows = [
                    f"  • HUF8 / HUF8PRO : Argon2id + AES-256-CTR + HMAC-SHA256 {'[OK]' if huf8._HUF8_DEPS_OK else '[MISSING DEPS]'}",
                    f"  • HUF7 / HUF7M   : PBKDF2-SHA256 + SHAKE-256 + BLAKE2b  [OK] (legacy: huf7o/huf7mo)",
                    f"  • HUF6 / HUF6M   : Encrypted Huffman + Noise + Perm+MAC [OK] (legacy: huf6o/huf6mo)",
                    f"  • Compressors    : HUFS, XZ, GZ, ZSTD, 7Z",
                    f"  • Console        : Select 'Built-in Console' or press ':' / F2 ('!' for full $SHELL)",
                ]
                for i, line in enumerate(rows):
                    if y + 5 + i < y + h - 1:
                        self._safe_addstr(y + 5 + i, x + 2, line[:w - 4], curses.color_pair(8))

    def _draw_progress_panel(self, y, x, h, w):
        with self.task_lock:
            running = self.task_running
            title = self.task_title
            stage = self.task_stage
            pct = self.task_pct
            cur = self.task_current
            tot = self.task_total
            unit = self.task_unit
            elapsed = (time.time() - self.task_start) if running else self.task_last_elapsed
            status = self.task_status

        border_col = curses.color_pair(3 if running else 1)
        self._draw_box(y, x, h, w, title="PROGRESS & STATUS", attr=border_col, title_attr=border_col | curses.A_BOLD)

        spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[int(time.time() * 10) % 10] if running else "●"
        status_line = f"{spinner} {title or status}"
        if elapsed > 0:
            status_line += f"  ({elapsed:.2f}s)"
        status_attr = curses.color_pair(3 if running else (4 if status.startswith("Failed") else 2)) | curses.A_BOLD
        self._safe_addstr(y + 1, x + 2, status_line[:w - 4], status_attr)

        right_txt = f"{pct:3d}%"
        if unit == "tests" and tot > 0:
            right_txt = f"{pct:3d}% ({cur}/{tot})"
        elif unit == "bytes" and tot > 1024 and cur <= tot:
            right_txt = f"{pct:3d}% ({utils.human_size(cur)}/{utils.human_size(tot)})"
        bar_color = 3 if running else (4 if status.startswith("Failed") else 2)
        self._draw_bar(y + 2, x + 2, w - 4, pct, stage[:14], right_txt, bar_color)

        if running:
            eta_str = ""
            if pct > 2 and elapsed > 0.2:
                eta = elapsed * (100.0 - pct) / pct
                eta_str = f"ETA ~{eta:.1f}s"
            self._safe_addstr(y + 3, x + 2, f"Task running in background... {eta_str}"[:w - 4], curses.A_DIM)
        else:
            self._safe_addstr(y + 3, x + 2, f"Status: {status}"[:w - 4], curses.A_DIM)

    def _draw_log_panel(self, y, x, h, w):
        self._draw_box(y, x, h, w, title="ACTIVITY LOG  (Press ':' or F2 for Built-in Console)", attr=curses.color_pair(1), title_attr=curses.color_pair(1) | curses.A_BOLD)
        with self.task_lock:
            items = list(self.logs)
        visible_h = max(1, h - 2)
        max_scroll = max(0, len(items) - visible_h)
        self.log_scroll = max(0, min(self.log_scroll, max_scroll))
        start = max(0, len(items) - visible_h - self.log_scroll)
        end = start + visible_h
        for i, (ts, lvl, msg) in enumerate(items[start:end]):
            row = y + 1 + i
            col = curses.color_pair(8)
            if lvl == "OK":
                col = curses.color_pair(2)
            elif lvl == "WARN":
                col = curses.color_pair(3)
            elif lvl == "ERROR":
                col = curses.color_pair(4) | curses.A_BOLD
            elif lvl == "INFO":
                col = curses.color_pair(1)
            prefix = f"{ts} [{lvl:<5}] "
            self._safe_addstr(row, x + 2, prefix, col)
            self._safe_addstr_ansi(row, x + 2 + len(prefix), msg, curses.color_pair(8), max_width=max(0, w - 4 - len(prefix)))

    def _draw_console_panel(self, y, x, h, w):
        self._draw_box(
            y, x, h, w,
            title="BUILT-IN CONSOLE  (hufcrypt <cmd> | cd | ls | clear | exit | any shell cmd)",
            attr=curses.color_pair(3),
            title_attr=curses.color_pair(3) | curses.A_BOLD,
        )
        with self.task_lock:
            lines = list(self.console_output)
        out_h = max(1, h - 3)
        max_scroll = max(0, len(lines) - out_h)
        self.console_scroll = max(0, min(self.console_scroll, max_scroll))
        start = max(0, len(lines) - out_h - self.console_scroll)
        end = start + out_h
        for i, (lvl, line) in enumerate(lines[start:end]):
            row = y + 1 + i
            attr = curses.color_pair(8)
            if lvl == "CMD":
                attr = curses.color_pair(7) | curses.A_BOLD
            elif lvl == "ERR":
                attr = curses.color_pair(4)
            elif lvl == "OK":
                attr = curses.color_pair(2)
            self._safe_addstr_ansi(row, x + 2, line, attr, max_width=w - 4)

        # Prompt line
        prompt = f"{os.path.basename(self.cwd) or '/'}$ "
        max_in = max(4, w - 4 - len(prompt) - 1)
        shown = self.console_input[-max_in:] if len(self.console_input) > max_in else self.console_input
        self._safe_addstr(y + h - 2, x + 2, prompt, curses.color_pair(7) | curses.A_BOLD)
        self._safe_addstr(y + h - 2, x + 2 + len(prompt), shown + "█", curses.color_pair(8) | curses.A_BOLD)

    def _draw_file_browser(self, h, w):
        bw = min(w - 6, max(54, int(w * 0.72)))
        bh = min(h - 4, max(14, int(h * 0.75)))
        by = (h - bh) // 2
        bx = (w - bw) // 2
        for r in range(by, by + bh):
            self._safe_addstr(r, bx, " " * bw, curses.color_pair(8))
        self._draw_box(by, bx, bh, bw, title=f"FILE BROWSER: {self.browser_dir}", attr=curses.color_pair(3), title_attr=curses.color_pair(3) | curses.A_BOLD)

        list_h = bh - 3
        if self.browser_idx < self.browser_scroll:
            self.browser_scroll = self.browser_idx
        elif self.browser_idx >= self.browser_scroll + list_h:
            self.browser_scroll = self.browser_idx - list_h + 1

        for i in range(list_h):
            eidx = self.browser_scroll + i
            if eidx >= len(self.browser_entries):
                break
            name, is_dir, size = self.browser_entries[eidx]
            is_sel = (eidx == self.browser_idx)
            icon = "[DIR] " if is_dir else "      "
            sz = "" if is_dir else utils.human_size(size)
            line = f"{icon}{name}"
            line = line[:bw - 14].ljust(bw - 14) + sz.rjust(10)
            attr = (curses.color_pair(5) | curses.A_BOLD) if is_sel else (curses.color_pair(1) if is_dir else curses.color_pair(8))
            self._safe_addstr(by + 1 + i, bx + 2, line[:bw - 4], attr)

        tip = "Enter: open dir / pick file | Space: pick highlighted dir | Backspace: parent | Esc: cancel"
        self._safe_addstr(by + bh - 2, bx + 2, tip[:bw - 4], curses.A_DIM)

    def _draw_help_modal(self, h, w):
        bw = min(w - 6, 72)
        bh = min(h - 4, 19)
        by = (h - bh) // 2
        bx = (w - bw) // 2
        for r in range(by, by + bh):
            self._safe_addstr(r, bx, " " * bw, curses.color_pair(8))
        self._draw_box(by, bx, bh, bw, title="HUFCRYPT TUI HELP", attr=curses.color_pair(3), title_attr=curses.color_pair(3) | curses.A_BOLD)
        lines = [
            "Navigation:",
            "  Up/Down         Move in menu / form fields",
            "  Enter           Open operation / run button / confirm",
            "  Left/Right      Switch format or compression choice",
            "  Space           Toggle checkbox / pick directory in browser",
            "  F3              Open File Browser for path input fields",
            "  F5              Execute current operation immediately",
            "  Ctrl+R          Force full screen redraw",
            "",
            "Console & Shell:",
            "  Built-in Console (':' or F2)  Run commands right inside TUI:",
            "                                hufcrypt <args>, cd, ls, clear, etc.",
            "  External Shell ('!')          Temporarily suspend TUI and open $SHELL",
            "                                (type 'exit' to return to TUI)",
            "",
            "  Press any key to close this help window.",
        ]
        for i, line in enumerate(lines):
            if by + 1 + i < by + bh - 1:
                self._safe_addstr(by + 1 + i, bx + 2, line[:bw - 4], curses.color_pair(8))

    # ------------------------------------------------------------------
    # Forms setup
    # ------------------------------------------------------------------
    def _open_form(self, action):
        self.form_action = action
        self.form_active = True
        self.form_idx = 0

        if action == "enc":
            self.form_fields = [
                {"key": "input", "label": "Input File", "type": "text", "value": "", "placeholder": "path/to/file (F3 browse)", "browse": True},
                {"key": "format", "label": "Format", "type": "choice", "options": self.app.ENCRYPTED_FORMATS, "index": len(self.app.ENCRYPTED_FORMATS) - 1},
                {"key": "output", "label": "Output File", "type": "text", "value": "", "placeholder": "auto (<input>.enc)"},
                {"key": "password", "label": "Password", "type": "password", "value": "", "placeholder": "leave empty if -rp or -pf"},
                {"key": "password_file", "label": "Password File", "type": "text", "value": "", "placeholder": "optional .txt/.huf (F3)", "browse": True},
                {"key": "random_password", "label": "Random Password", "type": "bool", "value": False},
                {"key": "replace", "label": "Replace In-Place", "type": "bool", "value": False},
                {"key": "run", "label": "Action", "type": "button", "button_text": "ENCRYPT NOW"},
            ]
        elif action == "dec":
            self.form_fields = [
                {"key": "input", "label": "Encrypted File", "type": "text", "value": "", "placeholder": "path/to/file.enc (F3 browse)", "browse": True},
                {"key": "output", "label": "Output File", "type": "text", "value": "", "placeholder": "auto (strip .enc)"},
                {"key": "password", "label": "Password", "type": "password", "value": "", "placeholder": "required unless password file"},
                {"key": "password_file", "label": "Password File", "type": "text", "value": "", "placeholder": "optional .txt/.huf (F3)", "browse": True},
                {"key": "replace", "label": "Replace In-Place", "type": "bool", "value": False},
                {"key": "run", "label": "Action", "type": "button", "button_text": "DECRYPT NOW"},
            ]
        elif action == "arch":
            self.form_fields = [
                {"key": "input", "label": "Source Dir/File", "type": "text", "value": "", "placeholder": "path/to/folder (F3 browse)", "browse": True},
                {"key": "format", "label": "Format", "type": "choice", "options": self.app.ALL_FORMATS, "index": len(self.app.ALL_FORMATS) - 1},
                {"key": "comp", "label": "Compression", "type": "choice", "options": COMP_ALGOS, "index": 0},
                {"key": "output", "label": "Output Archive", "type": "text", "value": "", "placeholder": "auto (.tzam / .tzam.enc)"},
                {"key": "password", "label": "Password", "type": "password", "value": "", "placeholder": "for encrypted formats"},
                {"key": "password_file", "label": "Password File", "type": "text", "value": "", "placeholder": "optional .txt/.huf (F3)", "browse": True},
                {"key": "random_password", "label": "Random Password", "type": "bool", "value": False},
                {"key": "run", "label": "Action", "type": "button", "button_text": "CREATE ARCHIVE"},
            ]
        elif action == "unarch":
            self.form_fields = [
                {"key": "input", "label": "Archive File", "type": "text", "value": "", "placeholder": "path/to/file.tzam(.enc) (F3)", "browse": True},
                {"key": "path", "label": "Extract Dir", "type": "text", "value": "", "placeholder": "auto (archive name)", "browse": True},
                {"key": "password", "label": "Password", "type": "password", "value": "", "placeholder": "if encrypted"},
                {"key": "password_file", "label": "Password File", "type": "text", "value": "", "placeholder": "optional .txt/.huf (F3)", "browse": True},
                {"key": "run", "label": "Action", "type": "button", "button_text": "EXTRACT ARCHIVE"},
            ]
        elif action == "huf":
            self.form_fields = [
                {"key": "input", "label": "Input File", "type": "text", "value": "", "placeholder": "path/to/file (F3 browse)", "browse": True},
                {"key": "comp", "label": "Compression", "type": "choice", "options": ["huf", "xz", "gz", "zst", "7z"], "index": 0},
                {"key": "output", "label": "Output File", "type": "text", "value": "", "placeholder": "auto (<input>.<ext>)"},
                {"key": "run", "label": "Action", "type": "button", "button_text": "COMPRESS NOW"},
            ]
        elif action == "unhuf":
            self.form_fields = [
                {"key": "input", "label": "Compressed File", "type": "text", "value": "", "placeholder": "path/to/file.huf/.xz (F3)", "browse": True},
                {"key": "output", "label": "Output File", "type": "text", "value": "", "placeholder": "auto"},
                {"key": "run", "label": "Action", "type": "button", "button_text": "DECOMPRESS NOW"},
            ]
        elif action == "convert":
            self.form_fields = [
                {"key": "input", "label": "Source Archive", "type": "text", "value": "", "placeholder": "path/to/file.tzam(.enc) (F3)", "browse": True},
                {"key": "format", "label": "Target Format", "type": "choice", "options": self.app.ALL_FORMATS, "index": len(self.app.ALL_FORMATS) - 1},
                {"key": "comp", "label": "Target Comp", "type": "choice", "options": COMP_ALGOS, "index": 0},
                {"key": "output", "label": "Output Archive", "type": "text", "value": "", "placeholder": "auto"},
                {"key": "password", "label": "Password", "type": "password", "value": "", "placeholder": "source/target password"},
                {"key": "password_file", "label": "Password File", "type": "text", "value": "", "placeholder": "optional .txt/.huf (F3)", "browse": True},
                {"key": "random_password", "label": "Random New Pwd", "type": "bool", "value": False},
                {"key": "run", "label": "Action", "type": "button", "button_text": "CONVERT ARCHIVE"},
            ]

    def _get_form_values(self):
        vals = {}
        for f in self.form_fields:
            if f["type"] == "choice":
                vals[f["key"]] = f["options"][f["index"]]
            elif f["type"] != "button":
                vals[f["key"]] = f.get("value", "")
        return vals

    def _submit_form(self):
        with self.task_lock:
            if self.task_running:
                self._add_log("WARN", "Another task is already running. Please wait.")
                return

        vals = self._get_form_values()
        act = self.form_action
        inp = (vals.get("input") or "").strip()
        if not inp:
            self._add_log("ERROR", "Input path is required (use F3 to browse).")
            return
        if not os.path.isabs(inp):
            inp = os.path.join(self.cwd, inp)

        ns = argparse.Namespace(
            input=inp,
            output=(vals.get("output") or "").strip() or None,
            path=(vals.get("path") or "").strip() or None,
            format=vals.get("format"),
            comp=vals.get("comp", "xz"),
            password=vals.get("password") if vals.get("password") else None,
            password_file=(vals.get("password_file") or "").strip() or None,
            random_password=bool(vals.get("random_password", False)),
            replace=bool(vals.get("replace", False)),
            quiet=False,
        )
        if ns.output and not os.path.isabs(ns.output):
            ns.output = os.path.join(self.cwd, ns.output)
        if ns.path and not os.path.isabs(ns.path):
            ns.path = os.path.join(self.cwd, ns.path)
        if ns.password_file and not os.path.isabs(ns.password_file):
            ns.password_file = os.path.join(self.cwd, ns.password_file)

        # Avoid blocking on getpass() in background thread.
        if act in ("dec", "unarch") and ns.password is None and ns.password_file is None:
            if act == "dec":
                self._add_log("ERROR", "Password or Password File is required for decryption.")
                return
            try:
                with open(inp, "rb") as f:
                    hdr = f.read(4)
                if not hdr.startswith(b"HUFS"):
                    self._add_log("ERROR", "Encrypted archive requires Password or Password File.")
                    return
            except OSError as e:
                self._add_log("ERROR", str(e))
                return

        if act in ("enc", "arch", "convert"):
            fmt = ns.format
            if fmt in self.app.ENCRYPTED_FORMATS and ns.password is None and ns.password_file is None and not ns.random_password:
                ns.random_password = True
                self._add_log("WARN", "No password entered -> enabling Random Password generation.")

        cmd_map = {
            "enc": (f"Encrypt ({ns.format.upper()})", self.app.cmd_encrypt),
            "dec": ("Decrypt File", self.app.cmd_decrypt),
            "arch": (f"Archive ({ns.format.upper()}+{ns.comp.upper()})", self.app.cmd_arch),
            "unarch": ("Extract Archive", self.app.cmd_unarch),
            "huf": (f"Compress ({ns.comp.upper()})", self.app.cmd_huf),
            "unhuf": ("Decompress File", self.app.cmd_unhuf),
            "convert": (f"Convert -> {ns.format.upper()}", self.app.cmd_convert),
        }
        title, fn = cmd_map[act]
        self._start_background_task(title, lambda: fn(ns), unit="bytes")

    def _start_background_task(self, title, fn, unit="bytes"):
        with self.task_lock:
            if self.task_running:
                self._add_log("WARN", "A task is already running.")
                return
            self.task_running = True
            self.task_title = title
            self.task_stage = "Starting"
            self.task_pct = 0
            self.task_current = 0
            self.task_total = 0
            self.task_unit = unit
            self.task_start = time.time()
            self.task_status = f"Running: {title}"

        self._add_log("INFO", f"Started: {title}")

        def _worker():
            rc = 0
            err_msg = None
            try:
                res = fn()
                if isinstance(res, int):
                    rc = res
                elif res is False:
                    rc = 1
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 1
                err_msg = str(e) if not isinstance(e.code, int) else None
            except Exception as e:
                rc = 1
                err_msg = str(e)

            elapsed = time.time() - self.task_start
            with self.task_lock:
                self.task_running = False
                self.task_last_elapsed = elapsed
                if rc == 0:
                    self.task_pct = 100
                    self.task_stage = "Done"
                    self.task_status = f"Completed: {title} ({elapsed:.2f}s)"
                else:
                    self.task_stage = "Error"
                    self.task_status = f"Failed: {err_msg or title}"
            if err_msg:
                self._add_log("ERROR", err_msg)
            elif rc == 0:
                self._add_log("OK", f"Finished: {title} in {elapsed:.2f}s")
            else:
                self._add_log("ERROR", f"Failed: {title} (exit {rc})")

        self.task_thread = threading.Thread(target=_worker, daemon=True)
        self.task_thread.start()

    def _start_test_suite_task(self):
        """Run built-in test suite in an isolated subprocess (DEVNULL stdin, piped stdout/stderr)
        so child processes can never touch the curses TTY or leak prompts."""
        script_path = _find_cli_script()
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        env["HUFCRYPT_FORCE_COLOR"] = "1"

        def _run():
            proc = subprocess.Popen(
                [sys.executable, script_path, "--tests"],
                cwd=self.cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                env=env,
            )
            assert proc.stdout is not None
            for raw in proc.stdout:
                line_raw = _NON_SGR_ANSI_RE.sub("", raw.rstrip("\r\n"))
                plain = utils._ANSI_RE.sub("", line_raw)
                if not plain.strip():
                    continue
                lvl = "INFO"
                if "[PASS]" in plain or "SUCCESS:" in plain:
                    lvl = "OK"
                elif "[FAIL]" in plain or "ERROR" in plain:
                    lvl = "ERROR"
                elif "[SKIP]" in plain or "WARNING" in plain:
                    lvl = "WARN"
                self._add_log(lvl, line_raw)

                m = _TEST_PROGRESS_RE.search(plain)
                if m:
                    done = int(m.group(1))
                    tot = max(_EXPECTED_TESTS, done)
                    pct = min(99, int(done * 100 / tot))
                    self._on_progress("Testing", done, tot, pct)
            return proc.wait()

        self._start_background_task("Built-in Test Suite", _run, unit="tests")

    # ------------------------------------------------------------------
    # File browser
    # ------------------------------------------------------------------
    def _open_browser(self, target_field):
        start_dir = self.cwd
        cur_val = (target_field.get("value") or "").strip()
        if cur_val:
            cand = cur_val if os.path.isabs(cur_val) else os.path.join(self.cwd, cur_val)
            if os.path.isdir(cand):
                start_dir = cand
            elif os.path.isdir(os.path.dirname(cand)):
                start_dir = os.path.dirname(cand)
        self.browser_target_field = target_field
        self.browser_active = True
        self._load_browser_dir(os.path.abspath(start_dir))

    def _load_browser_dir(self, path):
        self.browser_dir = os.path.abspath(path)
        entries = [("..", True, 0)]
        try:
            with os.scandir(self.browser_dir) as it:
                dirs = []
                files = []
                for e in it:
                    try:
                        is_d = e.is_dir(follow_symlinks=False)
                        sz = 0 if is_d else e.stat(follow_symlinks=False).st_size
                        if is_d:
                            dirs.append((e.name, True, 0))
                        else:
                            files.append((e.name, False, sz))
                    except OSError:
                        continue
                dirs.sort(key=lambda t: t[0].lower())
                files.sort(key=lambda t: t[0].lower())
                entries.extend(dirs)
                entries.extend(files)
        except OSError as e:
            self._add_log("ERROR", f"Cannot list {self.browser_dir}: {e}")
        self.browser_entries = entries
        self.browser_idx = 0
        self.browser_scroll = 0

    def _handle_browser_key(self, ch):
        if ch == 27:  # Esc
            self.browser_active = False
        elif ch == curses.KEY_UP:
            self.browser_idx = max(0, self.browser_idx - 1)
        elif ch == curses.KEY_DOWN:
            self.browser_idx = min(len(self.browser_entries) - 1, self.browser_idx + 1)
        elif ch == curses.KEY_PPAGE:
            self.browser_idx = max(0, self.browser_idx - 10)
        elif ch == curses.KEY_NPAGE:
            self.browser_idx = min(len(self.browser_entries) - 1, self.browser_idx + 10)
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            parent = os.path.dirname(self.browser_dir)
            if parent and parent != self.browser_dir:
                self._load_browser_dir(parent)
        elif ch == ord(" "):
            if self.browser_entries:
                name, _is_dir, _ = self.browser_entries[self.browser_idx]
                chosen = self.browser_dir if name == ".." else os.path.join(self.browser_dir, name)
                if self.browser_target_field is not None:
                    self.browser_target_field["value"] = os.path.relpath(chosen, self.cwd) if chosen.startswith(self.cwd + os.sep) else chosen
                self.browser_active = False
        elif ch in (10, 13, curses.KEY_ENTER):
            if not self.browser_entries:
                return
            name, is_dir, _ = self.browser_entries[self.browser_idx]
            if name == "..":
                parent = os.path.dirname(self.browser_dir)
                if parent:
                    self._load_browser_dir(parent)
            elif is_dir:
                self._load_browser_dir(os.path.join(self.browser_dir, name))
            else:
                chosen = os.path.join(self.browser_dir, name)
                if self.browser_target_field is not None:
                    self.browser_target_field["value"] = os.path.relpath(chosen, self.cwd) if chosen.startswith(self.cwd + os.sep) else chosen
                self.browser_active = False

    # ------------------------------------------------------------------
    # Built-in Console & External $SHELL
    # ------------------------------------------------------------------
    def _launch_full_shell(self):
        shell_bin = os.environ.get("SHELL") or shutil.which("bash") or "/bin/sh"
        curses.def_prog_mode()
        curses.endwin()
        old_tui = utils.TUI_MODE
        utils.TUI_MODE = False
        try:
            print(f"\n[HUFCRYPT TUI] External shell: {shell_bin} (cwd: {self.cwd}). Type 'exit' to return to TUI.\n")
            subprocess.run([shell_bin], cwd=self.cwd)
        except Exception as e:
            self._add_log("ERROR", f"Shell failed: {e}")
        finally:
            utils.TUI_MODE = old_tui
            curses.reset_prog_mode()
            self.stdscr.keypad(True)
            self.stdscr.nodelay(True)
            curses.curs_set(0)
            self.stdscr.clearok(True)
            self.stdscr.clear()
            self.stdscr.refresh()
        self._add_log("INFO", "Returned from external shell.")

    def _run_console_command(self, cmdline):
        cmdline = cmdline.strip()
        if not cmdline:
            return
        self.console_history.append(cmdline)
        self.console_hist_idx = -1
        self.console_scroll = 0
        self._add_console_line("CMD", f"$ {cmdline}")

        if cmdline in ("exit", "close"):
            self.console_open = False
            return
        if cmdline == "clear":
            with self.task_lock:
                self.console_output.clear()
            return
        if cmdline == "shell":
            self._launch_full_shell()
            return
        if cmdline == "pwd":
            self._add_console_line("OUT", self.cwd)
            return
        if cmdline == "cd" or cmdline.startswith("cd "):
            target = cmdline[2:].strip() or os.path.expanduser("~")
            target = os.path.expanduser(target)
            if not os.path.isabs(target):
                target = os.path.abspath(os.path.join(self.cwd, target))
            if os.path.isdir(target):
                self.cwd = target
                os.chdir(target)
                self._add_console_line("OK", f"Changed directory -> {self.cwd}")
                self._add_log("INFO", f"CWD changed to {self.cwd}")
            else:
                self._add_console_line("ERR", f"No such directory: {target}")
            return

        try:
            parts = shlex.split(cmdline)
        except ValueError as e:
            self._add_console_line("ERR", f"Parse error: {e}")
            return

        if parts and parts[0] == "hufcrypt":
            script_path = _find_cli_script()
            run_cmd = [sys.executable, script_path] + parts[1:]
            use_shell = False
        else:
            run_cmd = cmdline
            use_shell = True

        def _exec():
            try:
                env = os.environ.copy()
                env["HUFCRYPT_FORCE_COLOR"] = "1"
                proc = subprocess.Popen(
                    run_cmd,
                    shell=use_shell,
                    cwd=self.cwd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                    env=env,
                )
                self.console_proc = proc
                assert proc.stdout is not None
                for raw in proc.stdout:
                    clean = _NON_SGR_ANSI_RE.sub("", raw.rstrip("\r\n"))
                    self._add_console_line("OUT", clean)
                rc = proc.wait()
                if rc != 0:
                    self._add_console_line("ERR", f"[exit {rc}]")
            except Exception as e:
                self._add_console_line("ERR", str(e))
            finally:
                self.console_proc = None

        threading.Thread(target=_exec, daemon=True).start()

    def _handle_console_key(self, ch):
        if ch in (27, curses.KEY_F2):
            self.console_open = False
        elif ch == 3:  # Ctrl+C: terminate running console command if any
            if self.console_proc and self.console_proc.poll() is None:
                try:
                    self.console_proc.terminate()
                    self._add_console_line("ERR", "^C (terminated)")
                except Exception:
                    pass
            else:
                self.console_input = ""
        elif ch in (10, 13, curses.KEY_ENTER):
            cmd = self.console_input
            self.console_input = ""
            self._run_console_command(cmd)
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            self.console_input = self.console_input[:-1]
        elif ch == curses.KEY_UP:
            if self.console_history:
                if self.console_hist_idx == -1:
                    self.console_hist_idx = len(self.console_history) - 1
                else:
                    self.console_hist_idx = max(0, self.console_hist_idx - 1)
                self.console_input = self.console_history[self.console_hist_idx]
        elif ch == curses.KEY_DOWN:
            if self.console_history and self.console_hist_idx != -1:
                if self.console_hist_idx < len(self.console_history) - 1:
                    self.console_hist_idx += 1
                    self.console_input = self.console_history[self.console_hist_idx]
                else:
                    self.console_hist_idx = -1
                    self.console_input = ""
        elif ch == curses.KEY_PPAGE:
            self.console_scroll += 5
        elif ch == curses.KEY_NPAGE:
            self.console_scroll = max(0, self.console_scroll - 5)
        elif ch == 12:  # Ctrl+L
            with self.task_lock:
                self.console_output.clear()
        elif 32 <= ch <= 126 or ch >= 160:
            try:
                self.console_input += chr(ch)
            except ValueError:
                pass

    # ------------------------------------------------------------------
    # Form & Menu key handlers
    # ------------------------------------------------------------------
    def _handle_form_key(self, ch):
        field = self.form_fields[self.form_idx]
        ftype = field["type"]

        if ch == 27:  # Esc
            self.form_active = False
            return
        if ch == curses.KEY_F2:
            self.console_open = True
            return
        if ch == curses.KEY_F5:
            self._submit_form()
            return
        if ch == curses.KEY_F3 and field.get("browse"):
            self._open_browser(field)
            return
        if ch == curses.KEY_UP:
            self.form_idx = (self.form_idx - 1) % len(self.form_fields)
            return
        if ch in (curses.KEY_DOWN, 9):  # Down or Tab
            self.form_idx = (self.form_idx + 1) % len(self.form_fields)
            return

        if ftype == "choice":
            if ch == curses.KEY_LEFT:
                field["index"] = (field["index"] - 1) % len(field["options"])
            elif ch in (curses.KEY_RIGHT, ord(" ")):
                field["index"] = (field["index"] + 1) % len(field["options"])
            elif ch in (10, 13, curses.KEY_ENTER):
                self.form_idx = (self.form_idx + 1) % len(self.form_fields)
        elif ftype == "bool":
            if ch in (ord(" "), curses.KEY_LEFT, curses.KEY_RIGHT, 10, 13, curses.KEY_ENTER):
                field["value"] = not field["value"]
        elif ftype == "button":
            if ch in (10, 13, curses.KEY_ENTER, ord(" ")):
                self._submit_form()
        elif ftype in ("text", "password"):
            if ch in (10, 13, curses.KEY_ENTER):
                self.form_idx = (self.form_idx + 1) % len(self.form_fields)
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                field["value"] = field["value"][:-1]
            elif ch == 21:  # Ctrl+U clear line
                field["value"] = ""
            elif 32 <= ch <= 126 or ch >= 160:
                try:
                    field["value"] += chr(ch)
                except ValueError:
                    pass

    def _request_quit(self):
        with self.task_lock:
            busy = self.task_running
        if busy and not self._quit_confirm:
            self._quit_confirm = True
            self._add_log("WARN", "Task is still running! Press 'q' again to force quit.")
            return
        self.running = False

    def _handle_menu_key(self, ch):
        if ch in (ord("q"), ord("Q"), ord("й"), ord("Й"), 17):
            self._request_quit()
            return
        self._quit_confirm = False
        if ch in (curses.KEY_F1, ord("?")):
            self.help_open = True
        elif ch in (ord(":"), curses.KEY_F2):
            self.console_open = True
        elif ch == ord("!"):
            self._launch_full_shell()
        elif ch == curses.KEY_UP:
            self.menu_idx = (self.menu_idx - 1) % len(MENU_ITEMS)
        elif ch == curses.KEY_DOWN:
            self.menu_idx = (self.menu_idx + 1) % len(MENU_ITEMS)
        elif ch == curses.KEY_PPAGE:
            self.log_scroll += 5
        elif ch == curses.KEY_NPAGE:
            self.log_scroll = max(0, self.log_scroll - 5)
        elif ch in (10, 13, curses.KEY_ENTER):
            act_id = MENU_ITEMS[self.menu_idx][0]
            if act_id == "quit":
                self._request_quit()
            elif act_id == "console":
                self.console_open = True
            elif act_id == "tests":
                self._start_test_suite_task()
            else:
                self._open_form(act_id)

    # ------------------------------------------------------------------
    # Event loop
    # ------------------------------------------------------------------
    def run(self):
        curses.curs_set(0)
        self.stdscr.keypad(True)
        self.stdscr.nodelay(True)

        old_tui = utils.TUI_MODE
        old_prog = utils.PROGRESS_CALLBACK
        old_log = utils.LOG_CALLBACK
        utils.TUI_MODE = True
        utils.PROGRESS_CALLBACK = self._on_progress
        utils.LOG_CALLBACK = self._add_log

        try:
            while self.running:
                self._update_telemetry()
                self._draw()

                try:
                    key = self.stdscr.get_wch()
                    ch = ord(key) if isinstance(key, str) and len(key) == 1 else (key if isinstance(key, int) else -1)
                except curses.error:
                    ch = -1

                if ch == -1:
                    time.sleep(0.04)
                    continue

                if ch == curses.KEY_RESIZE or ch == 18:  # Resize or Ctrl+R
                    self.stdscr.clearok(True)
                    self.stdscr.clear()
                    continue

                if self.help_open:
                    self.help_open = False
                    continue

                if self.browser_active:
                    self._handle_browser_key(ch)
                elif self.console_open:
                    self._handle_console_key(ch)
                elif self.form_active:
                    self._handle_form_key(ch)
                else:
                    self._handle_menu_key(ch)
        finally:
            if self.console_proc and self.console_proc.poll() is None:
                try:
                    self.console_proc.terminate()
                except Exception:
                    pass
            utils.TUI_MODE = old_tui
            utils.PROGRESS_CALLBACK = old_prog
            utils.LOG_CALLBACK = old_log


def run_tui(app_mod=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        utils.print_error("TUI requires an interactive terminal (TTY).")
        return 1

    def _entry(stdscr):
        app = HufcryptTUI(stdscr, app_mod=app_mod)
        app.run()

    try:
        curses.wrapper(_entry)
    except KeyboardInterrupt:
        return 0
    return 0
