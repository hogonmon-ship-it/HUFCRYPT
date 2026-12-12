import curses
import os
import sys
import stat
import time
import shlex
import shutil
import posixpath
import threading
import subprocess
import argparse
import re
from collections import deque

import utils
import arch
import huf6
import huf7
import huf8
import hcfm_editor
import hcfm_sftp

_ANSI_SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")
_NON_SGR_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-LN-Za-ln-z]")

# Map Russian layout characters to their physical QWERTY key for command hotkeys
_RU_TO_EN = str.maketrans(
    "йцукенгшщзхъфывапролджэячсмитьбюЙЦУКЕНГШЩЗХЪФЫВАПРОЛДЖЭЯЧСМИТЬБЮ",
    "qwertyuiop[]asdfghjkl;'zxcvbnm,.QWERTYUIOP{}ASDFGHJKL:\"ZXCVBNM<>",
)


def _read_key(stdscr):
    """Read a key using get_wch() so Unicode (including Cyrillic) works cleanly.
    Returns an int (curses keycode or ord) or None if no input."""
    try:
        key = stdscr.get_wch()
    except curses.error:
        return None
    if isinstance(key, str):
        return ord(key) if len(key) == 1 else None
    return key


def _hotkey_char(ch):
    """Convert keycode to ASCII hotkey char (mapping RU layout to EN for shortcuts)."""
    if not isinstance(ch, int) or ch < 0 or ch > 0x10FFFF:
        return ""
    c = chr(ch)
    return c.translate(_RU_TO_EN)


def _find_hcfm_script():
    mod_dir = os.path.dirname(os.path.abspath(__file__))
    for cand in ("hcfm.py", "hcfm"):
        p = os.path.join(mod_dir, cand)
        if os.path.isfile(p):
            return p
    return shutil.which("hcfm") or "hcfm"


def _find_hufcrypt_script():
    mod_dir = os.path.dirname(os.path.abspath(__file__))
    for cand in ("hufcrypt.py", "hufcrypt"):
        p = os.path.join(mod_dir, cand)
        if os.path.isfile(p):
            return p
    return shutil.which("hufcrypt") or "hufcrypt"


class LocalTreePane:
    """Interactive expandable directory tree for local filesystem."""

    def __init__(self, root_dir):
        self.root_dir = os.path.abspath(root_dir)
        self.expanded = {self.root_dir}
        self.show_hidden = False
        self.rows = []
        self.idx = 0
        self.scroll = 0
        self.refresh()

    def set_root(self, new_dir):
        self.root_dir = os.path.abspath(new_dir)
        self.expanded = {self.root_dir}
        self.idx = 0
        self.scroll = 0
        self.refresh()

    def refresh(self):
        old_path = self.selected_path()
        rows = []

        # Parent directory entry at top
        parent = os.path.dirname(self.root_dir)
        if parent and parent != self.root_dir:
            rows.append({
                "name": "..",
                "path": parent,
                "is_dir": True,
                "size": 0,
                "depth": 0,
                "prefix": "",
                "expanded": False,
                "is_parent": True,
            })

        def _walk(cur_dir, depth, ancestor_last):
            try:
                entries = list(os.scandir(cur_dir))
            except OSError:
                return
            items = []
            for e in entries:
                if not self.show_hidden and e.name.startswith("."):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                    is_d = stat.S_ISDIR(st.st_mode)
                    items.append((e.name, e.path, is_d, 0 if is_d else st.st_size))
                except OSError:
                    continue
            items.sort(key=lambda t: (not t[2], t[0].lower()))

            for i, (name, full, is_d, sz) in enumerate(items):
                is_last = (i == len(items) - 1)
                prefix = "".join("   " if al else "│  " for al in ancestor_last)
                branch = "└─ " if is_last else "├─ "
                is_exp = is_d and (full in self.expanded)
                rows.append({
                    "name": name,
                    "path": full,
                    "is_dir": is_d,
                    "size": sz,
                    "depth": depth,
                    "prefix": prefix + branch,
                    "expanded": is_exp,
                    "is_parent": False,
                })
                if is_exp and depth < 6:
                    _walk(full, depth + 1, ancestor_last + [is_last])

        _walk(self.root_dir, 0, [])
        self.rows = rows
        if old_path:
            for i, r in enumerate(self.rows):
                if r["path"] == old_path:
                    self.idx = i
                    break
        self.idx = max(0, min(self.idx, max(0, len(self.rows) - 1)))

    def selected(self):
        if 0 <= self.idx < len(self.rows):
            return self.rows[self.idx]
        return None

    def selected_path(self):
        sel = self.selected()
        return sel["path"] if sel else None

    def toggle_expand(self):
        sel = self.selected()
        if not sel or not sel["is_dir"] or sel.get("is_parent"):
            return
        p = sel["path"]
        if p in self.expanded:
            self.expanded.remove(p)
        else:
            self.expanded.add(p)
        self.refresh()


class RemoteTreePane:
    """Interactive expandable directory tree backed by RemoteSession (SSH/SFTP)."""

    def __init__(self, session):
        self.session = session
        self.root_dir = session.cwd
        self.expanded = {self.root_dir}
        self.show_hidden = False
        self.rows = []
        self.idx = 0
        self.scroll = 0
        self.error = None
        self.refresh()

    def set_root(self, new_dir):
        self.root_dir = self.session.normalize(new_dir)
        self.session.cwd = self.root_dir
        self.expanded = {self.root_dir}
        self.idx = 0
        self.scroll = 0
        self.refresh()

    def refresh(self):
        old_path = self.selected_path()
        rows = []
        self.error = None

        parent = posixpath.dirname(self.root_dir.rstrip("/")) or "/"
        if parent != self.root_dir:
            rows.append({
                "name": "..",
                "path": parent,
                "is_dir": True,
                "size": 0,
                "depth": 0,
                "prefix": "",
                "expanded": False,
                "is_parent": True,
            })

        def _walk(cur_dir, depth, ancestor_last):
            try:
                entries = self.session.listdir_attr(cur_dir)
            except Exception as e:
                self.error = str(e)
                return
            filtered = [e for e in entries if self.show_hidden or not e["name"].startswith(".")]
            for i, e in enumerate(filtered):
                is_last = (i == len(filtered) - 1)
                prefix = "".join("   " if al else "│  " for al in ancestor_last)
                branch = "└─ " if is_last else "├─ "
                full = e["path"]
                is_d = e["is_dir"]
                is_exp = is_d and (full in self.expanded)
                rows.append({
                    "name": e["name"],
                    "path": full,
                    "is_dir": is_d,
                    "size": e["size"],
                    "depth": depth,
                    "prefix": prefix + branch,
                    "expanded": is_exp,
                    "is_parent": False,
                })
                if is_exp and depth < 4:
                    _walk(full, depth + 1, ancestor_last + [is_last])

        _walk(self.root_dir, 0, [])
        self.rows = rows
        if old_path:
            for i, r in enumerate(self.rows):
                if r["path"] == old_path:
                    self.idx = i
                    break
        self.idx = max(0, min(self.idx, max(0, len(self.rows) - 1)))

    def selected(self):
        if 0 <= self.idx < len(self.rows):
            return self.rows[self.idx]
        return None

    def selected_path(self):
        sel = self.selected()
        return sel["path"] if sel else None

    def toggle_expand(self):
        sel = self.selected()
        if not sel or not sel["is_dir"] or sel.get("is_parent"):
            return
        p = sel["path"]
        if p in self.expanded:
            self.expanded.remove(p)
        else:
            self.expanded.add(p)
        self.refresh()


def _resolve_hcfm_module(app_mod=None):
    if app_mod is not None:
        return app_mod
    mod = sys.modules.get("hcfm")
    if mod is not None:
        return mod
    main_mod = sys.modules.get("__main__")
    if main_mod is not None and hasattr(main_mod, "cmd_pack"):
        return main_mod
    import hcfm as _hc
    return _hc


class HCFMTUI:
    """Dual-pane Tree File Manager + Preview + Embedded Console + SSH/SFTP + Nano+Compiler + HUFCRYPT."""

    def __init__(self, stdscr, start_dir=None, app_mod=None):
        self.stdscr = stdscr
        self.app = _resolve_hcfm_module(app_mod)
        self.running = True
        self.local_pane = LocalTreePane(start_dir or os.getcwd())
        self.remote_session = None
        self.remote_pane = None
        self.active_pane = "local"  # "local" | "remote" | "console"

        # Preview cache
        self.preview_path = None
        self.preview_lines = []

        # Embedded console at bottom (always visible)
        self.console_input = ""
        self.console_history = []
        self.console_hist_idx = -1
        self.console_output = deque(maxlen=500)
        self.console_scroll = 0
        self.console_lock = threading.Lock()
        self.console_proc = None

        # Background transfer/archive status
        self.status_msg = "Ready | a/F10: Actions Menu | y/x/v: Copy/Cut/Paste | R: Rename | p/u: Pack/Unpack | e: Nano | : Console"
        self.busy = False
        self.busy_text = ""
        self._need_local_refresh = False
        self._need_remote_refresh = False
        self._sftp_lock = threading.Lock()

        # Local clipboard (copy / cut) & Context Menu
        self.clipboard = None  # {"mode": "copy"|"cut", "path": str}
        self.ctx_menu_open = False
        self.ctx_menu_items = []
        self.ctx_menu_idx = 0
        self.ctx_menu_title = ""
        self.ctx_menu_stack = []
        self.ctx_menu_root_items = []
        self.ctx_menu_root_title = ""

        # SSH connect modal state
        self.ssh_modal = False
        self.ssh_fields = [
            {"key": "host", "label": "Host / IP", "value": "", "secret": False},
            {"key": "port", "label": "Port", "value": "22", "secret": False},
            {"key": "user", "label": "Username", "value": os.environ.get("USER", "root"), "secret": False},
            {"key": "password", "label": "Password", "value": "", "secret": True},
            {"key": "key", "label": "SSH Key Path", "value": "", "secret": False},
            {"key": "remote_dir", "label": "Remote Dir", "value": "", "secret": False},
        ]
        self.ssh_idx = 0

        # Help overlay
        self.help_open = False

        self._init_colors()
        self._console_log("OK", f"{self.app.DISPLAY_VERSION} started in {self.local_pane.root_dir}")
        self._console_log("OUT", "Commands: hcfm <cmd>, hufcrypt <cmd>, cd <dir>, ls, tree, cat, clear, ssh <user@host>, or any shell cmd")
        self._refresh_preview()

    def _init_colors(self):
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except Exception:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_CYAN, bg)       # Borders / dirs
        curses.init_pair(2, curses.COLOR_GREEN, bg)      # OK / active
        curses.init_pair(3, curses.COLOR_YELLOW, bg)     # Active border / warn
        curses.init_pair(4, curses.COLOR_RED, bg)        # Error
        curses.init_pair(5, curses.COLOR_BLACK, curses.COLOR_CYAN)  # Selected row
        curses.init_pair(6, curses.COLOR_WHITE, curses.COLOR_BLUE)  # Top/bottom bar
        curses.init_pair(7, curses.COLOR_MAGENTA, bg)    # Prompt / encrypted files
        curses.init_pair(8, curses.COLOR_WHITE, bg)      # Normal text

    def _console_log(self, lvl, text):
        clean = _NON_SGR_ANSI_RE.sub("", str(text)).replace("\r", "").replace("\t", "    ")
        with self.console_lock:
            for ln in clean.splitlines() or [""]:
                self.console_output.append((lvl, ln))

    def _safe_addstr(self, y, x, text, attr=0):
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        max_len = w - x - (1 if y == h - 1 else 0)
        if max_len <= 0:
            return
        s = "".join(ch if ch >= " " else " " for ch in str(text))
        try:
            self.stdscr.addstr(y, x, s[:max_len], attr)
        except curses.error:
            pass

    def _safe_addstr_ansi(self, y, x, text, base_attr=0, max_width=None):
        h, w = self.stdscr.getmaxyx()
        if y < 0 or y >= h or x < 0 or x >= w:
            return
        limit = w - x - (1 if y == h - 1 else 0)
        if max_width is not None:
            limit = min(limit, max_width)
        if limit <= 0:
            return
        cur_x = x
        rem = limit
        cur_attr = base_attr
        pos = 0
        s = str(text)
        for m in _ANSI_SGR_RE.finditer(s):
            chunk = s[pos:m.start()]
            if chunk and rem > 0:
                clean = "".join(ch if ch >= " " else " " for ch in chunk)[:rem]
                try:
                    self.stdscr.addstr(y, cur_x, clean, cur_attr)
                except curses.error:
                    pass
                cur_x += len(clean)
                rem -= len(clean)
            if rem <= 0:
                break
            codes = [c for c in m.group(1).split(";") if c != ""] or ["0"]
            for c in codes:
                try:
                    n = int(c)
                except ValueError:
                    continue
                if n == 0: cur_attr = base_attr
                elif n == 1: cur_attr |= curses.A_BOLD
                elif n == 2: cur_attr |= curses.A_DIM
                elif n == 31: cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(4)
                elif n == 32: cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(2)
                elif n == 33: cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(3)
                elif n == 35: cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(7)
                elif n == 36: cur_attr = (cur_attr & ~curses.A_COLOR) | curses.color_pair(1)
                elif n == 37: cur_attr = curses.color_pair(8) | curses.A_DIM
                elif n == 97: cur_attr = curses.color_pair(8) | curses.A_BOLD
            pos = m.end()
        if rem > 0 and pos < len(s):
            tail = "".join(ch if ch >= " " else " " for ch in s[pos:])[:rem]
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

    def _prompt_bar(self, prompt, initial="", secret=False):
        h, w = self.stdscr.getmaxyx()
        buf = initial
        self.stdscr.nodelay(False)
        curses.curs_set(1)
        try:
            while True:
                self._safe_addstr(h - 2, 0, " " * (w - 1), curses.color_pair(5))
                disp = ("•" * len(buf)) if secret else buf
                shown = f" {prompt}{disp}"
                self._safe_addstr(h - 2, 0, shown[-(w - 2):], curses.color_pair(5) | curses.A_BOLD)
                self.stdscr.refresh()
                ch = _read_key(self.stdscr)
                if ch is None:
                    continue
                if ch == 27:
                    return None
                if ch in (10, 13, curses.KEY_ENTER):
                    return buf
                if ch in (curses.KEY_BACKSPACE, 127, 8):
                    buf = buf[:-1]
                elif 32 <= ch <= 126 or ch >= 160:
                    try:
                        buf += chr(ch)
                    except ValueError:
                        pass
        finally:
            curses.curs_set(0)
            self.stdscr.nodelay(True)

    # ------------------------------------------------------------------
    # Preview & Tree rendering
    # ------------------------------------------------------------------
    def _refresh_preview(self):
        sel = self.local_pane.selected()
        if not sel:
            self.preview_path = None
            self.preview_lines = ["(empty directory)"]
            return
        p = sel["path"]
        if p == self.preview_path:
            return
        self.preview_path = p
        if sel["is_dir"]:
            try:
                cnt = len(os.listdir(p))
            except OSError:
                cnt = 0
            self.preview_lines = [
                f"[DIRECTORY] {p}",
                f"Items: {cnt}",
                "",
                "Enter : open directory",
                "Space : expand / collapse tree",
                "p     : pack directory (.tzam / .zip / .tar.xz)",
                "c     : copy to remote SFTP (when connected)",
            ]
            return
        try:
            st = os.lstat(p)
            lines = [
                f"File: {os.path.basename(p)}",
                f"Size: {utils.human_size(st.st_size)} | Mode: {stat.filemode(st.st_mode)}",
            ]
            with open(p, "rb") as f:
                sample = f.read(4096)
            if sample.startswith(b"HUFS"):
                lines.append("Type: HUFCRYPT HUFS compressed")
            elif sample[:4] in (huf8.MAGIC, huf8.MAGIC_PRO):
                lines.append(f"Type: HUFCRYPT {sample[:4].decode('ascii', 'ignore')} encrypted")
            elif len(sample) >= 20 and sample[16:20] in (huf6.ALL_MAGICS + huf7.ALL_MAGICS):
                lines.append(f"Type: HUFCRYPT {sample[16:20].decode('ascii', 'ignore')} encrypted")
            elif b"\x00" in sample[:512]:
                lines.append("Type: Binary file")
                lines.append("")
                hex_preview = " ".join(f"{b:02x}" for b in sample[:128])
                for i in range(0, len(hex_preview), 48):
                    lines.append(hex_preview[i:i + 48])
            else:
                lines.append("─" * 36)
                text = sample.decode("utf-8", errors="replace")
                lines.extend(text.splitlines()[:40])
            self.preview_lines = lines
        except Exception as e:
            self.preview_lines = [f"Cannot preview: {e}"]

    def _draw_tree_pane(self, pane, y, x, h, w, title, focused):
        border = curses.color_pair(3 if focused else 1)
        self._draw_box(y, x, h, w, title=title[:w - 6], attr=border, title_attr=border | curses.A_BOLD)
        list_h = max(1, h - 2)
        if pane.idx < pane.scroll:
            pane.scroll = pane.idx
        elif pane.idx >= pane.scroll + list_h:
            pane.scroll = pane.idx - list_h + 1

        for i in range(list_h):
            ridx = pane.scroll + i
            if ridx >= len(pane.rows):
                break
            row = pane.rows[ridx]
            is_sel = (ridx == pane.idx)
            if row.get("is_parent"):
                icon = "↩ "
                name_str = ".."
                sz_str = "<UP>"
            elif row["is_dir"]:
                icon = "▾ " if row["expanded"] else "▸ "
                name_str = row["name"] + "/"
                sz_str = "<DIR>"
            else:
                icon = "  "
                name_str = row["name"]
                sz_str = utils.human_size(row["size"])

            left_txt = f"{row['prefix']}{icon}{name_str}"
            max_left = max(4, w - 13)
            line = left_txt[:max_left].ljust(max_left) + sz_str.rjust(9)

            if is_sel and focused:
                attr = curses.color_pair(5) | curses.A_BOLD
            elif is_sel:
                attr = curses.A_REVERSE
            elif row["is_dir"]:
                attr = curses.color_pair(1) | curses.A_BOLD
            elif row["name"].endswith((".enc", ".tzam", ".huf")):
                attr = curses.color_pair(7)
            else:
                attr = curses.color_pair(8)
            self._safe_addstr(y + 1 + i, x + 1, line[:w - 2], attr)

    def _draw_console_pane(self, y, x, h, w):
        focused = (self.active_pane == "console")
        border = curses.color_pair(3 if focused else 1)
        title = "CONSOLE  (hcfm | hufcrypt | cd | ls | ssh | shell cmds)  [Tab/Esc: Trees]"
        self._draw_box(y, x, h, w, title=title[:w - 6], attr=border, title_attr=border | curses.A_BOLD)
        with self.console_lock:
            lines = list(self.console_output)
        out_h = max(1, h - 3)
        max_scroll = max(0, len(lines) - out_h)
        self.console_scroll = max(0, min(self.console_scroll, max_scroll))
        start = max(0, len(lines) - out_h - self.console_scroll)
        for i, (lvl, ln) in enumerate(lines[start:start + out_h]):
            attr = curses.color_pair(8)
            if lvl == "CMD": attr = curses.color_pair(7) | curses.A_BOLD
            elif lvl == "ERR": attr = curses.color_pair(4)
            elif lvl == "OK": attr = curses.color_pair(2)
            self._safe_addstr_ansi(y + 1 + i, x + 2, ln, attr, max_width=w - 4)

        prompt = f"{os.path.basename(self.local_pane.root_dir) or '/'}$ "
        max_in = max(4, w - 4 - len(prompt) - 1)
        shown = self.console_input[-max_in:] if len(self.console_input) > max_in else self.console_input
        self._safe_addstr(y + h - 2, x + 2, prompt, curses.color_pair(7) | curses.A_BOLD)
        cursor_ch = "█" if focused else ""
        self._safe_addstr(y + h - 2, x + 2 + len(prompt), shown + cursor_ch, curses.color_pair(8) | curses.A_BOLD)

    def _draw_ssh_modal(self, h, w):
        bw = min(w - 6, 66)
        bh = 13
        by = (h - bh) // 2
        bx = (w - bw) // 2
        for r in range(by, by + bh):
            self._safe_addstr(r, bx, " " * bw, 0)
        self._draw_box(by, bx, bh, bw, title="SSH / SFTP CONNECT", attr=curses.color_pair(3), title_attr=curses.color_pair(3) | curses.A_BOLD)
        for i, f in enumerate(self.ssh_fields):
            is_sel = (i == self.ssh_idx)
            lbl = f"{f['label']}:".ljust(14)
            val = ("•" * len(f["value"])) if f["secret"] else f["value"]
            val_w = bw - 18
            if is_sel:
                disp = (val[-(val_w - 1):] + "█").ljust(val_w)
                attr = curses.color_pair(5) | curses.A_BOLD
            else:
                disp = val[:val_w].ljust(val_w)
                attr = curses.color_pair(8)
            self._safe_addstr(by + 2 + i, bx + 2, lbl, curses.color_pair(3 if is_sel else 1))
            self._safe_addstr(by + 2 + i, bx + 16, disp, attr)

        btn_sel = (self.ssh_idx == len(self.ssh_fields))
        btn_attr = (curses.color_pair(5) | curses.A_BOLD) if btn_sel else (curses.color_pair(2) | curses.A_BOLD)
        self._safe_addstr(by + 9, bx + 16, "  ▶ CONNECT SFTP  ", btn_attr)
        self._safe_addstr(by + 11, bx + 2, "Up/Down/Tab: Move | Enter: Connect | Esc: Cancel"[:bw - 4], curses.A_DIM)

    def _draw_help_modal(self, h, w):
        bw = min(w - 6, 74)
        bh = min(h - 4, 21)
        by = (h - bh) // 2
        bx = (w - bw) // 2
        for r in range(by, by + bh):
            self._safe_addstr(r, bx, " " * bw, 0)
        self._draw_box(by, bx, bh, bw, title="HCFM FILE MANAGER HELP", attr=curses.color_pair(3), title_attr=curses.color_pair(3) | curses.A_BOLD)
        lines = [
            "Navigation & Tree:",
            "  Up/Down         Move selection       Space    Expand / collapse folder",
            "  Enter           Open folder / Edit   Bksp     Go to parent directory",
            "  Tab             Switch Local / Remote / Console   '.' Toggle hidden",
            "  a / F10         Open Context Menu for selected file/folder",
            "",
            "Local File Operations:",
            "  y / x / v       Copy / Cut / Paste (in current directory)",
            "  M / C           Move to path / Copy to path (or Duplicate)",
            "  R / d           Rename / Delete selected item",
            "  n / m           New file / New directory",
            "  chmod / i       Change permissions (CHMOD) / File Info + Hashes",
            "  e / r           Open in HCFM Nano / Compile & Run",
            "  p / u           Pack (.tzam/.zip/.tar.gz/.tar.xz) / Unpack",
            "  E / D           Encrypt (HUFCRYPT) / Decrypt",
            "",
            "SSH / SFTP Remote Tree:",
            "  s / S           Connect / Disconnect SSH/SFTP (second tree pane)",
            "  c               Copy selected item Local <-> Remote (Upload/Download)",
            "  : / F2          Focus bottom Embedded Console      q  Quit HCFM",
        ]
        for i, ln in enumerate(lines):
            if by + 1 + i < by + bh - 1:
                self._safe_addstr(by + 1 + i, bx + 2, ln[:bw - 4], curses.color_pair(8))

    def _draw_ctx_menu(self, h, w):
        items = self.ctx_menu_items
        bw = min(w - 6, 48)
        bh = min(h - 4, len(items) + 4)
        by = (h - bh) // 2
        bx = (w - bw) // 2
        for r in range(by, by + bh):
            self._safe_addstr(r, bx, " " * bw, 0)
        self._draw_box(by, bx, bh, bw, title=self.ctx_menu_title[:bw - 6], attr=curses.color_pair(3), title_attr=curses.color_pair(3) | curses.A_BOLD)
        list_h = bh - 3
        scroll = max(0, self.ctx_menu_idx - list_h + 1)
        for i in range(list_h):
            idx = scroll + i
            if idx >= len(items):
                break
            item = items[idx]
            act_id, label, hotkey = item[:3]
            is_group = len(item) > 3 and item[3] == "group"
            is_sel = (idx == self.ctx_menu_idx)
            marker = "▸ " if is_sel else "  "
            hk = f"[{hotkey}]" if hotkey else ""
            suffix = "  ›" if is_group else ""
            row_txt = f"{marker}{label}{suffix}"[:bw - 12].ljust(bw - 12) + hk.rjust(8)
            if is_sel:
                attr = curses.color_pair(5) | curses.A_BOLD
            elif act_id == "delete":
                attr = curses.color_pair(4)
            else:
                attr = curses.color_pair(8)
            self._safe_addstr(by + 1 + i, bx + 1, row_txt[:bw - 2], attr)
        help_text = "Enter: Open/Run | Backspace: Back | Up/Down: Select | Esc: Close"
        self._safe_addstr(by + bh - 2, bx + 2, help_text[:bw - 4], curses.A_DIM)

    def _open_ctx_menu(self):
        pane = self.local_pane if self.active_pane == "local" else self.remote_pane
        sel = pane.selected() if pane else None
        is_valid = sel is not None and not sel.get("is_parent")
        is_local = (self.active_pane == "local")

        items = []
        if is_local:
            if is_valid and not sel["is_dir"]:
                items.append(("edit", "Open in Nano Editor", "e"))
                items.append(("compile_group", "Compile / Run with...", "r", "group"))
            items.append(("file_group", "File operations...", "f", "group"))
            items.append(("archive_group", "Archive / Extract...", "p", "group"))
            if is_valid and not sel["is_dir"]:
                items.append(("crypto_group", "HUFCRYPT...", "E", "group"))
            items.append(("new_group", "Create...", "n", "group"))
            if is_valid:
                items.append(("permissions_group", "Permissions / Info...", "i", "group"))
                if self.remote_session and self.remote_session.connected:
                    items.append(("sftp_copy", "Upload to Remote SFTP", "c"))
        else:
            if is_valid:
                items.append(("sftp_copy", "Download to Local Tree", "c"))
                items.append(("remote_group", "Remote file operations...", "f", "group"))
            items.append(("new_group", "Create...", "n", "group"))

        name = sel["name"] if is_valid else os.path.basename(pane.root_dir if pane else "")
        self.ctx_menu_title = f"ACTIONS: {name}"
        self.ctx_menu_items = items
        self.ctx_menu_root_items = items[:]
        self.ctx_menu_root_title = self.ctx_menu_title
        self.ctx_menu_stack = []
        self.ctx_menu_idx = 0
        self.ctx_menu_open = True

    def _ctx_group_items(self, group_id):
        pane = self.local_pane if self.active_pane == "local" else self.remote_pane
        sel = pane.selected() if pane else None
        is_valid = sel is not None and not sel.get("is_parent")
        is_file = is_valid and not sel["is_dir"]
        if group_id == "compile_group":
            profiles = hcfm_editor.load_compiler_profiles()
            items = [("run_profile:" + key, f"{prof['name']} ({key})", "") for key, prof in profiles.items()]
            items.append(("edit", "Open in Nano Editor", "e"))
            return items
        if group_id == "archive_group":
            items = [
                ("pack:zip:huf", "Create ZIP archive", ""),
                ("pack:tar.xz:huf", "Create TAR.XZ archive", ""),
                ("pack:tar.gz:huf", "Create TAR.GZ archive", ""),
                ("pack:tzam:huf", "Create unencrypted HUFCRYPT TZAM", ""),
                ("pack:tzam:huf6", "Create TZAM with HUF6", ""),
                ("pack:tzam:huf7", "Create TZAM with HUF7", ""),
                ("pack:tzam:huf8", "Create TZAM with HUF8", ""),
                ("pack:tzam:huf8pro", "Create TZAM with HUF8PRO", ""),
            ]
            if is_file:
                items.append(("unpack", "Extract this archive...", ""))
            return items
        if group_id == "file_group":
            if self.active_pane == "local":
                items = []
                if is_valid:
                    items.extend([
                        ("copy_clip", "Copy to Clipboard", "y"),
                        ("cut_clip", "Cut to Clipboard", "x"),
                    ])
                if self.clipboard:
                    items.append(("paste_clip", f"Paste '{os.path.basename(self.clipboard['path'])}'", "v"))
                if is_valid:
                    items.extend([
                        ("move_to", "Move to Path...", ""),
                        ("copy_to", "Copy / Duplicate to Path...", ""),
                        ("rename", "Rename", "R"),
                        ("delete", "Delete", "d"),
                    ])
                return items
            return [("rename", "Rename Remote", "R"), ("delete", "Delete Remote", "d")] if is_valid else []
        if group_id == "crypto_group":
            return [
                ("encrypt:huf8pro", "Encrypt with HUF8PRO", ""),
                ("encrypt:huf8", "Encrypt with HUF8", ""),
                ("encrypt:huf7", "Encrypt with HUF7", ""),
                ("encrypt:huf7m", "Encrypt with HUF7M", ""),
                ("encrypt:huf6", "Encrypt with HUF6", ""),
                ("encrypt:huf6m", "Encrypt with HUF6M", ""),
                ("decrypt", "Decrypt this file...", ""),
            ]
        if group_id == "permissions_group":
            return [("chmod", "Change Permissions (chmod)...", ""), ("info", "File Info & Hashes (MD5/SHA256)", "i")]
        if group_id == "new_group":
            if self.active_pane == "local":
                return [("new_file", "New File...", ""), ("new_dir", "New Directory...", "")]
            return [("new_dir", "New Remote Directory...", "")]
        return []

    def _enter_ctx_group(self, group_id, label):
        children = self._ctx_group_items(group_id)
        if not children:
            return
        self.ctx_menu_stack.append((self.ctx_menu_items, self.ctx_menu_title, self.ctx_menu_idx))
        self.ctx_menu_items = children
        self.ctx_menu_title = label.rstrip(".")
        self.ctx_menu_idx = 0

    def _exec_ctx_action(self, act_id):
        if act_id.endswith(":group"):
            self._enter_ctx_group(act_id[:-6], act_id[:-6].replace("_", " ").title())
            return
        if act_id in {"compile_group", "archive_group", "file_group", "crypto_group", "permissions_group", "new_group", "remote_group"}:
            labels = {
                "compile_group": "COMPILE / RUN WITH",
                "archive_group": "ARCHIVE / EXTRACT",
                "file_group": "FILE OPERATIONS",
                "crypto_group": "HUFCRYPT FORMATS",
                "permissions_group": "PERMISSIONS / INFO",
                "new_group": "CREATE",
                "remote_group": "REMOTE OPERATIONS",
            }
            self._enter_ctx_group(act_id, labels[act_id])
            return
        self.ctx_menu_open = False
        if act_id.startswith("run_profile:"):
            self._run_selected_file(profile_key=act_id.split(":", 1)[1])
        elif act_id.startswith("encrypt:"):
            self._crypt_selected(encrypt=True, format_name=act_id.split(":", 1)[1])
        elif act_id.startswith("pack:"):
            _, kind, format_name = act_id.split(":", 2)
            password = None
            if kind == "tzam" and format_name in self.app.ENCRYPTED_FORMATS:
                password = self._prompt_bar("Archive password (empty = random): ", secret=True)
                if password is None:
                    return
                password = password or None
            self._quick_pack(kind, format_name=format_name, password=password)
        elif act_id == "edit":
            self._open_nano_for_selected()
        elif act_id == "run":
            self._run_selected_file()
        elif act_id == "copy_clip":
            self._clipboard_set("copy")
        elif act_id == "cut_clip":
            self._clipboard_set("cut")
        elif act_id == "paste_clip":
            self._clipboard_paste()
        elif act_id == "move_to":
            self._move_or_copy_prompt(move=True)
        elif act_id == "copy_to":
            self._move_or_copy_prompt(move=False)
        elif act_id == "rename":
            self._rename_selected()
        elif act_id == "pack_tar_xz":
            self._quick_pack("tar.xz")
        elif act_id == "pack_tar_gz":
            self._quick_pack("tar.gz")
        elif act_id == "pack_zip":
            self._quick_pack("zip")
        elif act_id == "pack_tzam":
            self._pack_selected()
        elif act_id == "unpack":
            self._unpack_selected()
        elif act_id == "encrypt":
            self._crypt_selected(encrypt=True)
        elif act_id == "decrypt":
            self._crypt_selected(encrypt=False)
        elif act_id == "chmod":
            self._chmod_selected()
        elif act_id == "info":
            self._show_info_in_console()
        elif act_id == "sftp_copy":
            self._copy_between_panes()
        elif act_id == "delete":
            self._delete_selected()
        elif act_id == "new_file":
            self._new_file()
        elif act_id == "new_dir":
            self._new_dir()

    def _handle_ctx_menu_key(self, ch):
        hk = _hotkey_char(ch)
        if ch in (curses.KEY_BACKSPACE, 127, 8, curses.KEY_LEFT):
            if self.ctx_menu_stack:
                self.ctx_menu_items, self.ctx_menu_title, self.ctx_menu_idx = self.ctx_menu_stack.pop()
            else:
                self.ctx_menu_open = False
        elif ch in (27, curses.KEY_F10) or hk == "a":
            if self.ctx_menu_stack:
                self.ctx_menu_items, self.ctx_menu_title, self.ctx_menu_idx = self.ctx_menu_stack.pop()
            else:
                self.ctx_menu_open = False
        elif hk in ("q", "Q"):
            self.ctx_menu_open = False
            self.running = False
        elif ch == curses.KEY_UP:
            self.ctx_menu_idx = (self.ctx_menu_idx - 1) % len(self.ctx_menu_items)
        elif ch == curses.KEY_DOWN:
            self.ctx_menu_idx = (self.ctx_menu_idx + 1) % len(self.ctx_menu_items)
        elif ch in (10, 13, curses.KEY_ENTER, curses.KEY_RIGHT):
            item = self.ctx_menu_items[self.ctx_menu_idx]
            act_id = item[0]
            if len(item) > 3 and item[3] == "group":
                self._enter_ctx_group(act_id, item[1])
            elif ch != curses.KEY_RIGHT:
                self._exec_ctx_action(act_id)

    def _clipboard_set(self, mode):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        self.clipboard = {"mode": mode, "path": sel["path"]}
        verb = "Cut" if mode == "cut" else "Copied"
        self.status_msg = f"{verb} to clipboard: {sel['name']} (press 'v' to paste)"
        self._console_log("OK", self.status_msg)

    def _clipboard_paste(self):
        if self.active_pane != "local" or not self.clipboard:
            self.status_msg = "Clipboard is empty (use 'y' Copy or 'x' Cut)"
            return
        src = self.clipboard["path"]
        mode = self.clipboard["mode"]
        if not os.path.exists(src):
            self.status_msg = f"Clipboard source no longer exists: {src}"
            self.clipboard = None
            return
        dst_dir = self.local_pane.root_dir
        base = os.path.basename(src.rstrip(os.sep))
        dst = os.path.join(dst_dir, base)
        if os.path.abspath(src) == os.path.abspath(dst):
            if mode == "cut":
                self.status_msg = "Source and destination are the same"
                return
            stem, ext = os.path.splitext(base)
            n = 1
            while os.path.exists(dst):
                dst = os.path.join(dst_dir, f"{stem}_copy{n}{ext}")
                n += 1
        try:
            if mode == "cut":
                shutil.move(src, dst)
                self.clipboard = None
                self.status_msg = f"Moved -> {dst}"
            else:
                if os.path.isdir(src):
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)
                self.status_msg = f"Pasted -> {dst}"
            self._console_log("OK", self.status_msg)
            self.local_pane.refresh()
            self.preview_path = None
            self._refresh_preview()
        except Exception as e:
            self.status_msg = f"Paste failed: {e}"
            self._console_log("ERR", self.status_msg)

    def _move_or_copy_prompt(self, move=True):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        src = sel["path"]
        verb = "Move" if move else "Copy"
        default_dst = os.path.join(self.local_pane.root_dir, sel["name"] + ("" if move else ".copy"))
        dst = self._prompt_bar(f"{verb} '{sel['name']}' to: ", default_dst)
        if not dst:
            return
        dst = os.path.expanduser(dst.strip())
        if not os.path.isabs(dst):
            dst = os.path.abspath(os.path.join(self.local_pane.root_dir, dst))
        try:
            if move:
                res = shutil.move(src, dst)
                self.status_msg = f"Moved -> {res}"
            else:
                if os.path.isdir(src):
                    if os.path.isdir(dst):
                        dst = os.path.join(dst, os.path.basename(src.rstrip(os.sep)))
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    if os.path.isdir(dst):
                        dst = os.path.join(dst, os.path.basename(src))
                    shutil.copy2(src, dst)
                self.status_msg = f"Copied -> {dst}"
            self._console_log("OK", self.status_msg)
            self.local_pane.refresh()
            self.preview_path = None
            self._refresh_preview()
        except Exception as e:
            self.status_msg = f"{verb} error: {e}"
            self._console_log("ERR", self.status_msg)

    def _quick_pack(self, kind, format_name="huf8pro", password=None):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        src = sel["path"]

        def _worker():
            self.busy = True
            self.busy_text = f"Archiving {os.path.basename(src)} ({kind})..."
            try:
                ns = argparse.Namespace(input=src, type=kind, format=format_name, comp="xz", output=None, password=password, quiet=True)
                self.app.cmd_pack(ns)
                self._console_log("OK", f"Packed {os.path.basename(src)} -> .{kind}")
                self.status_msg = f"Packed {os.path.basename(src)} (.{kind})"
                self._need_local_refresh = True
            except Exception as e:
                self._console_log("ERR", f"Pack failed: {e}")
                self.status_msg = f"Pack error: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _chmod_selected(self):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        try:
            cur = oct(stat.S_IMODE(os.lstat(sel["path"]).st_mode))[2:]
        except OSError:
            cur = "644"
        mode_str = self._prompt_bar(f"chmod octal for '{sel['name']}' (e.g. 755, 600): ", cur)
        if not mode_str:
            return
        try:
            mode_val = int(mode_str.strip(), 8)
            os.chmod(sel["path"], mode_val)
            self.status_msg = f"chmod {oct(mode_val)[2:]} -> {sel['name']}"
            self._console_log("OK", self.status_msg)
            self.preview_path = None
            self._refresh_preview()
        except Exception as e:
            self.status_msg = f"chmod error: {e}"

    def _show_info_in_console(self):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        p = sel["path"]
        self._console_log("CMD", f"[INFO] {p}")
        try:
            st = os.lstat(p)
            self._console_log("OUT", f"Mode: {stat.filemode(st.st_mode)} ({oct(stat.S_IMODE(st.st_mode))}) | Size: {utils.human_size(self.app.dir_size(p))}")
            if stat.S_ISREG(st.st_mode):
                ht = self.app.detect_hufcrypt_type(p)
                if ht:
                    self._console_log("OK", f"HUFCRYPT format: {ht.upper()}")
                md5, sha256 = self.app._file_hashes(p)
                self._console_log("OUT", f"MD5   : {md5}")
                self._console_log("OUT", f"SHA256: {sha256}")
            self.status_msg = f"Info printed to console for {sel['name']}"
        except Exception as e:
            self._console_log("ERR", str(e))

    def _new_file(self):
        if self.active_pane != "local":
            return
        name = self._prompt_bar("New file name: ")
        if name:
            fp = os.path.join(self.local_pane.root_dir, name)
            parent = os.path.dirname(fp)
            if parent:
                os.makedirs(parent, exist_ok=True)
            open(fp, "a", encoding="utf-8").close()
            self.local_pane.refresh()
            self.status_msg = f"Created {name}"

    def _new_dir(self):
        name = self._prompt_bar("New directory name: ")
        if name:
            try:
                if self.active_pane == "local":
                    os.makedirs(os.path.join(self.local_pane.root_dir, name), exist_ok=True)
                    self.local_pane.refresh()
                elif self.remote_session and self.remote_pane:
                    self.remote_session.mkdir(posixpath.join(self.remote_pane.root_dir, name))
                    self.remote_pane.refresh()
                self.status_msg = f"Created directory {name}"
            except Exception as e:
                self.status_msg = f"mkdir error: {e}"

    def _delete_selected(self):
        pane = self.local_pane if self.active_pane == "local" else self.remote_pane
        sel = pane.selected() if pane else None
        if sel and not sel.get("is_parent"):
            ans = self._prompt_bar(f"Delete '{sel['name']}'? (yes/no): ")
            if ans and ans.lower() in ("y", "yes"):
                try:
                    if self.active_pane == "local":
                        if sel["is_dir"]:
                            shutil.rmtree(sel["path"])
                        else:
                            os.unlink(sel["path"])
                        self.local_pane.refresh()
                        self.preview_path = None
                        self._refresh_preview()
                    elif self.remote_session and self.remote_pane:
                        self.remote_session.remove(sel["path"])
                        self.remote_pane.refresh()
                    self.status_msg = f"Deleted {sel['name']}"
                    self._console_log("OK", self.status_msg)
                except Exception as e:
                    self.status_msg = f"Delete error: {e}"

    def _rename_selected(self):
        pane = self.local_pane if self.active_pane == "local" else self.remote_pane
        sel = pane.selected() if pane else None
        if sel and not sel.get("is_parent"):
            new_name = self._prompt_bar("Rename to: ", sel["name"])
            if new_name and new_name != sel["name"]:
                try:
                    if self.active_pane == "local":
                        dst = os.path.join(os.path.dirname(sel["path"]), new_name)
                        os.rename(sel["path"], dst)
                        self.local_pane.refresh()
                        self.preview_path = None
                        self._refresh_preview()
                    elif self.remote_session and self.remote_pane:
                        dst = posixpath.join(posixpath.dirname(sel["path"]), new_name)
                        self.remote_session.rename(sel["path"], dst)
                        self.remote_pane.refresh()
                    self.status_msg = f"Renamed -> {new_name}"
                    self._console_log("OK", self.status_msg)
                except Exception as e:
                    self.status_msg = f"Rename error: {e}"

    def _draw(self):
        self.stdscr.erase()
        h, w = self.stdscr.getmaxyx()
        if h < 18 or w < 70:
            self._safe_addstr(0, 0, f"Terminal too small ({w}x{h}, need >= 70x18)", curses.color_pair(4))
            self.stdscr.refresh()
            return

        # Top header
        remote_badge = f" │ SFTP: {self.remote_session.label}" if (self.remote_session and self.remote_session.connected) else " │ SFTP: Disconnected (press 's')"
        hdr_l = f" {self.app.DISPLAY_VERSION} │ {self.local_pane.root_dir}{remote_badge}"
        hdr_r = time.strftime(" %H:%M:%S ")
        avail = max(0, w - len(hdr_r))
        self._safe_addstr(0, 0, hdr_l[:avail].ljust(avail) + hdr_r, curses.color_pair(6) | curses.A_BOLD)

        # Split vertically: Top panes + Bottom console (always visible) + status + footer
        console_h = max(7, min(11, (h - 3) // 3))
        top_h = h - 3 - console_h
        left_w = w // 2
        right_w = w - left_w

        # Left pane: Local tree
        self._draw_tree_pane(
            self.local_pane, 1, 0, top_h, left_w,
            title=f"LOCAL TREE: {os.path.basename(self.local_pane.root_dir) or '/'}",
            focused=(self.active_pane == "local"),
        )

        # Right pane: Remote SFTP tree if connected, else File Preview
        if self.remote_pane is not None and self.remote_session and self.remote_session.connected:
            self._draw_tree_pane(
                self.remote_pane, 1, left_w, top_h, right_w,
                title=f"REMOTE SFTP ({self.remote_session.label}): {self.remote_pane.root_dir}",
                focused=(self.active_pane == "remote"),
            )
        else:
            self._draw_box(1, left_w, top_h, right_w, title="PREVIEW  (Press 's' for Remote SSH/SFTP Tree)", attr=curses.color_pair(1), title_attr=curses.color_pair(1) | curses.A_BOLD)
            for i, ln in enumerate(self.preview_lines[:top_h - 2]):
                self._safe_addstr(2 + i, left_w + 2, ln[:right_w - 4], curses.color_pair(8))

        # Bottom: Embedded Console
        self._draw_console_pane(1 + top_h, 0, console_h, w)

        # Status line & footer
        clip_badge = ""
        if self.clipboard:
            cmode = "CUT" if self.clipboard["mode"] == "cut" else "COPY"
            clip_badge = f" [{cmode}: {os.path.basename(self.clipboard['path'])}]"
        st_txt = f" ⏳ {self.busy_text}" if self.busy else f" {self.status_msg}{clip_badge}"
        self._safe_addstr(h - 2, 0, st_txt[:w - 1].ljust(w - 1), curses.color_pair(3 if self.busy else 8) | curses.A_BOLD)
        footer = " [a/F10] Menu  [y/x/v] Copy/Cut/Paste  [R] Rename  [e] Nano  [r] Run  [p/u] Pack/Unpack  [E/D] Crypt  [s] SFTP  [:] Console  [q] Quit "
        self._safe_addstr(h - 1, 0, footer[:w - 1].ljust(w - 1), curses.color_pair(6))

        if self.ssh_modal:
            self._draw_ssh_modal(h, w)
        elif self.ctx_menu_open:
            self._draw_ctx_menu(h, w)
        elif self.help_open:
            self._draw_help_modal(h, w)

        self.stdscr.refresh()

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _open_nano_for_selected(self):
        if self.active_pane == "local":
            sel = self.local_pane.selected()
            if not sel or sel["is_dir"]:
                name = self._prompt_bar("New/Edit filename: ")
                if not name:
                    return
                target = os.path.join(self.local_pane.root_dir, name)
            else:
                target = sel["path"]
            try:
                ed = hcfm_editor.HCFMNanoEditor(self.stdscr, target)
                ed.run()
            finally:
                self._init_colors()
                curses.noraw()
                curses.cbreak()
                curses.noecho()
                curses.curs_set(0)
                self.stdscr.keypad(True)
                self.stdscr.nodelay(True)
                curses.flushinp()
                self.stdscr.clearok(True)
                self.stdscr.clear()
                self.local_pane.refresh()
                self.preview_path = None
                self._refresh_preview()
            self.status_msg = f"Closed editor: {os.path.basename(target)}"

    def _run_selected_file(self, profile_key=None):
        if self.active_pane != "local":
            self.status_msg = "Switch to Local Tree to compile/run a file"
            return
        sel = self.local_pane.selected()
        if not sel or sel["is_dir"]:
            self.status_msg = "Select a source file to compile & run"
            return
        fp = sel["path"]
        self._console_log("CMD", f"[RUN] {fp}")

        def _worker():
            self.busy = True
            self.busy_text = f"Compiling/Running {os.path.basename(fp)}..."
            try:
                rc, out, err, cmd = hcfm_editor.compile_and_run(fp, profile_key=profile_key)
                self._console_log("OUT", f"$ {cmd}")
                if out:
                    self._console_log("OUT", out)
                if err:
                    self._console_log("ERR", err)
                self._console_log("OK" if rc == 0 else "ERR", f"[exit {rc}]")
                self.status_msg = f"Run {os.path.basename(fp)} -> exit {rc}"
            except Exception as e:
                self._console_log("ERR", str(e))
                self.status_msg = f"Run failed: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _pack_selected(self):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel.get("is_parent"):
            return
        kind = self._prompt_bar("Archive type (tzam / zip / tar.gz / tar.xz): ", "tzam")
        if not kind:
            return
        kind = kind.strip().lower()
        pwd = None
        fmt = "huf8pro"
        if kind == "tzam":
            fmt = (self._prompt_bar("TZAM format (huf/huf6/huf7/huf8/huf8pro): ", "huf8pro") or "huf8pro").strip()
            if fmt != "huf":
                pwd = self._prompt_bar("Password (empty = random): ", secret=True)
                if pwd is None:
                    return
                pwd = pwd or None
        src = sel["path"]

        def _worker():
            self.busy = True
            self.busy_text = f"Packing {os.path.basename(src)} ({kind})..."
            try:
                ns = argparse.Namespace(input=src, type=kind, format=fmt, comp="xz", output=None, password=pwd, quiet=True)
                self.app.cmd_pack(ns)
                self._console_log("OK", f"Packed {os.path.basename(src)} ({kind})")
                self.status_msg = f"Packed {os.path.basename(src)}"
                self._need_local_refresh = True
            except Exception as e:
                self._console_log("ERR", f"Pack failed: {e}")
                self.status_msg = f"Pack error: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _unpack_selected(self):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel["is_dir"]:
            return
        src = sel["path"]
        pwd = None
        if src.endswith(".enc"):
            pwd = self._prompt_bar("Archive password: ", secret=True)
            if pwd is None:
                return

        def _worker():
            self.busy = True
            self.busy_text = f"Unpacking {os.path.basename(src)}..."
            try:
                ns = argparse.Namespace(input=src, output=None, password=pwd, quiet=True)
                self.app.cmd_unpack(ns)
                self._console_log("OK", f"Unpacked {os.path.basename(src)}")
                self.status_msg = f"Unpacked {os.path.basename(src)}"
                self._need_local_refresh = True
            except Exception as e:
                self._console_log("ERR", f"Unpack failed: {e}")
                self.status_msg = f"Unpack error: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _crypt_selected(self, encrypt=True, format_name=None):
        if self.active_pane != "local":
            return
        sel = self.local_pane.selected()
        if not sel or sel["is_dir"]:
            return
        src = sel["path"]
        if encrypt:
            fmt = format_name or (self._prompt_bar("Encrypt format (huf8pro/huf8/huf7/huf6): ", "huf8pro") or "huf8pro").strip()
            pwd = self._prompt_bar("Password (empty = random): ", secret=True)
            if pwd is None:
                return
            pwd = pwd or None
        else:
            fmt = None
            pwd = self._prompt_bar("Decrypt password: ", secret=True)
            if not pwd:
                return

        def _worker():
            self.busy = True
            self.busy_text = f"{'Encrypting' if encrypt else 'Decrypting'} {os.path.basename(src)}..."
            try:
                if encrypt:
                    self.app.cmd_enc(argparse.Namespace(format=fmt, input=src, output=None, password=pwd, quiet=True))
                else:
                    self.app.cmd_dec(argparse.Namespace(input=src, output=None, password=pwd, quiet=True))
                self._console_log("OK", f"{'Encrypted' if encrypt else 'Decrypted'} {os.path.basename(src)}")
                self.status_msg = f"{'Encrypted' if encrypt else 'Decrypted'} {os.path.basename(src)}"
                self._need_local_refresh = True
            except Exception as e:
                self._console_log("ERR", str(e))
                self.status_msg = f"Crypt error: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _connect_ssh_from_modal(self):
        vals = {f["key"]: f["value"].strip() for f in self.ssh_fields}
        if not vals["host"]:
            self.status_msg = "Host is required"
            return
        try:
            port = int(vals["port"] or "22")
        except ValueError:
            self.status_msg = "Invalid port"
            return
        self.ssh_modal = False

        def _worker():
            self.busy = True
            self.busy_text = f"Connecting SFTP {vals['user']}@{vals['host']}:{port}..."
            try:
                if self.remote_session:
                    self.remote_session.close()
                sess = hcfm_sftp.RemoteSession(
                    host=vals["host"],
                    username=vals["user"] or "root",
                    port=port,
                    password=vals["password"] or None,
                    key_filename=vals["key"] or None,
                )
                sess.connect(initial_dir=vals["remote_dir"] or None)
                self.remote_session = sess
                self.remote_pane = RemoteTreePane(sess)
                self.active_pane = "remote"
                self._console_log("OK", f"Connected to SFTP {sess.label} ({sess.cwd})")
                self.status_msg = f"Connected to {sess.label}"
            except Exception as e:
                self._console_log("ERR", f"SSH/SFTP connect failed: {e}")
                self.status_msg = f"SFTP error: {e}"
            finally:
                self.busy = False

        threading.Thread(target=_worker, daemon=True).start()

    def _copy_between_panes(self):
        if self.remote_session is None or not self.remote_session.connected or self.remote_pane is None:
            self.status_msg = "Connect SFTP first ('s') to copy between Local and Remote trees"
            return

        if self.active_pane == "local":
            sel = self.local_pane.selected()
            if not sel or sel.get("is_parent"):
                return
            src = sel["path"]
            dst_dir = self.remote_pane.root_dir

            def _upload():
                self.busy = True
                self.busy_text = f"Uploading {os.path.basename(src)} -> {dst_dir}..."
                try:
                    with self._sftp_lock:
                        dst = self.remote_session.upload(src, dst_dir)
                    self._need_remote_refresh = True
                    self._console_log("OK", f"Uploaded {src} -> {dst}")
                    self.status_msg = f"Uploaded -> {dst}"
                except Exception as e:
                    self._console_log("ERR", f"Upload failed: {e}")
                    self.status_msg = f"Upload error: {e}"
                finally:
                    self.busy = False

            threading.Thread(target=_upload, daemon=True).start()
        elif self.active_pane == "remote":
            sel = self.remote_pane.selected()
            if not sel or sel.get("is_parent"):
                return
            src = sel["path"]
            dst_dir = self.local_pane.root_dir

            def _download():
                self.busy = True
                self.busy_text = f"Downloading {os.path.basename(src)} -> {dst_dir}..."
                try:
                    with self._sftp_lock:
                        dst = self.remote_session.download(src, dst_dir)
                    self._need_local_refresh = True
                    self._console_log("OK", f"Downloaded {src} -> {dst}")
                    self.status_msg = f"Downloaded -> {dst}"
                except Exception as e:
                    self._console_log("ERR", f"Download failed: {e}")
                    self.status_msg = f"Download error: {e}"
                finally:
                    self.busy = False

            threading.Thread(target=_download, daemon=True).start()

    def _run_console_cmd(self, cmdline):
        cmdline = cmdline.strip()
        if not cmdline:
            return
        self.console_history.append(cmdline)
        self.console_hist_idx = -1
        self.console_scroll = 0
        self._console_log("CMD", f"$ {cmdline}")

        if cmdline == "clear":
            with self.console_lock:
                self.console_output.clear()
            return
        if cmdline in ("quit", "q"):
            self.running = False
            return
        if cmdline in ("exit", "back"):
            self.active_pane = "local"
            return
        if cmdline == "cd" or cmdline.startswith("cd "):
            target = os.path.expanduser(cmdline[2:].strip() or "~")
            if not os.path.isabs(target):
                target = os.path.abspath(os.path.join(self.local_pane.root_dir, target))
            if os.path.isdir(target):
                os.chdir(target)
                self.local_pane.set_root(target)
                self.preview_path = None
                self._refresh_preview()
                self._console_log("OK", f"CWD -> {target}")
            else:
                self._console_log("ERR", f"No such directory: {target}")
            return

        try:
            parts = shlex.split(cmdline)
        except ValueError as e:
            self._console_log("ERR", f"Parse error: {e}")
            return

        if parts and parts[0] == "hcfm":
            run_cmd = [sys.executable, _find_hcfm_script()] + parts[1:]
            use_shell = False
        elif parts and parts[0] == "hufcrypt":
            run_cmd = [sys.executable, _find_hufcrypt_script()] + parts[1:]
            use_shell = False
        else:
            run_cmd = cmdline
            use_shell = True

        def _exec():
            env = os.environ.copy()
            env["HUFCRYPT_FORCE_COLOR"] = "1"
            try:
                proc = subprocess.Popen(
                    run_cmd,
                    shell=use_shell,
                    cwd=self.local_pane.root_dir,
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
                    self._console_log("OUT", raw.rstrip("\r\n"))
                rc = proc.wait()
                if rc != 0:
                    self._console_log("ERR", f"[exit {rc}]")
                self._need_local_refresh = True
            except Exception as e:
                self._console_log("ERR", str(e))
            finally:
                self.console_proc = None

        threading.Thread(target=_exec, daemon=True).start()

    # ------------------------------------------------------------------
    # Key handlers
    # ------------------------------------------------------------------
    def _handle_ssh_modal_key(self, ch):
        total = len(self.ssh_fields) + 1  # +1 for Connect button
        if ch == 27:
            self.ssh_modal = False
        elif ch == curses.KEY_UP:
            self.ssh_idx = (self.ssh_idx - 1) % total
        elif ch in (curses.KEY_DOWN, 9):
            self.ssh_idx = (self.ssh_idx + 1) % total
        elif ch in (10, 13, curses.KEY_ENTER):
            if self.ssh_idx == len(self.ssh_fields):
                self._connect_ssh_from_modal()
            else:
                self.ssh_idx = (self.ssh_idx + 1) % total
        elif self.ssh_idx < len(self.ssh_fields):
            f = self.ssh_fields[self.ssh_idx]
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                f["value"] = f["value"][:-1]
            elif ch == 21:
                f["value"] = ""
            elif 32 <= ch <= 126 or ch >= 160:
                try:
                    f["value"] += chr(ch)
                except ValueError:
                    pass

    def _handle_console_key(self, ch):
        if ch in (27, curses.KEY_F2, 9):
            self.active_pane = "local"
        elif ch == 3:  # Ctrl+C
            if self.console_proc and self.console_proc.poll() is None:
                try:
                    self.console_proc.terminate()
                    self._console_log("ERR", "^C (terminated)")
                except Exception:
                    pass
            else:
                self.console_input = ""
        elif ch in (10, 13, curses.KEY_ENTER):
            cmd = self.console_input
            self.console_input = ""
            self._run_console_cmd(cmd)
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            self.console_input = self.console_input[:-1]
        elif ch == curses.KEY_UP:
            if self.console_history:
                self.console_hist_idx = len(self.console_history) - 1 if self.console_hist_idx == -1 else max(0, self.console_hist_idx - 1)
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
        elif ch == 12:
            with self.console_lock:
                self.console_output.clear()
        elif 32 <= ch <= 126 or ch >= 160:
            try:
                self.console_input += chr(ch)
            except ValueError:
                pass

    def _handle_tree_key(self, ch):
        pane = self.local_pane if self.active_pane == "local" else self.remote_pane
        hk = _hotkey_char(ch)
        if hk in ("q", "Q") or ch == 17:  # q / Q / й / Й / Ctrl+Q
            self.running = False
        elif hk == "?" or ch == curses.KEY_F1:
            self.help_open = True
        elif hk == ":" or ch == curses.KEY_F2:
            self.active_pane = "console"
        elif ch == 9:  # Tab
            if self.active_pane == "local" and self.remote_pane is not None and self.remote_session and self.remote_session.connected:
                self.active_pane = "remote"
            elif self.active_pane == "remote":
                self.active_pane = "console"
            else:
                self.active_pane = "console"
        elif ch == curses.KEY_UP:
            if pane and pane.rows:
                pane.idx = max(0, pane.idx - 1)
                if self.active_pane == "local":
                    self._refresh_preview()
        elif ch == curses.KEY_DOWN:
            if pane and pane.rows:
                pane.idx = min(len(pane.rows) - 1, pane.idx + 1)
                if self.active_pane == "local":
                    self._refresh_preview()
        elif ch == ord(" "):
            if pane:
                pane.toggle_expand()
        elif ch in (curses.KEY_BACKSPACE, 127, 8):
            if self.active_pane == "local":
                parent = os.path.dirname(self.local_pane.root_dir)
                if parent and parent != self.local_pane.root_dir:
                    os.chdir(parent)
                    self.local_pane.set_root(parent)
                    self.preview_path = None
                    self._refresh_preview()
            elif self.remote_pane:
                parent = posixpath.dirname(self.remote_pane.root_dir.rstrip("/")) or "/"
                self.remote_pane.set_root(parent)
        elif ch in (10, 13, curses.KEY_ENTER):
            sel = pane.selected() if pane else None
            if not sel:
                return
            if sel["is_dir"]:
                if self.active_pane == "local":
                    os.chdir(sel["path"])
                    self.local_pane.set_root(sel["path"])
                    self.preview_path = None
                    self._refresh_preview()
                else:
                    self.remote_pane.set_root(sel["path"])
            else:
                if self.active_pane == "local":
                    self._open_nano_for_selected()
        elif hk == ".":
            if pane:
                pane.show_hidden = not pane.show_hidden
                pane.refresh()
        elif hk == "e":
            self._open_nano_for_selected()
        elif hk == "r":
            self._run_selected_file()
        elif hk == "p":
            self._pack_selected()
        elif hk == "u":
            self._unpack_selected()
        elif hk == "E":
            self._crypt_selected(encrypt=True)
        elif hk == "D":
            self._crypt_selected(encrypt=False)
        elif hk == "s":
            self.ssh_modal = True
            self.ssh_idx = 0
        elif hk == "S":
            if self.remote_session:
                self.remote_session.close()
                self.remote_session = None
                self.remote_pane = None
                self.active_pane = "local"
                self._console_log("OK", "Disconnected SFTP session")
                self.status_msg = "Disconnected SFTP"
        elif hk == "c":
            self._copy_between_panes()
        elif hk == "a" or ch == curses.KEY_F10:
            self._open_ctx_menu()
        elif hk == "y":
            self._clipboard_set("copy")
        elif hk == "x":
            self._clipboard_set("cut")
        elif hk == "v":
            self._clipboard_paste()
        elif hk == "M":
            self._move_or_copy_prompt(move=True)
        elif hk == "C":
            self._move_or_copy_prompt(move=False)
        elif hk == "i":
            self._show_info_in_console()
        elif hk == "n":
            self._new_file()
        elif hk == "m":
            self._new_dir()
        elif hk == "d":
            self._delete_selected()
        elif hk == "R":
            self._rename_selected()

    def run(self):
        curses.curs_set(0)
        self.stdscr.keypad(True)
        self.stdscr.nodelay(True)
        try:
            while self.running:
                if self._need_local_refresh:
                    self._need_local_refresh = False
                    self.local_pane.refresh()
                    self.preview_path = None
                    self._refresh_preview()
                if self._need_remote_refresh and self.remote_pane is not None:
                    self._need_remote_refresh = False
                    with self._sftp_lock:
                        self.remote_pane.refresh()
                self._draw()
                ch = _read_key(self.stdscr)
                if ch is None:
                    time.sleep(0.04)
                    continue
                if ch == 17:  # Ctrl+Q quits from anywhere
                    self.running = False
                    continue
                if ch == curses.KEY_RESIZE or ch == 18:
                    self.stdscr.clearok(True)
                    self.stdscr.clear()
                    continue
                if self.help_open:
                    self.help_open = False
                    continue
                if self.ssh_modal:
                    self._handle_ssh_modal_key(ch)
                elif self.ctx_menu_open:
                    self._handle_ctx_menu_key(ch)
                elif self.active_pane == "console":
                    self._handle_console_key(ch)
                else:
                    self._handle_tree_key(ch)
        finally:
            if self.console_proc and self.console_proc.poll() is None:
                try:
                    self.console_proc.terminate()
                except Exception:
                    pass
            if self.remote_session:
                self.remote_session.close()


def run_hcfm_tui(start_dir=None, app_mod=None):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        utils.print_error("HCFM TUI requires an interactive terminal (TTY).")
        return 1

    def _entry(stdscr):
        app = HCFMTUI(stdscr, start_dir=start_dir, app_mod=app_mod)
        app.run()

    try:
        curses.wrapper(_entry)
    except KeyboardInterrupt:
        return 0
    return 0
