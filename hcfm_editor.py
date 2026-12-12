import curses
import os
import sys
import json
import shlex
import shutil
import subprocess
import tempfile

CONFIG_PATH = os.path.expanduser("~/.config/hcfm/compilers.json")

DEFAULT_COMPILERS = {
    "python": {
        "name": "Python 3",
        "extensions": [".py"],
        "command": "python3 {file}",
    },
    "c": {
        "name": "C (gcc)",
        "extensions": [".c"],
        "command": "gcc -O2 -Wall {file} -o {out} && {out}",
    },
    "cpp": {
        "name": "C++ (g++)",
        "extensions": [".cpp", ".cc", ".cxx", ".hpp"],
        "command": "g++ -O2 -std=c++17 -Wall {file} -o {out} && {out}",
    },
    "rust": {
        "name": "Rust (rustc)",
        "extensions": [".rs"],
        "command": "rustc -O {file} -o {out} && {out}",
    },
    "sh": {
        "name": "Shell (bash)",
        "extensions": [".sh"],
        "command": "bash {file}",
    },
}


def load_compiler_profiles():
    profiles = {k: dict(v) for k, v in DEFAULT_COMPILERS.items()}
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                custom = json.load(f)
            if isinstance(custom, dict):
                for k, v in custom.items():
                    if isinstance(v, dict) and "command" in v:
                        profiles[k] = {
                            "name": v.get("name", k),
                            "extensions": v.get("extensions", []),
                            "command": v["command"],
                        }
        except Exception:
            pass
    return profiles


def save_custom_compiler(key, command, name=None, extensions=None):
    key = key.strip().lower()
    if not key:
        raise ValueError("Compiler profile key cannot be empty")
    if not command or not command.strip():
        raise ValueError("Compiler command cannot be empty")

    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    custom = {}
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    custom = data
        except Exception:
            custom = {}

    custom[key] = {
        "name": name or key,
        "extensions": extensions or [],
        "command": command.strip(),
    }
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump(custom, f, indent=2, ensure_ascii=False)
    return custom[key]


def detect_compiler_for_file(filepath, profiles=None):
    profiles = profiles or load_compiler_profiles()
    _, ext = os.path.splitext(filepath.lower())
    for key, prof in profiles.items():
        if ext and ext in prof.get("extensions", []):
            return key
    return "python"


def build_compile_command(filepath, profile_key=None, custom_cmd=None, out_path=None):
    """Expand placeholders {file}, {dir}, {name}, {stem}, {out} safely without breaking literal braces."""
    abs_file = os.path.abspath(filepath)
    fdir = os.path.dirname(abs_file) or "."
    fname = os.path.basename(abs_file)
    stem, _ = os.path.splitext(fname)

    tmp_dir = None
    if out_path is None:
        tmp_dir = tempfile.mkdtemp(prefix="hcfm_build_")
        safe_stem = "".join(c if (c.isalnum() or c in "-_") else "_" for c in stem) or "prog"
        out_path = os.path.join(tmp_dir, safe_stem)

    if custom_cmd:
        tmpl = custom_cmd
    else:
        profiles = load_compiler_profiles()
        key = profile_key or detect_compiler_for_file(abs_file, profiles)
        if key not in profiles:
            if tmp_dir and os.path.isdir(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)
            raise ValueError(f"Unknown compiler profile: {key}")
        tmpl = profiles[key]["command"]

    replacements = {
        "{file}": shlex.quote(abs_file),
        "{dir}": shlex.quote(fdir),
        "{name}": shlex.quote(fname),
        "{stem}": shlex.quote(stem),
        "{out}": shlex.quote(out_path),
    }
    expanded = tmpl
    for placeholder, val in replacements.items():
        expanded = expanded.replace(placeholder, val)
    return expanded, out_path, tmp_dir


def compile_and_run(filepath, profile_key=None, custom_cmd=None, timeout=60):
    """Compile and/or execute filepath using selected profile or custom command."""
    if not os.path.isfile(filepath):
        raise ValueError(f"File not found: {filepath}")
    cmd, _out_bin, tmp_dir = build_compile_command(filepath, profile_key=profile_key, custom_cmd=custom_cmd)
    try:
        res = subprocess.run(
            cmd,
            shell=True,
            cwd=os.path.dirname(os.path.abspath(filepath)) or ".",
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.returncode, res.stdout, res.stderr, cmd
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or ""), f"Execution timed out after {timeout}s", cmd
    finally:
        if tmp_dir and os.path.isdir(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)


class HCFMNanoEditor:
    """Nano-like terminal editor with built-in multi-language compiler & custom build commands."""

    def __init__(self, stdscr, filepath):
        self.stdscr = stdscr
        self.filepath = os.path.abspath(filepath)
        self.lines = [""]
        self.cy = 0
        self.cx = 0
        self.scroll_y = 0
        self.scroll_x = 0
        self.modified = False
        self.running = True
        self.status = "Ready | ^S Save  ^R Run/Compile  ^K Select Compiler  ^B Custom Cmd  ^F Search  ^X Exit"

        self.profiles = load_compiler_profiles()
        self.compiler_key = detect_compiler_for_file(self.filepath, self.profiles)
        self.custom_cmd = None
        self.output_lines = []
        self.show_output = False
        self.search_query = ""

        self._load_file()
        self._init_colors()

    def _init_colors(self):
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except Exception:
            bg = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLUE)   # Header / footer
        curses.init_pair(2, curses.COLOR_CYAN, bg)                   # Line numbers
        curses.init_pair(3, curses.COLOR_GREEN, bg)                  # OK
        curses.init_pair(4, curses.COLOR_RED, bg)                    # Error
        curses.init_pair(5, curses.COLOR_YELLOW, bg)                 # Warning / panel border
        curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_CYAN)   # Highlight

    def _load_file(self):
        if os.path.isfile(self.filepath):
            try:
                with open(self.filepath, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                self.lines = content.splitlines()
                if not self.lines:
                    self.lines = [""]
                self.status = f"Opened {os.path.basename(self.filepath)} ({len(self.lines)} lines)"
            except Exception as e:
                self.lines = [""]
                self.status = f"Error loading file: {e}"
        else:
            self.lines = [""]
            self.status = f"New file: {os.path.basename(self.filepath)}"

    def _save_file(self):
        try:
            parent = os.path.dirname(self.filepath)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(self.filepath, "w", encoding="utf-8") as f:
                f.write("\n".join(self.lines) + "\n")
            self.modified = False
            self.status = f"Saved {self.filepath} ({len(self.lines)} lines)"
            return True
        except Exception as e:
            self.status = f"Save failed: {e}"
            return False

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

    def _read_key(self):
        try:
            key = self.stdscr.get_wch()
        except curses.error:
            return -1
        if isinstance(key, str):
            return ord(key) if len(key) == 1 else -1
        return key

    def _prompt_input(self, prompt, initial=""):
        h, w = self.stdscr.getmaxyx()
        buf = initial
        curses.curs_set(1)
        while True:
            self._safe_addstr(h - 2, 0, " " * (w - 1), curses.color_pair(6))
            shown = f"{prompt}{buf}"
            self._safe_addstr(h - 2, 0, shown[-(w - 2):], curses.color_pair(6) | curses.A_BOLD)
            self.stdscr.refresh()
            ch = self._read_key()
            if ch in (27, 7):  # Esc / Ctrl+G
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

    def _select_compiler_modal(self):
        self.profiles = load_compiler_profiles()
        keys = list(self.profiles.keys())
        idx = keys.index(self.compiler_key) if self.compiler_key in keys else 0
        curses.curs_set(0)
        while True:
            self._draw()
            h, w = self.stdscr.getmaxyx()
            bw = min(w - 6, 72)
            bh = min(h - 4, len(keys) + 6)
            by = (h - bh) // 2
            bx = (w - bw) // 2
            for r in range(by, by + bh):
                self._safe_addstr(r, bx, " " * bw, 0)
            self._safe_addstr(by, bx, "┌" + "─" * (bw - 2) + "┐", curses.color_pair(5))
            self._safe_addstr(by, bx + 2, " SELECT COMPILER / RUNNER ", curses.color_pair(5) | curses.A_BOLD)
            for r in range(by + 1, by + bh - 1):
                self._safe_addstr(r, bx, "│", curses.color_pair(5))
                self._safe_addstr(r, bx + bw - 1, "│", curses.color_pair(5))
            self._safe_addstr(by + bh - 1, bx, "└" + "─" * (bw - 2) + "┘", curses.color_pair(5))

            for i, k in enumerate(keys):
                if by + 1 + i >= by + bh - 3:
                    break
                prof = self.profiles[k]
                line = f" {k:<10} │ {prof['name']:<14} │ {prof['command']}"
                attr = (curses.color_pair(6) | curses.A_BOLD) if i == idx else 0
                self._safe_addstr(by + 1 + i, bx + 1, line[:bw - 2].ljust(bw - 2), attr)

            self._safe_addstr(by + bh - 2, bx + 2, "Enter: Select | 'a': Add Custom Profile | Esc: Cancel"[:bw - 4], curses.A_DIM)
            self.stdscr.refresh()
            ch = self.stdscr.getch()
            if ch == 27:
                break
            elif ch == curses.KEY_UP:
                idx = (idx - 1) % len(keys)
            elif ch == curses.KEY_DOWN:
                idx = (idx + 1) % len(keys)
            elif ch in (10, 13, curses.KEY_ENTER):
                self.compiler_key = keys[idx]
                self.custom_cmd = None
                self.status = f"Compiler set to: {self.profiles[self.compiler_key]['name']}"
                break
            elif ch in (ord("a"), ord("A")):
                new_key = self._prompt_input("New profile ID (e.g. go/zig): ")
                if new_key:
                    new_cmd = self._prompt_input("Command ({file}, {out}, {dir}): ")
                    if new_cmd:
                        try:
                            save_custom_compiler(new_key, new_cmd, name=new_key)
                            self.profiles = load_compiler_profiles()
                            keys = list(self.profiles.keys())
                            self.compiler_key = new_key.strip().lower()
                            self.custom_cmd = None
                            idx = keys.index(self.compiler_key)
                            self.status = f"Saved compiler profile '{self.compiler_key}'"
                        except Exception as e:
                            self.status = f"Error: {e}"
        curses.curs_set(1)

    def _run_current_file(self):
        if self.modified or not os.path.isfile(self.filepath):
            if not self._save_file():
                return
        self.status = "Compiling / Running..."
        self._draw()
        rc, out, err, cmd = compile_and_run(
            self.filepath,
            profile_key=self.compiler_key,
            custom_cmd=self.custom_cmd,
        )
        lines = [f"$ {cmd}"]
        if out:
            lines.extend(out.splitlines())
        if err:
            lines.extend(f"[stderr] {ln}" for ln in err.splitlines())
        lines.append(f"--- Exit code: {rc} ---")
        self.output_lines = lines
        self.show_output = True
        self.status = f"Run finished (exit {rc}) | Press ^O to hide/show output"

    def _draw(self):
        self.stdscr.erase()
        h, w = self.stdscr.getmaxyx()
        if h < 10 or w < 40:
            self._safe_addstr(0, 0, "Terminal too small for editor")
            self.stdscr.refresh()
            return

        # Header
        mod_mark = " [Modified]" if self.modified else ""
        comp_label = "Custom" if self.custom_cmd else self.profiles.get(self.compiler_key, {}).get("name", self.compiler_key)
        left = f" HCFM NANO │ {os.path.basename(self.filepath)}{mod_mark}"
        right = f" [{comp_label}] Ln {self.cy + 1}:{self.cx + 1} "
        avail = max(0, w - len(right))
        self._safe_addstr(0, 0, left[:avail].ljust(avail) + right, curses.color_pair(1) | curses.A_BOLD)

        out_h = min(10, max(5, h // 3)) if self.show_output else 0
        edit_h = h - 3 - out_h
        gutter_w = max(5, len(str(len(self.lines))) + 2)
        text_w = max(10, w - gutter_w)

        # Keep cursor in viewport
        if self.cy < self.scroll_y:
            self.scroll_y = self.cy
        elif self.cy >= self.scroll_y + edit_h:
            self.scroll_y = self.cy - edit_h + 1
        if self.cx < self.scroll_x:
            self.scroll_x = self.cx
        elif self.cx >= self.scroll_x + text_w:
            self.scroll_x = self.cx - text_w + 1

        # Draw text lines
        for row in range(edit_h):
            line_idx = self.scroll_y + row
            if line_idx >= len(self.lines):
                self._safe_addstr(1 + row, 0, "~".rjust(gutter_w - 1) + " ", curses.A_DIM)
                continue
            num_str = f"{line_idx + 1:>{gutter_w - 2}} │"
            self._safe_addstr(1 + row, 0, num_str, curses.color_pair(2))
            line = self.lines[line_idx].replace("\t", "    ")
            visible = line[self.scroll_x:self.scroll_x + text_w]
            self._safe_addstr(1 + row, gutter_w, visible, 0)

        # Draw compiler output pane if visible
        if self.show_output and out_h > 0:
            oy = 1 + edit_h
            self._safe_addstr(oy, 0, "─" * w, curses.color_pair(5))
            self._safe_addstr(oy, 2, " BUILD / RUN OUTPUT (^O toggle) ", curses.color_pair(5) | curses.A_BOLD)
            tail = self.output_lines[-(out_h - 1):]
            for i, ln in enumerate(tail):
                attr = curses.color_pair(4) if ln.startswith("[stderr]") else (curses.color_pair(3) if ln.startswith("$ ") else 0)
                self._safe_addstr(oy + 1 + i, 1, ln[:w - 2], attr)

        # Status & shortcuts bar
        self._safe_addstr(h - 2, 0, f" {self.status}"[:w - 1].ljust(w - 1), curses.color_pair(6))
        bar = " ^S Save  ^R Run/Compile  ^K Compiler  ^B Custom Cmd  ^O Output  ^F Find  ^X Exit "
        self._safe_addstr(h - 1, 0, bar[:w - 1].ljust(w - 1), curses.color_pair(1))

        # Place cursor
        cur_y = 1 + (self.cy - self.scroll_y)
        cur_x = gutter_w + (self.cx - self.scroll_x)
        if 1 <= cur_y < 1 + edit_h and gutter_w <= cur_x < w:
            try:
                self.stdscr.move(cur_y, cur_x)
            except curses.error:
                pass
        self.stdscr.refresh()

    def run(self):
        curses.raw()
        curses.noecho()
        curses.curs_set(1)
        self.stdscr.keypad(True)
        self.stdscr.nodelay(False)
        curses.flushinp()
        try:
            while self.running:
                self._draw()
                ch = self._read_key()
                if ch == -1:
                    continue
                if ch == curses.KEY_RESIZE:
                    self.stdscr.clearok(True)
                    self.stdscr.clear()
                    continue

                if ch == 24:  # Ctrl+X Exit
                    if self.modified:
                        ans = self._prompt_input("Save modified buffer? (y/n/c): ")
                        if ans is None or ans.lower().startswith("c"):
                            continue
                        if ans.lower().startswith("y"):
                            if not self._save_file():
                                continue
                    self.running = False
                elif ch == 19:  # Ctrl+S Save
                    self._save_file()
                elif ch == 18:  # Ctrl+R Run/Compile
                    self._run_current_file()
                elif ch == 11:  # Ctrl+K Select compiler
                    self._select_compiler_modal()
                elif ch == 2:  # Ctrl+B Custom compile command
                    cur = self.custom_cmd or self.profiles.get(self.compiler_key, {}).get("command", "")
                    cmd = self._prompt_input("Custom build cmd ({file}, {out}, {dir}): ", cur)
                    if cmd is not None and cmd.strip():
                        self.custom_cmd = cmd.strip()
                        self.status = f"Custom build cmd set: {self.custom_cmd}"
                elif ch == 15:  # Ctrl+O Toggle output pane
                    self.show_output = not self.show_output
                elif ch == 6:  # Ctrl+F Search
                    q = self._prompt_input("Find: ", self.search_query)
                    if q:
                        self.search_query = q
                        found = False
                        for offset in range(len(self.lines)):
                            idx = (self.cy + offset) % len(self.lines)
                            start_col = self.cx + 1 if offset == 0 else 0
                            pos = self.lines[idx].find(q, start_col)
                            if pos != -1:
                                self.cy = idx
                                self.cx = pos
                                found = True
                                self.status = f"Found '{q}' at line {idx + 1}"
                                break
                        if not found:
                            self.status = f"Not found: {q}"
                elif ch == curses.KEY_UP:
                    if self.cy > 0:
                        self.cy -= 1
                        self.cx = min(self.cx, len(self.lines[self.cy]))
                elif ch == curses.KEY_DOWN:
                    if self.cy < len(self.lines) - 1:
                        self.cy += 1
                        self.cx = min(self.cx, len(self.lines[self.cy]))
                elif ch == curses.KEY_LEFT:
                    if self.cx > 0:
                        self.cx -= 1
                    elif self.cy > 0:
                        self.cy -= 1
                        self.cx = len(self.lines[self.cy])
                elif ch == curses.KEY_RIGHT:
                    if self.cx < len(self.lines[self.cy]):
                        self.cx += 1
                    elif self.cy < len(self.lines) - 1:
                        self.cy += 1
                        self.cx = 0
                elif ch == curses.KEY_HOME:
                    self.cx = 0
                elif ch == curses.KEY_END:
                    self.cx = len(self.lines[self.cy])
                elif ch == curses.KEY_PPAGE:
                    self.cy = max(0, self.cy - 15)
                    self.cx = min(self.cx, len(self.lines[self.cy]))
                elif ch == curses.KEY_NPAGE:
                    self.cy = min(len(self.lines) - 1, self.cy + 15)
                    self.cx = min(self.cx, len(self.lines[self.cy]))
                elif ch in (10, 13, curses.KEY_ENTER):
                    line = self.lines[self.cy]
                    indent = ""
                    for c in line:
                        if c == " ":
                            indent += " "
                        else:
                            break
                    self.lines[self.cy] = line[:self.cx]
                    self.lines.insert(self.cy + 1, indent + line[self.cx:])
                    self.cy += 1
                    self.cx = len(indent)
                    self.modified = True
                elif ch in (curses.KEY_BACKSPACE, 127, 8):
                    if self.cx > 0:
                        line = self.lines[self.cy]
                        self.lines[self.cy] = line[:self.cx - 1] + line[self.cx:]
                        self.cx -= 1
                        self.modified = True
                    elif self.cy > 0:
                        prev = self.lines[self.cy - 1]
                        self.cx = len(prev)
                        self.lines[self.cy - 1] = prev + self.lines.pop(self.cy)
                        self.cy -= 1
                        self.modified = True
                elif ch == curses.KEY_DC:
                    line = self.lines[self.cy]
                    if self.cx < len(line):
                        self.lines[self.cy] = line[:self.cx] + line[self.cx + 1:]
                        self.modified = True
                    elif self.cy < len(self.lines) - 1:
                        self.lines[self.cy] = line + self.lines.pop(self.cy + 1)
                        self.modified = True
                elif ch == 9:  # Tab -> 4 spaces
                    line = self.lines[self.cy]
                    self.lines[self.cy] = line[:self.cx] + "    " + line[self.cx:]
                    self.cx += 4
                    self.modified = True
                elif 32 <= ch <= 126 or ch >= 160:
                    try:
                        c = chr(ch)
                        line = self.lines[self.cy]
                        self.lines[self.cy] = line[:self.cx] + c + line[self.cx:]
                        self.cx += 1
                        self.modified = True
                    except ValueError:
                        pass
        finally:
            curses.noraw()
            curses.cbreak()
            curses.noecho()
            curses.flushinp()


def open_editor(filepath):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError("Editor requires an interactive terminal (TTY)")

    def _entry(stdscr):
        ed = HCFMNanoEditor(stdscr, filepath)
        ed.run()

    curses.wrapper(_entry)
    return 0
