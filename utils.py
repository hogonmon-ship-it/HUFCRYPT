import os
import sys
import stat
import string
import tempfile
import textwrap

SALT_LEN = 16
TAG_LEN = 32
PASSWORD_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}<>?"
PASSWORD_LEN = 32

C_RESET = "\033[0m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"
C_CYAN = "\033[36m"
C_DIM = "\033[2m"
C_BOLD = "\033[1m"

CURSES_WINDOW = None
MONITOR_RECT = None  # (y, x, h, w)

def supports_color():
    return sys.stdout.isatty() and os.environ.get("TERM") != "dumb"

def colorize(text, color):
    return f"{color}{text}{C_RESET}" if supports_color() else text

def human_size(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"

def _curses_print(msg, y):
    if CURSES_WINDOW:
        try:
            h, w = CURSES_WINDOW.getmaxyx()
            CURSES_WINDOW.addstr(y, 0, msg[:w-1])
            CURSES_WINDOW.clrtoeol()
            CURSES_WINDOW.refresh()
            return True
        except Exception:
            pass
    return False

def progress(label, current, total, quiet=False):
    if quiet:
        return
    pct = 100 if total == 0 else int(current * 100 / total)
    
    if CURSES_WINDOW and MONITOR_RECT:
        y, x, h, w = MONITOR_RECT
        bar_len = max(10, w - len(label) - 12)
        filled = int(bar_len * pct / 100)
        bar = "#" * filled + "-" * (bar_len - filled)
        msg = f" {label} [{bar}] {pct:3d}% "
        try:
            CURSES_WINDOW.addstr(y + (h // 2), x + 1, msg[:w-2])
            CURSES_WINDOW.refresh()
        except Exception:
            pass
        return
        
    bar_len = 30
    filled = int(bar_len * pct / 100)
    bar = "#" * filled + "-" * (bar_len - filled)
    msg = f"{label} [{bar}] {pct:3d}%"
    
    if not sys.stderr.isatty():
        return
    sys.stderr.write(f"\r{msg}")
    sys.stderr.flush()
    if current >= total:
        sys.stderr.write("\n")

def print_step(step, total, msg):
    text = f"[{step}/{total}] {msg}"
    if _curses_print(text, 4):
        return
    print(f"{C_CYAN}[{step}/{total}]{C_RESET} {msg}")

def print_error(msg):
    width = 56
    if not _curses_print(f"ERROR: {msg}", 4):
        print(f"\n{C_RED}+-- [ ERROR ] -----------------------------------------+{C_RESET}")
        for line in textwrap.wrap(msg, width):
            print(f"{C_RED}|{C_RESET} {line:<53} {C_RED}|{C_RESET}")
        print(f"{C_RED}+-----------------------------------------------------+{C_RESET}\n")

def print_success(msg):
    if not _curses_print(f"SUCCESS: {msg}", 4):
        print(f"\n{C_GREEN}[+] {msg}{C_RESET}")

def print_warning(msg):
    if not _curses_print(f"WARNING: {msg}", 5):
        print(f"\n{C_YELLOW}[!] {msg}{C_RESET}")

def print_summary(src, dst, src_size, dst_size, elapsed):
    if CURSES_WINDOW:
        return
    ratio = dst_size / src_size if src_size else 0
    print(f"{C_DIM}+-- Summary ------------------------------------------+{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Source:  {src:<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Size:    {human_size(src_size):<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Result:  {dst:<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Size:    {human_size(dst_size):<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Ratio:   {f'{ratio:.2f}x':<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}|{C_RESET} Time:    {f'{elapsed:.2f} s':<43} {C_DIM}|{C_RESET}")
    print(f"{C_DIM}+-----------------------------------------------------+{C_RESET}\n")

def atomic_write(path, data, mode=0o600):
    dirpath = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".hufcrypt.", dir=dirpath)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try: os.unlink(tmp)
        except OSError: pass
        raise

def generate_password(length=PASSWORD_LEN):
    raw = os.urandom(length * 2)
    return "".join(PASSWORD_ALPHABET[b % len(PASSWORD_ALPHABET)] for b in raw[:length])

def warn_permissions(path):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        msg = f"{path} is readable by group/others (mode {oct(mode)}). Consider chmod 600."
        if not _curses_print(f"[!] {msg}", 6):
            print(colorize(f"[!] {msg}", C_YELLOW), file=sys.stderr)