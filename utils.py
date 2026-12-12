import os
import sys
import stat
import string
import tempfile
import textwrap
import secrets
import shutil
import time
import threading
import contextlib
import re

sys.dont_write_bytecode = True  # Отключаем __pycache__

SALT_LEN = 16
TAG_LEN = 32
PASSWORD_ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}<>?"
PASSWORD_LEN = 32

C_RESET = "\033[0m"
C_GREEN = "\033[32m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"
C_CYAN = "\033[36m"
C_GRAY = "\033[37m" # Классический серый
C_WHITE = "\033[97m" # Яркий белый
C_DIM = "\033[2m"
C_BOLD = "\033[1m"

CURSES_WINDOW = None
MONITOR_RECT = None

# TUI hooks: when TUI_MODE is True, terminal ANSI output is suppressed and
# progress/log events are routed to the registered callbacks.
TUI_MODE = False
PROGRESS_CALLBACK = None
LOG_CALLBACK = None

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

def _truncate_ansi(text, max_visible):
    """Truncate string to max_visible printable chars without breaking ANSI codes."""
    if max_visible <= 0:
        return ""
    out = []
    visible = 0
    pos = 0
    for m in _ANSI_RE.finditer(text):
        chunk = text[pos:m.start()]
        if visible + len(chunk) >= max_visible:
            out.append(chunk[:max_visible - visible])
            visible = max_visible
            break
        out.append(chunk)
        visible += len(chunk)
        out.append(m.group(0))
        pos = m.end()
    else:
        chunk = text[pos:]
        if visible < max_visible:
            out.append(chunk[:max_visible - visible])
    res = "".join(out)
    if "\033[" in res and not res.endswith(C_RESET):
        res += C_RESET
    return res

def get_stream_size(fileobj):
    """Return total byte size of a seekable stream, or 0 if unknown."""
    if not hasattr(fileobj, "tell") or not hasattr(fileobj, "seek"):
        return 0
    try:
        cur = fileobj.tell()
        fileobj.seek(0, 2)
        size = fileobj.tell()
        fileobj.seek(cur)
        return size
    except Exception:
        return 0

_monitor_running = False
_monitor_thread = None
_monitor_lock = threading.Lock()
_last_cpu_total = 0
_last_cpu_idle = 0

def _get_cpu_usage():
    global _last_cpu_total, _last_cpu_idle
    try:
        with open('/proc/stat', 'r') as f:
            line = f.readline()
        parts = line.split()
        if parts[0] == 'cpu':
            user, nice, system, idle, iowait, irq, softirq = map(int, parts[1:8])
            total = user + nice + system + idle + iowait + irq + softirq
            idle_total = idle + iowait
            
            if _last_cpu_total == 0:
                _last_cpu_total = total
                _last_cpu_idle = idle_total
                return 0.0
                
            total_delta = total - _last_cpu_total
            idle_delta = idle_total - _last_cpu_idle
            _last_cpu_total = total
            _last_cpu_idle = idle_total
            
            if total_delta == 0:
                return 0.0
            return 100.0 * (1.0 - idle_delta / total_delta)
    except Exception:
        pass
    return 0.0

def _get_ram_usage():
    try:
        with open('/proc/meminfo', 'r') as f:
            lines = f.readlines()
        mem = {}
        for line in lines:
            parts = line.split()
            if len(parts) >= 2:
                mem[parts[0][:-1]] = int(parts[1])
        total = mem.get('MemTotal', 1)
        free = mem.get('MemFree', 0)
        buffers = mem.get('Buffers', 0)
        cached = mem.get('Cached', 0)
        available = mem.get('MemAvailable', free + buffers + cached)
        used = total - available
        return (used / total) * 100.0, used / (1024*1024), total / (1024*1024)
    except Exception:
        pass
    return 0.0, 0.0, 0.0

def _get_process_ram_mb():
    try:
        with open('/proc/self/status', 'r') as f:
            for line in f:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0

def _format_htop_bar(label, proc_val, sys_val, total_val, unit="%", width=30):
    """Строит бар как в htop: Зеленый(процесс), Желтый(система), Красный(другие), Серый(свободно)."""
    if total_val <= 0:
        total_val = 1

    sys_pct = min(100.0, (sys_val / total_val) * 100)
    proc_pct = min(sys_pct, (proc_val / total_val) * 100)
    
    yellow_pct = sys_pct * 0.15
    red_pct = max(0.0, sys_pct - proc_pct - yellow_pct)
    free_pct = 100.0 - sys_pct

    g_len = int(width * proc_pct / 100)
    y_len = int(width * yellow_pct / 100)
    r_len = int(width * red_pct / 100)
    gr_len = width - (g_len + y_len + r_len)

    # Для монитора оставляем палочки
    bar = (
        f"{C_GREEN}{'|' * g_len}"
        f"{C_YELLOW}{'|' * y_len}"
        f"{C_RED}{'|' * r_len}"
        f"{C_GRAY}{'|' * gr_len}{C_RESET}"
    )

    if unit == "%":
        val_str = f"{sys_val:5.1f} / {total_val:3.0f}%"
    else:
        val_str = f"{sys_val:4.1f} / {total_val:4.1f} GB"

    return f"{label} [{bar}] {val_str}"

def _monitor_loop():
    last_time = time.time()
    last_p_time = time.process_time()
    
    while _monitor_running:
        time.sleep(0.5)
        curr_time = time.time()
        curr_p_time = time.process_time()
        
        with _monitor_lock:
            sys_cpu = _get_cpu_usage()
            dt = curr_time - last_time
            proc_cpu = ((curr_p_time - last_p_time) / dt) * 100 if dt > 0 else 0.0
            if proc_cpu > sys_cpu: proc_cpu = sys_cpu
            
            _, sys_ram_gb, sys_total_gb = _get_ram_usage()
            proc_ram_gb = _get_process_ram_mb() / 1024.0
            
            cols, _ = shutil.get_terminal_size((80, 20))
            width = min(35, max(10, cols - 28)) 
            
            cpu_str = _truncate_ansi(_format_htop_bar("CPU", proc_cpu, sys_cpu, 100, "%", width), cols - 1)
            ram_str = _truncate_ansi(_format_htop_bar("RAM", proc_ram_gb, sys_ram_gb, sys_total_gb, "GB", width), cols - 1)
            
            # \033[2A поднимает на 2 строки вверх, \r сбрасывает каретку в начало
            sys.stderr.write("\033[2A\r")
            sys.stderr.write(f"{cpu_str}\033[K\r\033[1B")
            sys.stderr.write(f"{ram_str}\033[K\r\033[1B")
            sys.stderr.flush()
            
        last_time = curr_time
        last_p_time = curr_p_time

@contextlib.contextmanager
def monitor():
    global _monitor_running, _monitor_thread
    if TUI_MODE or _monitor_running or not sys.stderr.isatty():
        yield
        return
        
    _get_cpu_usage()
    # Печатаем 3 пустые строки (для CPU, RAM и прогресс-бара)
    sys.stderr.write("\n\n\n")
    sys.stderr.flush()
    
    _monitor_running = True
    _monitor_thread = threading.Thread(target=_monitor_loop, daemon=True)
    _monitor_thread.start()
    
    try:
        yield
    finally:
        _monitor_running = False
        if _monitor_thread:
            _monitor_thread.join(timeout=1.0)
        
        # Стираем все 3 строки монитора при завершении
        # \033[3A поднимает на 3 строки вверх
        # \033[J очищает экран от курсора до конца
        sys.stderr.write("\033[3A\033[J")
        sys.stderr.flush()

def supports_color():
    if os.environ.get("HUFCRYPT_FORCE_COLOR") == "1" or os.environ.get("FORCE_COLOR") == "1":
        return True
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
        
    pct = 100 if total <= 0 else min(100, int(current * 100 / total))

    if PROGRESS_CALLBACK is not None:
        try:
            PROGRESS_CALLBACK(label, current, total, pct)
        except Exception:
            pass
        if TUI_MODE:
            return
    if TUI_MODE:
        return
    
    if _monitor_running:
        cols, _ = shutil.get_terminal_size((80, 20))
        bar_len = min(35, max(10, cols - len(label) - 12))
        filled = int(bar_len * pct / 100)
        
        # Возвращаем белый цвет и квадраты (полный блок и средняя тень)
        bar_p = f"{C_WHITE}{'█' * filled}{C_GRAY}{'░' * (bar_len - filled)}{C_RESET}"
        prog_str = _truncate_ansi(f" {label} [{bar_p}] {pct:3d}%", cols - 1)
        
        with _monitor_lock:
            sys.stderr.write(f"\r{prog_str}\033[K")
            sys.stderr.flush()
        return
        
    if CURSES_WINDOW and MONITOR_RECT:
        y, x, h, w = MONITOR_RECT
        bar_len = max(10, w - len(label) - 15)
        filled = int(bar_len * pct / 100)
        bar = "█" * filled + "░" * (bar_len - filled)
        msg = f" {label} [{bar}] {pct:3d}% "
        try:
            CURSES_WINDOW.addstr(y + (h // 2), x + 1, msg[:w-2])
            CURSES_WINDOW.refresh()
        except Exception:
            pass
        return
        
    bar_len = 30
    filled = int(bar_len * pct / 100)
    # Белый цвет и квадраты
    bar = f"{C_WHITE}{'█' * filled}{C_GRAY}{'░' * (bar_len - filled)}{C_RESET}"
    msg = f"{label} [{bar}] {pct:3d}%"
    
    if not sys.stderr.isatty():
        return
        
    sys.stderr.write(f"\r{msg}\033[K")
    sys.stderr.flush()
    
    if pct >= 100:
        sys.stderr.write("\n")

def _emit_log(level, msg):
    if LOG_CALLBACK is not None:
        try:
            LOG_CALLBACK(level, msg)
        except Exception:
            pass
    return TUI_MODE

def print_step(step, total, msg):
    text = f"[{step}/{total}] {msg}"
    if _emit_log("INFO", text):
        return
    if _curses_print(text, 4):
        return
    print(f"{C_CYAN}[{step}/{total}]{C_RESET} {msg}")

def print_error(msg):
    if _emit_log("ERROR", msg):
        return
    width = 56
    if not _curses_print(f"ERROR: {msg}", 4):
        print(f"\n{C_RED}+-- [ ERROR ] -----------------------------------------+{C_RESET}")
        for line in textwrap.wrap(msg, width):
            print(f"{C_RED}|{C_RESET} {line:<53} {C_RED}|{C_RESET}")
        print(f"{C_RED}+-----------------------------------------------------+{C_RESET}\n")

def print_success(msg):
    if _emit_log("OK", msg):
        return
    if not _curses_print(f"SUCCESS: {msg}", 4):
        print(f"\n{C_GREEN}[+] {msg}{C_RESET}")

def print_warning(msg):
    if _emit_log("WARN", msg):
        return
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
    return "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))

def warn_permissions(path):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        msg = f"{path} is readable by group/others (mode {oct(mode)}). Consider chmod 600."
        if not _curses_print(f"[!] {msg}", 6):
            print(colorize(f"[!] {msg}", C_YELLOW), file=sys.stderr)
