#!/usr/bin/env python3
import os
import sys
import getpass
import argparse
import time
import curses

import utils
import huf
import huf6
import huf7
import arch
import compressor
import tester

VERSION = "v0.1.5"
ENCRYPTED_FORMATS = ["huf6", "huf6m", "huf7", "huf7m"]

# =====================================================================
# CLI ФУНКЦИИ
# =====================================================================

def extract_password_from_file(filepath):
    if not os.path.exists(filepath):
        raise ValueError(f"Password file not found: {filepath}")
    if filepath.endswith(".huf"):
        with open(filepath, "rb") as f:
            blob = f.read()
        try:
            raw_bytes = huf.decompress_huf(blob)
            pwd = raw_bytes.decode("utf-8").strip()
        except Exception as e:
            raise ValueError(f"Failed to read .huf password file: {e}")
    else:
        with open(filepath, "r", encoding="utf-8") as f:
            pwd = f.read().strip()
    if not pwd:
        raise ValueError(f"Password file is empty: {filepath}")
    return pwd

def _resolve_password(args, is_encrypt=False):
    if getattr(args, 'password_file', None):
        return extract_password_from_file(args.password_file), False

    if args.password is not None:
        if os.path.isfile(args.password) and (args.password.endswith(".txt") or args.password.endswith(".huf")):
            return extract_password_from_file(args.password), False
        return args.password, False

    if is_encrypt and getattr(args, 'random_password', False):
        pwd = utils.generate_password()
        utils.print_warning("Generated random password.")
        return pwd, True

    if sys.stdin.isatty():
        prompt = "Password (leave empty to generate random): " if is_encrypt else "Password: "
        pwd = getpass.getpass(prompt)
        if pwd:
            return pwd, False
        elif is_encrypt:
            pwd = utils.generate_password()
            utils.print_warning("No password provided. Generated a random password.")
            return pwd, True
        else:
            raise SystemExit("[-] Empty password")
            
    if not is_encrypt:
        pwd = sys.stdin.readline().rstrip("\n")
        if not pwd: raise SystemExit("[-] Empty password from stdin")
        return pwd, False
        
    pwd = utils.generate_password()
    utils.print_warning("No password from stdin. Generated a random password.")
    return pwd, True

def read_password(args): return _resolve_password(args, is_encrypt=False)[0]
def get_enc_password(args): return _resolve_password(args, is_encrypt=True)

def check_input(path):
    if not os.path.exists(path): raise ValueError(f"File not found: {path}")

def cmd_huf(args):
    check_input(args.input)
    raw = open(args.input, "rb").read()
    try:
        blob = compressor.compress(raw, args.comp)
        ext_map = {"huf": ".huf", "xz": ".xz", "gz": ".gz", "zst": ".zst", "7z": ".7z"}
        out = args.output or (args.input + ext_map[args.comp])
        utils.atomic_write(out, blob, 0o600)
        if not args.quiet:
            utils.print_success(f"Compressed successfully ({args.comp.upper()})")
            utils.print_summary(args.input, out, len(raw), len(blob), 0)
    except Exception as e:
        utils.print_error(str(e))
        return 2
    return 0

def cmd_unhuf(args):
    check_input(args.input)
    blob = open(args.input, "rb").read()
    try:
        algo = compressor.sniff_compression(blob)
        if not algo: raise ValueError("Unknown compression format")
        raw = compressor.decompress(blob, algo)
        out = args.output
        if not out:
            for ext in [".huf", ".xz", ".gz", ".zst", ".7z"]:
                if args.input.endswith(ext):
                    out = args.input[:-len(ext)]
                    break
            else:
                out = args.input + ".out"
        utils.atomic_write(out, raw, 0o600)
        if not args.quiet:
            utils.print_success(f"Decompressed successfully ({algo.upper()})")
    except Exception as e:
        utils.print_error(str(e))
        return 2
    return 0

def cmd_arch(args):
    check_input(args.input)
    password = None
    is_gen = False
    if args.format in ENCRYPTED_FORMATS:
        password, is_gen = get_enc_password(args)
        default_ext = ".tzam.enc"
    else:
        default_ext = ".tzam"

    out = args.output or (args.input.rstrip("/") + default_ext)
    t0 = time.time()
    try:
        blob = arch.create_tzam(args.input, password, args.format, args.comp, args.quiet)
        utils.atomic_write(out, blob, 0o600)
    except Exception as e:
        utils.print_error(str(e))
        return 2
        
    if is_gen:
        pwd_path = out + ".password.txt"
        utils.atomic_write(pwd_path, (password + "\n").encode("utf-8"), 0o600)
        utils.warn_permissions(pwd_path)
        
    if not args.quiet:
        src_size = os.path.getsize(args.input) if os.path.isfile(args.input) else 0
        utils.print_success("Archive Created")
        utils.print_summary(args.input, out, src_size, len(blob), time.time()-t0)
        if is_gen: print(f"  Password saved to: {pwd_path}\n")
    return 0

def cmd_unarch(args):
    check_input(args.input)
    with open(args.input, "rb") as f:
        header = f.read(24)
        
    if header.startswith(b"HUFP"):
        password = None
    else:
        password = read_password(args)
        
    out_dir = args.path or args.output
    if not out_dir:
        base_name = os.path.basename(args.input)
        for ext in [".tzam.enc", ".tzam"]:
            if base_name.endswith(ext):
                base_name = base_name[:-len(ext)]
                break
        out_dir = base_name
    
    try:
        if not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        arch.extract_tzam(args.input, out_dir, password, args.quiet)
    except Exception as e:
        utils.print_error(str(e))
        return 2
    if not args.quiet:
        utils.print_success(f"Extracted to {out_dir}")
    return 0

def cmd_convert(args):
    check_input(args.input)
    blob = open(args.input, "rb").read()
    password = read_password(args)
    
    if not args.quiet: utils.print_step(1, 3, "Decrypting/Decompressing original archive...")
    if blob.startswith(b"HUFP"):
        comp_data = huf.decompress_huf(blob)
    elif len(blob) > 16 + 4 and blob[16:20] in (huf7.MAGIC, huf7.MAGIC_M):
        if blob[16:20] == huf7.MAGIC:
            comp_data = huf7.decrypt_huf7(blob, password, args.quiet)
        else:
            comp_data = huf7.decrypt_huf7m(blob, password, args.quiet)
    else:
        try:
            comp_data = huf6.decrypt_huf6m(blob, password, args.quiet)
        except ValueError as e:
            if "Invalid signature" in str(e):
                comp_data = huf6.decrypt_huf6(blob, password, args.quiet)
            else:
                raise

    algo = compressor.sniff_compression(comp_data)
    if not algo: raise ValueError("Unknown compression format inside archive")
    tar_data = compressor.decompress(comp_data, algo)
    
    try:
        new_blob = arch.create_tzam_from_tar(tar_data, password, args.format, args.comp, args.quiet)
    except Exception as e:
        utils.print_error(str(e))
        return 2
        
    out = args.output
    if not out:
        if args.format in ENCRYPTED_FORMATS:
            out = args.input.replace(".tzam", ".tzam.enc")
            if not out.endswith(".enc"): out = args.input + ".tzam.enc"
        else:
            out = args.input.replace(".tzam.enc", ".tzam")
            if not out.endswith(".tzam"): out = args.input + ".tzam"

    utils.atomic_write(out, new_blob, 0o600)
    if not args.quiet:
        utils.print_step(3, 3, f"Converted and saved to {out}")
    return 0

def cmd_encrypt(args):
    check_input(args.input)
    if args.output is not None and args.replace:
        utils.print_error("Use either --output or --replace, not both")
        return 1

    if args.output:
        base = args.output
        if not base.endswith(".enc"): base += ".enc"
    else:
        base = args.input + ".enc"

    if args.path:
        if not os.path.isdir(args.path): raise SystemExit(f"[-] Not a directory: {args.path}")
        out = os.path.join(args.path, os.path.basename(base))
    elif args.replace:
        out = args.input
    else:
        out = base

    password, is_gen = get_enc_password(args)
    raw = open(args.input, "rb").read()

    t0 = time.time()
    try:
        if args.format == "huf6": blob = huf6.encrypt_huf6(raw, password, args.quiet)
        elif args.format == "huf6m": blob = huf6.encrypt_huf6m(raw, password, args.quiet)
        elif args.format == "huf7": blob = huf7.encrypt_huf7(raw, password, args.quiet)
        elif args.format == "huf7m": blob = huf7.encrypt_huf7m(raw, password, args.quiet)
        else: raise ValueError("Unknown format")
    except Exception as e:
        utils.print_error(str(e))
        return 2
    elapsed = time.time() - t0

    try: utils.atomic_write(out, blob, 0o600)
    except OSError as e:
        utils.print_error(f"Failed to write {out}: {e}")
        return 2

    if is_gen:
        pwd_path = out + ".password.txt"
        utils.atomic_write(pwd_path, (password + "\n").encode("utf-8"), 0o600)
        utils.warn_permissions(pwd_path)

    if args.replace and out != args.input:
        try: os.unlink(args.input)
        except OSError: pass

    utils.warn_permissions(out)

    if not args.quiet:
        utils.print_success(f"Encryption Finished ({args.format.upper()})")
        utils.print_summary(args.input, out, len(raw), len(blob), elapsed)
        if is_gen: print(f"  Password saved to: {pwd_path}\n")
    return 0

def cmd_decrypt(args):
    check_input(args.input)
    if args.output is not None and args.replace:
        utils.print_error("Use either --output or --replace, not both")
        return 1

    out_base = args.output
    if not out_base:
        if args.input.endswith(".enc"): out_base = args.input[:-4]
        else: out_base = args.input + ".out"

    if args.path:
        if not os.path.isdir(args.path): raise SystemExit(f"[-] Not a directory: {args.path}")
        out = os.path.join(args.path, os.path.basename(out_base))
    elif args.replace:
        out = args.input
    else:
        out = out_base

    blob = open(args.input, "rb").read()
    password = read_password(args)

    t0 = time.time()
    try:
        if len(blob) > 16 + 4 and blob[16:20] in (huf7.MAGIC, huf7.MAGIC_M):
            if blob[16:20] == huf7.MAGIC:
                raw = huf7.decrypt_huf7(blob, password, args.quiet)
            else:
                raw = huf7.decrypt_huf7m(blob, password, args.quiet)
        else:
            try:
                raw = huf6.decrypt_huf6m(blob, password, args.quiet)
            except ValueError as e:
                if "Invalid signature" in str(e):
                    raw = huf6.decrypt_huf6(blob, password, args.quiet)
                else:
                    raise
    except Exception as e:
        utils.print_error(str(e))
        return 2
    elapsed = time.time() - t0

    try: utils.atomic_write(out, raw, 0o600)
    except OSError as e:
        utils.print_error(f"Failed to write {out}: {e}")
        return 2

    if args.replace and out != args.input:
        try: os.unlink(args.input)
        except OSError: pass

    if not args.quiet:
        utils.print_success("Decryption Finished")
        utils.print_summary(args.input, out, len(blob), len(raw), elapsed)
    return 0

def cmd_tests(args):
    keep = getattr(args, 'keep', False)
    success = tester.run_tests(keep_dir=keep)
    return 0 if success else 1

# =====================================================================
# TUI ФУНКЦИИ
# =====================================================================

def draw_layout(stdscr, title, menu_items=None, current_row=0, input_prompt=None, input_val=""):
    stdscr.clear()
    h, w = stdscr.getmaxyx()
    header_h = 2
    footer_h = 2
    monitor_h = max(7, h // 4)
    main_h = h - header_h - footer_h - monitor_h
    y_header = 0
    y_main = header_h
    y_monitor = y_main + main_h
    y_footer = h - footer_h

    stdscr.attron(curses.A_REVERSE)
    stdscr.addstr(0, 0, f" HUFCRYPT - {VERSION} ".ljust(w))
    stdscr.addstr(1, 0, f" {title} ".ljust(w))
    stdscr.attroff(curses.A_REVERSE)

    stdscr.addstr(y_monitor, 0, "+" + "-"*(w-2) + "+")
    for i in range(1, monitor_h-1):
        stdscr.addstr(y_monitor + i, 0, "|")
        stdscr.addstr(y_monitor + i, w-1, "|")
    stdscr.addstr(y_monitor + monitor_h - 1, 0, "+" + "-"*(w-2) + "+")
    stdscr.addstr(y_monitor, 2, " MONITOR: Current Process ")
    utils.MONITOR_RECT = (y_monitor, 0, monitor_h, w)

    if input_prompt is not None:
        stdscr.addstr(y_main + 2, 2, input_prompt)
        if input_val:
            stdscr.addstr(y_main + 3, 4, input_val)
        curses.curs_set(1)
        stdscr.move(y_main + 3, 4 + len(input_val))
    else:
        curses.curs_set(0)
        if menu_items:
            start_y = y_main + (main_h - len(menu_items)) // 2
            for idx, item in enumerate(menu_items):
                if idx == current_row:
                    stdscr.attron(curses.color_pair(1) | curses.A_BOLD)
                    stdscr.addstr(start_y + idx, 4, f" > {item} ")
                    stdscr.attroff(curses.color_pair(1) | curses.A_BOLD)
                else:
                    stdscr.addstr(start_y + idx, 4, f"   {item}")

    footer_text = "^X Exit   Enter Select   Up/Down Navigate"
    if input_prompt is not None:
        footer_text = "Enter Submit   Esc Cancel"
    stdscr.attron(curses.A_REVERSE)
    stdscr.addstr(y_footer, 0, footer_text.ljust(w))
    stdscr.attroff(curses.A_REVERSE)
    stdscr.refresh()

def get_input_mode(stdscr, title, prompt):
    input_val = ""
    while True:
        draw_layout(stdscr, title, input_prompt=prompt, input_val=input_val)
        ch = stdscr.getch()
        if ch in (10, 13): return input_val
        elif ch == 27: return None
        elif ch in (8, 127, curses.KEY_BACKSPACE): input_val = input_val[:-1]
        elif 32 <= ch <= 126: input_val += chr(ch)

def get_password_mode(stdscr, title, prompt):
    input_val = ""
    while True:
        masked_val = "*" * len(input_val)
        draw_layout(stdscr, title, input_prompt=prompt, input_val=masked_val)
        ch = stdscr.getch()
        if ch in (10, 13): return input_val
        elif ch == 27: return None
        elif ch in (8, 127, curses.KEY_BACKSPACE): input_val = input_val[:-1]
        elif 32 <= ch <= 126: input_val += chr(ch)

def run_tui_action(stdscr, action_idx):
    utils.CURSES_WINDOW = stdscr
    try:
        if action_idx == 0: # Encrypt
            inp = get_input_mode(stdscr, "Encrypt File", "File to encrypt: ")
            if not inp: return
            pwd = get_password_mode(stdscr, "Encrypt File", "Password (empty for random): ")
            if pwd is None: return
            if not pwd:
                pwd = utils.generate_password()
                utils.print_warning("Generated random password.")
            fmt = get_input_mode(stdscr, "Encrypt File", "Format (huf6/huf6m/huf7/huf7m) [huf7m]: ") or "huf7m"
            
            draw_layout(stdscr, "Encrypting...", menu_items=["Working, please wait..."])
            out = inp + ".enc"
            raw = open(inp, "rb").read()
            
            if fmt == "huf6": blob = huf6.encrypt_huf6(raw, pwd, False)
            elif fmt == "huf6m": blob = huf6.encrypt_huf6m(raw, pwd, False)
            elif fmt == "huf7": blob = huf7.encrypt_huf7(raw, pwd, False)
            else: blob = huf7.encrypt_huf7m(raw, pwd, False)
            
            utils.atomic_write(out, blob)
            result = f"Encrypted to {out}"
            
        elif action_idx == 1: # Decrypt
            inp = get_input_mode(stdscr, "Decrypt File", "File to decrypt: ")
            if not inp: return
            pwd = get_password_mode(stdscr, "Decrypt File", "Password: ")
            if pwd is None: return
            out = inp[:-4] if inp.endswith(".enc") else inp + ".out"
            blob = open(inp, "rb").read()
            
            draw_layout(stdscr, "Decrypting...", menu_items=["Working, please wait..."])
            
            if len(blob) > 16 + 4 and blob[16:20] in (huf7.MAGIC, huf7.MAGIC_M):
                if blob[16:20] == huf7.MAGIC: raw = huf7.decrypt_huf7(blob, pwd, False)
                else: raw = huf7.decrypt_huf7m(blob, pwd, False)
            else:
                try: raw = huf6.decrypt_huf6m(blob, pwd, False)
                except ValueError as e:
                    if "Invalid signature" in str(e): raw = huf6.decrypt_huf6(blob, pwd, False)
                    else: raise
                    
            utils.atomic_write(out, raw)
            result = f"Decrypted to {out}"

        elif action_idx == 4: # Archive
            inp = get_input_mode(stdscr, "Archive Directory", "Directory: ")
            if not inp: return
            fmt = get_input_mode(stdscr, "Archive Directory", "Format (huf/huf6/huf6m/huf7/huf7m) [huf]: ") or "huf"
            pwd = None
            if fmt != "huf":
                pwd = get_password_mode(stdscr, "Archive Directory", "Password (empty for random): ")
                if pwd is None: return
                if not pwd:
                    pwd = utils.generate_password()
                    utils.print_warning("Generated random password.")
            comp = get_input_mode(stdscr, "Archive Directory", "Compression (huf/xz/gz/zst/7z) [xz]: ") or "xz"
            
            draw_layout(stdscr, "Archiving...", menu_items=["Packing..."])
            ext = ".tzam.enc" if fmt != "huf" else ".tzam"
            out = inp.rstrip("/") + ext
            blob = arch.create_tzam(inp, pwd, fmt, comp, False)
            utils.atomic_write(out, blob)
            result = f"Archived to {out}"

        elif action_idx == 5: # Unarchive
            inp = get_input_mode(stdscr, "Unarchive Directory", "Archive to extract (.tzam/.enc): ")
            if not inp: return
            pwd = None
            with open(inp, "rb") as f:
                header = f.read(24)
            if not header.startswith(b"HUFP"):
                pwd = get_password_mode(stdscr, "Unarchive Directory", "Password: ")
                if pwd is None: return
            
            out_dir = get_input_mode(stdscr, "Unarchive Directory", "Output dir [auto]: ")
            if not out_dir:
                base_name = os.path.basename(inp)
                for e in [".tzam.enc", ".tzam"]:
                    if base_name.endswith(e): base_name = base_name[:-len(e)]; break
                out_dir = base_name
                
            draw_layout(stdscr, "Extracting...", menu_items=["Working, please wait..."])
            os.makedirs(out_dir, exist_ok=True)
            arch.extract_tzam(inp, out_dir, pwd, False)
            result = f"Extracted to {out_dir}"

        draw_layout(stdscr, "Success", menu_items=[f"[+] {result}", "Press any key..."])
        stdscr.getch()
    except Exception as e:
        draw_layout(stdscr, "Error", menu_items=[f"[-] {str(e)}", "Press any key..."])
        stdscr.getch()
    finally:
        utils.CURSES_WINDOW = None
        utils.MONITOR_RECT = None

def tui_main(stdscr):
    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_CYAN, -1)
    menu_items = [
        "1. Encrypt File (HUF6/HUF7)",
        "2. Decrypt File",
        "3. Compress File (huf, xz, gz, zst, 7z)",
        "4. Decompress File",
        "5. Archive Directory (.tzam)",
        "6. Unarchive Directory",
    ]
    current_row = 0
    while True:
        draw_layout(stdscr, "Main Menu", menu_items, current_row)
        key = stdscr.getch()
        if key == curses.KEY_UP and current_row > 0: current_row -= 1
        elif key == curses.KEY_DOWN and current_row < len(menu_items) - 1: current_row += 1
        elif key in (10, 13): run_tui_action(stdscr, current_row)
        elif key == 24 or key == ord('q'): break

def run_tui():
    if not sys.stdout.isatty():
        print("[-] TUI requires an interactive terminal.")
        sys.exit(1)
    os.environ.setdefault('ESCDELAY', '25')
    try: curses.wrapper(tui_main)
    except KeyboardInterrupt: pass
    print(f"[+] Exited HUFCRYPT ({VERSION}).")

# =====================================================================
# MAIN
# =====================================================================

def build_parser():
    class CustomHelpFormatter(argparse.RawDescriptionHelpFormatter): pass
    banner = f"\n{utils.colorize('HUFCRYPT', utils.C_CYAN)} - All-in-one Crypto & Archiver\nVersion: {utils.colorize(VERSION, utils.C_YELLOW)}\n"
    parser = argparse.ArgumentParser(prog="hufcrypt", description=banner, formatter_class=CustomHelpFormatter)
    
    # --- НОВАЯ СТРОКА ДЛЯ ВЕРСИИ ---
    parser.add_argument("-ver", "--version", action="version", version=f"HUFCRYPT {VERSION}")
    # -------------------------------

    parser.add_argument("--tests", action="store_true", help="run built-in test suite")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("huf", help="compress file (no encryption)")
    p.add_argument("input")
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="huf", help="compression algo")
    p.add_argument("-o", "--output")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_huf)

    p = sub.add_parser("unhuf", help="decompress file (auto-detect)")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_unhuf)

    p = sub.add_parser("arch", help="archive directory to .tzam")
    p.add_argument("format", choices=["huf", "huf6", "huf6m", "huf7", "huf7m"], default="huf", nargs="?", help="final format (default: huf)")
    p.add_argument("input")
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="xz", help="compression algo (default: xz)")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file", help="read password from .txt or .huf file")
    p.add_argument("-rp", "--random-password", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_arch)

    p = sub.add_parser("unarch", help="extract .tzam archive")
    p.add_argument("input")
    p.add_argument("-o", "--output", help="output directory")
    p.add_argument("-pth", "--path", help="output directory path")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file", help="read password from .txt or .huf file")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_unarch)

    p = sub.add_parser("convert", help="convert archive format")
    p.add_argument("input")
    p.add_argument("format", choices=["huf", "huf6", "huf6m", "huf7", "huf7m"])
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="xz")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file", help="read password from .txt or .huf file")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_convert)

    p_enc = sub.add_parser("enc", help="encrypt single file")
    p_enc.add_argument("format", choices=["huf6", "huf6m", "huf7", "huf7m"])
    p_enc.add_argument("input")
    p_enc.add_argument("-o", "--output")
    p_enc.add_argument("-p", "--password")
    p_enc.add_argument("-pf", "--password-file", help="read password from .txt or .huf file")
    p_enc.add_argument("-q", "--quiet", action="store_true")
    p_enc.add_argument("-rw", "--replace", action="store_true")
    p_enc.add_argument("-pth", "--path")
    p_enc.add_argument("-rp", "--random-password", action="store_true")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("dec", help="decrypt single file")
    p_dec.add_argument("input")
    p_dec.add_argument("-o", "--output")
    p_dec.add_argument("-p", "--password")
    p_dec.add_argument("-pf", "--password-file", help="read password from .txt or .huf file")
    p_dec.add_argument("-q", "--quiet", action="store_true")
    p_dec.add_argument("-rw", "--replace", action="store_true")
    p_dec.add_argument("-pth", "--path")
    p_dec.set_defaults(func=cmd_decrypt)

    p_tests = sub.add_parser("tests", help="run built-in test suite")
    p_tests.add_argument("-k", "--keep", action="store_true", help="keep test directory after run")
    p_tests.set_defaults(func=cmd_tests)

    return parser

def main():
    parser = build_parser()
    
    if len(sys.argv) == 1:
        run_tui()
        return 0

    args = parser.parse_args()
    
    if getattr(args, 'tests', False):
        return cmd_tests(args)
        
    if not hasattr(args, 'func'):
        parser.print_help()
        return 0

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print(utils.colorize("\n\n[!] Operation interrupted by user", utils.C_YELLOW))
        return 130
    except ValueError as e:
        utils.print_error(str(e))
        return 2
    except Exception as e:
        utils.print_error(f"Unexpected error: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
