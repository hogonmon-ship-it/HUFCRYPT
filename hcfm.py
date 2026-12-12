#!/usr/bin/env python3
import sys
sys.dont_write_bytecode = True

import os
import stat
import time
import glob
import shlex
import shutil
import fnmatch
import hashlib
import getpass
import tarfile
import zipfile
import argparse
import tempfile
import subprocess
import io

import utils
import huf
import huf6
import huf7
import huf8
import arch
import compressor
import hcfm_editor
import hcfm_sftp

VERSION = "v1.0.0"
BUILD = "4"
DISPLAY_VERSION = f"HCFM {VERSION} (BUILD {BUILD})"

ENCRYPTED_FORMATS = ["huf6", "huf6m", "huf6o", "huf6mo", "huf7", "huf7m", "huf7o", "huf7mo", "huf8", "huf8pro"]
ALL_FORMATS = ["huf"] + ENCRYPTED_FORMATS


# ----------------------------------------------------------------------
# Tree & File helpers
# ----------------------------------------------------------------------
def detect_hufcrypt_type(filepath):
    """Identify if a file is a HUFCRYPT encrypted/compressed/tzam file."""
    if not os.path.isfile(filepath):
        return None
    try:
        with open(filepath, "rb") as f:
            hdr = f.read(24)
    except OSError:
        return None
    if hdr.startswith(b"HUFS"):
        return "huf"
    if hdr[:4] == huf8.MAGIC:
        return "huf8"
    if hdr[:4] == huf8.MAGIC_PRO:
        return "huf8pro"
    if hdr[16:20] in huf7.ALL_MAGICS:
        return "huf7"
    if hdr[16:20] in huf6.ALL_MAGICS:
        return "huf6"
    comp = compressor.sniff_compression(hdr)
    if comp:
        return comp
    return None


def render_tree_lines(root_path, max_depth=3, show_hidden=False, dirs_only=False):
    root_abs = os.path.abspath(root_path)
    lines = [f"{os.path.basename(root_abs) or root_abs}/"]

    def _walk(cur_dir, prefix, depth):
        if max_depth is not None and depth >= max_depth:
            return
        try:
            entries = list(os.scandir(cur_dir))
        except OSError as e:
            lines.append(f"{prefix}└── [error: {e.strerror}]")
            return
        filtered = []
        for e in entries:
            if not show_hidden and e.name.startswith("."):
                continue
            try:
                is_d = e.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if dirs_only and not is_d:
                continue
            filtered.append((e, is_d))
        filtered.sort(key=lambda t: (not t[1], t[0].name.lower()))

        for idx, (entry, is_d) in enumerate(filtered):
            is_last = (idx == len(filtered) - 1)
            branch = "└── " if is_last else "├── "
            if is_d:
                lines.append(f"{prefix}{branch}{entry.name}/")
                ext_prefix = prefix + ("    " if is_last else "│   ")
                _walk(entry.path, ext_prefix, depth + 1)
            else:
                try:
                    sz = utils.human_size(entry.stat(follow_symlinks=False).st_size)
                except OSError:
                    sz = "?"
                lines.append(f"{prefix}{branch}{entry.name} ({sz})")

    _walk(root_abs, "", 0)
    return lines


def dir_size(path):
    if os.path.isfile(path) or os.path.islink(path):
        try:
            return os.lstat(path).st_size
        except OSError:
            return 0
    total = 0
    for root, _, files in os.walk(path):
        for fn in files:
            try:
                total += os.lstat(os.path.join(root, fn)).st_size
            except OSError:
                pass
    return total


def _file_hashes(path):
    h_md5 = hashlib.md5()
    h_sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h_md5.update(chunk)
            h_sha256.update(chunk)
    return h_md5.hexdigest(), h_sha256.hexdigest()


def _format_ls_entries(target_dir, show_hidden=False, long_fmt=False):
    target_abs = os.path.abspath(target_dir)
    if not os.path.isdir(target_abs):
        raise ValueError(f"Not a directory: {target_dir}")
    rows = []
    with os.scandir(target_abs) as it:
        entries = []
        for e in it:
            if not show_hidden and e.name.startswith("."):
                continue
            try:
                st = e.stat(follow_symlinks=False)
                is_d = stat.S_ISDIR(st.st_mode)
                entries.append((e.name, is_d, st))
            except OSError:
                continue
    entries.sort(key=lambda t: (not t[1], t[0].lower()))
    for name, is_d, st in entries:
        if long_fmt:
            mode = stat.filemode(st.st_mode)
            mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))
            sz = "<DIR>" if is_d else utils.human_size(st.st_size)
            disp = f"{name}/" if is_d else name
            rows.append(f"{mode}  {sz:>10}  {mtime}  {disp}")
        else:
            disp = f"{name}/" if is_d else name
            rows.append(disp)
    return rows


# ----------------------------------------------------------------------
# CLI Command Implementations
# ----------------------------------------------------------------------
def cmd_go(args):
    """Combo cd + ls (and optional tree)."""
    target = os.path.abspath(os.path.expanduser(args.path or "."))
    if not os.path.isdir(target):
        raise ValueError(f"Directory not found: {target}")
    print(utils.colorize(f"[DIR] {target}", utils.C_CYAN + utils.C_BOLD))
    if args.tree:
        for line in render_tree_lines(target, max_depth=args.depth, show_hidden=args.all):
            print(line)
    else:
        for row in _format_ls_entries(target, show_hidden=args.all, long_fmt=True):
            print(row)
    return 0


def cmd_ls(args):
    target = os.path.expanduser(args.path or ".")
    for row in _format_ls_entries(target, show_hidden=args.all, long_fmt=args.long):
        print(row)
    return 0


def cmd_tree(args):
    target = os.path.expanduser(args.path or ".")
    if not os.path.isdir(target):
        raise ValueError(f"Not a directory: {target}")
    for line in render_tree_lines(target, max_depth=args.depth, show_hidden=args.all, dirs_only=args.dirs_only):
        print(line)
    return 0


def cmd_cat(args):
    """Smart cat: displays text files, and transparently peeks into .huf/.gz/.xz/.zst or encrypted files (with -p)."""
    path = os.path.expanduser(args.file)
    if not os.path.isfile(path):
        raise ValueError(f"File not found: {path}")

    htype = detect_hufcrypt_type(path)
    raw = None
    if htype in ("huf", "gz", "xz", "zst", "7z") and not args.raw:
        out = io.BytesIO()
        with open(path, "rb") as f_in:
            compressor.decompress_stream(f_in, out, htype, quiet=True)
        raw = out.getvalue()
    elif htype in ("huf6", "huf7", "huf8", "huf8pro") and not args.raw:
        pwd = args.password
        if pwd is None:
            if sys.stdin.isatty():
                pwd = getpass.getpass("Password: ")
            else:
                raise ValueError(f"File is encrypted ({htype.upper()}); pass -p PASSWORD")
        out = io.BytesIO()
        with open(path, "rb") as f_in:
            hdr = f_in.read(24)
            f_in.seek(0)
            if htype == "huf8":
                huf8.decrypt_huf8_stream(f_in, out, pwd, hdr[:4], quiet=True)
            elif htype == "huf8pro":
                huf8.decrypt_huf8pro_stream(f_in, out, pwd, hdr[:4], quiet=True)
            elif htype == "huf7":
                huf7.decrypt_huf7_stream(f_in, out, pwd, hdr[16:20], quiet=True)
            elif htype == "huf6":
                huf6.decrypt_huf6_stream(f_in, out, pwd, hdr[16:20], quiet=True)
        raw = out.getvalue()
    else:
        with open(path, "rb") as f:
            raw = f.read()

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if args.head:
        lines = lines[:args.head]
    elif args.tail:
        lines = lines[-args.tail:]
    for i, ln in enumerate(lines, 1):
        if args.number:
            print(f"{i:6d} │ {ln}")
        else:
            print(ln)
    return 0


def cmd_mkcd(args):
    """Create directory (parents included) and show its absolute path."""
    target = os.path.abspath(os.path.expanduser(args.path))
    os.makedirs(target, exist_ok=True)
    utils.print_success(f"Directory ready: {target}")
    return 0


def cmd_touch(args):
    """Create file(s) with optional parent dirs and initial content."""
    for p in args.files:
        fp = os.path.abspath(os.path.expanduser(p))
        parent = os.path.dirname(fp)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if not os.path.exists(fp):
            with open(fp, "w", encoding="utf-8") as f:
                if args.text:
                    f.write(args.text)
        else:
            os.utime(fp, None)
        utils.print_success(f"Touched: {fp}")
    return 0


def cmd_cp(args):
    src = os.path.expanduser(args.src)
    dst = os.path.expanduser(args.dst)
    if not os.path.exists(src):
        raise ValueError(f"Source not found: {src}")
    if os.path.isdir(src):
        if os.path.isdir(dst):
            dst = os.path.join(dst, os.path.basename(src.rstrip("/")))
        shutil.copytree(src, dst, symlinks=True, dirs_exist_ok=True)
    else:
        if os.path.isdir(dst):
            dst = os.path.join(dst, os.path.basename(src))
        shutil.copy2(src, dst)
    utils.print_success(f"Copied {src} -> {dst}")
    return 0


def cmd_mv(args):
    src = os.path.expanduser(args.src)
    dst = os.path.expanduser(args.dst)
    if not os.path.exists(src):
        raise ValueError(f"Source not found: {src}")
    res = shutil.move(src, dst)
    utils.print_success(f"Moved {src} -> {res}")
    return 0


def cmd_rm(args):
    for p in args.targets:
        fp = os.path.expanduser(p)
        if not os.path.lexists(fp):
            raise ValueError(f"Not found: {fp}")
        if os.path.isdir(fp) and not os.path.islink(fp):
            if not args.recursive:
                raise ValueError(f"{fp} is a directory (pass -r to remove)")
            shutil.rmtree(fp)
        else:
            os.unlink(fp)
        utils.print_success(f"Removed: {fp}")
    return 0


def cmd_find(args):
    root = os.path.abspath(os.path.expanduser(args.path or "."))
    pattern = args.pattern
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        if not args.all:
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for d in dirnames:
            if fnmatch.fnmatch(d.lower(), pattern.lower()):
                print(os.path.join(dirpath, d) + "/")
                count += 1
        for fn in filenames:
            if not args.all and fn.startswith("."):
                continue
            if fnmatch.fnmatch(fn.lower(), pattern.lower()):
                print(os.path.join(dirpath, fn))
                count += 1
    if count == 0:
        utils.print_warning(f"No matches for '{pattern}' in {root}")
    return 0


def cmd_grep(args):
    root = os.path.abspath(os.path.expanduser(args.path or "."))
    needle = args.query if args.case_sensitive else args.query.lower()

    def _search_file(fp):
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, line in enumerate(f, 1):
                    hay = line if args.case_sensitive else line.lower()
                    if needle in hay:
                        print(f"{fp}:{lineno}: {line.rstrip()}")
        except OSError:
            pass

    if os.path.isfile(root):
        _search_file(root)
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for fn in filenames:
                if fn.startswith("."):
                    continue
                _search_file(os.path.join(dirpath, fn))
    return 0


def cmd_info(args):
    """Combined stat + size + hashes + HUFCRYPT format detection."""
    path = os.path.abspath(os.path.expanduser(args.path))
    if not os.path.lexists(path):
        raise ValueError(f"Not found: {path}")
    st = os.lstat(path)
    kind = "Directory" if stat.S_ISDIR(st.st_mode) else ("Symlink" if stat.S_ISLNK(st.st_mode) else "File")
    print(f"Path   : {path}")
    print(f"Type   : {kind}")
    print(f"Mode   : {stat.filemode(st.st_mode)} ({oct(stat.S_IMODE(st.st_mode))})")
    print(f"Size   : {utils.human_size(dir_size(path))}")
    print(f"Mtime  : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(st.st_mtime))}")
    if stat.S_ISREG(st.st_mode):
        htype = detect_hufcrypt_type(path)
        if htype:
            print(f"Format : HUFCRYPT / {htype.upper()}")
        if not args.no_hash:
            md5, sha256 = _file_hashes(path)
            print(f"MD5    : {md5}")
            print(f"SHA256 : {sha256}")
    return 0


def cmd_du(args):
    root = os.path.abspath(os.path.expanduser(args.path or "."))
    if os.path.isfile(root):
        print(f"{utils.human_size(os.path.getsize(root)):>10}  {root}")
        return 0
    items = []
    with os.scandir(root) as it:
        for e in it:
            items.append((dir_size(e.path), e.name + ("/" if e.is_dir(follow_symlinks=False) else "")))
    items.sort(key=lambda t: t[0], reverse=True)
    total = sum(sz for sz, _ in items)
    for sz, name in items:
        print(f"{utils.human_size(sz):>10}  {name}")
    print(f"{'-' * 10}  {'-' * 20}")
    print(f"{utils.human_size(total):>10}  TOTAL")
    return 0


def _safe_zip_extract(zf, out_dir):
    """Safely extract zip entries without path traversal, symlinks, or symlink-following overwrites."""
    out_dir_abs = os.path.abspath(out_dir)
    os.makedirs(out_dir_abs, exist_ok=True)
    seen = set()
    for member in zf.infolist():
        name = member.filename
        if not name or name.startswith("/") or name.startswith("\\") or os.path.isabs(name):
            raise ValueError(f"Unsafe path in zip: {name}")
        norm = os.path.normpath(name)
        if norm in (".", ""):
            continue
        if norm == ".." or norm.startswith(".." + os.sep):
            raise ValueError(f"Zip slip detected: {name}")
        target = os.path.abspath(os.path.join(out_dir_abs, norm))
        if os.path.commonpath([out_dir_abs, target]) != out_dir_abs:
            raise ValueError(f"Zip slip detected: {name}")
        # Reject Unix symlinks stored in zip external_attr
        unix_mode = (member.external_attr >> 16) & 0xFFFF
        if stat.S_ISLNK(unix_mode):
            raise ValueError(f"Symlink not allowed in zip: {name}")
        if norm in seen:
            raise ValueError(f"Duplicate entry in zip: {name}")
        seen.add(norm)

        parent = os.path.dirname(target)
        arch._safe_mkdirs(out_dir_abs, parent)
        arch._ensure_safe_parent_dirs(out_dir_abs, parent)

        if member.is_dir():
            arch._safe_mkdirs(out_dir_abs, target)
            continue

        if os.path.lexists(target):
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing to overwrite symlink: {name}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing to overwrite non-regular file: {name}")

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, 0o600)
        try:
            dst_f = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with zf.open(member, "r") as src_f, dst_f:
            shutil.copyfileobj(src_f, dst_f)
        perm = unix_mode & 0o777
        if perm:
            try:
                os.chmod(target, perm)
            except OSError:
                pass


def _make_secure_tmp(out_path, prefix):
    out_dir = os.path.dirname(os.path.abspath(out_path)) or "."
    os.makedirs(out_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=out_dir, prefix=prefix)
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    return tmp_path


def cmd_pack(args):
    """Archive into .tzam / .tzam.enc (HUFCRYPT) or .zip / .tar.gz / .tar.xz."""
    src = os.path.abspath(os.path.expanduser(args.input))
    if not os.path.exists(src):
        raise ValueError(f"Source not found: {src}")
    kind = args.type
    if kind == "tzam":
        fmt = args.format
        password = args.password
        is_gen = False
        if fmt in ENCRYPTED_FORMATS and not password:
            password = utils.generate_password()
            is_gen = True
        ext = ".tzam.enc" if fmt in ENCRYPTED_FORMATS else ".tzam"
        out = args.output or (src.rstrip("/") + ext)
        tmp_path = _make_secure_tmp(out, ".hcfm_tzam_")
        pwd_path = out + ".password.txt"
        pwd_written = False
        replaced = False
        try:
            with open(tmp_path, "wb") as f_out:
                arch.create_tzam(src, f_out, password, fmt, args.comp, quiet=args.quiet)
            if is_gen:
                utils.atomic_write(pwd_path, (password + "\n").encode("utf-8"), 0o600)
                pwd_written = True
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, out)
            replaced = True
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            if is_gen and pwd_written and not replaced and os.path.exists(pwd_path):
                try:
                    os.unlink(pwd_path)
                except OSError:
                    pass
            raise
        if is_gen:
            utils.print_warning(f"Generated password saved to: {pwd_path}")
        utils.print_success(f"Packed TZAM ({fmt.upper()}+{args.comp.upper()}) -> {out}")
    elif kind == "zip":
        out = args.output or (src.rstrip("/") + ".zip")
        tmp_path = _make_secure_tmp(out, ".hcfm_zip_")
        try:
            with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
                if os.path.isfile(src):
                    if not os.path.islink(src):
                        zf.write(src, os.path.basename(src))
                else:
                    base = os.path.dirname(src)
                    for root, _, files in os.walk(src):
                        for fn in files:
                            fp = os.path.join(root, fn)
                            if os.path.islink(fp):
                                continue
                            zf.write(fp, os.path.relpath(fp, base))
            os.replace(tmp_path, out)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        utils.print_success(f"Packed ZIP -> {out}")
    elif kind in ("tar.gz", "tar.xz"):
        ext = f".{kind}"
        out = args.output or (src.rstrip("/") + ext)
        mode = "w:gz" if kind == "tar.gz" else "w:xz"
        tmp_path = _make_secure_tmp(out, ".hcfm_tar_")
        try:
            def _tar_filter(ti):
                if ti.issym() or ti.islnk() or ti.ischr() or ti.isblk() or ti.isfifo():
                    return None
                if not (ti.isfile() or ti.isdir()):
                    return None
                ti.mode = ti.mode & 0o777
                return ti
            with tarfile.open(tmp_path, mode) as tf:
                tf.add(src, arcname=os.path.basename(src.rstrip("/")), filter=_tar_filter)
            os.replace(tmp_path, out)
        except Exception:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        utils.print_success(f"Packed {kind.upper()} -> {out}")
    else:
        raise ValueError(f"Unsupported archive type: {kind}")
    return 0


def cmd_unpack(args):
    """Auto-detect and safely unpack .tzam / .tzam.enc / .zip / .tar.*"""
    src = os.path.abspath(os.path.expanduser(args.input))
    if not os.path.isfile(src):
        raise ValueError(f"Archive not found: {src}")
    out_dir = os.path.abspath(os.path.expanduser(args.output or os.path.splitext(src)[0] + "_extracted"))
    os.makedirs(out_dir, exist_ok=True)

    htype = detect_hufcrypt_type(src)
    if htype in ("huf", "huf6", "huf7", "huf8", "huf8pro"):
        pwd = args.password
        if htype != "huf" and pwd is None:
            if sys.stdin.isatty():
                pwd = getpass.getpass("Password: ")
            else:
                raise ValueError("Encrypted TZAM archive requires -p PASSWORD")
        with open(src, "rb") as f_in:
            arch.extract_tzam(f_in, out_dir, pwd, quiet=args.quiet)
        utils.print_success(f"Extracted TZAM -> {out_dir}")
        return 0

    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src, "r") as zf:
            _safe_zip_extract(zf, out_dir)
        utils.print_success(f"Extracted ZIP -> {out_dir}")
        return 0

    if tarfile.is_tarfile(src):
        with tarfile.open(src, "r:*") as tf:
            arch._safe_extract(tf, out_dir)
        utils.print_success(f"Extracted TAR -> {out_dir}")
        return 0

    raise ValueError(f"Unknown archive format: {src}")


def cmd_enc(args):
    src = os.path.abspath(os.path.expanduser(args.input))
    if not os.path.isfile(src):
        raise ValueError(f"File not found: {src}")
    out = args.output or (src + ".enc")
    if not out.endswith(".enc"):
        out += ".enc"
    pwd = args.password
    is_gen = False
    if not pwd:
        pwd = utils.generate_password()
        is_gen = True
    fmt = args.format
    tmp_path = _make_secure_tmp(out, ".hcfm_enc_")
    pwd_path = out + ".password.txt"
    pwd_written = False
    replaced = False
    try:
        with open(src, "rb") as f_in, open(tmp_path, "wb") as f_out:
            if fmt == "huf6": huf6.encrypt_huf6_stream(f_in, f_out, pwd, huf6.MAGIC, args.quiet)
            elif fmt == "huf6m": huf6.encrypt_huf6_stream(f_in, f_out, pwd, huf6.MAGIC_M, args.quiet)
            elif fmt == "huf6o": huf6.encrypt_huf6_stream(f_in, f_out, pwd, huf6.MAGIC_OLD, args.quiet)
            elif fmt == "huf6mo": huf6.encrypt_huf6_stream(f_in, f_out, pwd, huf6.MAGIC_M_OLD, args.quiet)
            elif fmt == "huf7": huf7.encrypt_huf7_stream(f_in, f_out, pwd, huf7.MAGIC, args.quiet)
            elif fmt == "huf7m": huf7.encrypt_huf7_stream(f_in, f_out, pwd, huf7.MAGIC_M, args.quiet)
            elif fmt == "huf7o": huf7.encrypt_huf7_stream(f_in, f_out, pwd, huf7.MAGIC_OLD, args.quiet)
            elif fmt == "huf7mo": huf7.encrypt_huf7_stream(f_in, f_out, pwd, huf7.MAGIC_M_OLD, args.quiet)
            elif fmt == "huf8": huf8.encrypt_huf8_stream(f_in, f_out, pwd, huf8.MAGIC, args.quiet)
            elif fmt == "huf8pro": huf8.encrypt_huf8pro_stream(f_in, f_out, pwd, huf8.MAGIC_PRO, args.quiet)
            else: raise ValueError(f"Unknown format: {fmt}")
        if is_gen:
            utils.atomic_write(pwd_path, (pwd + "\n").encode("utf-8"), 0o600)
            pwd_written = True
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out)
        replaced = True
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if is_gen and pwd_written and not replaced and os.path.exists(pwd_path):
            try:
                os.unlink(pwd_path)
            except OSError:
                pass
        raise
    if is_gen:
        utils.print_warning(f"Generated password saved to: {pwd_path}")
    utils.print_success(f"Encrypted ({fmt.upper()}) -> {out}")
    return 0


def cmd_dec(args):
    src = os.path.abspath(os.path.expanduser(args.input))
    if not os.path.isfile(src):
        raise ValueError(f"File not found: {src}")
    out = args.output or (src[:-4] if src.endswith(".enc") else src + ".out")
    pwd = args.password
    if pwd is None:
        if sys.stdin.isatty():
            pwd = getpass.getpass("Password: ")
        else:
            raise ValueError("Password required (-p)")
    tmp_path = _make_secure_tmp(out, ".hcfm_dec_")
    try:
        with open(src, "rb") as f_in:
            hdr = f_in.read(24)
            f_in.seek(0)
            with open(tmp_path, "wb") as f_out:
                if hdr[:4] == huf8.MAGIC:
                    huf8.decrypt_huf8_stream(f_in, f_out, pwd, huf8.MAGIC, args.quiet)
                elif hdr[:4] == huf8.MAGIC_PRO:
                    huf8.decrypt_huf8pro_stream(f_in, f_out, pwd, huf8.MAGIC_PRO, args.quiet)
                elif hdr[16:20] in huf7.ALL_MAGICS:
                    huf7.decrypt_huf7_stream(f_in, f_out, pwd, hdr[16:20], args.quiet)
                elif hdr[16:20] in huf6.ALL_MAGICS:
                    huf6.decrypt_huf6_stream(f_in, f_out, pwd, hdr[16:20], args.quiet)
                else:
                    raise ValueError("Unknown encrypted format")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise
    utils.print_success(f"Decrypted -> {out}")
    return 0


def cmd_edit(args):
    return hcfm_editor.open_editor(os.path.expanduser(args.file))


def cmd_run(args):
    """Compile and run file using python / c / cpp / rust / custom compiler profile."""
    if args.list_compilers:
        profs = hcfm_editor.load_compiler_profiles()
        for k, p in profs.items():
            print(f"{k:<10} │ {p['name']:<16} │ {p['command']}")
        return 0
    if args.add_compiler:
        key, cmd_str = args.add_compiler
        hcfm_editor.save_custom_compiler(key, cmd_str)
        utils.print_success(f"Saved compiler profile '{key}': {cmd_str}")
        return 0
    if not args.file:
        raise ValueError("File path is required (or use --list-compilers / --add-compiler)")
    rc, out, err, cmd = hcfm_editor.compile_and_run(
        os.path.expanduser(args.file),
        profile_key=args.lang,
        custom_cmd=args.cmd,
    )
    if not args.quiet:
        print(utils.colorize(f"$ {cmd}", utils.C_CYAN))
    if out:
        print(out, end="" if out.endswith("\n") else "\n")
    if err:
        print(err, file=sys.stderr, end="" if err.endswith("\n") else "\n")
    return rc


def cmd_ssh(args):
    """Run command on remote host over SSH or open interactive SSH."""
    user, host, port, _ = hcfm_sftp.parse_remote_spec(args.target)
    if args.port:
        port = args.port
    if not args.command:
        # Interactive SSH
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            raise ValueError("ssh binary not found")
        cmd = [ssh_bin, "-p", str(port)]
        if args.key:
            cmd += ["-i", os.path.expanduser(args.key)]
        cmd.append(f"{user}@{host}")
        return subprocess.run(cmd).returncode

    pwd = args.password
    if pwd is None and not args.key and sys.stdin.isatty():
        pwd = getpass.getpass(f"{user}@{host} password (empty for key/agent): ") or None
    sess = hcfm_sftp.RemoteSession(host, user, port=port, password=pwd, key_filename=args.key)
    sess.connect()
    try:
        rc, out, err = sess.exec_command(" ".join(args.command))
        if out:
            print(out, end="")
        if err:
            print(err, file=sys.stderr, end="")
        return rc
    finally:
        sess.close()


def cmd_sftp(args):
    """SFTP operations: ls / get / put."""
    user, host, port, remote_path = hcfm_sftp.parse_remote_spec(args.target)
    if args.port:
        port = args.port
    pwd = args.password
    if pwd is None and not args.key and sys.stdin.isatty():
        pwd = getpass.getpass(f"{user}@{host} password (empty for key/agent): ") or None
    sess = hcfm_sftp.RemoteSession(host, user, port=port, password=pwd, key_filename=args.key)
    sess.connect(initial_dir=remote_path if args.action == "ls" else None)
    try:
        if args.action == "ls":
            for e in sess.listdir_attr(remote_path or "."):
                tag = "<DIR>" if e["is_dir"] else utils.human_size(e["size"])
                print(f"{tag:>10}  {e['name']}{'/' if e['is_dir'] else ''}")
        elif args.action == "get":
            if not remote_path:
                raise ValueError("Specify remote path as user@host:/remote/path")
            dst = sess.download(remote_path, args.local or ".")
            utils.print_success(f"Downloaded -> {dst}")
        elif args.action == "put":
            if not args.local:
                raise ValueError("Specify local file/dir to upload")
            dst = sess.upload(args.local, remote_path or ".")
            utils.print_success(f"Uploaded -> {dst}")
    finally:
        sess.close()
    return 0


def cmd_tui(args):
    import hcfm_tui
    return hcfm_tui.run_hcfm_tui(start_dir=getattr(args, "path", None) or os.getcwd(), app_mod=sys.modules[__name__])


def build_parser():
    banner = f"\n{utils.colorize(DISPLAY_VERSION, utils.C_CYAN)} - Console File Manager, Nano+Compiler, HUFCRYPT & SSH/SFTP\n"
    parser = argparse.ArgumentParser(prog="hcfm", description=banner, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-v", "--version", action="version", version=DISPLAY_VERSION)
    parser.add_argument("--tui", action="store_true", help="launch HCFM interactive TUI")

    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("tui", help="launch interactive TUI file manager")
    p.add_argument("path", nargs="?", default=None)
    p.set_defaults(func=cmd_tui)

    p = sub.add_parser("go", help="combo cd + ls (or tree)")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-a", "--all", action="store_true")
    p.add_argument("-t", "--tree", action="store_true")
    p.add_argument("-d", "--depth", type=int, default=2)
    p.set_defaults(func=cmd_go)

    p = sub.add_parser("ls", help="list directory contents")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-a", "--all", action="store_true")
    p.add_argument("-l", "--long", action="store_true")
    p.set_defaults(func=cmd_ls)

    p = sub.add_parser("tree", help="display directory tree")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-d", "--depth", type=int, default=3)
    p.add_argument("-a", "--all", action="store_true")
    p.add_argument("--dirs-only", action="store_true")
    p.set_defaults(func=cmd_tree)

    p = sub.add_parser("cat", help="view file (supports .huf/.gz/.xz/.zst & encrypted HUFCRYPT)")
    p.add_argument("file")
    p.add_argument("-n", "--number", action="store_true", help="show line numbers")
    p.add_argument("--head", type=int)
    p.add_argument("--tail", type=int)
    p.add_argument("-p", "--password", help="password for encrypted HUFCRYPT files")
    p.add_argument("--raw", action="store_true", help="do not auto-decompress/decrypt")
    p.set_defaults(func=cmd_cat)

    p = sub.add_parser("mkcd", help="mkdir -p and print directory path")
    p.add_argument("path")
    p.set_defaults(func=cmd_mkcd)

    p = sub.add_parser("touch", help="create file(s) with parent directories")
    p.add_argument("files", nargs="+")
    p.add_argument("-t", "--text", help="initial text content")
    p.set_defaults(func=cmd_touch)

    p = sub.add_parser("cp", help="copy file or directory")
    p.add_argument("src")
    p.add_argument("dst")
    p.set_defaults(func=cmd_cp)

    p = sub.add_parser("mv", help="move / rename file or directory")
    p.add_argument("src")
    p.add_argument("dst")
    p.set_defaults(func=cmd_mv)

    p = sub.add_parser("rm", help="remove file(s) or directory")
    p.add_argument("targets", nargs="+")
    p.add_argument("-r", "--recursive", action="store_true")
    p.set_defaults(func=cmd_rm)

    p = sub.add_parser("find", help="find files/dirs by wildcard pattern")
    p.add_argument("pattern")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-a", "--all", action="store_true")
    p.set_defaults(func=cmd_find)

    p = sub.add_parser("grep", help="search text inside files")
    p.add_argument("query")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-s", "--case-sensitive", action="store_true")
    p.set_defaults(func=cmd_grep)

    p = sub.add_parser("info", help="show stat, size, hashes and HUFCRYPT format")
    p.add_argument("path")
    p.add_argument("--no-hash", action="store_true")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("du", help="disk usage summary sorted by size")
    p.add_argument("path", nargs="?", default=".")
    p.set_defaults(func=cmd_du)

    p = sub.add_parser("pack", help="archive into tzam / zip / tar.gz / tar.xz")
    p.add_argument("input")
    p.add_argument("-t", "--type", choices=["tzam", "zip", "tar.gz", "tar.xz"], default="tzam")
    p.add_argument("-f", "--format", choices=ALL_FORMATS, default="huf8pro")
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="xz")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_pack)

    p = sub.add_parser("unpack", help="auto-detect and unpack tzam / zip / tar.*")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_unpack)

    p = sub.add_parser("enc", help="encrypt single file with HUFCRYPT")
    p.add_argument("format", choices=ENCRYPTED_FORMATS)
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_enc)

    p = sub.add_parser("dec", help="decrypt single HUFCRYPT file (auto-detect)")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_dec)

    p = sub.add_parser("nano", aliases=["edit"], help="open built-in nano-like editor with compiler")
    p.add_argument("file")
    p.set_defaults(func=cmd_edit)

    p = sub.add_parser("run", aliases=["compile"], help="compile/run code (python, c, cpp, rust, custom)")
    p.add_argument("file", nargs="?")
    p.add_argument("-l", "--lang", help="compiler profile (python, c, cpp, rust, sh, or custom)")
    p.add_argument("--cmd", help="one-off custom compile/run command ({file}, {out}, {dir})")
    p.add_argument("--list-compilers", action="store_true")
    p.add_argument("--add-compiler", nargs=2, metavar=("KEY", "COMMAND"))
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("ssh", help="connect or execute command via SSH")
    p.add_argument("target", help="[user@]host[:port]")
    p.add_argument("command", nargs="*", help="optional remote command")
    p.add_argument("-P", "--port", type=int)
    p.add_argument("-p", "--password")
    p.add_argument("-i", "--key", help="SSH private key path")
    p.set_defaults(func=cmd_ssh)

    p = sub.add_parser("sftp", help="SFTP ls / get / put")
    p.add_argument("action", choices=["ls", "get", "put"])
    p.add_argument("target", help="[user@]host[:port]:/remote/path")
    p.add_argument("local", nargs="?", help="local file or directory")
    p.add_argument("-P", "--port", type=int)
    p.add_argument("-p", "--password")
    p.add_argument("-i", "--key", help="SSH private key path")
    p.set_defaults(func=cmd_sftp)

    return parser


def main():
    parser = build_parser()
    if len(sys.argv) == 1:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_tui(argparse.Namespace(path=os.getcwd()))
        parser.print_help()
        return 0

    args = parser.parse_args()
    if getattr(args, "tui", False):
        return cmd_tui(args)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print(utils.colorize("\n[!] Interrupted", utils.C_YELLOW))
        return 130
    except Exception as e:
        utils.print_error(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
