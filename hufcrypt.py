#!/usr/bin/env python3
import sys
sys.dont_write_bytecode = True

import os
import getpass
import argparse
import time
import curses
import tempfile
import shutil

import utils
import huf
import huf6
import huf7
import huf8
import arch
import compressor
import tester

VERSION = "v0.2.6"
BUILD = "153"
DISPLAY_VERSION = f"{VERSION} (BUILD {BUILD})"

ENCRYPTED_FORMATS = ["huf6", "huf6m", "huf6o", "huf6mo", "huf7", "huf7m", "huf7o", "huf7mo", "huf8", "huf8pro"]
ALL_FORMATS = ["huf"] + ENCRYPTED_FORMATS

def extract_password_from_file(filepath):
    if not os.path.exists(filepath):
        raise ValueError(f"Password file not found: {filepath}")
    if os.path.getsize(filepath) > 1024 * 1024:
        raise ValueError(f"Password file is too large (max 1MB): {filepath}")

    if filepath.endswith(".huf"):
        with open(filepath, "rb") as f:
            blob = f.read()
        try:
            import io

            class _LimitedWriter(io.BytesIO):
                def write(self, b):
                    if self.tell() + len(b) > 4096:
                        raise ValueError("Decompressed password file is too large")
                    return super().write(b)

            out_io = _LimitedWriter()
            huf.decompress_stream(io.BytesIO(blob), out_io, quiet=True)
            raw = out_io.getvalue().decode("utf-8")
        except Exception as e:
            raise ValueError(f"Failed to read .huf password file: {e}")
    else:
        # Preserve exact bytes/newlines so control chars (e.g. CRLF) are detected.
        with open(filepath, "r", encoding="utf-8", newline="") as f:
            raw = f.read()

    # Reject dangerous/control characters. Allow a single trailing LF for convenience.
    if "\x00" in raw or "\r" in raw or any(ord(c) < 32 and c != "\n" for c in raw):
        raise ValueError(f"Password file contains invalid control characters: {filepath}")
    if raw.count("\n") > 1 or ("\n" in raw and not raw.endswith("\n")):
        raise ValueError(f"Password file contains invalid control characters: {filepath}")
    pwd = raw[:-1] if raw.endswith("\n") else raw
    pwd = pwd.strip()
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

def check_input(path, require_file=False):
    if not os.path.exists(path):
        raise ValueError(f"File not found: {path}")
    if require_file and os.path.isdir(path):
        raise ValueError(f"Input is a directory (use 'arch' for directories): {path}")

def cmd_huf(args):
    check_input(args.input, require_file=True)
    out = args.output or (args.input + ".huf")
    ext_map = {"huf": ".huf", "xz": ".xz", "gz": ".gz", "zst": ".zst", "7z": ".7z"}
    if not args.output: out = args.input + ext_map[args.comp]

    out_dir = os.path.dirname(os.path.abspath(out)) or '.'
    os.makedirs(out_dir, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_huf_")
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    try:
        with utils.monitor():
            with open(args.input, "rb") as f_in, open(tmp_path, "wb") as f_out:
                compressor.compress_stream(f_in, f_out, args.comp, args.quiet)
        os.replace(tmp_path, out)
        if not args.quiet: utils.print_success(f"Compressed ({args.comp.upper()}) -> {out}")
    except Exception as e:
        if os.path.exists(tmp_path): os.unlink(tmp_path)
        utils.print_error(str(e))
        return 2
    return 0

def cmd_unhuf(args):
    check_input(args.input, require_file=True)
    out = args.output
    if not out:
        for ext in [".huf", ".xz", ".gz", ".zst", ".7z"]:
            if args.input.endswith(ext):
                out = args.input[:-len(ext)]
                break
        else:
            out = args.input + ".out"

    out_dir = os.path.dirname(os.path.abspath(out)) or '.'
    os.makedirs(out_dir, exist_ok=True)

    with open(args.input, "rb") as f_in:
        sniff = f_in.read(6)
    algo = compressor.sniff_compression(sniff)
    if not algo:
        raise ValueError("Unknown compression format")

    fd, tmp_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_unhuf_")
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    try:
        with utils.monitor():
            with open(args.input, "rb") as f_in, open(tmp_path, "wb") as f_out:
                compressor.decompress_stream(f_in, f_out, algo, args.quiet)
        os.replace(tmp_path, out)
        if not args.quiet: utils.print_success(f"Decompressed ({algo.upper()}) -> {out}")
    except Exception as e:
        if os.path.exists(tmp_path): os.unlink(tmp_path)
        utils.print_error(str(e))
        return 2
    return 0

def cmd_encrypt(args):
    check_input(args.input, require_file=True)
    
    if getattr(args, 'replace', False) and getattr(args, 'path', None):
        utils.print_warning("--replace is set, ignoring --path")
        
    if getattr(args, 'replace', False):
        out = args.input
    else:
        out = args.output or (args.input + ".enc")
        if not out.endswith(".enc"): out += ".enc"
        if getattr(args, 'path', None):
            os.makedirs(args.path, exist_ok=True)
            out = os.path.join(args.path, os.path.basename(out))

    out_dir = os.path.dirname(os.path.abspath(out)) or '.'
    os.makedirs(out_dir, exist_ok=True)

    password, is_gen = get_enc_password(args)
    
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out)) or ".", prefix=".hufcrypt_enc_")
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    
    pwd_path = out + ".password.txt"
    pwd_written = False
    replaced = False
    try:
        with utils.monitor():
            with open(args.input, "rb") as f_in, open(tmp_path, "wb") as f_out:
                if args.format == "huf6": huf6.encrypt_huf6_stream(f_in, f_out, password, huf6.MAGIC, args.quiet)
                elif args.format == "huf6m": huf6.encrypt_huf6_stream(f_in, f_out, password, huf6.MAGIC_M, args.quiet)
                elif args.format == "huf6o": huf6.encrypt_huf6_stream(f_in, f_out, password, huf6.MAGIC_OLD, args.quiet)
                elif args.format == "huf6mo": huf6.encrypt_huf6_stream(f_in, f_out, password, huf6.MAGIC_M_OLD, args.quiet)
                elif args.format == "huf7": huf7.encrypt_huf7_stream(f_in, f_out, password, huf7.MAGIC, args.quiet)
                elif args.format == "huf7m": huf7.encrypt_huf7_stream(f_in, f_out, password, huf7.MAGIC_M, args.quiet)
                elif args.format == "huf7o": huf7.encrypt_huf7_stream(f_in, f_out, password, huf7.MAGIC_OLD, args.quiet)
                elif args.format == "huf7mo": huf7.encrypt_huf7_stream(f_in, f_out, password, huf7.MAGIC_M_OLD, args.quiet)
                elif args.format == "huf8": huf8.encrypt_huf8_stream(f_in, f_out, password, huf8.MAGIC, args.quiet)
                elif args.format == "huf8pro": huf8.encrypt_huf8pro_stream(f_in, f_out, password, huf8.MAGIC_PRO, args.quiet)
                else: raise ValueError("Unknown format")

        # Save generated password before replacing the target (critical for --replace).
        if is_gen:
            utils.atomic_write(pwd_path, (password + "\n").encode("utf-8"), 0o600)
            pwd_written = True

        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out)
        replaced = True

    except Exception as e:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        # Cleanup generated password file if encryption did not complete.
        # (If we wrote it, the old password file content is already gone; leaving a
        # stale password file for a non-produced output is worse.)
        if is_gen and pwd_written and not replaced:
            try:
                if os.path.exists(pwd_path):
                    os.unlink(pwd_path)
            except OSError:
                pass
        utils.print_error(str(e))
        return 2

    if is_gen and not args.quiet:
        utils.print_warning(f"Generated password saved to: {pwd_path}")
    if not args.quiet:
        utils.print_success(f"Encryption Finished ({args.format.upper()}) -> {out}")
    return 0

def cmd_decrypt(args):
    check_input(args.input, require_file=True)
    
    if getattr(args, 'replace', False) and getattr(args, 'path', None):
        utils.print_warning("--replace is set, ignoring --path")
        
    if getattr(args, 'replace', False):
        out = args.input
    else:
        out = args.output or (args.input[:-4] if args.input.endswith(".enc") else args.input + ".out")
        if getattr(args, 'path', None):
            os.makedirs(args.path, exist_ok=True)
            out = os.path.join(args.path, os.path.basename(out))

    out_dir = os.path.dirname(os.path.abspath(out)) or '.'
    os.makedirs(out_dir, exist_ok=True)

    password = read_password(args)
    
    with open(args.input, "rb") as f_in:
        header = f_in.read(24)
        f_in.seek(0)
        
        if header[0:4] in (huf8.MAGIC, huf8.MAGIC_PRO):
            magic = header[0:4]
            fmt = "huf8"
        elif header[16:20] in huf7.ALL_MAGICS:
            magic = header[16:20]
            fmt = "huf7"
        elif header[16:20] in huf6.ALL_MAGICS:
            magic = header[16:20]
            fmt = "huf6"
        else:
            raise ValueError("Unknown format or corrupted file")

        fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(out)) or ".", prefix=".hufcrypt_dec_")
        os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        try:
            with utils.monitor():
                with open(tmp_path, "wb") as f_out:
                    if fmt == "huf6": huf6.decrypt_huf6_stream(f_in, f_out, password, magic, args.quiet)
                    elif fmt == "huf7": huf7.decrypt_huf7_stream(f_in, f_out, password, magic, args.quiet)
                    elif fmt == "huf8":
                        if magic == huf8.MAGIC_PRO:
                            huf8.decrypt_huf8pro_stream(f_in, f_out, password, magic, args.quiet)
                        else:
                            huf8.decrypt_huf8_stream(f_in, f_out, password, magic, args.quiet)
            
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, out)
        except Exception as e:
            if os.path.exists(tmp_path): os.unlink(tmp_path)
            utils.print_error(str(e))
            return 2

    if not args.quiet:
        utils.print_success("Decryption Finished")
    return 0

def cmd_arch(args):
    check_input(args.input)
    password = None
    is_gen = False
    if args.format in ENCRYPTED_FORMATS:
        password, is_gen = get_enc_password(args)
        ext = ".tzam.enc"
    else:
        ext = ".tzam"

    out = args.output or (args.input.rstrip("/") + ext)
    out_dir = os.path.dirname(os.path.abspath(out)) or "."
    os.makedirs(out_dir, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_arch_")
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    
    pwd_path = out + ".password.txt"
    pwd_written = False
    replaced = False
    try:
        with utils.monitor():
            with open(tmp_path, "wb") as f_out:
                arch.create_tzam(args.input, f_out, password, args.format, args.comp, args.quiet)

        # Save generated password before replacing/committing output.
        if is_gen:
            utils.atomic_write(pwd_path, (password + "\n").encode("utf-8"), 0o600)
            pwd_written = True

        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, out)
        replaced = True
    except Exception as e:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        if is_gen and pwd_written and not replaced:
            try:
                if os.path.exists(pwd_path):
                    os.unlink(pwd_path)
            except OSError:
                pass
        utils.print_error(str(e))
        return 2

    if is_gen and not args.quiet:
        utils.print_warning(f"Generated password saved to: {pwd_path}")
    if not args.quiet:
        utils.print_success(f"Archive Created -> {out}")
    return 0

def cmd_unarch(args):
    check_input(args.input, require_file=True)
    with open(args.input, "rb") as f:
        header = f.read(24)

    # Reject non-TZAM inputs early with a clear error (extract_tzam would also fail,
    # but this gives a better CLI message and avoids confusing "inner compression" errors).
    is_tzam = (
        header.startswith(b"HUFS")
        or header[:4] in (huf8.MAGIC, huf8.MAGIC_PRO)
        or header[16:20] in (huf7.ALL_MAGICS + huf6.ALL_MAGICS)
    )
    if not is_tzam:
        raise ValueError("Not a TZAM archive (unknown format)")

    password = None if header.startswith(b"HUFS") else read_password(args)
    
    out_dir = args.path or args.output
    if not out_dir:
        base_name = os.path.basename(args.input)
        for ext in [".tzam.enc", ".tzam"]:
            if base_name.endswith(ext): base_name = base_name[:-len(ext)]; break
        out_dir = base_name or "extracted"
    
    try:
        if not os.path.exists(out_dir): os.makedirs(out_dir, exist_ok=True)
        with utils.monitor():
            with open(args.input, "rb") as f_in:
                arch.extract_tzam(f_in, out_dir, password, args.quiet)
    except Exception as e:
        utils.print_error(str(e))
        return 2
    if not args.quiet: utils.print_success(f"Extracted to {out_dir}")
    return 0

def cmd_convert(args):
    check_input(args.input, require_file=True)

    with open(args.input, "rb") as f_in:
        header = f_in.read(24)

    # Convert is for TZAM/HUFCRYPT archives only (has inner compression layer).
    is_tzam = (
        header.startswith(b"HUFS")
        or header[:4] in (huf8.MAGIC, huf8.MAGIC_PRO)
        or header[16:20] in (huf7.ALL_MAGICS + huf6.ALL_MAGICS)
    )
    if not is_tzam:
        raise ValueError("Not a TZAM archive (unknown format)")

    src_encrypted = not header.startswith(b"HUFS")
    dst_encrypted = args.format in ENCRYPTED_FORMATS
    is_gen = False
    if src_encrypted and dst_encrypted:
        password, _ = _resolve_password(args, is_encrypt=False)
        if getattr(args, "random_password", False):
            dst_password = utils.generate_password()
            is_gen = True
        else:
            dst_password = password
    elif src_encrypted:
        password, _ = _resolve_password(args, is_encrypt=False)
        dst_password = None
    elif dst_encrypted:
        password = None
        dst_password, is_gen = _resolve_password(args, is_encrypt=True)
    else:
        password = None
        dst_password = None

    out = args.output
    if not out:
        if args.format in ENCRYPTED_FORMATS:
            if args.input.endswith(".tzam.enc"):
                out = args.input
            elif args.input.endswith(".tzam"):
                out = args.input[:-5] + ".tzam.enc"
            else:
                out = args.input + ".tzam.enc"
        else:
            if args.input.endswith(".tzam.enc"):
                out = args.input[:-4]  # -> .tzam
            elif args.input.endswith(".tzam"):
                out = args.input
            else:
                out = args.input + ".tzam"
    out_dir = os.path.dirname(os.path.abspath(out)) or '.'
    os.makedirs(out_dir, exist_ok=True)

    # Avoid in-place random-password conversion: it would overwrite source and
    # require replacing password sidecar before the archive is safely committed.
    if is_gen and dst_encrypted and os.path.abspath(out) == os.path.abspath(args.input):
        raise ValueError("Refusing in-place convert with generated password; specify -o")

    with open(args.input, "rb") as f_in:
        f_in.seek(0)

        fd, tmp_comp_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_comp_")
        os.close(fd)
        try:
            os.chmod(tmp_comp_path, 0o600)
        except OSError:
            pass

        try:
            with utils.monitor():
                with open(tmp_comp_path, "wb") as tmp_comp:
                    if header.startswith(b"HUFS"):
                        huf.decompress_stream(f_in, tmp_comp, args.quiet)
                    elif header[0:4] in (huf8.MAGIC, huf8.MAGIC_PRO):
                        magic = header[0:4]
                        if magic == huf8.MAGIC_PRO:
                            huf8.decrypt_huf8pro_stream(f_in, tmp_comp, password, magic, args.quiet)
                        else:
                            huf8.decrypt_huf8_stream(f_in, tmp_comp, password, magic, args.quiet)
                    elif header[16:20] in huf7.ALL_MAGICS:
                        magic = header[16:20]
                        huf7.decrypt_huf7_stream(f_in, tmp_comp, password, magic, args.quiet)
                    elif header[16:20] in huf6.ALL_MAGICS:
                        magic = header[16:20]
                        huf6.decrypt_huf6_stream(f_in, tmp_comp, password, magic, args.quiet)
                    else:
                        raise ValueError("Unknown format or corrupted file")

            # Unwrap inner compression layer (create_tzam always applies one).
            fd, tmp_tar_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_tar_")
            os.close(fd)
            try:
                os.chmod(tmp_tar_path, 0o600)
            except OSError:
                pass
            with open(tmp_comp_path, "rb") as f_c, open(tmp_tar_path, "wb") as f_t:
                sniff = f_c.read(6)
                f_c.seek(0)
                detected = compressor.sniff_compression(sniff)
                if not detected:
                    raise ValueError("Unknown inner compression")
                compressor.decompress_stream(f_c, f_t, detected, args.quiet)

            # Re-apply inner compression (same structure as create_tzam).
            fd, tmp_recomp_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_recomp_")
            os.close(fd)
            try:
                os.chmod(tmp_recomp_path, 0o600)
            except OSError:
                pass
            with open(tmp_tar_path, "rb") as f_tar_in, open(tmp_recomp_path, "wb") as f_recomp:
                compressor.compress_stream(f_tar_in, f_recomp, args.comp, args.quiet)

            fd, tmp_out_path = tempfile.mkstemp(dir=out_dir, prefix=".hufcrypt_conv_")
            os.close(fd)
            try:
                os.chmod(tmp_out_path, 0o600)
            except OSError:
                pass
            pwd_path = out + ".password.txt"
            pwd_written = False
            replaced = False
            try:
                with utils.monitor():
                    with open(tmp_recomp_path, "rb") as f_payload, open(tmp_out_path, "wb") as f_out:
                        if args.format == "huf": huf.compress_stream(f_payload, f_out, args.quiet)
                        elif args.format == "huf6": huf6.encrypt_huf6_stream(f_payload, f_out, dst_password, huf6.MAGIC, args.quiet)
                        elif args.format == "huf6m": huf6.encrypt_huf6_stream(f_payload, f_out, dst_password, huf6.MAGIC_M, args.quiet)
                        elif args.format == "huf6o": huf6.encrypt_huf6_stream(f_payload, f_out, dst_password, huf6.MAGIC_OLD, args.quiet)
                        elif args.format == "huf6mo": huf6.encrypt_huf6_stream(f_payload, f_out, dst_password, huf6.MAGIC_M_OLD, args.quiet)
                        elif args.format == "huf7": huf7.encrypt_huf7_stream(f_payload, f_out, dst_password, huf7.MAGIC, args.quiet)
                        elif args.format == "huf7m": huf7.encrypt_huf7_stream(f_payload, f_out, dst_password, huf7.MAGIC_M, args.quiet)
                        elif args.format == "huf7o": huf7.encrypt_huf7_stream(f_payload, f_out, dst_password, huf7.MAGIC_OLD, args.quiet)
                        elif args.format == "huf7mo": huf7.encrypt_huf7_stream(f_payload, f_out, dst_password, huf7.MAGIC_M_OLD, args.quiet)
                        elif args.format == "huf8": huf8.encrypt_huf8_stream(f_payload, f_out, dst_password, huf8.MAGIC, args.quiet)
                        elif args.format == "huf8pro": huf8.encrypt_huf8pro_stream(f_payload, f_out, dst_password, huf8.MAGIC_PRO, args.quiet)
                        else:
                            raise ValueError("Unknown format")

                if is_gen and dst_encrypted:
                    utils.atomic_write(pwd_path, (dst_password + "\n").encode("utf-8"), 0o600)
                    pwd_written = True

                os.chmod(tmp_out_path, 0o600)
                os.replace(tmp_out_path, out)
                replaced = True
            except Exception:
                if os.path.exists(tmp_out_path):
                    try:
                        os.unlink(tmp_out_path)
                    except OSError:
                        pass
                # Cleanup password file only when conversion did not complete.
                if pwd_written and not replaced:
                    # For in-place conversion, keep original file but remove stale password file.
                    try:
                        if os.path.exists(pwd_path):
                            os.unlink(pwd_path)
                    except OSError:
                        pass
                # Don't leave a converted archive behind if password persistence failed.
                if is_gen and dst_encrypted and not replaced and os.path.exists(out) and os.path.abspath(out) != os.path.abspath(args.input):
                    try:
                        os.unlink(out)
                    except OSError:
                        pass
                raise

            if is_gen and dst_encrypted:
                utils.print_warning(f"Generated password saved to: {pwd_path}")

        finally:
            if os.path.exists(tmp_comp_path): os.unlink(tmp_comp_path)
            if 'tmp_tar_path' in locals() and tmp_tar_path != tmp_comp_path and os.path.exists(tmp_tar_path): os.unlink(tmp_tar_path)
            if 'tmp_recomp_path' in locals() and os.path.exists(tmp_recomp_path): os.unlink(tmp_recomp_path)

    if not args.quiet: utils.print_success(f"Converted -> {out}")
    return 0

def cmd_tests(args):
    keep = getattr(args, 'keep', False)
    success = tester.run_tests(keep_dir=keep)
    return 0 if success else 1

def cmd_tui(args):
    import tui
    return tui.run_tui(app_mod=sys.modules[__name__])

def build_parser():
    class CustomHelpFormatter(argparse.RawDescriptionHelpFormatter): pass
    banner = f"\n{utils.colorize('HUFCRYPT', utils.C_CYAN)} - All-in-one Crypto & Archiver\nVersion: {utils.colorize(DISPLAY_VERSION, utils.C_YELLOW)}\n"
    parser = argparse.ArgumentParser(prog="hufcrypt", description=banner, formatter_class=CustomHelpFormatter)
    
    parser.add_argument("-v", "--version", action="version", version=f"HUFCRYPT {DISPLAY_VERSION}")
    parser.add_argument("--tests", action="store_true", help="run built-in test suite")
    parser.add_argument("--tui", action="store_true", help="launch interactive TUI")
    
    sub = parser.add_subparsers(dest="command")

    p_tui = sub.add_parser("tui", help="launch interactive TUI")
    p_tui.set_defaults(func=cmd_tui)

    p = sub.add_parser("huf", help="compress file (no encryption)")
    p.add_argument("input")
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="huf")
    p.add_argument("-o", "--output")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_huf)

    p = sub.add_parser("unhuf", help="decompress file (auto-detect)")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_unhuf)

    p = sub.add_parser("arch", help="archive directory to .tzam")
    p.add_argument("format", choices=ALL_FORMATS, default="huf", nargs="?")
    p.add_argument("input")
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="xz")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file")
    p.add_argument("-rp", "--random-password", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_arch)

    p = sub.add_parser("unarch", help="extract .tzam archive")
    p.add_argument("input")
    p.add_argument("-o", "--output")
    p.add_argument("-pth", "--path")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_unarch)

    p = sub.add_parser("convert", help="convert archive format")
    p.add_argument("input")
    p.add_argument("format", choices=ALL_FORMATS)
    p.add_argument("-c", "--comp", choices=["huf", "xz", "gz", "zst", "7z"], default="xz")
    p.add_argument("-o", "--output")
    p.add_argument("-p", "--password")
    p.add_argument("-pf", "--password-file")
    p.add_argument("-rp", "--random-password", action="store_true")
    p.add_argument("-q", "--quiet", action="store_true")
    p.set_defaults(func=cmd_convert)

    p_enc = sub.add_parser("enc", help="encrypt single file")
    p_enc.add_argument("format", choices=ENCRYPTED_FORMATS)
    p_enc.add_argument("input")
    p_enc.add_argument("-o", "--output")
    p_enc.add_argument("-p", "--password")
    p_enc.add_argument("-pf", "--password-file")
    p_enc.add_argument("-q", "--quiet", action="store_true")
    p_enc.add_argument("-rw", "--replace", action="store_true")
    p_enc.add_argument("-pth", "--path")
    p_enc.add_argument("-rp", "--random-password", action="store_true")
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("dec", help="decrypt single file")
    p_dec.add_argument("input")
    p_dec.add_argument("-o", "--output")
    p_dec.add_argument("-p", "--password")
    p_dec.add_argument("-pf", "--password-file")
    p_dec.add_argument("-q", "--quiet", action="store_true")
    p_dec.add_argument("-rw", "--replace", action="store_true")
    p_dec.add_argument("-pth", "--path")
    p_dec.set_defaults(func=cmd_decrypt)

    p_tests = sub.add_parser("tests", help="run built-in test suite")
    p_tests.add_argument("-k", "--keep", action="store_true")
    p_tests.set_defaults(func=cmd_tests)

    return parser

def main():
    parser = build_parser()
    
    if len(sys.argv) == 1:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return cmd_tui(argparse.Namespace())
        parser.print_help()
        return 0
        
    args = parser.parse_args()
    
    if getattr(args, 'tests', False):
        return cmd_tests(args)

    if getattr(args, 'tui', False):
        return cmd_tui(args)
        
    if not hasattr(args, 'func'):
        parser.print_help()
        return 0

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print(utils.colorize("\n\n[!] Operation interrupted by user", utils.C_YELLOW))
        return 130
    except Exception as e:
        utils.print_error(str(e))
        return 1

if __name__ == "__main__":
    sys.exit(main())
