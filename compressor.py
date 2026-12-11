import gzip
import lzma
import subprocess
import sys
import os
import io
import tempfile
import shutil
import huf

_zstd = None
_py7zr = None
_libs_checked = False

def _load_libs():
    global _zstd, _py7zr, _libs_checked
    if _libs_checked: return
    _libs_checked = True

    try:
        import zstandard
        _zstd = zstandard
    except ImportError:
        pass
    try:
        import py7zr
        _py7zr = py7zr
    except ImportError:
        pass


def _safe_7z_extract(archive, out_dir):
    """Extract 7z entries while preventing path traversal/symlink abuse."""
    out_dir_abs = os.path.abspath(out_dir)
    names = archive.getnames()
    safe_names = []
    for name in names:
        if not name or name.startswith("/") or name.startswith("\\") or os.path.isabs(name):
            raise ValueError(f"Unsafe path in 7z archive: {name}")
        norm = os.path.normpath(name)
        if norm == ".." or norm.startswith(".." + os.sep):
            raise ValueError(f"Path traversal attempt in 7z archive: {name}")
        target = os.path.abspath(os.path.join(out_dir_abs, norm))
        if os.path.commonpath([out_dir_abs, target]) != out_dir_abs:
            raise ValueError(f"Path traversal attempt in 7z archive: {name}")
        # Reject links if exposed by py7zr metadata
        link_detected = False
        try:
            # py7zr API varies across versions; try common metadata shapes.
            if hasattr(archive, "list"):
                for entry in archive.list():
                    fname = getattr(entry, "filename", None)
                    if fname == name:
                        attrs = getattr(entry, "attributes", None)
                        if getattr(entry, "is_symlink", False):
                            link_detected = True
                        # Windows reparse point bit / unix symlink bit heuristics
                        if isinstance(attrs, int) and (attrs & 0x400):
                            link_detected = True
                        break
            if hasattr(archive, "header") and hasattr(archive.header, "files_info"):
                for fi in getattr(archive.header, "files_info").files:
                    fname = getattr(fi, "filename", None)
                    if fname == name:
                        attrs = getattr(fi, "external", None)
                        # Unix symlink mode in high bits (common py7zr encoding)
                        if isinstance(attrs, int):
                            mode = (attrs >> 16) & 0xFFFF
                            if (mode & 0o170000) == 0o120000:
                                link_detected = True
                        break
        except Exception:
            # If metadata probing fails, continue with path checks + post-scan.
            pass
        if link_detected:
            raise ValueError(f"Symlink not allowed in 7z archive: {name}")
        safe_names.append(name)
    if not safe_names:
        raise ValueError("Empty 7z archive")
    # py7zr extracts by target list; we pass vetted names only
    archive.extract(targets=safe_names, path=out_dir_abs)

    # Post-extraction safety scan: reject symlinks and out-of-tree entries.
    for root, dirs, files in os.walk(out_dir_abs, followlinks=False):
        for d in dirs:
            full = os.path.join(root, d)
            if os.path.islink(full):
                raise ValueError("Symlink not allowed in extracted 7z content")
            real = os.path.abspath(full)
            if os.path.commonpath([out_dir_abs, real]) != out_dir_abs:
                raise ValueError("Path traversal detected in extracted 7z content")
        for f in files:
            full = os.path.join(root, f)
            if os.path.islink(full):
                raise ValueError("Symlink not allowed in extracted 7z content")
            real = os.path.abspath(full)
            if os.path.commonpath([out_dir_abs, real]) != out_dir_abs:
                raise ValueError("Path traversal detected in extracted 7z content")

    return safe_names

def compress_stream(in_fileobj, out_fileobj, algo="xz", quiet=False):
    if algo == "huf":
        huf.compress_stream(in_fileobj, out_fileobj, quiet)
    elif algo == "xz":
        with lzma.LZMAFile(out_fileobj, "w", preset=9) as f_out:
            shutil.copyfileobj(in_fileobj, f_out)
    elif algo == "gz":
        with gzip.GzipFile(fileobj=out_fileobj, mode="wb", compresslevel=9) as f_out:
            shutil.copyfileobj(in_fileobj, f_out)
    elif algo == "zst":
        _load_libs()
        if _zstd:
            cctx = _zstd.ZstdCompressor(level=19)
            cctx.copy_stream(in_fileobj, out_fileobj)
        else:
            raise ValueError("zstandard library is missing")
    elif algo == "7z":
        _load_libs()
        if _py7zr:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_in = os.path.join(tmpdir, "data")
                tmp_out = os.path.join(tmpdir, "data.7z")
                with open(tmp_in, "wb") as f:
                    shutil.copyfileobj(in_fileobj, f)
                with _py7zr.SevenZipFile(tmp_out, 'w', filters=[{'id': _py7zr.FILTER_LZMA2, 'preset': 9}]) as archive:
                    archive.write(tmp_in, 'data')
                with open(tmp_out, "rb") as f:
                    shutil.copyfileobj(f, out_fileobj)
        else:
            exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
            if not exe: raise ValueError("7z binary is missing")
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_in = os.path.join(tmpdir, "data")
                tmp_out = os.path.join(tmpdir, "data.7z")
                with open(tmp_in, "wb") as f:
                    shutil.copyfileobj(in_fileobj, f)
                subprocess.run([exe, "a", "-t7z", "-mx=9", tmp_out, tmp_in], capture_output=True, check=True)
                with open(tmp_out, "rb") as f:
                    shutil.copyfileobj(f, out_fileobj)
    else:
        raise ValueError(f"Unknown compression: {algo}")

def _reject_trailing_data(in_fileobj, algo_name):
    # For seekable streams, reject trailing bytes after a valid compressed member.
    # Prevents ambiguous "polyglot" inputs.
    if not hasattr(in_fileobj, "tell") or not hasattr(in_fileobj, "seek") or not hasattr(in_fileobj, "read"):
        return
    try:
        pos = in_fileobj.tell()
    except Exception:
        return
    try:
        extra = in_fileobj.read(1)
    except Exception:
        return
    if extra:
        raise ValueError(f"Invalid {algo_name} stream (trailing data)")


def decompress_stream(in_fileobj, out_fileobj, algo="xz", quiet=False):
    if algo == "huf":
        huf.decompress_stream(in_fileobj, out_fileobj, quiet)
    elif algo == "xz":
        decomp = lzma.LZMADecompressor()
        while not decomp.eof:
            chunk = in_fileobj.read(1024 * 1024)
            if not chunk:
                raise ValueError("Truncated xz stream")
            data = decomp.decompress(chunk)
            if data:
                out_fileobj.write(data)
        # Reject concatenated/trailing data after the first valid XZ stream.
        leftover = decomp.unused_data or b""
        if hasattr(in_fileobj, "seek") and hasattr(in_fileobj, "tell"):
            if leftover:
                try:
                    in_fileobj.seek(in_fileobj.tell() - len(leftover))
                except Exception:
                    # Can't verify position after leftover bytes; fail closed.
                    raise ValueError("Invalid xz stream (trailing data)")
            extra = in_fileobj.read(1)
            if extra:
                raise ValueError("Invalid xz stream (trailing data)")
        elif leftover:
            # Non-seekable stream: leftover bytes in buffer mean trailing/concat data.
            raise ValueError("Invalid xz stream (trailing data)")
    elif algo == "gz":
        with gzip.GzipFile(fileobj=in_fileobj, mode="rb") as f_in:
            shutil.copyfileobj(f_in, out_fileobj)
        _reject_trailing_data(in_fileobj, "gz")
    elif algo == "zst":
        _load_libs()
        if _zstd:
            dctx = _zstd.ZstdDecompressor()
            dctx.copy_stream(in_fileobj, out_fileobj)
            _reject_trailing_data(in_fileobj, "zst")
        else:
            raise ValueError("zstandard library is missing")
    elif algo == "7z":
        _load_libs()
        if _py7zr:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_in = os.path.join(tmpdir, "data.7z")
                tmp_out_dir = os.path.join(tmpdir, "out")
                os.makedirs(tmp_out_dir)
                with open(tmp_in, "wb") as f:
                    shutil.copyfileobj(in_fileobj, f)
                with _py7zr.SevenZipFile(tmp_in, 'r') as archive:
                    names = _safe_7z_extract(archive, tmp_out_dir)
                data_path = os.path.join(tmp_out_dir, 'data')
                if not os.path.exists(data_path):
                    # Fallback: if archive contains exactly one regular file, use it
                    regular = [n for n in names if os.path.isfile(os.path.join(tmp_out_dir, n))]
                    if len(regular) == 1:
                        data_path = os.path.join(tmp_out_dir, regular[0])
                    else:
                        raise ValueError("Invalid 7z payload: expected 'data' entry")
                data_path_abs = os.path.abspath(data_path)
                out_dir_abs = os.path.abspath(tmp_out_dir)
                if os.path.commonpath([out_dir_abs]) != os.path.commonpath([out_dir_abs, data_path_abs]):
                    raise ValueError("Invalid extracted 7z path")
                if os.path.islink(data_path_abs) or not os.path.isfile(data_path_abs):
                    raise ValueError("Invalid extracted 7z payload type")
                with open(data_path_abs, "rb") as f:
                    shutil.copyfileobj(f, out_fileobj)
        else:
            exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
            if not exe: raise ValueError("7z binary is missing")
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_in = os.path.join(tmpdir, "data.7z")
                tmp_out_dir = os.path.join(tmpdir, "out")
                os.makedirs(tmp_out_dir)
                with open(tmp_in, "wb") as f:
                    shutil.copyfileobj(in_fileobj, f)
                # List entries first and reject unsafe paths/symlinks before extraction.
                list_res = subprocess.run([exe, "l", "-slt", tmp_in], capture_output=True, text=True)
                if list_res.returncode != 0:
                    raise ValueError("Failed to inspect 7z archive")
                listing = list_res.stdout

                # Parse 7z -slt blocks. Skip the archive header block (its Path is the archive itself).
                blocks = []
                cur = {}
                for raw in listing.splitlines():
                    line = raw.rstrip("\n")
                    if not line.strip():
                        if cur:
                            blocks.append(cur)
                            cur = {}
                        continue
                    if " = " in line:
                        k, v = line.split(" = ", 1)
                        cur[k.strip()] = v.strip()
                if cur:
                    blocks.append(cur)

                archive_real = os.path.realpath(tmp_in)
                saw_entry = False
                for b in blocks:
                    p = b.get("Path")
                    if p is None:
                        # Some blocks may contain symlink metadata without repeating Path; reject links.
                        sym = b.get("Symbolic Link", "")
                        mode = b.get("Mode", "")
                        attrs = b.get("Attributes", "")
                        if sym:
                            raise ValueError("Symlink not allowed in 7z archive")
                        if mode.startswith("l") or attrs.upper().startswith("L"):
                            raise ValueError("Symlink not allowed in 7z archive")
                        continue

                    # Skip archive header path
                    p_real = os.path.realpath(p)
                    if p_real == archive_real or os.path.abspath(p) == os.path.abspath(tmp_in):
                        continue

                    # Skip obvious non-entry metadata paths
                    if p in ("", "."):
                        continue

                    saw_entry = True
                    if os.path.isabs(p) or p.startswith("/") or p.startswith("\\") or p.startswith("\\?\\"):
                        raise ValueError(f"Unsafe path in 7z archive: {p}")
                    norm_p = os.path.normpath(p)
                    if norm_p == ".." or norm_p.startswith(".." + os.sep):
                        raise ValueError(f"Path traversal attempt in 7z archive: {p}")
                    target = os.path.abspath(os.path.join(tmp_out_dir, norm_p))
                    out_abs = os.path.abspath(tmp_out_dir)
                    if os.path.commonpath([out_abs, target]) != out_abs:
                        raise ValueError(f"Path traversal attempt in 7z archive: {p}")

                    sym = b.get("Symbolic Link", "")
                    mode = b.get("Mode", "")
                    attrs = b.get("Attributes", "")
                    if sym:
                        raise ValueError(f"Symlink not allowed in 7z archive: {p}")
                    if mode.startswith("l"):
                        raise ValueError(f"Symlink not allowed in 7z archive: {p}")
                    # 7z on Windows may mark reparse points/links via attributes; be conservative.
                    if "Reparse Point" in b.get("Characteristics", ""):
                        raise ValueError(f"Link/reparse point not allowed in 7z archive: {p}")

                # If parser couldn't find entries (format differences), refuse to extract blindly.
                if not saw_entry:
                    # Fallback: ensure archive does not contain suspicious link markers.
                    lower = listing.lower()
                    if "symbolic link =" in lower or "reparse point" in lower:
                        raise ValueError("Unsafe 7z archive metadata")
                    # As a minimal guard, disallow extraction when we cannot enumerate entries.
                    raise ValueError("Could not verify 7z archive entries")
                res = subprocess.run([exe, "x", f"-o{tmp_out_dir}", "-y", "--", tmp_in], capture_output=True)
                if res.returncode != 0:
                    raise ValueError("Failed to extract 7z archive")

                out_dir_abs = os.path.abspath(tmp_out_dir)
                # Post-extraction safety scan: reject symlinks and out-of-tree entries.
                for root, dirs, files in os.walk(out_dir_abs, followlinks=False):
                    for name in dirs + files:
                        full = os.path.join(root, name)
                        if os.path.islink(full):
                            raise ValueError("Symlink not allowed in extracted 7z content")
                        real = os.path.abspath(full)
                        if os.path.commonpath([out_dir_abs, real]) != out_dir_abs:
                            raise ValueError("Path traversal detected in extracted 7z content")

                data_path = os.path.join(tmp_out_dir, 'data')
                if not os.path.exists(data_path):
                    files = []
                    for root, _, fnames in os.walk(tmp_out_dir):
                        for fn in fnames:
                            files.append(os.path.join(root, fn))
                    if len(files) == 1:
                        data_path = files[0]
                    else:
                        raise ValueError("Invalid 7z payload: expected 'data' entry")
                data_path_abs = os.path.abspath(data_path)
                if os.path.commonpath([out_dir_abs, data_path_abs]) != out_dir_abs:
                    raise ValueError("Invalid extracted 7z path")
                if os.path.islink(data_path_abs) or not os.path.isfile(data_path_abs):
                    raise ValueError("Invalid extracted 7z payload type")
                with open(data_path_abs, "rb") as f:
                    shutil.copyfileobj(f, out_fileobj)
    else:
        raise ValueError(f"Unknown compression: {algo}")

def sniff_compression(data):
    if data.startswith(b'\xfd7zXZ\x00'): return "xz"
    elif data.startswith(b'\x1f\x8b'): return "gz"
    elif data.startswith(b'\x28\xb5\x2f\xfd'): return "zst"
    elif data.startswith(b'7z\xbc\xaf\x27\x1c'): return "7z"
    elif data.startswith(b'HUFS'): return "huf"
    return None
