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

def decompress_stream(in_fileobj, out_fileobj, algo="xz", quiet=False):
    if algo == "huf":
        huf.decompress_stream(in_fileobj, out_fileobj, quiet)
    elif algo == "xz":
        with lzma.LZMAFile(in_fileobj, "r") as f_in:
            shutil.copyfileobj(f_in, out_fileobj)
    elif algo == "gz":
        with gzip.GzipFile(fileobj=in_fileobj, mode="rb") as f_in:
            shutil.copyfileobj(f_in, out_fileobj)
    elif algo == "zst":
        _load_libs()
        if _zstd:
            dctx = _zstd.ZstdDecompressor()
            dctx.copy_stream(in_fileobj, out_fileobj)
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
                    archive.extractall(tmp_out_dir)
                with open(os.path.join(tmp_out_dir, 'data'), "rb") as f:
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
                subprocess.run([exe, "x", f"-o{tmp_out_dir}", tmp_in], capture_output=True, check=True)
                with open(os.path.join(tmp_out_dir, 'data'), "rb") as f:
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
