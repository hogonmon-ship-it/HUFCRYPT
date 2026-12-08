import gzip
import lzma
import subprocess
import sys
import io
import shutil
import huf

_zstd = None
_py7zr = None
_libs_checked = False

def _load_libs():
    global _zstd, _py7zr, _libs_checked
    if _libs_checked: return
    _libs_checked = True

    # Загрузка Zstandard
    try:
        import zstandard
        _zstd = zstandard
    except ImportError:
        print("  [*] Missing library: zstandard. Installing...", file=sys.stderr)
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "zstandard", "--break-system-packages", "-q", "--disable-pip-version-check"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            import zstandard
            _zstd = zstandard
        except Exception:
            pass

    # Загрузка py7zr
    try:
        import py7zr
        _py7zr = py7zr
    except ImportError:
        # Если системный 7z есть, py7zr не так важен
        if not (shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")):
            print("  [*] Missing library: py7zr. Installing...", file=sys.stderr)
            try:
                subprocess.check_call([sys.executable, "-m", "pip", "install", "py7zr", "--break-system-packages", "-q", "--disable-pip-version-check"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                import py7zr
                _py7zr = py7zr
            except Exception:
                pass

def _run_7z(args, input_data):
    exe = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not exe: return None
    try:
        res = subprocess.run([exe] + args, input=input_data, capture_output=True, check=True)
        return res.stdout
    except subprocess.CalledProcessError:
        return None

def compress(data, algo="xz"):
    if algo == "xz": 
        return lzma.compress(data, preset=9)
    elif algo == "gz": 
        return gzip.compress(data, compresslevel=9)
    elif algo == "zst":
        _load_libs()
        if _zstd:
            cctx = _zstd.ZstdCompressor(level=19)
            return cctx.compress(data)
        else:
            raise ValueError("zstandard library is missing")
    elif algo == "7z":
        _load_libs()
        if _py7zr:
            buf = io.BytesIO()
            with _py7zr.SevenZipFile(buf, 'w', filters=[{'id': _py7zr.FILTER_LZMA2, 'preset': 9}]) as archive:
                archive.writef(io.BytesIO(data), 'data')
            return buf.getvalue()
        else:
            # Fallback to system 7z
            out = _run_7z(["a", "-si", "-so", "-t7z", "-mx=9"], data)
            if out is not None:
                return out
            raise ValueError("py7zr library and system 7z binary are missing")
    elif algo == "huf": 
        return huf.compress_huf(data)
    else: 
        raise ValueError(f"Unknown compression: {algo}")

def decompress(data, algo="xz"):
    if algo == "xz": 
        return lzma.decompress(data)
    elif algo == "gz": 
        return gzip.decompress(data)
    elif algo == "zst":
        _load_libs()
        if _zstd:
            dctx = _zstd.ZstdDecompressor()
            return dctx.decompress(data)
        else:
            raise ValueError("zstandard library is missing")
    elif algo == "7z":
        _load_libs()
        if _py7zr:
            buf = io.BytesIO(data)
            with _py7zr.SevenZipFile(buf, 'r') as archive:
                return archive.read(['data'])['data'].read()
        else:
            out = _run_7z(["x", "-si", "-so"], data)
            if out is not None:
                return out
            raise ValueError("py7zr library and system 7z binary are missing")
    elif algo == "huf": 
        return huf.decompress_huf(data)
    else: 
        raise ValueError(f"Unknown compression: {algo}")

def sniff_compression(data):
    if data.startswith(b'\xfd7zXZ\x00'): return "xz"
    elif data.startswith(b'\x1f\x8b'): return "gz"
    elif data.startswith(b'\x28\xb5\x2f\xfd'): return "zst"
    elif data.startswith(b'7z\xbc\xaf\x27\x1c'): return "7z"
    elif data.startswith(b'HUFP'): return "huf"
    return None
