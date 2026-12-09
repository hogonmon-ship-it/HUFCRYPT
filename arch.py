import os
import sys
import tarfile
import io
import huf
import huf6
import huf7
import compressor
import utils

def create_tzam_from_tar(tar_data, password, fmt="huf", comp="xz", quiet=False):
    if not quiet: utils.print_step(2, 3, f"Compressing with {comp.upper()}...")
    comp_data = compressor.compress(tar_data, algo=comp)

    if not quiet: utils.print_step(3, 3, f"Finalizing with {fmt.upper()}...")
    if fmt == "huf": return huf.compress_huf(comp_data)
    elif fmt == "huf6": return huf6.encrypt_huf6(comp_data, password, quiet)
    elif fmt == "huf6m": return huf6.encrypt_huf6m(comp_data, password, quiet)
    elif fmt == "huf7": return huf7.encrypt_huf7(comp_data, password, quiet)
    elif fmt == "huf7m": return huf7.encrypt_huf7m(comp_data, password, quiet)
    else: raise ValueError(f"Unknown format: {fmt}")

def create_tzam(src_path, password, fmt="huf", comp="xz", quiet=False):
    base_name = os.path.basename(src_path.rstrip("/"))
    if not quiet: utils.print_step(1, 3, f"Packing {base_name} into tar...")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        tar.add(src_path, arcname=base_name)
    tar_data = buf.getvalue()
    return create_tzam_from_tar(tar_data, password, fmt, comp, quiet)

# --- ЗАЩИТА ОТ TAR SLIP ---
def _safe_extract(tar, path="."):
    """Безопасная распаковка tar с защитой от path traversal (Zip Slip)."""
    abs_path = os.path.abspath(path)
    for member in tar.getmembers():
        # Запрещаем абсолютные пути и выходы за пределы папки (../)
        member_path = os.path.abspath(os.path.join(path, member.name))
        if not member_path.startswith(abs_path + os.sep) and member_path != abs_path:
            raise ValueError(f"Path traversal attempt detected: {member.name}")
            
        # Запрещаем опасные симлинки/хардлинки
        if member.issym() or member.islnk():
            link_path = os.path.abspath(os.path.join(path, member.linkname))
            if not link_path.startswith(abs_path + os.sep) and link_path != abs_path:
                raise ValueError(f"Symlink traversal attempt detected: {member.name}")

    # Для Python 3.12+ используем встроенный фильтр (если доступен), иначе наш проверенный
    try:
        tar.extractall(path=path, filter='data')
    except TypeError:
        # Для старых версий Python
        tar.extractall(path=path)

def extract_tzam(tzam_path, out_dir, password=None, quiet=False):
    blob = open(tzam_path, "rb").read()
    
    if not quiet: utils.print_step(1, 3, "Analyzing archive format...")
    
    if blob.startswith(b"HUFP"):
        comp_data = huf.decompress_huf(blob)
    elif len(blob) > 16 + 4 and blob[16:20] in (huf7.MAGIC, huf7.MAGIC_M):
        if blob[16:20] == huf7.MAGIC:
            comp_data = huf7.decrypt_huf7(blob, password, quiet)
        else:
            comp_data = huf7.decrypt_huf7m(blob, password, quiet)
    else:
        try:
            comp_data = huf6.decrypt_huf6m(blob, password, quiet)
        except ValueError as e:
            if "Invalid signature" in str(e):
                comp_data = huf6.decrypt_huf6(blob, password, quiet)
            else:
                raise

    algo = compressor.sniff_compression(comp_data)
    if not algo: raise ValueError("Unknown compression format inside archive")
        
    if not quiet: utils.print_step(2, 3, f"Decompressing ({algo.upper()})...")
    tar_data = compressor.decompress(comp_data, algo=algo)

    if not quiet: utils.print_step(3, 3, "Unpacking tar directory...")
    buf = io.BytesIO(tar_data)
    with tarfile.open(fileobj=buf, mode="r") as tar:
        _safe_extract(tar, path=out_dir) # Используем безопасную функцию
