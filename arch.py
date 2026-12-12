import os
import sys
import tarfile
import tempfile
import shutil
import huf
import huf6
import huf7
import huf8
import compressor
import stat
import utils

def _is_within_directory(base_dir, target_path):
    # Lexical containment check (no symlink resolution). Symlink members are
    # rejected separately, so this prevents traversal safely and deterministically.
    base_dir = os.path.abspath(base_dir)
    target_path = os.path.abspath(target_path)
    try:
        return os.path.commonpath([base_dir, target_path]) == base_dir
    except ValueError:
        return False


def _ensure_safe_parent_dirs(base_dir, target_path):
    """Ensure no existing path component under base_dir is a symlink."""
    base_dir = os.path.abspath(base_dir)
    target_path = os.path.abspath(target_path)
    rel = os.path.relpath(target_path, base_dir)
    if rel in (".", ""):
        return
    cur = base_dir
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing to extract through symlink: {cur}")


def _safe_mkdirs(base_dir, dir_path):
    base_dir = os.path.abspath(base_dir)
    dir_path = os.path.abspath(dir_path)
    if not _is_within_directory(base_dir, dir_path):
        raise ValueError(f"Path traversal attempt detected: {dir_path}")
    rel = os.path.relpath(dir_path, base_dir)
    if rel in (".", ""):
        os.makedirs(base_dir, exist_ok=True)
        return
    cur = base_dir
    os.makedirs(cur, exist_ok=True)
    for part in rel.split(os.sep):
        if not part or part == ".":
            continue
        cur = os.path.join(cur, part)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing to extract through symlink: {cur}")
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Refusing to extract directory over existing file: {cur}")
        else:
            os.mkdir(cur)


def _safe_extract(tar, path="."):
    abs_path = os.path.abspath(path)
    os.makedirs(abs_path, exist_ok=True)
    safe_members = []
    seen_paths = set()
    for member in tar.getmembers():
        # Reject absolute/drive-like paths and explicitly unsafe names
        name = member.name
        if not name or name.startswith("/") or name.startswith("\\"):
            raise ValueError(f"Unsafe archive path detected: {name}")
        if os.path.isabs(name):
            raise ValueError(f"Unsafe absolute path in archive: {name}")
        norm_name = os.path.normpath(name)
        if norm_name in (".", ""):
            # Skip root marker
            continue
        if norm_name == ".." or norm_name.startswith(".." + os.sep):
            raise ValueError(f"Path traversal attempt detected: {name}")
        # Normalize and ensure member stays within extraction directory
        member_path = os.path.abspath(os.path.join(abs_path, norm_name))
        if not _is_within_directory(abs_path, member_path):
            raise ValueError(f"Path traversal attempt detected: {name}")
        member_key = os.path.normcase(norm_name) if os.name == 'nt' else norm_name
        if member_key in seen_paths:
            raise ValueError(f"Duplicate archive entry: {name}")
        seen_paths.add(member_key)

        # Reject special files that can be abused during extraction
        if member.ischr() or member.isblk() or member.isfifo():
            raise ValueError(f"Unsupported special file in archive: {name}")

        # Reject hard/symlinks to avoid link-based traversal and overwrite attacks
        if member.issym() or member.islnk():
            raise ValueError(f"Links are not allowed in archives: {name}")

        # Keep only regular files and directories
        if not (member.isfile() or member.isdir()):
            raise ValueError(f"Unsupported entry type in archive: {name}")

        # Store normalized name for safe extraction
        member.name = norm_name
        safe_members.append(member)

    # Extract manually with symlink-safe checks (even on modern Python).
    for member in safe_members:
        member_path = os.path.abspath(os.path.join(abs_path, member.name))
        if not _is_within_directory(abs_path, member_path):
            raise ValueError(f"Path traversal attempt detected: {member.name}")

        parent = os.path.dirname(member_path)
        _safe_mkdirs(abs_path, parent)
        _ensure_safe_parent_dirs(abs_path, parent)

        if member.isdir():
            _safe_mkdirs(abs_path, member_path)
            continue

        # Refuse to overwrite through an existing symlink.
        if os.path.lexists(member_path):
            st = os.lstat(member_path)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing to overwrite symlink: {member.name}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing to overwrite non-regular file: {member.name}")

        src = tar.extractfile(member)
        if src is None:
            raise ValueError(f"Cannot extract archive member: {member.name}")

        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(member_path, flags | nofollow, 0o600)
        try:
            dst = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            src.close()
            raise
        with src, dst:
            shutil.copyfileobj(src, dst)

        # Apply safe permissions (no setuid/setgid/sticky bits)
        mode = member.mode & 0o777
        if mode:
            os.chmod(member_path, mode)

def _secure_tmp_path(prefix):
    fd, path = tempfile.mkstemp(prefix=prefix)
    os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def create_tzam(src_path, out_fileobj, password, fmt, comp, quiet=False):
    abs_src = os.path.abspath(src_path)
    base_name = os.path.basename(abs_src) or "archive"

    if not quiet or utils.TUI_MODE:
        total_size = 0
        if os.path.isfile(abs_src) and not os.path.islink(abs_src):
            try:
                total_size = os.lstat(abs_src).st_size
            except OSError:
                total_size = 1
        else:
            for dirpath, _, filenames in os.walk(abs_src):
                for f in filenames:
                    fp = os.path.join(dirpath, f)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                        total_size += st.st_size
        if total_size <= 0:
            total_size = 1
    else:
        total_size = 1

    tmp_tar_path = _secure_tmp_path(".hufcrypt_tar_")

    try:
        class ProgressFileWrapper:
            def __init__(self, fileobj, total):
                self.fileobj = fileobj
                self.total = total
                self.current = 0
            def write(self, data):
                n = self.fileobj.write(data)
                self.current += len(data)
                utils.progress("Packing", self.current, self.total, quiet)
                return n
            def flush(self): self.fileobj.flush()
            def __getattr__(self, attr): return getattr(self.fileobj, attr)

        def _safe_tar_filter(tarinfo):
            # Never archive symlinks/hardlinks/devices; skip them to avoid leaking
            # external files or creating unsafe archives.
            if tarinfo.issym() or tarinfo.islnk() or tarinfo.ischr() or tarinfo.isblk() or tarinfo.isfifo():
                return None
            if not (tarinfo.isfile() or tarinfo.isdir()):
                return None
            # Normalize mode bits (no setuid/setgid/sticky)
            tarinfo.mode = tarinfo.mode & 0o777
            return tarinfo

        with open(tmp_tar_path, "wb") as f_tar:
            with tarfile.open(fileobj=ProgressFileWrapper(f_tar, total_size), mode="w") as tar:
                tar.add(src_path, arcname=base_name, filter=_safe_tar_filter)

        tar_size = os.path.getsize(tmp_tar_path)

        tmp_comp_path = _secure_tmp_path(".hufcrypt_comp_")

        try:
            with open(tmp_tar_path, "rb") as f_in, open(tmp_comp_path, "wb") as f_comp:
                class CompressProgressWrapper:
                    def __init__(self, fobj, total):
                        self.fobj = fobj
                        self.total = total
                        self.current = 0
                    def read(self, size=-1):
                        data = self.fobj.read(size)
                        if data:
                            self.current += len(data)
                            utils.progress("Compressing", self.current, self.total, quiet)
                        return data
                    def __getattr__(self, attr): return getattr(self.fobj, attr)

                compressor.compress_stream(CompressProgressWrapper(f_in, tar_size), f_comp, comp, quiet)

            with open(tmp_comp_path, "rb") as f_comp:
                class EncryptProgressWrapper:
                    def __init__(self, fobj, total):
                        self.fobj = fobj
                        self.total = total
                        self.current = 0
                    def read(self, size=-1):
                        data = self.fobj.read(size)
                        if data:
                            self.current += len(data)
                            utils.progress("Encrypting", self.current, self.total, quiet)
                        return data
                    def __getattr__(self, attr): return getattr(self.fobj, attr)

                comp_size = os.path.getsize(tmp_comp_path)
                f_wrapped = EncryptProgressWrapper(f_comp, comp_size)

                if fmt == "huf": huf.compress_stream(f_wrapped, out_fileobj, quiet)
                elif fmt == "huf6": huf6.encrypt_huf6_stream(f_wrapped, out_fileobj, password, huf6.MAGIC, quiet)
                elif fmt == "huf6m": huf6.encrypt_huf6_stream(f_wrapped, out_fileobj, password, huf6.MAGIC_M, quiet)
                elif fmt == "huf6o": huf6.encrypt_huf6_stream(f_wrapped, out_fileobj, password, huf6.MAGIC_OLD, quiet)
                elif fmt == "huf6mo": huf6.encrypt_huf6_stream(f_wrapped, out_fileobj, password, huf6.MAGIC_M_OLD, quiet)
                elif fmt == "huf7": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC, quiet)
                elif fmt == "huf7m": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC_M, quiet)
                elif fmt == "huf7o": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC_OLD, quiet)
                elif fmt == "huf7mo": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC_M_OLD, quiet)
                elif fmt == "huf8": huf8.encrypt_huf8_stream(f_wrapped, out_fileobj, password, huf8.MAGIC, quiet)
                elif fmt == "huf8pro": huf8.encrypt_huf8pro_stream(f_wrapped, out_fileobj, password, huf8.MAGIC_PRO, quiet)
                else: raise ValueError(f"Unknown format: {fmt}")
        finally:
            if os.path.exists(tmp_comp_path): os.unlink(tmp_comp_path)
    finally:
        if os.path.exists(tmp_tar_path): os.unlink(tmp_tar_path)

def extract_tzam(in_fileobj, out_dir, password, quiet=False):
    start_bytes = in_fileobj.read(24)
    in_fileobj.seek(0)

    try:
        in_fileobj.seek(0, 2)
        total_size = in_fileobj.tell()
        in_fileobj.seek(0)
    except Exception:
        total_size = 0

    class DecryptProgressWrapper:
        def __init__(self, fobj, total):
            self.fobj = fobj
            self.total = total
            self.current = 0
        def read(self, size=-1):
            data = self.fobj.read(size)
            if data:
                self.current += len(data)
                utils.progress("Decrypting", self.current, self.total, quiet)
            return data
        def __getattr__(self, attr): return getattr(self.fobj, attr)

    f_wrapped = DecryptProgressWrapper(in_fileobj, total_size)

    tmp_comp_path = _secure_tmp_path(".hufcrypt_comp_")

    try:
        if start_bytes.startswith(b"HUFS"):
            with open(tmp_comp_path, "wb") as f_out:
                huf.decompress_stream(f_wrapped, f_out, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
        elif start_bytes[0:4] in (huf8.MAGIC, huf8.MAGIC_PRO):
            magic = start_bytes[0:4]
            with open(tmp_comp_path, "wb") as f_out:
                if magic == huf8.MAGIC_PRO:
                    huf8.decrypt_huf8pro_stream(f_wrapped, f_out, password, magic, quiet)
                else:
                    huf8.decrypt_huf8_stream(f_wrapped, f_out, password, magic, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
        elif start_bytes[16:20] in huf7.ALL_MAGICS:
            magic = start_bytes[16:20]
            with open(tmp_comp_path, "wb") as f_out:
                huf7.decrypt_huf7_stream(f_wrapped, f_out, password, magic, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
        elif start_bytes[16:20] in huf6.ALL_MAGICS:
            magic = start_bytes[16:20]
            with open(tmp_comp_path, "wb") as f_out:
                huf6.decrypt_huf6_stream(f_wrapped, f_out, password, magic, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
        else:
            raise ValueError("Unknown format or corrupted file")

        if not algo:
            raise ValueError("Unknown inner compression format")

        tmp_tar_path = _secure_tmp_path(".hufcrypt_tar_")
        with open(tmp_comp_path, "rb") as f_comp, open(tmp_tar_path, "wb") as f_tar:
            comp_size = os.path.getsize(tmp_comp_path)
            class DecompressProgressWrapper:
                def __init__(self, fobj, total):
                    self.fobj = fobj
                    self.total = total
                    self.current = 0
                def read(self, size=-1):
                    data = self.fobj.read(size)
                    if data:
                        self.current += len(data)
                        utils.progress("Decompressing", self.current, self.total, quiet)
                    return data
                def __getattr__(self, attr): return getattr(self.fobj, attr)
            compressor.decompress_stream(DecompressProgressWrapper(f_comp, comp_size), f_tar, algo, quiet)

        with tarfile.open(tmp_tar_path, "r") as tar:
            _safe_extract(tar, out_dir)

    finally:
        if os.path.exists(tmp_comp_path): os.unlink(tmp_comp_path)
        if 'tmp_tar_path' in locals() and tmp_tar_path != tmp_comp_path and os.path.exists(tmp_tar_path): os.unlink(tmp_tar_path)
