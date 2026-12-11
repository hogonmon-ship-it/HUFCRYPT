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
import utils

def _safe_extract(tar, path="."):
    abs_path = os.path.abspath(path)
    for member in tar.getmembers():
        member_path = os.path.abspath(os.path.join(path, member.name))
        if not member_path.startswith(abs_path + os.sep) and member_path != abs_path:
            raise ValueError(f"Path traversal attempt detected: {member.name}")
        if member.issym() or member.islnk():
            link_path = os.path.abspath(os.path.join(path, member.linkname))
            if not link_path.startswith(abs_path + os.sep) and link_path != abs_path:
                raise ValueError(f"Symlink traversal attempt detected: {member.name}")
    try: tar.extractall(path=path, filter='data')
    except TypeError: tar.extractall(path=path)

def create_tzam(src_path, out_fileobj, password, fmt, comp, quiet=False):
    base_name = os.path.basename(src_path.rstrip("/"))
    
    if not quiet:
        total_size = 0
        for dirpath, _, filenames in os.walk(src_path):
            for f in filenames:
                fp = os.path.join(dirpath, f)
                if not os.path.islink(fp):
                    total_size += os.path.getsize(fp)
    else:
        total_size = 1

    tmp_tar = tempfile.NamedTemporaryFile(delete=False)
    tmp_tar_path = tmp_tar.name
    tmp_tar.close()
    
    try:
        class ProgressFileWrapper:
            def __init__(self, fileobj, total):
                self.fileobj = fileobj
                self.total = total
                self.current = 0
            def write(self, data):
                self.fileobj.write(data)
                self.current += len(data)
                utils.progress("Packing", self.current, self.total, quiet)
                return len(data)
            def flush(self): self.fileobj.flush()
            def __getattr__(self, attr): return getattr(self.fileobj, attr)

        with open(tmp_tar_path, "wb") as f_tar:
            with tarfile.open(fileobj=ProgressFileWrapper(f_tar, total_size), mode="w") as tar:
                tar.add(src_path, arcname=base_name)
                
        tar_size = os.path.getsize(tmp_tar_path)
        
        tmp_comp = tempfile.NamedTemporaryFile(delete=False)
        tmp_comp_path = tmp_comp.name
        tmp_comp.close()
        
        try:
            with open(tmp_tar_path, "rb") as f_in, open(tmp_comp_path, "wb") as f_comp:
                class CompressProgressWrapper:
                    def __init__(self, fobj, total):
                        self.fobj = fobj
                        self.total = total
                        self.current = 0
                    def read(self, size=-1):
                        data = f_in.read(size)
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
                elif fmt == "huf7": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC, quiet)
                elif fmt == "huf7m": huf7.encrypt_huf7_stream(f_wrapped, out_fileobj, password, huf7.MAGIC_M, quiet)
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
    
    tmp_comp = tempfile.NamedTemporaryFile(delete=False)
    tmp_comp_path = tmp_comp.name
    tmp_comp.close()
    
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
        elif start_bytes[16:20] in (huf7.MAGIC, huf7.MAGIC_M):
            magic = start_bytes[16:20]
            with open(tmp_comp_path, "wb") as f_out:
                huf7.decrypt_huf7_stream(f_wrapped, f_out, password, magic, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
        else:
            magic = start_bytes[16:20]
            with open(tmp_comp_path, "wb") as f_out:
                huf6.decrypt_huf6_stream(f_wrapped, f_out, password, magic, quiet)
            with open(tmp_comp_path, "rb") as f_in:
                sniff = f_in.read(6)
            algo = compressor.sniff_compression(sniff)
            
        if algo:
            tmp_tar = tempfile.NamedTemporaryFile(delete=False)
            tmp_tar_path = tmp_tar.name
            tmp_tar.close()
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
        else:
            tmp_tar_path = tmp_comp_path
            
        with tarfile.open(tmp_tar_path, "r") as tar:
            _safe_extract(tar, out_dir)
            
    finally:
        if os.path.exists(tmp_comp_path): os.unlink(tmp_comp_path)
        if 'tmp_tar_path' in locals() and tmp_tar_path != tmp_comp_path and os.path.exists(tmp_tar_path): os.unlink(tmp_tar_path)
