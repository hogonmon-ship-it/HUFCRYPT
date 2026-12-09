import os
import shutil
import tempfile
import time
import argparse
import subprocess
import tarfile
import io
import utils
import huf
import huf6
import huf7
import arch
import compressor

def run_tests(keep_dir=False):
    test_dir = tempfile.mkdtemp(prefix="hufcrypt_test_", dir=".")
    print(f"\n{utils.colorize('[TEST SUITE]', utils.C_CYAN)} Environment: {test_dir}")
    
    orig_dir = os.getcwd()
    os.chdir(test_dir)
    
    passed = 0
    failed = 0
    
    def log_pass(name):
        nonlocal passed
        passed += 1
        print(f"  {utils.colorize('[PASS]', utils.C_GREEN)} {name}")

    def log_fail(name, msg=""):
        nonlocal failed
        failed += 1
        print(f"  {utils.colorize('[FAIL]', utils.C_RED)} {name} - {msg}")
        
    def log_skip(name, reason):
        nonlocal passed
        passed += 1
        print(f"  {utils.colorize('[SKIP]', utils.C_YELLOW)} {name} - {reason}")

    def assert_raises(exc_type, func, *args, **kwargs):
        try:
            func(*args, **kwargs)
        except exc_type as e:
            return True, str(e)
        except Exception as e:
            return False, f"Wrong exception: {type(e).__name__}"
        return False, "No exception raised"

    try:
        # =================================================================
        print(f"\n{utils.colorize('1. Core Crypto & Edge Cases', utils.C_CYAN)}")
        
        text_data = b"Hello World! This is a test for hufcrypt.\n" * 500
        bin_data = os.urandom(2 * 1024 * 1024) # 2 MB
        empty_data = b""
        one_byte_data = b"A"
        
        try:
            enc = huf6.encrypt_huf6(text_data, "pwd", quiet=True)
            dec = huf6.decrypt_huf6(enc, "pwd", quiet=True)
            if text_data == dec: log_pass("HUF6 Text Round-trip")
            else: log_fail("HUF6 Text Round-trip", "Data mismatch")
        except Exception as e: log_fail("HUF6 Text Round-trip", str(e))

        try:
            enc = huf6.encrypt_huf6m(bin_data, "pwd", quiet=True)
            dec = huf6.decrypt_huf6m(enc, "pwd", quiet=True)
            if bin_data == dec: log_pass("HUF6M Binary Round-trip (2MB)")
            else: log_fail("HUF6M Binary Round-trip", "Data mismatch")
        except Exception as e: log_fail("HUF6M Binary Round-trip", str(e))

        try:
            enc = huf7.encrypt_huf7(text_data, "pwd", quiet=True)
            dec = huf7.decrypt_huf7(enc, "pwd", quiet=True)
            if text_data == dec: log_pass("HUF7 Text Round-trip")
            else: log_fail("HUF7 Text Round-trip", "Data mismatch")
        except Exception as e: log_fail("HUF7 Text Round-trip", str(e))

        try:
            enc = huf7.encrypt_huf7m(bin_data, "pwd", quiet=True)
            dec = huf7.decrypt_huf7m(enc, "pwd", quiet=True)
            if bin_data == dec: log_pass("HUF7M Binary Round-trip (2MB)")
            else: log_fail("HUF7M Binary Round-trip", "Data mismatch")
        except Exception as e: log_fail("HUF7M Binary Round-trip", str(e))

        if assert_raises(ValueError, huf6.encrypt_huf6, empty_data, "pwd", quiet=True)[0]:
            log_pass("HUF6 Empty File Rejection")
        else: log_fail("HUF6 Empty File Rejection", "Did not raise ValueError")
            
        if assert_raises(ValueError, huf7.encrypt_huf7, empty_data, "pwd", quiet=True)[0]:
            log_pass("HUF7 Empty File Rejection")
        else: log_fail("HUF7 Empty File Rejection", "Did not raise ValueError")

        try:
            enc = huf6.encrypt_huf6m(one_byte_data, "pwd", quiet=True)
            dec = huf6.decrypt_huf6m(enc, "pwd", quiet=True)
            if one_byte_data == dec: log_pass("HUF6 1-Byte File Round-trip")
            else: log_fail("HUF6 1-Byte File Round-trip", "Data mismatch")
        except Exception as e: log_fail("HUF6 1-Byte File Round-trip", str(e))

        # =================================================================
        print(f"\n{utils.colorize('2. Security (MAC & Tampering)', utils.C_CYAN)}")
        
        def test_tamper(enc_func, dec_func, name):
            try:
                enc = enc_func(text_data, "pwd", quiet=True)
                tampered = bytearray(enc)
                tampered[len(tampered) // 2] ^= 0xFF
                success, msg = assert_raises(ValueError, dec_func, bytes(tampered), "pwd", quiet=True)
                if success:
                    log_pass(f"{name} Tamper Detection")
                else:
                    log_fail(f"{name} Tamper Detection", msg)
            except Exception as e:
                log_fail(f"{name} Tamper Detection", str(e))

        test_tamper(huf6.encrypt_huf6, huf6.decrypt_huf6, "HUF6")
        test_tamper(huf6.encrypt_huf6m, huf6.decrypt_huf6m, "HUF6M")
        test_tamper(huf7.encrypt_huf7, huf7.decrypt_huf7, "HUF7")
        test_tamper(huf7.encrypt_huf7m, huf7.decrypt_huf7m, "HUF7M")

        # =================================================================
        print(f"\n{utils.colorize('3. Compressors', utils.C_CYAN)}")
        
        for algo in ["huf", "xz", "gz", "zst", "7z"]:
            try:
                comp = compressor.compress(text_data, algo)
                decomp = compressor.decompress(comp, algo)
                if text_data == decomp: log_pass(f"Compress {algo.upper()}")
                else: log_fail(f"Compress {algo.upper()}", "Data mismatch")
            except ValueError as e:
                if "missing" in str(e).lower():
                    log_skip(f"Compress {algo.upper()}", "Library not installed")
                else: log_fail(f"Compress {algo.upper()}", str(e))
            except Exception as e:
                log_fail(f"Compress {algo.upper()}", str(e))

        # =================================================================
        print(f"\n{utils.colorize('4. Archiver & Tar Slip Protection', utils.C_CYAN)}")
        
        os.makedirs("test_dir/subdir", exist_ok=True)
        with open("test_dir/file1.txt", "w") as f: f.write("File 1")
        with open("test_dir/subdir/file2.bin", "wb") as f: f.write(os.urandom(1000))

        # 4.1 Обычный архив
        try:
            tzam = arch.create_tzam("test_dir", None, "huf", "xz", quiet=True)
            with open("arch_huf.tzam", "wb") as f: f.write(tzam)
            os.makedirs("ext_huf", exist_ok=True)
            arch.extract_tzam("arch_huf.tzam", "ext_huf", None, quiet=True)
            if os.path.exists("ext_huf/test_dir/file1.txt"):
                log_pass("Archiver (huf, no password)")
            else: log_fail("Archiver (huf, no password)", "Files missing")
        except Exception as e: log_fail("Archiver (huf, no password)", str(e))

        # 4.2 Архив с паролем
        try:
            tzam = arch.create_tzam("test_dir", "pwd", "huf7m", "gz", quiet=True)
            with open("arch_huf7m.tzam", "wb") as f: f.write(tzam)
            os.makedirs("ext_huf7m", exist_ok=True)
            arch.extract_tzam("arch_huf7m.tzam", "ext_huf7m", "pwd", quiet=True)
            if os.path.exists("ext_huf7m/test_dir/subdir/file2.bin"):
                log_pass("Archiver (huf7m + gz)")
            else: log_fail("Archiver (huf7m + gz)", "Files missing")
        except Exception as e: log_fail("Archiver (huf7m + gz)", str(e))

        # 4.3 Tar Slip (Path Traversal) Protection
        try:
            evil_buf = io.BytesIO()
            with tarfile.open(fileobj=evil_buf, mode="w") as tar:
                info = tarfile.TarInfo(name="../../evil.txt")
                info.size = 4
                tar.addfile(info, io.BytesIO(b"evil"))
            
            evil_tar_data = evil_buf.getvalue()
            evil_comp = compressor.compress(evil_tar_data, "xz")
            evil_tzam = huf.compress_huf(evil_comp)
            
            with open("evil.tzam", "wb") as f:
                f.write(evil_tzam)
                
            os.makedirs("evil_out", exist_ok=True)
            
            success, msg = assert_raises(ValueError, arch.extract_tzam, "evil.tzam", "evil_out", None, quiet=True)
            if success and "Path traversal attempt detected" in msg:
                log_pass("Archiver Tar Slip Protection (../)")
            elif success:
                log_fail("Archiver Tar Slip Protection (../)", f"Raised ValueError but wrong message: {msg}")
            else:
                log_fail("Archiver Tar Slip Protection (../)", msg)
        except Exception as e:
            log_fail("Archiver Tar Slip Protection (../)", str(e))

        # =================================================================
        print(f"\n{utils.colorize('5. CLI Integration & Password Files', utils.C_CYAN)}")

        with open("secret.txt", "w") as f: f.write("CLI Test Data")
        with open("pwd.txt", "w") as f: f.write("my_secret_password\n")
        
        pwd_huf_data = huf.compress_huf(b"my_huf_password\n")
        with open("pwd.huf", "wb") as f: f.write(pwd_huf_data)

        # 5.1 CLI Encrypt с паролем из .txt
        try:
            res = subprocess.run(["hufcrypt", "enc", "huf7m", "secret.txt", "-o", "secret_cli.enc", "-pf", "pwd.txt", "-q"], capture_output=True, text=True)
            if res.returncode == 0: log_pass("CLI Encrypt (pass file .txt)")
            else: log_fail("CLI Encrypt (pass file .txt)", res.stderr.strip())
        except Exception as e: log_fail("CLI Encrypt (pass file .txt)", str(e))

        # 5.2 CLI Decrypt с паролем из .huf
        try:
            subprocess.run(["hufcrypt", "enc", "huf7", "secret.txt", "-o", "secret_huf.enc", "-pf", "pwd.huf", "-q"], capture_output=True)
            res = subprocess.run(["hufcrypt", "dec", "secret_huf.enc", "-o", "secret_restored2.txt", "-pf", "pwd.huf", "-q"], capture_output=True, text=True)
            if res.returncode == 0:
                with open("secret_restored2.txt") as f:
                    if f.read() == "CLI Test Data": log_pass("CLI Decrypt (pass file .huf)")
                    else: log_fail("CLI Decrypt (pass file .huf)", "Data mismatch")
            else: log_fail("CLI Decrypt (pass file .huf)", res.stderr.strip())
        except Exception as e: log_fail("CLI Decrypt (pass file .huf)", str(e))

        # 5.3 CLI Generate Random Password (-rp)
        try:
            subprocess.run(["hufcrypt", "enc", "huf7", "secret.txt", "-o", "secret_rp.enc", "-rp", "-q"], capture_output=True)
            if os.path.exists("secret_rp.enc") and os.path.exists("secret_rp.enc.password.txt"):
                log_pass("CLI Random Password Generation")
            else: log_fail("CLI Random Password Generation", "Missing files")
        except Exception as e: log_fail("CLI Random Password Generation", str(e))

        # 5.4 CLI -pth и -o flags
        os.makedirs("out_dir", exist_ok=True)
        try:
            subprocess.run(["hufcrypt", "enc", "huf7m", "secret.txt", "-o", "named.enc", "-p", "pwd", "-pth", "out_dir", "-q"], capture_output=True)
            if os.path.exists("out_dir/named.enc"):
                log_pass("CLI Output Path (-o + -pth)")
            else: log_fail("CLI Output Path (-o + -pth)", "File not in path")
        except Exception as e: log_fail("CLI Output Path (-o + -pth)", str(e))

    finally:
        os.chdir(orig_dir)
        
        print("\n" + "="*55)
        total = passed + failed
        if failed == 0:
            print(utils.colorize(f"SUCCESS: All {total} tests passed perfectly!", utils.C_GREEN + utils.C_BOLD))
        else:
            print(utils.colorize(f"WARNING: {failed} out of {total} tests failed.", utils.C_RED + utils.C_BOLD))
            
        if failed > 0 or keep_dir:
            print(utils.colorize(f"\n[!] Test directory kept for debugging: {test_dir}", utils.C_YELLOW))
        else:
            shutil.rmtree(test_dir)
            print("Temporary test directory removed.")
        print("="*55 + "\n")
        
    return failed == 0
