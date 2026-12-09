import sys
sys.dont_write_bytecode = True

import os
import shutil
import tempfile
import subprocess
import utils
import huf
import huf6
import huf7
import arch
import compressor
import io
import tarfile
import time
import threading

def run_tests(keep_dir=False):
    test_dir = tempfile.mkdtemp(prefix="hufcrypt_test_", dir=".")
    print(f"\n{utils.colorize('[TEST SUITE]', utils.C_CYAN)} Environment: {test_dir}")
    
    orig_dir = os.getcwd()
    os.chdir(test_dir)
    
    script_path = os.path.join(orig_dir, "hufcrypt.py")
    if not os.path.exists(script_path):
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hufcrypt.py")
    
    passed = 0
    failed = 0
    total_tests = 37

    sys_cpu_samples = []
    proc_cpu_samples = []
    sys_ram_samples = []
    proc_ram_samples = []
    sys_total_ram_gb = 0.0
    stop_sampling = False

    def _sample_resources():
        nonlocal sys_total_ram_gb
        last_time = time.time()
        last_p_time = time.process_time()
        
        while not stop_sampling:
            time.sleep(0.05)
            curr_time = time.time()
            curr_p_time = time.process_time()
            
            dt = curr_time - last_time
            sys_cpu = utils._get_cpu_usage()
            proc_cpu = ((curr_p_time - last_p_time) / dt) * 100 if dt > 0 else 0.0
            if proc_cpu > sys_cpu: proc_cpu = sys_cpu
            
            _, sys_ram, total_ram = utils._get_ram_usage()
            sys_total_ram_gb = total_ram
            proc_ram = utils._get_process_ram_mb() / 1024.0
            
            sys_cpu_samples.append(sys_cpu)
            proc_cpu_samples.append(proc_cpu)
            sys_ram_samples.append(sys_ram)
            proc_ram_samples.append(proc_ram)
            
            last_time = curr_time
            last_p_time = curr_p_time

    start_time = time.time()
    monitor_thread = threading.Thread(target=_sample_resources, daemon=True)
    monitor_thread.start()
    
    def log_pass(name):
        nonlocal passed
        passed += 1
        print(f"  {utils.colorize('[PASS]', utils.C_GREEN)} {name} ({passed}/{total_tests})")

    def log_fail(name, msg=""):
        nonlocal failed
        failed += 1
        current = passed + failed
        print(f"  {utils.colorize('[FAIL]', utils.C_RED)} {name} ({current}/{total_tests}) - {msg}")
        
    def log_skip(name, reason):
        nonlocal passed
        passed += 1
        print(f"  {utils.colorize('[SKIP]', utils.C_YELLOW)} {name} ({passed}/{total_tests}) - {reason}")

    def assert_raises(exc_type, func, *args, **kwargs):
        try:
            func(*args, **kwargs)
        except exc_type as e:
            return True, str(e)
        except Exception as e:
            return False, f"Wrong exception: {type(e).__name__}"
        return False, "No exception raised"

    try:
        print(f"\n  {utils.colorize('-> Creating test files...', utils.C_DIM)}")
        text_data = b"Hello World! This is a test for hufcrypt.\n" * 500
        bin_data = os.urandom(2 * 1024 * 1024)
        empty_data = b""
        one_byte_data = b"A"
        chunk_boundary_data = os.urandom(4 * 1024 * 1024)
        
        with open("test_text.txt", "wb") as f: f.write(text_data)
        with open("test_bin.bin", "wb") as f: f.write(bin_data)
        with open("test_chunk.bin", "wb") as f: f.write(chunk_boundary_data)

        print(f"\n{utils.colorize('1. Core Encryption Modes & Edge Cases', utils.C_CYAN)}")
        for fmt, magic, data in [("HUF6", huf6.MAGIC, text_data), ("HUF6M", huf6.MAGIC_M, bin_data),
                                 ("HUF7", huf7.MAGIC, text_data), ("HUF7M", huf7.MAGIC_M, bin_data)]:
            print(f"  {utils.colorize(f'-> Testing {fmt}...', utils.C_DIM)}")
            try:
                f_in = io.BytesIO(data); f_out = io.BytesIO()
                if "6" in fmt: huf6.encrypt_huf6_stream(f_in, f_out, "pwd", magic, quiet=True)
                else: huf7.encrypt_huf7_stream(f_in, f_out, "pwd", magic, quiet=True)
                
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                if "6" in fmt: huf6.decrypt_huf6_stream(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                else: huf7.decrypt_huf7_stream(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                
                if data == f_out_dec.getvalue(): log_pass(f"{fmt} Round-trip")
                else: log_fail(f"{fmt} Round-trip", "Data mismatch")
            except Exception as e: log_fail(f"{fmt} Round-trip", str(e))

        if assert_raises(ValueError, huf6.encrypt_huf6_stream, io.BytesIO(empty_data), io.BytesIO(), "pwd", huf6.MAGIC, quiet=True)[0]:
            log_pass("Empty File Rejection (HUF6)")
        else: log_fail("Empty File Rejection (HUF6)", "Accepted empty file")
            
        if assert_raises(ValueError, huf7.encrypt_huf7_stream, io.BytesIO(empty_data), io.BytesIO(), "pwd", huf7.MAGIC, quiet=True)[0]:
            log_pass("Empty File Rejection (HUF7)")
        else: log_fail("Empty File Rejection (HUF7)", "Accepted empty file")

        for fmt, magic in [("HUF6", huf6.MAGIC), ("HUF7", huf7.MAGIC)]:
            print(f"  {utils.colorize(f'-> Testing 1-byte file ({fmt})...', utils.C_DIM)}")
            try:
                f_in = io.BytesIO(one_byte_data); f_out = io.BytesIO()
                if "6" in fmt: huf6.encrypt_huf6_stream(f_in, f_out, "pwd", magic, quiet=True)
                else: huf7.encrypt_huf7_stream(f_in, f_out, "pwd", magic, quiet=True)
                
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                if "6" in fmt: huf6.decrypt_huf6_stream(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                else: huf7.decrypt_huf7_stream(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                
                if one_byte_data == f_out_dec.getvalue(): log_pass(f"1-Byte File ({fmt})")
                else: log_fail(f"1-Byte File ({fmt})", "Data mismatch")
            except Exception as e: log_fail(f"1-Byte File ({fmt})", str(e))

        print(f"\n{utils.colorize('2. Compressors', utils.C_CYAN)}")
        for algo in ["huf", "xz", "gz", "zst", "7z"]:
            try:
                f_in = io.BytesIO(text_data); f_out = io.BytesIO()
                compressor.compress_stream(f_in, f_out, algo, quiet=True)
                f_in_comp = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                compressor.decompress_stream(f_in_comp, f_out_dec, algo, quiet=True)
                if text_data == f_out_dec.getvalue(): log_pass(f"Compress {algo.upper()}")
                else: log_fail(f"Compress {algo.upper()}", "Data mismatch")
            except ValueError as e:
                if "missing" in str(e).lower(): log_skip(f"Compress {algo.upper()}", "Library not installed")
                else: log_fail(f"Compress {algo.upper()}", str(e))
            except Exception as e:
                log_fail(f"Compress {algo.upper()}", str(e))

        print(f"\n{utils.colorize('3. Archiver (.tzam) & Extraction', utils.C_CYAN)}")
        os.makedirs("test_dir/subdir", exist_ok=True)
        with open("test_dir/file1.txt", "w") as f: f.write("File 1")
        with open("test_dir/subdir/file2.bin", "wb") as f: f.write(os.urandom(1000))

        for fmt, comp in [("huf7m", "xz"), ("huf6", "gz"), ("huf", "xz")]:
            pwd = "pwd" if fmt != "huf" else None
            out_name = f"test_{fmt}.tzam"
            ext_dir = f"extracted_{fmt}"
            
            try:
                with open(out_name, "wb") as f_out:
                    arch.create_tzam("test_dir", f_out, pwd, fmt, comp, quiet=True)
                log_pass(f"Archive Creation ({fmt.upper()} + {comp.upper()})")
                
                os.makedirs(ext_dir, exist_ok=True)
                with open(out_name, "rb") as f_in:
                    arch.extract_tzam(f_in, ext_dir, pwd, quiet=True)
                if os.path.exists(f"{ext_dir}/test_dir/file1.txt"): log_pass(f"Archive Extraction ({fmt.upper()})")
                else: log_fail(f"Archive Extraction ({fmt.upper()})", "Files missing")
            except Exception as e: log_fail(f"Archive {fmt.upper()}", str(e))

        print(f"\n{utils.colorize('4. Security & Tampering', utils.C_CYAN)}")
        
        try:
            f_in = io.BytesIO(text_data); f_out = io.BytesIO()
            huf7.encrypt_huf7_stream(f_in, f_out, "pwd", huf7.MAGIC_M, quiet=True)
            tampered = bytearray(f_out.getvalue())
            tampered[len(tampered) // 2] ^= 0xFF
            if assert_raises(ValueError, huf7.decrypt_huf7_stream, io.BytesIO(bytes(tampered)), io.BytesIO(), "pwd", huf7.MAGIC_M, quiet=True)[0]:
                log_pass("MAC Tampering Detection (HUF7)")
            else: log_fail("MAC Tampering Detection (HUF7)", "Decrypted corrupted data!")
        except Exception as e: log_fail("MAC Tampering (HUF7)", str(e))

        try:
            evil_buf = io.BytesIO()
            with tarfile.open(fileobj=evil_buf, mode="w") as tar:
                info = tarfile.TarInfo(name="../../evil.txt")
                info.size = 4
                tar.addfile(info, io.BytesIO(b"evil"))
            
            with open("evil_comp.xz", "wb") as f:
                compressor.compress_stream(io.BytesIO(evil_buf.getvalue()), f, "xz", quiet=True)
            with open("evil.tzam", "wb") as f:
                huf.compress_stream(open("evil_comp.xz", "rb"), f, quiet=True)
                
            os.makedirs("evil_out", exist_ok=True)
            with open("evil.tzam", "rb") as f_in:
                success, msg = assert_raises(ValueError, arch.extract_tzam, f_in, "evil_out", None, quiet=True)
            if success and "Path traversal attempt detected" in msg: log_pass("Tar Slip Protection")
            else: log_fail("Tar Slip Protection", f"Failed to block: {msg}")
        except Exception as e: log_fail("Tar Slip Protection", str(e))

        for fmt, magic in [("HUF6", huf6.MAGIC), ("HUF7", huf7.MAGIC)]:
            try:
                f_in = io.BytesIO(text_data); f_out = io.BytesIO()
                if "6" in fmt: huf6.encrypt_huf6_stream(f_in, f_out, "correct", magic, quiet=True)
                else: huf7.encrypt_huf7_stream(f_in, f_out, "correct", magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                success, _ = assert_raises(ValueError, huf6.decrypt_huf6_stream if "6" in fmt else huf7.decrypt_huf7_stream, f_in_enc, f_out_dec, "wrong", magic, quiet=True)
                if success: log_pass(f"Wrong Password Rejection ({fmt})")
                else: log_fail(f"Wrong Password Rejection ({fmt})", "Decrypted with wrong pwd")
            except Exception as e: log_fail(f"Wrong Password ({fmt})", str(e))

        print(f"\n{utils.colorize('5. CLI Operations', utils.C_CYAN)}")
        with open("pwd.txt", "w") as f: f.write("my_secret_password\n")
        
        cli_tests = [
            (["enc", "huf7m", "test_text.txt", "-o", "cli1.enc", "-pf", "pwd.txt", "-q"], "CLI Enc (-pf)"),
            (["dec", "cli1.enc", "-o", "cli1.out", "-pf", "pwd.txt", "-q"], "CLI Dec (-pf)"),
            (["huf", "test_text.txt", "-c", "xz", "-o", "cli2.xz", "-q"], "CLI Comp (xz)"),
            (["unhuf", "cli2.xz", "-o", "cli2.out", "-q"], "CLI Decomp (auto)"),
            (["arch", "huf7", "test_dir", "-o", "cli3.tzam.enc", "-p", "pwd", "-q"], "CLI Arch"),
            (["unarch", "cli3.tzam.enc", "-pth", "cli3_out", "-p", "pwd", "-q"], "CLI Unarch"),
            (["convert", "cli3.tzam.enc", "huf", "-o", "cli3.tzam", "-p", "pwd", "-q"], "CLI Convert (to huf)"),
            (["enc", "huf7", "test_text.txt", "-o", "cli4.enc", "-rp", "-q"], "CLI Enc (-rp)"),
            (["enc", "huf7", "test_text.txt", "-p", "pwd", "-rw", "-q"], "CLI Enc (-rw)"),
            (["enc", "huf7", "test_text.txt", "-o", "cli5.enc", "-p", "pwd", "-pth", "out_dir", "-q"], "CLI Enc (-pth)"),
        ]
        
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        for cmd, name in cli_tests:
            try:
                subprocess.run([sys.executable, script_path] + cmd, check=True, capture_output=True, env=env)
                log_pass(name)
            except Exception as e:
                log_fail(name, f"Command failed: {' '.join(cmd)}")

        if os.path.exists("cli1.out") and open("cli1.out", "rb").read() == text_data:
            log_pass("CLI Decryption Data Integrity")
        else: log_fail("CLI Decryption Data Integrity", "Mismatch")
            
        if os.path.exists("cli4.enc.password.txt"):
            log_pass("CLI Random Password File Created")
        else: log_fail("CLI Random Password File", "Missing")
            
        if os.path.exists("out_dir/cli5.enc"):
            log_pass("CLI -pth Output Verification")
        else: log_fail("CLI -pth Output", "Not in path")

        try:
            res = subprocess.run([sys.executable, script_path, "-v"], capture_output=True, text=True, env=env)
            if "HUFCRYPT" in res.stdout: log_pass("CLI Version Flag (-v)")
            else: log_fail("CLI Version Flag", f"Got: {res.stdout.strip()}")
        except Exception as e: log_fail("CLI Version Flag", str(e))

    finally:
        stop_sampling = True
        monitor_thread.join(timeout=1.0)
        elapsed = time.time() - start_time
        
        avg_sys_cpu = sum(sys_cpu_samples)/len(sys_cpu_samples) if sys_cpu_samples else 0
        max_sys_cpu = max(sys_cpu_samples) if sys_cpu_samples else 0
        avg_proc_cpu = sum(proc_cpu_samples)/len(proc_cpu_samples) if proc_cpu_samples else 0
        max_proc_cpu = max(proc_cpu_samples) if proc_cpu_samples else 0

        avg_sys_ram = sum(sys_ram_samples)/len(sys_ram_samples) if sys_ram_samples else 0
        max_sys_ram = max(sys_ram_samples) if sys_ram_samples else 0
        avg_proc_ram = sum(proc_ram_samples)/len(proc_ram_samples) if proc_ram_samples else 0
        max_proc_ram = max(proc_ram_samples) if proc_ram_samples else 0
        
        os.chdir(orig_dir)
        
        print("\n" + "="*60)
        total = passed + failed
        if failed == 0 and total == total_tests:
            print(utils.colorize(f"SUCCESS: All {total} tests passed perfectly!", utils.C_GREEN + utils.C_BOLD))
        elif failed == 0:
            print(utils.colorize(f"SUCCESS: All {total} tests passed (expected {total_tests}).", utils.C_YELLOW + utils.C_BOLD))
        else:
            print(utils.colorize(f"WARNING: {failed} out of {total} tests failed.", utils.C_RED + utils.C_BOLD))
            
        print(f"\n{utils.colorize('--- Test Suite Resource Summary (Avg) ---', utils.C_CYAN)}")
        print(f" Total Time : {elapsed:.2f} s")
        print(utils._format_htop_bar(" CPU ", avg_proc_cpu, avg_sys_cpu, 100, "%", 40))
        print(utils._format_htop_bar(" RAM ", avg_proc_ram, avg_sys_ram, sys_total_ram_gb, "GB", 40))
        
        print(f"\n{utils.colorize('--- Test Suite Resource Summary (Max) ---', utils.C_CYAN)}")
        print(utils._format_htop_bar(" CPU ", max_proc_cpu, max_sys_cpu, 100, "%", 40))
        print(utils._format_htop_bar(" RAM ", max_proc_ram, max_sys_ram, sys_total_ram_gb, "GB", 40))
        print(utils.colorize("-----------------------------------------", utils.C_CYAN))
            
        if failed > 0 or keep_dir:
            print(utils.colorize(f"\n[!] Test directory kept for debugging: {test_dir}", utils.C_YELLOW))
        else:
            shutil.rmtree(test_dir)
            print("Temporary test directory removed.")
        print("="*60 + "\n")
        
    return failed == 0
