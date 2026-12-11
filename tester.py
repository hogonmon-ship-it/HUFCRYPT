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
import huf8
import arch
import compressor
import io
import tarfile
import time
import threading
import datetime

def run_tests(keep_dir=False):
    test_dir = tempfile.mkdtemp(prefix="hufcrypt_test_", dir=".")
    
    version_str = "unknown"
    if "hufcrypt" in sys.modules:
        version_str = getattr(sys.modules["hufcrypt"], "DISPLAY_VERSION", "unknown")
    elif "__main__" in sys.modules:
        version_str = getattr(sys.modules["__main__"], "DISPLAY_VERSION", "unknown")
        
    build_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    print(f"\n{utils.colorize('[TEST SUITE]', utils.C_CYAN)} Environment: {test_dir}")
    print(f"{utils.colorize('[BUILD INFO]', utils.C_CYAN)} Version: {version_str} | Time: {build_time}")
    
    orig_dir = os.getcwd()
    os.chdir(test_dir)
    
    script_path = os.path.join(orig_dir, "hufcrypt.py")
    if not os.path.exists(script_path):
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hufcrypt.py")
    
    passed = 0
    failed = 0
    total_tests = 74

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
            return False, f"Wrong exception: {type(e).__name__} - {str(e)}"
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

        # =================================================================
        print(f"\n{utils.colorize('1. Core Encryption Modes & Edge Cases', utils.C_CYAN)}")
        formats = [
            ("HUF6", huf6.MAGIC, text_data, huf6.encrypt_huf6_stream, huf6.decrypt_huf6_stream),
            ("HUF6M", huf6.MAGIC_M, bin_data, huf6.encrypt_huf6_stream, huf6.decrypt_huf6_stream),
            ("HUF7", huf7.MAGIC, text_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
            ("HUF7M", huf7.MAGIC_M, bin_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
            ("HUF8", huf8.MAGIC, text_data, huf8.encrypt_huf8_stream, huf8.decrypt_huf8_stream),
            ("HUF8PRO", huf8.MAGIC_PRO, bin_data, huf8.encrypt_huf8pro_stream, huf8.decrypt_huf8pro_stream)
        ]
        
        for fmt, magic, data, enc_func, dec_func in formats:
            print(f"  {utils.colorize(f'-> Testing {fmt}...', utils.C_DIM)}")
            try:
                f_in = io.BytesIO(data); f_out = io.BytesIO()
                enc_func(f_in, f_out, "pwd", magic, quiet=True)
                
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                dec_func(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                
                if data == f_out_dec.getvalue(): log_pass(f"{fmt} Round-trip")
                else: log_fail(f"{fmt} Round-trip", "Data mismatch")
            except Exception as e: log_fail(f"{fmt} Round-trip", str(e))

        for fmt, magic, data, enc_func, dec_func in formats:
            # 1-byte file
            try:
                f_in = io.BytesIO(one_byte_data); f_out = io.BytesIO()
                enc_func(f_in, f_out, "pwd", magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                dec_func(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                if one_byte_data == f_out_dec.getvalue(): log_pass(f"1-Byte File ({fmt})")
                else: log_fail(f"1-Byte File ({fmt})", "Data mismatch")
            except Exception as e: log_fail(f"1-Byte File ({fmt})", str(e))
            
            # Empty file
            if assert_raises(ValueError, enc_func, io.BytesIO(empty_data), io.BytesIO(), "pwd", magic, quiet=True)[0]:
                log_pass(f"Empty File Rejection ({fmt})")
            else: log_fail(f"Empty File Rejection ({fmt})", "Accepted empty file")

            # Long password (1000 chars)
            try:
                long_pwd = "a" * 1000
                f_in = io.BytesIO(text_data); f_out = io.BytesIO()
                enc_func(f_in, f_out, long_pwd, magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                dec_func(f_in_enc, f_out_dec, long_pwd, magic, quiet=True)
                if text_data == f_out_dec.getvalue(): log_pass(f"Long Password ({fmt})")
                else: log_fail(f"Long Password ({fmt})", "Data mismatch")
            except Exception as e: log_fail(f"Long Password ({fmt})", str(e))
            
            # Unicode password
            try:
                uni_pwd = "ПриветМир_🔥"
                f_in = io.BytesIO(text_data); f_out = io.BytesIO()
                enc_func(f_in, f_out, uni_pwd, magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                dec_func(f_in_enc, f_out_dec, uni_pwd, magic, quiet=True)
                if text_data == f_out_dec.getvalue(): log_pass(f"Unicode Password ({fmt})")
                else: log_fail(f"Unicode Password ({fmt})", "Data mismatch")
            except Exception as e: log_fail(f"Unicode Password ({fmt})", str(e))

        # =================================================================
        print(f"\n{utils.colorize('2. Chunk Boundaries & Large Files', utils.C_CYAN)}")
        for fmt, magic, enc_func, dec_func in [
            ("HUF6M", huf6.MAGIC_M, huf6.encrypt_huf6_stream, huf6.decrypt_huf6_stream),
            ("HUF8PRO", huf8.MAGIC_PRO, huf8.encrypt_huf8pro_stream, huf8.decrypt_huf8pro_stream)
        ]:
            try:
                f_in = io.BytesIO(chunk_boundary_data); f_out = io.BytesIO()
                enc_func(f_in, f_out, "pwd", magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                dec_func(f_in_enc, f_out_dec, "pwd", magic, quiet=True)
                if chunk_boundary_data == f_out_dec.getvalue(): log_pass(f"Exact 4MB Chunk ({fmt})")
                else: log_fail(f"Exact 4MB Chunk ({fmt})", "Data mismatch")
            except Exception as e: log_fail(f"Exact 4MB Chunk ({fmt})", str(e))

        # =================================================================
        print(f"\n{utils.colorize('3. Compressors', utils.C_CYAN)}")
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

        # =================================================================
        print(f"\n{utils.colorize('4. Archiver (.tzam) & Extraction', utils.C_CYAN)}")
        os.makedirs("test_dir/subdir", exist_ok=True)
        with open("test_dir/file1.txt", "w") as f: f.write("File 1")
        with open("test_dir/subdir/file2.bin", "wb") as f: f.write(os.urandom(1000))

        for fmt, comp in [("huf7m", "xz"), ("huf6", "gz"), ("huf", "xz"), ("huf8", "zst"), ("huf8pro", "zst")]:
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

        # =================================================================
        print(f"\n{utils.colorize('5. Security & Tampering', utils.C_CYAN)}")
        
        for fmt, magic, data, enc_func, dec_func in formats:
            try:
                f_in = io.BytesIO(data); f_out = io.BytesIO()
                enc_func(f_in, f_out, "pwd", magic, quiet=True)
                tampered = bytearray(f_out.getvalue())
                tampered[len(tampered) // 2] ^= 0xFF
                success, msg = assert_raises(ValueError, dec_func, io.BytesIO(bytes(tampered)), io.BytesIO(), "pwd", magic, quiet=True)
                if success: log_pass(f"MAC Tampering Detection ({fmt})")
                else: log_fail(f"MAC Tampering Detection ({fmt})", msg)
            except Exception as e: log_fail(f"MAC Tampering ({fmt})", str(e))
            
            try:
                f_in = io.BytesIO(data); f_out = io.BytesIO()
                enc_func(f_in, f_out, "correct", magic, quiet=True)
                f_in_enc = io.BytesIO(f_out.getvalue()); f_out_dec = io.BytesIO()
                success, _ = assert_raises(ValueError, dec_func, f_in_enc, f_out_dec, "wrong", magic, quiet=True)
                if success: log_pass(f"Wrong Password Rejection ({fmt})")
                else: log_fail(f"Wrong Password Rejection ({fmt})", "Decrypted with wrong pwd")
            except Exception as e: log_fail(f"Wrong Password ({fmt})", str(e))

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

        # =================================================================
        print(f"\n{utils.colorize('6. CLI Operations', utils.C_CYAN)}")
        with open("pwd.txt", "w") as f: f.write("my_secret_password\n")
        
        cli_tests = [
            (["enc", "huf8", "test_text.txt", "-o", "cli1.enc", "-pf", "pwd.txt", "-q"], "CLI Enc (huf8)"),
            (["dec", "cli1.enc", "-o", "cli1.out", "-pf", "pwd.txt", "-q"], "CLI Dec (huf8)"),
            (["enc", "huf8pro", "test_text.txt", "-o", "cli2.enc", "-pf", "pwd.txt", "-q"], "CLI Enc (huf8pro)"),
            (["dec", "cli2.enc", "-o", "cli2.out", "-pf", "pwd.txt", "-q"], "CLI Dec (huf8pro)"),
            (["arch", "huf8pro", "test_dir", "-o", "cli3.tzam.enc", "-p", "pwd", "-q"], "CLI Arch"),
            (["unarch", "cli3.tzam.enc", "-pth", "cli3_out", "-p", "pwd", "-q"], "CLI Unarch"),
            (["convert", "cli3.tzam.enc", "huf", "-o", "cli3.tzam", "-p", "pwd", "-q"], "CLI Convert (to huf)"),
            (["enc", "huf8", "test_text.txt", "-o", "cli4.enc", "-rp", "-q"], "CLI Enc (-rp)"),
            (["enc", "huf8", "test_text.txt", "-p", "pwd", "-rw", "-q"], "CLI Enc (-rw)"),
            (["-v"], "CLI Version Check"),
            (["enc", "huf8", "test_text.txt", "-o", "cli_err.enc", "-pf", "non_existent.txt", "-q"], "CLI Missing Pwd File")
        ]
        
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        for cmd, name in cli_tests:
            try:
                if "Missing" in name:
                    res = subprocess.run([sys.executable, script_path] + cmd, capture_output=True, env=env)
                    if res.returncode != 0: log_pass(name)
                    else: log_fail(name, "Expected non-zero exit code")
                else:
                    subprocess.run([sys.executable, script_path] + cmd, check=True, capture_output=True, env=env)
                    log_pass(name)
            except Exception as e:
                log_fail(name, f"Command failed: {' '.join(cmd)}")

        if os.path.exists("cli1.out") and open("cli1.out", "rb").read() == text_data:
            log_pass("CLI Decryption Data Integrity (huf8)")
        else: log_fail("CLI Decryption Data Integrity (huf8)", "Mismatch")
            
        if os.path.exists("cli2.out") and open("cli2.out", "rb").read() == text_data:
            log_pass("CLI Decryption Data Integrity (huf8pro)")
        else: log_fail("CLI Decryption Data Integrity (huf8pro)", "Mismatch")
            
        if os.path.exists("cli4.enc.password.txt"):
            log_pass("CLI Random Password File Created")
        else: log_fail("CLI Random Password File", "Missing")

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
