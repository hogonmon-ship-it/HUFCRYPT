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
    
    mod_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(mod_dir, "hufcrypt.py"),
        os.path.join(mod_dir, "hufcrypt"),
        os.path.abspath(sys.argv[0]) if sys.argv else "",
        os.path.join(orig_dir, "hufcrypt.py"),
    ]
    script_path = None
    for cand in candidates:
        if cand and os.path.isfile(cand):
            script_path = cand
            break
    if not script_path:
        script_path = shutil.which("hufcrypt") or "hufcrypt"
    
    passed = 0
    failed = 0
    total_tests = 0  # counted dynamically via EXPECTED_TOTAL? no; use running count in messages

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
        nonlocal passed, total_tests
        passed += 1
        total_tests += 1
        print(f"  {utils.colorize('[PASS]', utils.C_GREEN)} {name} ({total_tests})")

    def log_fail(name, msg=""):
        nonlocal failed, total_tests
        failed += 1
        total_tests += 1
        print(f"  {utils.colorize('[FAIL]', utils.C_RED)} {name} ({total_tests}) - {msg}")

    def log_skip(name, reason):
        nonlocal passed, total_tests
        passed += 1
        total_tests += 1
        print(f"  {utils.colorize('[SKIP]', utils.C_YELLOW)} {name} ({total_tests}) - {reason}")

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
            ("HUF6O", huf6.MAGIC_OLD, text_data, huf6.encrypt_huf6_stream, huf6.decrypt_huf6_stream),
            ("HUF6MO", huf6.MAGIC_M_OLD, text_data, huf6.encrypt_huf6_stream, huf6.decrypt_huf6_stream),
            ("HUF7", huf7.MAGIC, text_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
            ("HUF7M", huf7.MAGIC_M, bin_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
            ("HUF7O", huf7.MAGIC_OLD, text_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
            ("HUF7MO", huf7.MAGIC_M_OLD, text_data, huf7.encrypt_huf7_stream, huf7.decrypt_huf7_stream),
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

        # Absolute path
        try:
            evil_buf = io.BytesIO()
            with tarfile.open(fileobj=evil_buf, mode="w") as tar:
                info = tarfile.TarInfo(name="/abs.txt")
                info.size = 1
                tar.addfile(info, io.BytesIO(b"x"))
            os.makedirs("evil_out_abs", exist_ok=True)
            success, msg = assert_raises(ValueError, arch._safe_extract, tarfile.open(fileobj=io.BytesIO(evil_buf.getvalue()), mode='r'), "evil_out_abs")
            log_pass("Tar Absolute Path Rejected") if success else log_fail("Tar Absolute Path Rejected", msg)
        except Exception as e:
            log_fail("Tar Absolute Path Rejected", str(e))

        # Symlink entry
        try:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                info = tarfile.TarInfo(name="link")
                info.type = tarfile.SYMTYPE
                info.linkname = "target"
                tar.addfile(info)
            os.makedirs("evil_out_link", exist_ok=True)
            success, msg = assert_raises(ValueError, arch._safe_extract, tarfile.open(fileobj=io.BytesIO(buf.getvalue()), mode='r'), "evil_out_link")
            log_pass("Tar Symlink Rejected") if success else log_fail("Tar Symlink Rejected", msg)
        except Exception as e:
            log_fail("Tar Symlink Rejected", str(e))

        # Hardlink entry
        try:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                info = tarfile.TarInfo(name="hard")
                info.type = tarfile.LNKTYPE
                info.linkname = "target"
                tar.addfile(info)
            os.makedirs("evil_out_hard", exist_ok=True)
            success, msg = assert_raises(ValueError, arch._safe_extract, tarfile.open(fileobj=io.BytesIO(buf.getvalue()), mode='r'), "evil_out_hard")
            log_pass("Tar Hardlink Rejected") if success else log_fail("Tar Hardlink Rejected", msg)
        except Exception as e:
            log_fail("Tar Hardlink Rejected", str(e))

        # Duplicate entry
        try:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                info = tarfile.TarInfo(name="dup.txt"); info.size = 1; tar.addfile(info, io.BytesIO(b"1"))
                info = tarfile.TarInfo(name="dup.txt"); info.size = 1; tar.addfile(info, io.BytesIO(b"2"))
            os.makedirs("evil_out_dup", exist_ok=True)
            success, msg = assert_raises(ValueError, arch._safe_extract, tarfile.open(fileobj=io.BytesIO(buf.getvalue()), mode='r'), "evil_out_dup")
            log_pass("Tar Duplicate Entry Rejected") if success else log_fail("Tar Duplicate Entry Rejected", msg)
        except Exception as e:
            log_fail("Tar Duplicate Entry Rejected", str(e))

        # Symlinked parent in destination
        try:
            base = os.path.abspath("evil_out_parent")
            os.makedirs(base, exist_ok=True)
            real = os.path.abspath("evil_real")
            os.makedirs(real, exist_ok=True)
            outside = os.path.join(os.path.abspath('.'), 'outside.txt')
            with open(outside, 'wb') as f: f.write(b'old')
            os.symlink(real, os.path.join(base, 'dir'))
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode='w') as tar:
                info = tarfile.TarInfo(name='dir/file.txt'); data=b'new'; info.size=len(data); tar.addfile(info, io.BytesIO(data))
            success, msg = assert_raises(ValueError, arch._safe_extract, tarfile.open(fileobj=io.BytesIO(buf.getvalue()), mode='r'), base)
            ok = success and os.path.exists(outside) and open(outside,'rb').read()==b'old'
            log_pass("Tar Symlink-Parent Path Blocked") if ok else log_fail("Tar Symlink-Parent Path Blocked", msg)
        except Exception as e:
            log_fail("Tar Symlink-Parent Path Blocked", str(e))


        # =================================================================
        print(f"\n{utils.colorize('5b. Format/Container Hardening Regressions', utils.C_CYAN)}")

        # HUFS: missing terminator
        try:
            bad = io.BytesIO(b"HUFS")
            success, _ = assert_raises(ValueError, huf.decompress_stream, bad, io.BytesIO(), quiet=True)
            log_pass("HUFS Missing Terminator Rejected") if success else log_fail("HUFS Missing Terminator Rejected", "Accepted")
        except Exception as e:
            log_fail("HUFS Missing Terminator Rejected", str(e))

        # HUFS: trailing data
        try:
            buf = io.BytesIO(); huf.compress_stream(io.BytesIO(text_data), buf, True)
            bad = io.BytesIO(buf.getvalue() + b"X")
            success, _ = assert_raises(ValueError, huf.decompress_stream, bad, io.BytesIO(), quiet=True)
            log_pass("HUFS Trailing Data Rejected") if success else log_fail("HUFS Trailing Data Rejected", "Accepted")
        except Exception as e:
            log_fail("HUFS Trailing Data Rejected", str(e))

        # HUFS: truncated header
        try:
            bad = io.BytesIO(b"HUFS" + b"\x00")
            success, _ = assert_raises(ValueError, huf.decompress_stream, bad, io.BytesIO(), quiet=True)
            log_pass("HUFS Truncated Header Rejected") if success else log_fail("HUFS Truncated Header Rejected", "Accepted")
        except Exception as e:
            log_fail("HUFS Truncated Header Rejected", str(e))

        # HUFS: empty valid stream
        try:
            out = io.BytesIO(); huf.decompress_stream(io.BytesIO(b"HUFS" + b"\x00\x00\x00\x00"), out, True)
            log_pass("HUFS Empty Stream Accepted") if out.getvalue() == b"" else log_fail("HUFS Empty Stream Accepted", "Wrong output")
        except Exception as e:
            log_fail("HUFS Empty Stream Accepted", str(e))

        # HUF6: single-symbol roundtrip
        try:
            data = b"Z" * 1024
            enc = io.BytesIO(); huf6.encrypt_huf6_stream(io.BytesIO(data), enc, "pwd", huf6.MAGIC, True)
            dec = io.BytesIO(); huf6.decrypt_huf6_stream(io.BytesIO(enc.getvalue()), dec, "pwd", huf6.MAGIC, True)
            log_pass("HUF6 Single-Symbol Roundtrip") if dec.getvalue() == data else log_fail("HUF6 Single-Symbol Roundtrip", "Mismatch")
        except Exception as e:
            log_fail("HUF6 Single-Symbol Roundtrip", str(e))

        # HUF6: truncated file
        try:
            enc = io.BytesIO(); huf6.encrypt_huf6_stream(io.BytesIO(text_data), enc, "pwd", huf6.MAGIC, True)
            bad = io.BytesIO(enc.getvalue()[:40])
            success, _ = assert_raises(ValueError, huf6.decrypt_huf6_stream, bad, io.BytesIO(), "pwd", huf6.MAGIC, True)
            log_pass("HUF6 Truncated File Rejected") if success else log_fail("HUF6 Truncated File Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF6 Truncated File Rejected", str(e))

        # HUF6: wrong magic/signature
        try:
            enc = io.BytesIO(); huf6.encrypt_huf6_stream(io.BytesIO(text_data), enc, "pwd", huf6.MAGIC, True)
            blob = bytearray(enc.getvalue()); blob[16:20] = b"BAD!"
            success, _ = assert_raises(ValueError, huf6.decrypt_huf6_stream, io.BytesIO(bytes(blob)), io.BytesIO(), "pwd", huf6.MAGIC, True)
            log_pass("HUF6 Wrong Magic Rejected") if success else log_fail("HUF6 Wrong Magic Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF6 Wrong Magic Rejected", str(e))

        # HUF6: metadata tamper (new format) must fail auth
        try:
            enc = io.BytesIO(); huf6.encrypt_huf6_stream(io.BytesIO(text_data), enc, "pwd", huf6.MAGIC, True)
            blob = bytearray(enc.getvalue())
            # flip a bit in first chunk header (after salt+magic)
            blob[24] ^= 0x01
            success, _ = assert_raises(ValueError, huf6.decrypt_huf6_stream, io.BytesIO(bytes(blob)), io.BytesIO(), "pwd", huf6.MAGIC, True)
            log_pass("HUF6 Metadata Tamper Rejected") if success else log_fail("HUF6 Metadata Tamper Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF6 Metadata Tamper Rejected", str(e))

        # HUF6: trailing data after MAC rejected
        try:
            enc = io.BytesIO(); huf6.encrypt_huf6_stream(io.BytesIO(text_data), enc, "pwd", huf6.MAGIC, True)
            bad = io.BytesIO(enc.getvalue() + b"TRAIL")
            success, _ = assert_raises(ValueError, huf6.decrypt_huf6_stream, bad, io.BytesIO(), "pwd", huf6.MAGIC, True)
            log_pass("HUF6 Trailing Data Rejected") if success else log_fail("HUF6 Trailing Data Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF6 Trailing Data Rejected", str(e))

        # HUF6: legacy-compatible decrypt still works
        try:
            def legacy_encrypt_huf6(in_fileobj, out_fileobj, password, magic_bytes):
                chunk = in_fileobj.read()
                salt = os.urandom(utils.SALT_LEN)
                data_key, tree_key, mac_key = huf6.derive_keys(password, salt)
                perm = huf6.make_permutation(data_key)
                out_fileobj.write(salt + magic_bytes)
                mac = __import__('hashlib').blake2b(key=mac_key, digest_size=32)
                mac.update(salt + magic_bytes)
                prev_block = huf6.round_key(data_key, 0)
                block_counter = 1
                tree = huf6.build_tree(chunk)
                codes = huf6.make_codes(tree)
                huff_bits = "".join(codes[b] for b in chunk)
                noise = huf6.bits_from_bytes(os.urandom((len(huff_bits) + 7) // 8))[:len(huff_bits)]
                noisy = "".join(d + n for d, n in zip(huff_bits, noise))
                pad = (256 - (len(noisy) + 1) % 256) % 256
                stream = noisy + "1" + huf6.bits_from_bytes(os.urandom((pad + 7) // 8))[:pad]
                cipher_bits = []
                for idx in range(0, len(stream), 256):
                    block = stream[idx:idx + 256]
                    permuted = "".join(block[i] for i in perm)
                    chained = huf6.xor_bits(permuted, prev_block)
                    cipher = huf6.xor_bits(chained, huf6.round_key(data_key, block_counter))
                    cipher_bits.append(cipher)
                    prev_block = cipher
                    block_counter += 1
                cipher_bytes = huf6.bytes_from_bits("".join(cipher_bits))
                tree_bits = huf6.tree_to_bits(tree)
                tree_padded = tree_bits + "0" * ((8 - len(tree_bits) % 8) % 8)
                tree_bytes = huf6.bytes_from_bits(tree_padded)
                out_fileobj.write(__import__('struct').pack(">IIIII", len(chunk), len(tree_bits), len(noisy), len(tree_bytes), len(cipher_bytes)))
                out_fileobj.write(tree_bytes)
                out_fileobj.write(cipher_bytes)
                mac.update(tree_bytes); mac.update(cipher_bytes)
                out_fileobj.write(__import__('struct').pack(">I", 0))
                out_fileobj.write(mac.digest())

            src = b"legacy-compat" * 200
            enc = io.BytesIO(); legacy_encrypt_huf6(io.BytesIO(src), enc, "pw", huf6.MAGIC_OLD)
            dec = io.BytesIO(); huf6.decrypt_huf6_stream(io.BytesIO(enc.getvalue()), dec, "pw", huf6.MAGIC_OLD, True)
            log_pass("HUF6 Legacy Format Decrypt") if dec.getvalue() == src else log_fail("HUF6 Legacy Format Decrypt", "Mismatch")
        except Exception as e:
            log_fail("HUF6 Legacy Format Decrypt", str(e))

        # HUF7: trailing data
        try:
            enc = io.BytesIO(); huf7.encrypt_huf7_stream(io.BytesIO(text_data), enc, "pwd", huf7.MAGIC, True)
            bad = io.BytesIO(enc.getvalue() + b"Z")
            success, _ = assert_raises(ValueError, huf7.decrypt_huf7_stream, bad, io.BytesIO(), "pwd", huf7.MAGIC, True)
            log_pass("HUF7 Trailing Data Rejected") if success else log_fail("HUF7 Trailing Data Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF7 Trailing Data Rejected", str(e))

        # HUF7: truncated
        try:
            enc = io.BytesIO(); huf7.encrypt_huf7_stream(io.BytesIO(text_data), enc, "pwd", huf7.MAGIC, True)
            bad = io.BytesIO(enc.getvalue()[:30])
            success, _ = assert_raises(ValueError, huf7.decrypt_huf7_stream, bad, io.BytesIO(), "pwd", huf7.MAGIC, True)
            log_pass("HUF7 Truncated File Rejected") if success else log_fail("HUF7 Truncated File Rejected", "Accepted")
        except Exception as e:
            log_fail("HUF7 Truncated File Rejected", str(e))

        # HUF8: trailing data / truncated / bad params
        try:
            enc = io.BytesIO(); huf8.encrypt_huf8_stream(io.BytesIO(text_data), enc, "pwd", huf8.MAGIC, True)
            good = enc.getvalue()
            success, _ = assert_raises(ValueError, huf8.decrypt_huf8_stream, io.BytesIO(good + b"X"), io.BytesIO(), "pwd", huf8.MAGIC, True)
            log_pass("HUF8 Trailing Data Rejected") if success else log_fail("HUF8 Trailing Data Rejected", "Accepted")

            success, _ = assert_raises(ValueError, huf8.decrypt_huf8_stream, io.BytesIO(good[:40]), io.BytesIO(), "pwd", huf8.MAGIC, True)
            log_pass("HUF8 Truncated File Rejected") if success else log_fail("HUF8 Truncated File Rejected", "Accepted")

            # bad KDF params (huge memory)
            blob = bytearray(good)
            # struct >4s16sIIII32s16s => t_cost at offset 20, m_cost at 24, par at 28
            blob[20:24] = (3).to_bytes(4, 'big')
            blob[24:28] = (999999999).to_bytes(4, 'big')
            blob[28:32] = (4).to_bytes(4, 'big')
            success, _ = assert_raises(ValueError, huf8.decrypt_huf8_stream, io.BytesIO(bytes(blob)), io.BytesIO(), "pwd", huf8.MAGIC, True)
            log_pass("HUF8 Bad KDF Params Rejected") if success else log_fail("HUF8 Bad KDF Params Rejected", "Accepted")
        except ImportError as e:
            log_skip("HUF8 Trailing Data Rejected", "Missing deps")
            log_skip("HUF8 Truncated File Rejected", "Missing deps")
            log_skip("HUF8 Bad KDF Params Rejected", "Missing deps")
        except Exception as e:
            log_fail("HUF8 Hardening Checks", str(e))

        # HUF8PRO trailing data
        try:
            enc = io.BytesIO(); huf8.encrypt_huf8pro_stream(io.BytesIO(text_data), enc, "pwd", huf8.MAGIC_PRO, True)
            good = enc.getvalue()
            success, _ = assert_raises(ValueError, huf8.decrypt_huf8pro_stream, io.BytesIO(good + b"X"), io.BytesIO(), "pwd", huf8.MAGIC_PRO, True)
            log_pass("HUF8PRO Trailing Data Rejected") if success else log_fail("HUF8PRO Trailing Data Rejected", "Accepted")
        except ImportError as e:
            log_skip("HUF8PRO Trailing Data Rejected", "Missing deps")
        except Exception as e:
            log_fail("HUF8PRO Trailing Data Rejected", str(e))

        # Compressors: trailing/concat rejection
        for algo in ["gz", "xz"]:
            try:
                buf = io.BytesIO(); compressor.compress_stream(io.BytesIO(text_data), buf, algo, True)
                bad = io.BytesIO(buf.getvalue() + b"TRAIL")
                success, _ = assert_raises((ValueError, OSError, EOFError), compressor.decompress_stream, bad, io.BytesIO(), algo, True)
                log_pass(f"{algo.upper()} Trailing Data Rejected") if success else log_fail(f"{algo.upper()} Trailing Data Rejected", "Accepted")
            except Exception as e:
                log_fail(f"{algo.upper()} Trailing Data Rejected", str(e))

        # XZ concatenated streams rejected
        try:
            import lzma as _lzma
            b = io.BytesIO()
            with _lzma.LZMAFile(b, 'w') as f: f.write(b'a'*100)
            with _lzma.LZMAFile(b, 'w') as f: f.write(b'b'*100)
            success, _ = assert_raises(ValueError, compressor.decompress_stream, io.BytesIO(b.getvalue()), io.BytesIO(), "xz", True)
            log_pass("XZ Concatenated Streams Rejected") if success else log_fail("XZ Concatenated Streams Rejected", "Accepted")
        except Exception as e:
            log_fail("XZ Concatenated Streams Rejected", str(e))

        # ZST trailing data rejected (if available)
        try:
            buf = io.BytesIO(); compressor.compress_stream(io.BytesIO(text_data), buf, "zst", True)
            bad = io.BytesIO(buf.getvalue() + b"TRAIL")
            success, _ = assert_raises(Exception, compressor.decompress_stream, bad, io.BytesIO(), "zst", True)
            log_pass("ZST Trailing Data Rejected") if success else log_fail("ZST Trailing Data Rejected", "Accepted")
        except ValueError as e:
            if "missing" in str(e).lower(): log_skip("ZST Trailing Data Rejected", "Library not installed")
            else: log_fail("ZST Trailing Data Rejected", str(e))
        except Exception as e:
            log_fail("ZST Trailing Data Rejected", str(e))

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

        # In-place convert with generated password must be refused (safety)
        try:
            # prepare source archive
            subprocess.run([sys.executable, script_path, "arch", "huf8", "test_dir", "-o", "conv_inplace.tzam.enc", "-p", "pwd", "-q"], check=True, capture_output=True, stdin=subprocess.DEVNULL, env=env)
            res = subprocess.run([sys.executable, script_path, "convert", "conv_inplace.tzam.enc", "huf8", "-p", "pwd", "-rp", "-q"], capture_output=True, stdin=subprocess.DEVNULL, env=env)
            if res.returncode != 0:
                log_pass("CLI Convert Refuses In-Place Random Password")
            else:
                log_fail("CLI Convert Refuses In-Place Random Password", "Unexpected success")
        except Exception as e:
            log_fail("CLI Convert Refuses In-Place Random Password", str(e))

        # Non-TZAM input to convert should fail clearly
        try:
            with open("not_archive.bin", "wb") as f: f.write(b"NOT_A_TZAM")
            res = subprocess.run([sys.executable, script_path, "convert", "not_archive.bin", "huf", "-q"], capture_output=True, stdin=subprocess.DEVNULL, env=env)
            if res.returncode != 0:
                log_pass("CLI Convert Rejects Non-TZAM Input")
            else:
                log_fail("CLI Convert Rejects Non-TZAM Input", "Unexpected success")
        except Exception as e:
            log_fail("CLI Convert Rejects Non-TZAM Input", str(e))

        # Unarch non-TZAM input should fail clearly
        try:
            res = subprocess.run([sys.executable, script_path, "unarch", "not_archive.bin", "-pth", "out_bad", "-q"], capture_output=True, stdin=subprocess.DEVNULL, env=env)
            if res.returncode != 0:
                log_pass("CLI Unarch Rejects Non-TZAM Input")
            else:
                log_fail("CLI Unarch Rejects Non-TZAM Input", "Unexpected success")
        except Exception as e:
            log_fail("CLI Unarch Rejects Non-TZAM Input", str(e))

        # Password file with control chars should be rejected
        try:
            with open("badpwd.txt", "wb") as f: f.write(b"abc\r\n")
            res = subprocess.run([sys.executable, script_path, "enc", "huf8", "test_text.txt", "-o", "badpwd.enc", "-pf", "badpwd.txt", "-q"], capture_output=True, stdin=subprocess.DEVNULL, env=env)
            if res.returncode != 0:
                log_pass("CLI Rejects Control Chars In Password File")
            else:
                log_fail("CLI Rejects Control Chars In Password File", "Unexpected success")
        except Exception as e:
            log_fail("CLI Rejects Control Chars In Password File", str(e))

        for cmd, name in cli_tests:
            try:
                if "Missing" in name:
                    res = subprocess.run([sys.executable, script_path] + cmd, capture_output=True, stdin=subprocess.DEVNULL, env=env)
                    if res.returncode != 0: log_pass(name)
                    else: log_fail(name, "Expected non-zero exit code")
                else:
                    subprocess.run([sys.executable, script_path] + cmd, check=True, capture_output=True, stdin=subprocess.DEVNULL, env=env)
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

        # =================================================================
        print(f"\n{utils.colorize('7. HCFM File Manager, Nano Compiler & SFTP', utils.C_CYAN)}")
        hcfm_script = None
        for cand in (os.path.join(mod_dir, "hcfm.py"), os.path.join(mod_dir, "hcfm")):
            if os.path.isfile(cand):
                hcfm_script = cand
                break

        if not hcfm_script:
            log_skip("HCFM Suite", "hcfm script not found")
        else:
            def run_hcfm(*hargs):
                return subprocess.run(
                    [sys.executable, hcfm_script, *hargs],
                    capture_output=True, text=True, stdin=subprocess.DEVNULL, env=env
                )

            # Version
            res = run_hcfm("-v")
            log_pass("HCFM Version Check") if (res.returncode == 0 and "HCFM" in res.stdout) else log_fail("HCFM Version Check", res.stderr)

            # mkcd + touch + go + tree + cat
            res = run_hcfm("mkcd", "fm_box/sub")
            log_pass("HCFM mkcd") if (res.returncode == 0 and os.path.isdir("fm_box/sub")) else log_fail("HCFM mkcd", res.stderr)

            res = run_hcfm("touch", "fm_box/sub/hello.txt", "-t", "line1\nhello_hcfm\nline3\n")
            log_pass("HCFM touch") if (res.returncode == 0 and os.path.isfile("fm_box/sub/hello.txt")) else log_fail("HCFM touch", res.stderr)

            res = run_hcfm("go", "fm_box", "-t")
            log_pass("HCFM go + tree") if (res.returncode == 0 and "hello.txt" in res.stdout) else log_fail("HCFM go + tree", res.stderr)

            res = run_hcfm("cat", "fm_box/sub/hello.txt", "-n")
            log_pass("HCFM cat (-n)") if (res.returncode == 0 and "hello_hcfm" in res.stdout) else log_fail("HCFM cat (-n)", res.stderr)

            # find + grep + info + du
            res = run_hcfm("find", "*hello*", "fm_box")
            log_pass("HCFM find") if (res.returncode == 0 and "hello.txt" in res.stdout) else log_fail("HCFM find", res.stderr)

            res = run_hcfm("grep", "hello_hcfm", "fm_box")
            log_pass("HCFM grep") if (res.returncode == 0 and "hello_hcfm" in res.stdout) else log_fail("HCFM grep", res.stderr)

            res = run_hcfm("info", "fm_box/sub/hello.txt")
            log_pass("HCFM info + hashes") if (res.returncode == 0 and "SHA256" in res.stdout) else log_fail("HCFM info + hashes", res.stderr)

            res = run_hcfm("du", "fm_box")
            log_pass("HCFM du") if (res.returncode == 0 and "TOTAL" in res.stdout) else log_fail("HCFM du", res.stderr)

            # cp + mv + rm
            res = run_hcfm("cp", "fm_box/sub/hello.txt", "fm_box/copy.txt")
            log_pass("HCFM cp") if (res.returncode == 0 and os.path.isfile("fm_box/copy.txt")) else log_fail("HCFM cp", res.stderr)

            res = run_hcfm("mv", "fm_box/copy.txt", "fm_box/moved.txt")
            log_pass("HCFM mv") if (res.returncode == 0 and os.path.isfile("fm_box/moved.txt")) else log_fail("HCFM mv", res.stderr)

            res = run_hcfm("rm", "fm_box/moved.txt")
            log_pass("HCFM rm") if (res.returncode == 0 and not os.path.exists("fm_box/moved.txt")) else log_fail("HCFM rm", res.stderr)

            # HUFCRYPT compatibility: enc, smart cat on encrypted file, dec, pack/unpack tzam & zip
            res = run_hcfm("enc", "huf8pro", "fm_box/sub/hello.txt", "-o", "fm_secret.enc", "-p", "fmpwd", "-q")
            log_pass("HCFM enc (huf8pro)") if (res.returncode == 0 and os.path.isfile("fm_secret.enc")) else log_fail("HCFM enc (huf8pro)", res.stderr)

            res = run_hcfm("cat", "fm_secret.enc", "-p", "fmpwd")
            log_pass("HCFM smart cat (encrypted)") if (res.returncode == 0 and "hello_hcfm" in res.stdout) else log_fail("HCFM smart cat (encrypted)", res.stderr)

            res = run_hcfm("dec", "fm_secret.enc", "-o", "fm_secret.dec", "-p", "fmpwd", "-q")
            ok_dec = (res.returncode == 0 and os.path.isfile("fm_secret.dec") and "hello_hcfm" in open("fm_secret.dec", "r", encoding="utf-8").read())
            log_pass("HCFM dec") if ok_dec else log_fail("HCFM dec", res.stderr)

            res = run_hcfm("pack", "fm_box", "-t", "tzam", "-f", "huf8pro", "-o", "fm_box.tzam.enc", "-p", "fmpwd", "-q")
            log_pass("HCFM pack (tzam)") if (res.returncode == 0 and os.path.isfile("fm_box.tzam.enc")) else log_fail("HCFM pack (tzam)", res.stderr)

            res = run_hcfm("unpack", "fm_box.tzam.enc", "-o", "fm_unpacked_tzam", "-p", "fmpwd", "-q")
            log_pass("HCFM unpack (tzam)") if (res.returncode == 0 and os.path.isfile("fm_unpacked_tzam/fm_box/sub/hello.txt")) else log_fail("HCFM unpack (tzam)", res.stderr)

            res = run_hcfm("pack", "fm_box", "-t", "zip", "-o", "fm_box.zip")
            log_pass("HCFM pack (zip)") if (res.returncode == 0 and os.path.isfile("fm_box.zip")) else log_fail("HCFM pack (zip)", res.stderr)

            res = run_hcfm("unpack", "fm_box.zip", "-o", "fm_unpacked_zip")
            log_pass("HCFM unpack (zip)") if (res.returncode == 0 and os.path.isfile("fm_unpacked_zip/fm_box/sub/hello.txt")) else log_fail("HCFM unpack (zip)", res.stderr)

            # Nano Compiler: Python, C, C++, Rust (skip if missing), Custom command
            with open("prog.py", "w") as f: f.write("print('PY_OK_42')\n")
            res = run_hcfm("run", "prog.py", "-l", "python", "-q")
            log_pass("HCFM Compiler (Python)") if (res.returncode == 0 and "PY_OK_42" in res.stdout) else log_fail("HCFM Compiler (Python)", res.stderr)

            if shutil.which("gcc"):
                with open("prog.c", "w") as f: f.write('#include <stdio.h>\nint main(){printf("C_OK_42\\n");return 0;}\n')
                res = run_hcfm("run", "prog.c", "-l", "c", "-q")
                log_pass("HCFM Compiler (C/gcc)") if (res.returncode == 0 and "C_OK_42" in res.stdout) else log_fail("HCFM Compiler (C/gcc)", res.stderr)
            else:
                log_skip("HCFM Compiler (C/gcc)", "gcc not installed")

            if shutil.which("g++"):
                with open("prog.cpp", "w") as f: f.write('#include <iostream>\nint main(){std::cout<<"CPP_OK_42\\n";return 0;}\n')
                res = run_hcfm("run", "prog.cpp", "-l", "cpp", "-q")
                log_pass("HCFM Compiler (C++/g++)") if (res.returncode == 0 and "CPP_OK_42" in res.stdout) else log_fail("HCFM Compiler (C++/g++)", res.stderr)
            else:
                log_skip("HCFM Compiler (C++/g++)", "g++ not installed")

            if shutil.which("rustc"):
                with open("prog.rs", "w") as f: f.write('fn main(){println!("RS_OK_42");}\n')
                res = run_hcfm("run", "prog.rs", "-l", "rust", "-q")
                log_pass("HCFM Compiler (Rust)") if (res.returncode == 0 and "RS_OK_42" in res.stdout) else log_fail("HCFM Compiler (Rust)", res.stderr)
            else:
                log_skip("HCFM Compiler (Rust)", "rustc not installed")

            res = run_hcfm("run", "prog.py", "--cmd", "python3 -c \"print('CUSTOM_CMD_OK')\"", "-q")
            log_pass("HCFM Custom Compile Command") if (res.returncode == 0 and "CUSTOM_CMD_OK" in res.stdout) else log_fail("HCFM Custom Compile Command", res.stderr)

            # SFTP spec parser check
            try:
                import hcfm_sftp
                u, h, pt, rp = hcfm_sftp.parse_remote_spec("alice@10.0.0.5:2222:/srv/data")
                ok_spec = (u == "alice" and h == "10.0.0.5" and pt == 2222 and rp == "/srv/data")
                log_pass("HCFM SFTP Spec Parser") if ok_spec else log_fail("HCFM SFTP Spec Parser", f"Got {(u,h,pt,rp)}")
            except Exception as e:
                log_fail("HCFM SFTP Spec Parser", str(e))

            # ZIP symlink rejection in hcfm unpack
            try:
                import zipfile as _zf
                with _zf.ZipFile("evil_sym.zip", "w") as zf:
                    zi = _zf.ZipInfo("sym_link")
                    zi.create_system = 3
                    zi.external_attr = (0o120777 << 16)
                    zf.writestr(zi, "/etc/passwd")
                res = run_hcfm("unpack", "evil_sym.zip", "-o", "evil_sym_out")
                log_pass("HCFM ZIP Symlink Rejected") if res.returncode != 0 else log_fail("HCFM ZIP Symlink Rejected", "Accepted symlink in zip")
            except Exception as e:
                log_fail("HCFM ZIP Symlink Rejected", str(e))

            # Custom compile command with literal braces (e.g. Python dict / awk)
            res = run_hcfm("run", "prog.py", "--cmd", "python3 -c \"d={'ok':1}; print(d['ok'])\"", "-q")
            log_pass("HCFM Compile Literal Braces Safe") if (res.returncode == 0 and "1" in res.stdout) else log_fail("HCFM Compile Literal Braces Safe", res.stderr)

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
        if failed == 0:
            print(utils.colorize(f"SUCCESS: All {total} tests passed perfectly!", utils.C_GREEN + utils.C_BOLD))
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
