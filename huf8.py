import os
import sys
import struct
import hashlib
import hmac
import utils
try:
    import zstandard as zstd
except ImportError:
    zstd = None

try:
    from argon2.low_level import hash_secret_raw, Type
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    _HUF8_DEPS_OK = True
    _HUF8_DEPS_ERR = None
except ImportError as _e:
    hash_secret_raw = Type = Cipher = algorithms = modes = HKDF = hashes = None
    _HUF8_DEPS_OK = False
    _HUF8_DEPS_ERR = _e

def _require_deps(need_zstd=False):
    if not _HUF8_DEPS_OK:
        raise ImportError(
            "Missing dependencies for HUF8. Please run: "
            "pip install argon2-cffi cryptography zstandard"
        ) from _HUF8_DEPS_ERR
    if need_zstd and zstd is None:
        raise ImportError(
            "Missing dependency for HUF8PRO (zstandard). Please run: "
            "pip install zstandard"
        )

MAGIC = b"HUF8"
MAGIC_PRO = b"H8PR"
CHUNK_SIZE = 4 * 1024 * 1024
SALT_LEN = 16
TAG_LEN = 32

TIME_COST = 3
MEM_COST = 65536
PARALLELISM = 4

def derive_key(password, salt, time_cost=TIME_COST, memory_cost=MEM_COST, parallelism=PARALLELISM):
    return hash_secret_raw(
        secret=password.encode(),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=32,
        type=Type.ID
    )

def hkdf_expand(master_key, info):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    )
    return hkdf.derive(master_key)

def _wipe_key(key):
    if isinstance(key, bytearray):
        for i in range(len(key)): key[i] = 0
    else:
        key = b'\x00' * len(key)

def encrypt_huf8_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    _require_deps()
    total_size = utils.get_stream_size(in_fileobj)
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    master_key = derive_key(password, salt)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")
    
    commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    nonce = os.urandom(16)

    header = struct.pack(">4s16sIIII32s16s",
        magic_bytes, salt, TIME_COST, MEM_COST, PARALLELISM, 0, commitment, nonce)
    out_fileobj.write(header)

    h = hmac.new(mac_key, header, hashlib.sha256)

    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).encryptor()

    processed = 0
    chunk = first_chunk
    while chunk:
        ciphertext = encryptor.update(chunk)
        out_fileobj.write(ciphertext)
        h.update(ciphertext)
        processed += len(chunk)
        if total_size > 0:
            utils.progress("Encrypting", processed, total_size, quiet)
        chunk = in_fileobj.read(CHUNK_SIZE)

    final = encryptor.finalize()
    if final:
        out_fileobj.write(final)
        h.update(final)

    out_fileobj.write(h.digest())
    utils.progress("Encrypted", 100, 100, quiet)

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def _validate_kdf_params(t_cost, m_cost, par):
    # Prevent resource-exhaustion DoS from attacker-controlled header params.
    if not (1 <= t_cost <= 10):
        raise ValueError("Invalid KDF parameters")
    if not (8 * 1024 <= m_cost <= 1024 * 1024):  # KiB, 8 MiB .. 1 GiB
        raise ValueError("Invalid KDF parameters")
    if not (1 <= par <= 8):
        raise ValueError("Invalid KDF parameters")


def decrypt_huf8_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    _require_deps()
    header = in_fileobj.read(84)
    if len(header) < 84:
        raise ValueError("Truncated file")

    magic, salt, t_cost, m_cost, par, _, commitment, nonce = struct.unpack(">4s16sIIII32s16s", header)
    if magic != magic_bytes:
        raise ValueError("Invalid signature")
    _validate_kdf_params(t_cost, m_cost, par)

    master_key = derive_key(password, salt, t_cost, m_cost, par)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")

    expected_commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    if not hmac.compare_digest(expected_commitment, commitment):
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Key commitment mismatch (wrong password or tampered file)")

    in_fileobj.seek(0, 2)
    total_size = in_fileobj.tell()
    if total_size < 84 + TAG_LEN:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("File too short")
    cipher_size = total_size - 84 - TAG_LEN
    if cipher_size <= 0:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Invalid file (empty payload)")

    in_fileobj.seek(total_size - TAG_LEN)
    tag = in_fileobj.read(TAG_LEN)
    if len(tag) != TAG_LEN:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Truncated file")

    # Pass 1: verify HMAC before writing plaintext.
    in_fileobj.seek(84)
    remaining = total_size - 84 - TAG_LEN
    h = hmac.new(mac_key, header, hashlib.sha256)
    while remaining > 0:
        chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
            raise ValueError("Truncated file")
        h.update(chunk)
        remaining -= len(chunk)

    if not hmac.compare_digest(h.digest(), tag):
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Authentication failed (HMAC mismatch)")

    # Reject trailing data after tag.
    in_fileobj.seek(total_size - TAG_LEN)
    _ = in_fileobj.read(TAG_LEN)
    extra = in_fileobj.read(1)
    if extra:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Invalid file structure (trailing data)")

    # Pass 2: decrypt after authentication.
    in_fileobj.seek(84)
    remaining = total_size - 84 - TAG_LEN
    processed = 0
    decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).decryptor()
    while remaining > 0:
        chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
            raise ValueError("Truncated file")
        out_fileobj.write(decryptor.update(chunk))
        remaining -= len(chunk)
        processed += len(chunk)
        utils.progress("Decrypting", processed, cipher_size, quiet)
    final = decryptor.finalize()
    if final:
        out_fileobj.write(final)
    utils.progress("Decrypted", 100, 100, quiet)

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def encrypt_huf8pro_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    _require_deps(need_zstd=True)
    total_size = utils.get_stream_size(in_fileobj)
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    master_key = derive_key(password, salt)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")
    
    commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    nonce = os.urandom(16)

    header = struct.pack(">4s16sIIII32s16s",
        magic_bytes, salt, TIME_COST, MEM_COST, PARALLELISM, 0, commitment, nonce)
    out_fileobj.write(header)

    h_mac = hmac.new(mac_key, header, hashlib.sha256)

    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).encryptor()

    cctx = zstd.ZstdCompressor(level=3)
    compressor = cctx.compressobj()

    processed = 0
    chunk = first_chunk
    while chunk:
        comp_chunk = compressor.compress(chunk)
        if comp_chunk:
            ciphertext = encryptor.update(comp_chunk)
            out_fileobj.write(ciphertext)
            h_mac.update(ciphertext)
        processed += len(chunk)
        if total_size > 0:
            utils.progress("Encrypting", processed, total_size, quiet)
        chunk = in_fileobj.read(CHUNK_SIZE)

    comp_flush = compressor.flush()
    if comp_flush:
        ciphertext = encryptor.update(comp_flush)
        out_fileobj.write(ciphertext)
        h_mac.update(ciphertext)

    final = encryptor.finalize()
    if final:
        out_fileobj.write(final)
        h_mac.update(final)

    out_fileobj.write(h_mac.digest())
    utils.progress("Encrypted", 100, 100, quiet)

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def decrypt_huf8pro_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    _require_deps(need_zstd=True)
    header = in_fileobj.read(84)
    if len(header) < 84:
        raise ValueError("Truncated file")

    magic, salt, t_cost, m_cost, par, _, commitment, nonce = struct.unpack(">4s16sIIII32s16s", header)
    if magic != magic_bytes:
        raise ValueError("Invalid signature")
    _validate_kdf_params(t_cost, m_cost, par)

    master_key = derive_key(password, salt, t_cost, m_cost, par)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")

    expected_commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    if not hmac.compare_digest(expected_commitment, commitment):
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Key commitment mismatch (wrong password or tampered file)")

    in_fileobj.seek(0, 2)
    total_size = in_fileobj.tell()
    if total_size < 84 + TAG_LEN:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("File too short")
    cipher_size = total_size - 84 - TAG_LEN
    if cipher_size <= 0:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Invalid file (empty payload)")

    in_fileobj.seek(total_size - TAG_LEN)
    tag = in_fileobj.read(TAG_LEN)
    if len(tag) != TAG_LEN:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Truncated file")

    # Pass 1: verify HMAC before writing plaintext.
    in_fileobj.seek(84)
    remaining = total_size - 84 - TAG_LEN
    h_mac = hmac.new(mac_key, header, hashlib.sha256)
    while remaining > 0:
        chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
            raise ValueError("Truncated file")
        h_mac.update(chunk)
        remaining -= len(chunk)

    if not hmac.compare_digest(h_mac.digest(), tag):
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Authentication failed (HMAC mismatch)")

    # Reject trailing data after tag.
    in_fileobj.seek(total_size - TAG_LEN)
    _ = in_fileobj.read(TAG_LEN)
    extra = in_fileobj.read(1)
    if extra:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Invalid file structure (trailing data)")

    # Pass 2: decrypt + decompress after authentication.
    in_fileobj.seek(84)
    remaining = total_size - 84 - TAG_LEN
    processed = 0
    decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).decryptor()
    dctx = zstd.ZstdDecompressor()
    decompressor = dctx.decompressobj()

    try:
        while remaining > 0:
            chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                raise ValueError("Truncated file")
            decrypted_chunk = decryptor.update(chunk)
            if decrypted_chunk:
                out = decompressor.decompress(decrypted_chunk)
                if out:
                    out_fileobj.write(out)
            remaining -= len(chunk)
            processed += len(chunk)
            utils.progress("Decrypting", processed, cipher_size, quiet)

        final_decrypted = decryptor.finalize()
        if final_decrypted:
            out = decompressor.decompress(final_decrypted)
            if out:
                out_fileobj.write(out)
        tail = decompressor.flush()
        if tail:
            out_fileobj.write(tail)
        utils.progress("Decrypted", 100, 100, quiet)
    except ValueError:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise
    except Exception as e:
        _wipe_key(master_key); _wipe_key(aes_key); _wipe_key(mac_key)
        raise ValueError("Invalid compressed payload") from e

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)
