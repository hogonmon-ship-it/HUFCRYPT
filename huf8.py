import os
import sys
import struct
import hashlib
import hmac
import zstandard as zstd

try:
    from argon2.low_level import hash_secret_raw, Type
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
except ImportError:
    print("Error: Missing dependencies for HUF8. Please run:")
    print("  pip install argon2-cffi cryptography zstandard")
    sys.exit(1)

MAGIC = b"HUF8"
MAGIC_PRO = b"H8PR"
CHUNK_SIZE = 4 * 1024 * 1024
SALT_LEN = 16
TAG_LEN = 32

TIME_COST = 3
MEM_COST = 65536
PARALLELISM = 4

def derive_key(password, salt):
    return hash_secret_raw(
        secret=password.encode(),
        salt=salt,
        time_cost=TIME_COST,
        memory_cost=MEM_COST,
        parallelism=PARALLELISM,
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

    chunk = first_chunk
    while chunk:
        ciphertext = encryptor.update(chunk)
        out_fileobj.write(ciphertext)
        h.update(ciphertext)
        chunk = in_fileobj.read(CHUNK_SIZE)

    out_fileobj.write(h.digest())

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def decrypt_huf8_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    header = in_fileobj.read(84)
    if len(header) < 84:
        raise ValueError("Truncated file")

    magic, salt, t_cost, m_cost, par, _, commitment, nonce = struct.unpack(">4s16sIIII32s16s", header)
    if magic != magic_bytes:
        raise ValueError("Invalid signature")

    master_key = derive_key(password, salt)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")

    expected_commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    if expected_commitment != commitment:
        raise ValueError("Key commitment mismatch (wrong password or tampered file)")

    in_fileobj.seek(0, 2)
    total_size = in_fileobj.tell()
    if total_size < 84 + TAG_LEN:
        raise ValueError("File too short")
        
    in_fileobj.seek(total_size - TAG_LEN)
    tag = in_fileobj.read(TAG_LEN)
    in_fileobj.seek(84)

    remaining = total_size - 84 - TAG_LEN

    h = hmac.new(mac_key, header, hashlib.sha256)

    decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).decryptor()

    while remaining > 0:
        chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk: break
        h.update(chunk)
        out_fileobj.write(decryptor.update(chunk))
        remaining -= len(chunk)

    if not hmac.compare_digest(h.digest(), tag):
        raise ValueError("Authentication failed (HMAC mismatch)")

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def encrypt_huf8pro_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    master_key = derive_key(password, salt)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")
    
    commitment = hashlib.blake2b(aes_key, digest_size=32).digest()

    h = hashlib.blake2b(digest_size=16)
    h.update(first_chunk)
    while chunk := in_fileobj.read(CHUNK_SIZE):
        h.update(chunk)
    nonce = h.digest()

    in_fileobj.seek(0)

    header = struct.pack(">4s16sIIII32s16s",
        magic_bytes, salt, TIME_COST, MEM_COST, PARALLELISM, 0, commitment, nonce)
    out_fileobj.write(header)

    h_mac = hmac.new(mac_key, header, hashlib.sha256)

    encryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).encryptor()

    cctx = zstd.ZstdCompressor(level=3)
    compressor = cctx.compressobj()

    while chunk := in_fileobj.read(CHUNK_SIZE):
        comp_chunk = compressor.compress(chunk)
        if comp_chunk:
            ciphertext = encryptor.update(comp_chunk)
            out_fileobj.write(ciphertext)
            h_mac.update(ciphertext)

    comp_flush = compressor.flush()
    if comp_flush:
        ciphertext = encryptor.update(comp_flush)
        out_fileobj.write(ciphertext)
        h_mac.update(ciphertext)

    out_fileobj.write(h_mac.digest())

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)

def decrypt_huf8pro_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    header = in_fileobj.read(84)
    if len(header) < 84:
        raise ValueError("Truncated file")

    magic, salt, t_cost, m_cost, par, _, commitment, nonce = struct.unpack(">4s16sIIII32s16s", header)
    if magic != magic_bytes:
        raise ValueError("Invalid signature")

    master_key = derive_key(password, salt)
    aes_key = hkdf_expand(master_key, b"HUF8-AES-KEY")
    mac_key = hkdf_expand(master_key, b"HUF8-MAC-KEY")

    expected_commitment = hashlib.blake2b(aes_key, digest_size=32).digest()
    if expected_commitment != commitment:
        raise ValueError("Key commitment mismatch (wrong password or tampered file)")

    in_fileobj.seek(0, 2)
    total_size = in_fileobj.tell()
    if total_size < 84 + TAG_LEN:
        raise ValueError("File too short")
        
    in_fileobj.seek(total_size - TAG_LEN)
    tag = in_fileobj.read(TAG_LEN)
    in_fileobj.seek(84)

    remaining = total_size - 84 - TAG_LEN

    h_mac = hmac.new(mac_key, header, hashlib.sha256)

    decryptor = Cipher(algorithms.AES(aes_key), modes.CTR(nonce)).decryptor()

    dctx = zstd.ZstdDecompressor()
    decompressor = dctx.decompressobj()

    while remaining > 0:
        chunk = in_fileobj.read(min(CHUNK_SIZE, remaining))
        if not chunk: break
        h_mac.update(chunk)
        decrypted_chunk = decryptor.update(chunk)
        if decrypted_chunk:
            try:
                out_fileobj.write(decompressor.decompress(decrypted_chunk))
            except Exception:
                pass
        remaining -= len(chunk)

    try:
        final_decrypted = decryptor.finalize()
        if final_decrypted:
            try:
                out_fileobj.write(decompressor.decompress(final_decrypted))
            except Exception:
                pass
        try:
            out_fileobj.write(decompressor.flush())
        except Exception:
            pass
    except Exception:
        pass

    if not hmac.compare_digest(h_mac.digest(), tag):
        raise ValueError("Authentication failed (HMAC mismatch)")

    _wipe_key(master_key)
    _wipe_key(aes_key)
    _wipe_key(mac_key)
