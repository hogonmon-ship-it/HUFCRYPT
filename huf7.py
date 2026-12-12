import hashlib
import hmac
import struct
import os
from utils import progress, get_stream_size, SALT_LEN, TAG_LEN

# v2 hardened formats (domain-separated enc_key/mac_key + authenticated salt & length)
MAGIC = b"H7V2"
MAGIC_M = b"H7M2"
# Legacy formats preserved as huf7o / huf7mo
MAGIC_OLD = b"HUF7"
MAGIC_M_OLD = b"H7M_"
ALL_MAGICS = (MAGIC, MAGIC_M, MAGIC_OLD, MAGIC_M_OLD)
V2_MAGICS = (MAGIC, MAGIC_M)
CHUNK_SIZE = 1024 * 1024

def derive_key_sha(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, dklen=32)

def derive_keys_v2(password, salt):
    master = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, dklen=64)
    return master[:32], master[32:64]

def _xor_bytes(a, b):
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")

def mac_equal(a, b):
    return hmac.compare_digest(a, b)

def encrypt_huf7_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    is_v2 = magic_bytes in V2_MAGICS
    total_size = get_stream_size(in_fileobj)
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    if is_v2:
        enc_key, mac_key = derive_keys_v2(password, salt)
    else:
        enc_key = derive_key_sha(password, salt)
        mac_key = enc_key
    
    out_fileobj.write(salt)
    out_fileobj.write(magic_bytes)
    
    mac = hashlib.blake2b(key=mac_key, digest_size=32)
    if is_v2:
        mac.update(salt)
    mac.update(magic_bytes)
    
    n = 0
    processed = 0
    chunk = first_chunk
    while chunk:
        if is_v2:
            stream = hashlib.shake_256(enc_key + b"HUF7-STREAM" + n.to_bytes(8, "big")).digest(len(chunk))
        else:
            stream = hashlib.shake_256(enc_key + n.to_bytes(8, "big")).digest(len(chunk))
        cipher = _xor_bytes(chunk, stream)
        
        out_fileobj.write(cipher)
        mac.update(cipher)
        n += 1
        processed += len(chunk)
        if total_size > 0:
            progress("Encrypting", processed, total_size, quiet)
        
        chunk = in_fileobj.read(CHUNK_SIZE)
    
    if is_v2:
        mac.update(struct.pack(">Q", processed))
    out_fileobj.write(mac.digest())
    progress("Encrypting", 100, 100, quiet)

def decrypt_huf7_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    is_v2 = magic_bytes in V2_MAGICS
    salt = in_fileobj.read(SALT_LEN)
    magic = in_fileobj.read(4)
    if len(salt) < SALT_LEN or len(magic) < 4:
        raise ValueError("Truncated file")
    if magic != magic_bytes:
        raise ValueError("Invalid signature")

    if is_v2:
        enc_key, mac_key = derive_keys_v2(password, salt)
    else:
        enc_key = derive_key_sha(password, salt)
        mac_key = enc_key

    in_fileobj.seek(0, 2)
    total_file_size = in_fileobj.tell()
    cipher_size = total_file_size - SALT_LEN - 4 - TAG_LEN
    if cipher_size < 0:
        raise ValueError("Truncated file")
    if cipher_size > 1024 * 1024 * 1024 * 1024:
        raise ValueError("Invalid file size")

    # Pass 1: authenticate ciphertext before writing any plaintext.
    in_fileobj.seek(SALT_LEN + 4)
    mac = hashlib.blake2b(key=mac_key, digest_size=32)
    if is_v2:
        mac.update(salt)
    mac.update(magic_bytes)

    remaining = cipher_size
    while remaining > 0:
        read_size = min(CHUNK_SIZE, remaining)
        chunk = in_fileobj.read(read_size)
        if not chunk:
            raise ValueError("Truncated file")
        mac.update(chunk)
        remaining -= len(chunk)

    if is_v2:
        mac.update(struct.pack(">Q", cipher_size))

    expected_mac = in_fileobj.read(TAG_LEN)
    if len(expected_mac) != TAG_LEN:
        raise ValueError("Truncated file")
    extra = in_fileobj.read(1)
    if extra:
        raise ValueError("Invalid file structure (trailing data)")
    if not mac_equal(mac.digest(), expected_mac):
        raise ValueError("Authentication failed")

    # Pass 2: decrypt after authentication.
    in_fileobj.seek(SALT_LEN + 4)
    n = 0
    remaining = cipher_size
    total_chunks = max(1, (cipher_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
    while remaining > 0:
        read_size = min(CHUNK_SIZE, remaining)
        chunk = in_fileobj.read(read_size)
        if not chunk:
            raise ValueError("Truncated file")
        if is_v2:
            stream = hashlib.shake_256(enc_key + b"HUF7-STREAM" + n.to_bytes(8, "big")).digest(len(chunk))
        else:
            stream = hashlib.shake_256(enc_key + n.to_bytes(8, "big")).digest(len(chunk))
        out_fileobj.write(_xor_bytes(chunk, stream))
        remaining -= len(chunk)
        n += 1
        progress("Decrypting", n, total_chunks, quiet)
    progress("Decrypting", 100, 100, quiet)
