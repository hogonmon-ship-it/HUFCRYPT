import hashlib
import struct
import os
from utils import progress, SALT_LEN, TAG_LEN

MAGIC = b"HUF7"
MAGIC_M = b"H7M_"
CHUNK_SIZE = 1024 * 1024

def derive_key_sha(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, dklen=32)

def mac_equal(a, b):
    if len(a) != len(b): return False
    d = 0
    for x, y in zip(a, b): d |= x ^ y
    return d == 0

def encrypt_huf7_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    key = derive_key_sha(password, salt)
    
    out_fileobj.write(salt)
    out_fileobj.write(magic_bytes)
    
    mac = hashlib.blake2b(key=key, digest_size=32)
    mac.update(magic_bytes)
    
    n = 0
    chunk = first_chunk
    while chunk:
        stream = hashlib.shake_256(key + n.to_bytes(8, "big")).digest(len(chunk))
        cipher = bytes(a ^ b for a, b in zip(chunk, stream))
        
        out_fileobj.write(cipher)
        mac.update(cipher)
        n += 1
        progress("Encrypting", n, 100, quiet)
        
        chunk = in_fileobj.read(CHUNK_SIZE)
    
    out_fileobj.write(mac.digest())
    progress("Encrypting", 100, 100, quiet)

def decrypt_huf7_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    salt = in_fileobj.read(SALT_LEN)
    magic = in_fileobj.read(4)
    if magic != magic_bytes: raise ValueError("Invalid signature")
    
    key = derive_key_sha(password, salt)
    
    in_fileobj.seek(0, 2)
    total_file_size = in_fileobj.tell()
    cipher_size = total_file_size - SALT_LEN - 4 - TAG_LEN
    in_fileobj.seek(SALT_LEN + 4)
    
    mac = hashlib.blake2b(key=key, digest_size=32)
    mac.update(magic_bytes)
    
    n = 0
    remaining = cipher_size
    while remaining > 0:
        read_size = min(CHUNK_SIZE, remaining)
        chunk = in_fileobj.read(read_size)
        if not chunk: break
        
        mac.update(chunk)
        stream = hashlib.shake_256(key + n.to_bytes(8, "big")).digest(len(chunk))
        out_fileobj.write(bytes(a ^ b for a, b in zip(chunk, stream)))
        
        remaining -= len(chunk)
        n += 1
        progress("Decrypting", n, max(1, cipher_size // CHUNK_SIZE), quiet)
        
    expected_mac = in_fileobj.read(TAG_LEN)
    if not mac_equal(mac.digest(), expected_mac):
        raise ValueError("Authentication failed")
    progress("Decrypting", 100, 100, quiet)
