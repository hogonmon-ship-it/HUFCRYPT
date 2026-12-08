import hashlib
import struct
import os
from utils import progress, SALT_LEN, TAG_LEN

MAGIC = b"HUF7"
MAGIC_M = b"H7M_"

def derive_key_sha(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, dklen=32)

def mac_equal(a, b):
    if len(a) != len(b): return False
    d = 0
    for x, y in zip(a, b): d |= x ^ y
    return d == 0

def _encrypt_huf7_core(raw, password, magic_bytes, quiet=False):
    if not raw: raise ValueError("Empty input")
    salt = os.urandom(SALT_LEN)
    key = derive_key_sha(password, salt)
    
    chunk_size = 1024 * 1024
    total = max(1, len(raw) // chunk_size)
    cipher = bytearray()
    
    for n, i in enumerate(range(0, len(raw), chunk_size)):
        chunk = raw[i:i+chunk_size]
        # ИСПРАВЛЕНИЕ: Генерируем поток ключей (keystream) нужной длины через shake_256
        stream = hashlib.shake_256(key + n.to_bytes(8, "big")).digest(len(chunk))
        cipher.extend(bytes(a ^ b for a, b in zip(chunk, stream)))
        progress("Encrypting HUF7", n, total, quiet)
    
    progress("Encrypting HUF7", total, total, quiet)
    
    header = magic_bytes + struct.pack(">Q", len(raw))
    mac = hashlib.sha256(key + header + cipher).digest()
    
    return salt + header + cipher + mac

def _decrypt_huf7_core(blob, password, magic_bytes, quiet=False):
    if len(blob) < SALT_LEN + 12 + TAG_LEN: raise ValueError("File too small")
    
    salt = blob[:SALT_LEN]
    header = blob[SALT_LEN:SALT_LEN+12]
    cipher = blob[SALT_LEN+12:-TAG_LEN]
    mac_tag = blob[-TAG_LEN:]
    
    if header[:4] != magic_bytes: raise ValueError("Invalid signature")
        
    raw_len = struct.unpack(">Q", header[4:12])[0]
    key = derive_key_sha(password, salt)
    
    expected_mac = hashlib.sha256(key + header + cipher).digest()
    if not mac_equal(expected_mac, mac_tag): raise ValueError("Authentication failed")

    chunk_size = 1024 * 1024
    total = max(1, len(cipher) // chunk_size)
    raw = bytearray()
    
    for n, i in enumerate(range(0, len(cipher), chunk_size)):
        chunk = cipher[i:i+chunk_size]
        # ИСПРАВЛЕНИЕ
        stream = hashlib.shake_256(key + n.to_bytes(8, "big")).digest(len(chunk))
        raw.extend(bytes(a ^ b for a, b in zip(chunk, stream)))
        progress("Decrypting HUF7", n, total, quiet)
        
    progress("Decrypting HUF7", total, total, quiet)
    return bytes(raw[:raw_len])

def encrypt_huf7(raw, password, quiet=False): return _encrypt_huf7_core(raw, password, MAGIC, quiet)
def encrypt_huf7m(raw, password, quiet=False): return _encrypt_huf7_core(raw, password, MAGIC_M, quiet)
def decrypt_huf7(blob, password, quiet=False): return _decrypt_huf7_core(blob, password, MAGIC, quiet)
def decrypt_huf7m(blob, password, quiet=False): return _decrypt_huf7_core(blob, password, MAGIC_M, quiet)
