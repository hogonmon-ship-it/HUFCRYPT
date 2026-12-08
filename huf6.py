import hashlib
import struct
import os
from utils import progress, SALT_LEN, TAG_LEN

MAGIC = b"HUF6"
MAGIC_M = b"H6M_"
HEADER_LEN = 4 + 8 + 8 + 8 + 4

def build_tree(data):
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    if len(freq) == 1:
        freq[(next(iter(freq)) + 1) % 256] = 0
    nodes = [[f, b] for b, f in freq.items()]
    while len(nodes) > 1:
        nodes.sort(key=lambda x: (x[0], repr(x[1])))
        a = nodes.pop(0)
        b = nodes.pop(0)
        nodes.append([a[0] + b[0], (a[1], b[1])])
    return nodes[0][1]

def make_codes(node, prefix="", table=None):
    if table is None: table = {}
    if isinstance(node, int): table[node] = prefix or "0"
    else:
        make_codes(node[0], prefix + "0", table)
        make_codes(node[1], prefix + "1", table)
    return table

def tree_to_bits(node):
    if isinstance(node, int): return "1" + f"{node:08b}"
    return "0" + tree_to_bits(node[0]) + tree_to_bits(node[1])

def bits_to_tree(bits, pos=0):
    if bits[pos] == "1": return int(bits[pos + 1:pos + 9], 2), pos + 9
    left, pos = bits_to_tree(bits, pos + 1)
    right, pos = bits_to_tree(bits, pos)
    return (left, right), pos

def huffman_encode(data):
    tree = build_tree(data)
    codes = make_codes(tree)
    return tree_to_bits(tree), "".join(codes[b] for b in data)

def huffman_decode(tree_bits, bits, count):
    tree, _ = bits_to_tree(tree_bits)
    out = bytearray()
    node = tree
    for bit in bits:
        node = node[0] if bit == "0" else node[1]
        if isinstance(node, int):
            out.append(node)
            node = tree
            if len(out) == count: return bytes(out)
    raise ValueError(f"Huffman: decoded {len(out)} of {count} bytes")

def bits_from_bytes(data): return "".join(f"{b:08b}" for b in data)

def bytes_from_bits(bits):
    if not bits: return b""
    out = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        if len(chunk) < 8: chunk += "0" * (8 - len(chunk))
        out.append(int(chunk, 2))
    return bytes(out)

def xor_bits(a, b): return "".join("1" if x != y else "0" for x, y in zip(a, b))

def derive_keys(password, salt):
    master = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 600_000, dklen=96)
    return master[:32], master[32:64], master[64:96]

def make_permutation(key):
    perm = list(range(256))
    entropy = hashlib.blake2b(key + b"perm", digest_size=64).digest() * 8
    for i in range(255, 0, -1):
        j = int.from_bytes(entropy[i * 2:i * 2 + 2], "big") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm

def inverse_permutation(perm):
    inv = [0] * 256
    for i, p in enumerate(perm): inv[p] = i
    return inv

def round_key(key, counter):
    return bits_from_bytes(hashlib.blake2b(key + counter.to_bytes(8, "big"), digest_size=32).digest())

def mac(key, *parts):
    h = hashlib.blake2b(key=key, digest_size=32)
    for p in parts: h.update(p)
    return h.digest()

def mac_equal(a, b):
    if len(a) != len(b): return False
    d = 0
    for x, y in zip(a, b): d |= x ^ y
    return d == 0

def encrypt_blocks(bits, key, perm, quiet=False):
    prev = round_key(key, 0)
    result = []
    total = max(1, len(bits) // 256)
    for n, idx in enumerate(range(0, len(bits), 256)):
        block = bits[idx:idx + 256]
        if len(block) < 256: block += "0" * (256 - len(block))
        permuted = "".join(block[i] for i in perm)
        chained = xor_bits(permuted, prev)
        cipher = xor_bits(chained, round_key(key, idx // 256 + 1))
        result.append(cipher)
        prev = cipher
        if n % 64 == 0: progress("Encrypting", n, total, quiet)
    progress("Encrypting", total, total, quiet)
    return "".join(result)

def decrypt_blocks(bits, key, perm, quiet=False):
    inv = inverse_permutation(perm)
    prev = round_key(key, 0)
    result = []
    total = max(1, len(bits) // 256)
    for n, idx in enumerate(range(0, len(bits), 256)):
        cipher = bits[idx:idx + 256]
        if len(cipher) < 256: cipher += "0" * (256 - len(cipher))
        chained = xor_bits(cipher, round_key(key, idx // 256 + 1))
        permuted = xor_bits(chained, prev)
        block = "".join(permuted[i] for i in inv)
        result.append(block)
        prev = cipher
        if n % 64 == 0: progress("Decrypting", n, total, quiet)
    progress("Decrypting", total, total, quiet)
    return "".join(result)

def encrypt_tree(tree_bits, key):
    data = bytes_from_bits(tree_bits + "1")
    stream = b"".join(hashlib.blake2b(key + c.to_bytes(4, "big"), digest_size=32).digest() for c in range((len(data) + 31) // 32))
    return bytes(a ^ b for a, b in zip(data, stream))

def decrypt_tree(blob, key, tree_bits_len):
    if not blob: raise ValueError("Empty tree block")
    stream = b"".join(hashlib.blake2b(key + c.to_bytes(4, "big"), digest_size=32).digest() for c in range((len(blob) + 31) // 32))
    data = bytes(a ^ b for a, b in zip(blob, stream))
    return bits_from_bytes(data)[:tree_bits_len]

def _encrypt_huf6_core(raw, password, magic_bytes, quiet=False, use_noise=True):
    if not raw: raise ValueError("Empty input")
    salt = os.urandom(SALT_LEN)
    data_key, tree_key, mac_key = derive_keys(password, salt)
    perm = make_permutation(data_key)

    tree_bits, huff_bits = huffman_encode(raw)
    
    if use_noise:
        noise = bits_from_bytes(os.urandom((len(huff_bits) + 7) // 8))[:len(huff_bits)]
        noisy = "".join(d + n for d, n in zip(huff_bits, noise))
        pad = (256 - (len(noisy) + 1) % 256) % 256
        stream = noisy + "1" + bits_from_bytes(os.urandom((pad + 7) // 8))[:pad]
        stream_len = len(noisy)
    else:
        stream = huff_bits + "1"
        pad = (256 - len(stream) % 256) % 256
        stream += "0" * pad
        stream_len = len(huff_bits)

    tree_blob = encrypt_tree(tree_bits, tree_key)
    header = (
        magic_bytes + struct.pack(">Q", len(tree_bits))
        + struct.pack(">Q", stream_len) + struct.pack(">Q", len(raw))
        + struct.pack(">I", len(tree_blob))
    )
    full_bits = encrypt_blocks(bits_from_bytes(header + tree_blob) + stream, data_key, perm, quiet)
    cipher = bytes_from_bits(full_bits)
    tag = mac(mac_key, salt, cipher)
    return salt + cipher + tag

def _decrypt_huf6_core(blob, password, magic_bytes, quiet=False, use_noise=True):
    if len(blob) < SALT_LEN + TAG_LEN: raise ValueError("File too small")
    salt = blob[:SALT_LEN]
    cipher = blob[SALT_LEN:-TAG_LEN]
    tag = blob[-TAG_LEN:]

    data_key, tree_key, mac_key = derive_keys(password, salt)
    if not mac_equal(mac(mac_key, salt, cipher), tag): raise ValueError("Authentication failed")

    perm = make_permutation(data_key)
    full_bits = decrypt_blocks(bits_from_bytes(cipher), data_key, perm, quiet)

    header_bits = full_bits[:HEADER_LEN * 8]
    header = bytes_from_bits(header_bits)
    if header[:4] != magic_bytes: raise ValueError("Invalid signature")

    len_tree_bits = struct.unpack(">Q", header[4:12])[0]
    len_stream = struct.unpack(">Q", header[12:20])[0]
    len_raw = struct.unpack(">Q", header[20:28])[0]
    len_tree_blob = struct.unpack(">I", header[28:32])[0]

    tree_start = HEADER_LEN * 8
    tree_end = (HEADER_LEN + len_tree_blob) * 8
    tree_blob = bytes_from_bits(full_bits[tree_start:tree_end])
    tree_bits = decrypt_tree(tree_blob, tree_key, len_tree_bits)

    data_bits = full_bits[tree_end:]
    if use_noise:
        noisy = data_bits[:len_stream]
        huff_bits = noisy[::2]
    else:
        huff_bits = data_bits[:len_stream]

    return huffman_decode(tree_bits, huff_bits, count=len_raw)

def encrypt_huf6(raw, password, quiet=False): return _encrypt_huf6_core(raw, password, MAGIC, quiet, True)
def encrypt_huf6m(raw, password, quiet=False): return _encrypt_huf6_core(raw, password, MAGIC_M, quiet, False)
def decrypt_huf6(blob, password, quiet=False): return _decrypt_huf6_core(blob, password, MAGIC, quiet, True)
def decrypt_huf6m(blob, password, quiet=False): return _decrypt_huf6_core(blob, password, MAGIC_M, quiet, False)