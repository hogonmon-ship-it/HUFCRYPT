import hashlib
import struct
import os
from utils import progress, SALT_LEN, TAG_LEN

MAGIC = b"HUF6"
MAGIC_M = b"H6M_"
CHUNK_SIZE = 4 * 1024 * 1024

def build_tree(data):
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    if len(freq) == 1:
        freq[(next(iter(freq)) + 1) % 256] = 0
    nodes = [[f, b] for b, f in freq.items()]
    while len(nodes) > 1:
        nodes.sort(key=lambda x: (x[0], repr(x[1])))
        a = nodes.pop(0); b = nodes.pop(0)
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

def bits_from_bytes(data): return "".join(f"{b:08b}" for b in data)

def bytes_from_bits(bits):
    if not bits: return b""
    out = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        out.append(int(chunk + "0" * (8 - len(chunk)), 2))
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

def mac_equal(a, b):
    if len(a) != len(b): return False
    d = 0
    for x, y in zip(a, b): d |= x ^ y
    return d == 0

def encrypt_huf6_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")
        
    salt = os.urandom(SALT_LEN)
    data_key, tree_key, mac_key = derive_keys(password, salt)
    perm = make_permutation(data_key)
    
    out_fileobj.write(salt + magic_bytes)
    mac_ctx = hashlib.blake2b(key=mac_key, digest_size=32)
    mac_ctx.update(salt + magic_bytes)
    
    prev_block = round_key(data_key, 0)
    block_counter = 1
    
    chunk = first_chunk
    while chunk:
        tree = build_tree(chunk)
        codes = make_codes(tree)
        huff_bits = "".join(codes[b] for b in chunk)
        
        noise = bits_from_bytes(os.urandom((len(huff_bits) + 7) // 8))[:len(huff_bits)]
        noisy = "".join(d + n for d, n in zip(huff_bits, noise))
        
        pad = (256 - (len(noisy) + 1) % 256) % 256
        stream = noisy + "1" + bits_from_bytes(os.urandom((pad + 7) // 8))[:pad]
        
        cipher_bits = []
        for idx in range(0, len(stream), 256):
            block = stream[idx:idx + 256]
            permuted = "".join(block[i] for i in perm)
            chained = xor_bits(permuted, prev_block)
            cipher = xor_bits(chained, round_key(data_key, block_counter))
            cipher_bits.append(cipher)
            prev_block = cipher
            block_counter += 1
            
        cipher_bytes = bytes_from_bits("".join(cipher_bits))
        
        tree_bits = tree_to_bits(tree)
        tree_padded = tree_bits + "0" * ((8 - len(tree_bits) % 8) % 8)
        tree_bytes = bytes_from_bits(tree_padded)
        
        out_fileobj.write(struct.pack(">I", len(chunk)))
        out_fileobj.write(struct.pack(">I", len(tree_bits)))
        out_fileobj.write(struct.pack(">I", len(noisy)))
        out_fileobj.write(struct.pack(">I", len(tree_bytes)))
        out_fileobj.write(struct.pack(">I", len(cipher_bytes)))
        
        out_fileobj.write(tree_bytes)
        out_fileobj.write(cipher_bytes)
        
        mac_ctx.update(tree_bytes)
        mac_ctx.update(cipher_bytes)
        
        chunk = in_fileobj.read(CHUNK_SIZE)
        
    out_fileobj.write(struct.pack(">I", 0))
    out_fileobj.write(mac_ctx.digest())
    if not quiet: progress("Encrypted", 100, 100, quiet)

def decrypt_huf6_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    salt = in_fileobj.read(SALT_LEN)
    magic = in_fileobj.read(4)
    if magic != magic_bytes: raise ValueError("Invalid signature")
    
    data_key, tree_key, mac_key = derive_keys(password, salt)
    inv_perm = inverse_permutation(make_permutation(data_key))
    
    mac_ctx = hashlib.blake2b(key=mac_key, digest_size=32)
    mac_ctx.update(salt + magic)
    
    prev_block = round_key(data_key, 0)
    block_counter = 1
    
    while True:
        header = in_fileobj.read(4)
        if not header or len(header) < 4: raise ValueError("Truncated file")
        chunk_size = struct.unpack(">I", header)[0]
        if chunk_size == 0: break
        
        tree_len = struct.unpack(">I", in_fileobj.read(4))[0]
        noisy_len = struct.unpack(">I", in_fileobj.read(4))[0]
        tree_bytes_len = struct.unpack(">I", in_fileobj.read(4))[0]
        cipher_len = struct.unpack(">I", in_fileobj.read(4))[0]
        
        tree_bytes = in_fileobj.read(tree_bytes_len)
        cipher_bytes = in_fileobj.read(cipher_len)
        mac_ctx.update(tree_bytes)
        mac_ctx.update(cipher_bytes)
        
        tree_bits = bits_from_bytes(tree_bytes)[:tree_len]
        tree, _ = bits_to_tree(tree_bits)
        
        cipher_bits = bits_from_bytes(cipher_bytes)
        stream_bits = []
        for idx in range(0, len(cipher_bits), 256):
            cipher_block = cipher_bits[idx:idx + 256]
            chained = xor_bits(cipher_block, round_key(data_key, block_counter))
            permuted = xor_bits(chained, prev_block)
            block = "".join(permuted[i] for i in inv_perm)
            stream_bits.append(block)
            prev_block = cipher_block
            block_counter += 1
            
        stream = "".join(stream_bits)
        noisy = stream[:noisy_len]
        huff_bits = noisy[::2]
        
        out = bytearray()
        node = tree
        for bit in huff_bits:
            node = node[0] if bit == "0" else node[1]
            if isinstance(node, int):
                out.append(node)
                node = tree
                if len(out) == chunk_size: break
        out_fileobj.write(out)
        
    expected_mac = in_fileobj.read(TAG_LEN)
    if not mac_equal(mac_ctx.digest(), expected_mac):
        raise ValueError("Authentication failed")
    if not quiet: progress("Decrypted", 100, 100, quiet)
