import hashlib
import hmac
import struct
import os
from utils import progress, get_stream_size, SALT_LEN, TAG_LEN

# v2 hardened formats (encrypted Huffman tree via tree_key + full-entropy permutation)
MAGIC = b"H6V2"
MAGIC_M = b"H6M2"
# Legacy formats preserved as huf6o / huf6mo
MAGIC_OLD = b"HUF6"
MAGIC_M_OLD = b"H6M_"
ALL_MAGICS = (MAGIC, MAGIC_M, MAGIC_OLD, MAGIC_M_OLD)
V2_MAGICS = (MAGIC, MAGIC_M)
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
    # Iterative parser to avoid recursion-depth DoS on malformed inputs.
    if pos >= len(bits):
        raise ValueError("Truncated Huffman tree")

    frames = []
    i = pos
    while True:
        if i >= len(bits):
            raise ValueError("Truncated Huffman tree")
        b = bits[i]
        if b == "1":
            end = i + 9
            if end > len(bits):
                raise ValueError("Truncated Huffman tree")
            node = int(bits[i + 1:end], 2)
            i = end
            while frames:
                frames[-1][1].append(node)
                if len(frames[-1][1]) == 1:
                    break
                left, right = frames[-1][1]
                node = (left, right)
                frames.pop()
            else:
                return node, i
        elif b == "0":
            frames.append(["internal", []])
            i += 1
            if len(frames) > 4096:
                raise ValueError("Invalid Huffman tree depth")
        else:
            raise ValueError("Invalid Huffman tree")

def bits_from_bytes(data):
    if not data:
        return ""
    return f"{int.from_bytes(data, 'big'):0{len(data) * 8}b}"

def bytes_from_bits(bits):
    if not bits:
        return b""
    pad = (8 - len(bits) % 8) % 8
    if pad:
        bits = bits + "0" * pad
    return int(bits, 2).to_bytes(len(bits) // 8, "big")

def xor_bits(a, b):
    return f"{(int(a, 2) ^ int(b, 2)):0{len(a)}b}"

def derive_keys(password, salt):
    master = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, 600_000, dklen=96)
    return master[:32], master[32:64], master[64:96]

def make_permutation(key, v2=False):
    perm = list(range(256))
    if v2:
        entropy = hashlib.shake_256(key + b"perm-v2").digest(512)
    else:
        entropy = hashlib.blake2b(key + b"perm", digest_size=64).digest() * 8
    for i in range(255, 0, -1):
        j = int.from_bytes(entropy[i * 2:i * 2 + 2], "big") % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    return perm

def _xor_tree_bytes(tree_bytes, tree_key, chunk_idx):
    if not tree_bytes:
        return b""
    mask = hashlib.shake_256(tree_key + b"HUF6-TREE" + chunk_idx.to_bytes(8, "big")).digest(len(tree_bytes))
    return (int.from_bytes(tree_bytes, "big") ^ int.from_bytes(mask, "big")).to_bytes(len(tree_bytes), "big")

def inverse_permutation(perm):
    inv = [0] * 256
    for i, p in enumerate(perm): inv[p] = i
    return inv

def round_key(key, counter):
    return bits_from_bytes(hashlib.blake2b(key + counter.to_bytes(8, "big"), digest_size=32).digest())

def mac_equal(a, b):
    return hmac.compare_digest(a, b)

def encrypt_huf6_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    is_v2 = magic_bytes in V2_MAGICS
    total_size = get_stream_size(in_fileobj)
    first_chunk = in_fileobj.read(CHUNK_SIZE)
    if not first_chunk:
        raise ValueError("Empty input")

    salt = os.urandom(SALT_LEN)
    data_key, tree_key, mac_key = derive_keys(password, salt)
    perm = make_permutation(data_key, v2=is_v2)

    out_fileobj.write(salt + magic_bytes)
    mac_ctx = hashlib.blake2b(key=mac_key, digest_size=32)
    mac_ctx.update(salt + magic_bytes)

    prev_block = round_key(data_key, 0)
    block_counter = 1
    chunk_idx = 0
    processed = 0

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
        tree_bytes = bytes_from_bits(tree_bits)
        if is_v2:
            tree_bytes = _xor_tree_bytes(tree_bytes, tree_key, chunk_idx)

        header = struct.pack(">IIIII", len(chunk), len(tree_bits), len(noisy), len(tree_bytes), len(cipher_bytes))
        out_fileobj.write(header)
        out_fileobj.write(tree_bytes)
        out_fileobj.write(cipher_bytes)

        # Authenticate full chunk metadata + payload to prevent malleability.
        mac_ctx.update(header)
        mac_ctx.update(tree_bytes)
        mac_ctx.update(cipher_bytes)

        chunk_idx += 1
        processed += len(chunk)
        if total_size > 0:
            progress("Encrypting", processed, total_size, quiet)

        chunk = in_fileobj.read(CHUNK_SIZE)

    terminator = struct.pack(">I", 0)
    out_fileobj.write(terminator)
    mac_ctx.update(terminator)
    out_fileobj.write(mac_ctx.digest())
    progress("Encrypted", 100, 100, quiet)

def decrypt_huf6_stream(in_fileobj, out_fileobj, password, magic_bytes, quiet=False):
    salt = in_fileobj.read(SALT_LEN)
    magic = in_fileobj.read(4)
    if len(salt) < SALT_LEN or len(magic) < 4:
        raise ValueError("Truncated file")
    if magic != magic_bytes:
        raise ValueError("Invalid signature")

    # Read MAC tag from end first to authenticate before parsing/writing output.
    cur = in_fileobj.tell()
    in_fileobj.seek(0, 2)
    end = in_fileobj.tell()
    if end < SALT_LEN + 4 + TAG_LEN + 4:
        raise ValueError("Truncated file")
    in_fileobj.seek(end - TAG_LEN)
    expected_mac = in_fileobj.read(TAG_LEN)
    if len(expected_mac) != TAG_LEN:
        raise ValueError("Truncated file")
    in_fileobj.seek(cur)

    is_v2 = magic_bytes in V2_MAGICS
    data_key, tree_key, mac_key = derive_keys(password, salt)
    inv_perm = inverse_permutation(make_permutation(data_key, v2=is_v2))

    mac_ctx_new = hashlib.blake2b(key=mac_key, digest_size=32)
    mac_ctx_legacy = hashlib.blake2b(key=mac_key, digest_size=32)
    mac_ctx_new.update(salt + magic)
    mac_ctx_legacy.update(salt + magic)

    max_tree_bytes = 1024 * 1024
    max_cipher_bytes = CHUNK_SIZE * 8

    # Pass 1: validate structure and compute MACs before any plaintext output.
    # Supports both:
    # - new format: MAC covers header + lengths + payload + terminator
    # - legacy format: MAC covers payload bytes only (+ salt+magic), as before
    while True:
        header = in_fileobj.read(4)
        if len(header) != 4:
            raise ValueError("Truncated file")
        chunk_size = struct.unpack(">I", header)[0]
        if chunk_size == 0:
            mac_ctx_new.update(header)  # terminator authenticated in new format
            break
        if chunk_size > CHUNK_SIZE:
            raise ValueError("Invalid chunk size")

        lens_raw = in_fileobj.read(16)
        if len(lens_raw) != 16:
            raise ValueError("Truncated file")
        tree_len, noisy_len, tree_bytes_len, cipher_len = struct.unpack(">IIII", lens_raw)

        if tree_bytes_len > max_tree_bytes or cipher_len > max_cipher_bytes:
            raise ValueError("Invalid chunk metadata")
        if tree_len > tree_bytes_len * 8:
            raise ValueError("Invalid tree length")
        if noisy_len > cipher_len * 8:
            raise ValueError("Invalid payload length")
        # Cipher stream is composed of 256-bit (32-byte) blocks.
        if cipher_len % 32 != 0:
            raise ValueError("Invalid cipher block size")
        # noisy stream is encoded as interleaved(data, noise) bits.
        if noisy_len % 2 != 0:
            raise ValueError("Invalid payload length")
        # Structural consistency: stream = noisy + "1" + padding, padded to 256-bit blocks.
        total_bits = cipher_len * 8
        if noisy_len + 1 > total_bits or total_bits - (noisy_len + 1) >= 256:
            raise ValueError("Invalid payload structure")

        payload_pos = in_fileobj.tell()
        if payload_pos + tree_bytes_len + cipher_len > end - TAG_LEN:
            raise ValueError("Truncated file")

        tree_bytes = in_fileobj.read(tree_bytes_len)
        cipher_bytes = in_fileobj.read(cipher_len)
        if len(tree_bytes) != tree_bytes_len or len(cipher_bytes) != cipher_len:
            raise ValueError("Truncated file")

        mac_ctx_new.update(header)
        mac_ctx_new.update(lens_raw)
        mac_ctx_new.update(tree_bytes)
        mac_ctx_new.update(cipher_bytes)

        mac_ctx_legacy.update(tree_bytes)
        mac_ctx_legacy.update(cipher_bytes)

    # Ensure there is no trailing data between terminator and MAC.
    if in_fileobj.tell() != end - TAG_LEN:
        raise ValueError("Invalid file structure")

    # Reject trailing data after MAC tag as well.
    in_fileobj.seek(end)
    extra = in_fileobj.read(1)
    if extra:
        raise ValueError("Invalid file structure (trailing data)")

    new_ok = mac_equal(mac_ctx_new.digest(), expected_mac)
    legacy_ok = (not is_v2) and mac_equal(mac_ctx_legacy.digest(), expected_mac)
    if not (new_ok or legacy_ok):
        raise ValueError("Authentication failed")

    # Pass 2: decrypt only after authentication succeeded.
    in_fileobj.seek(SALT_LEN + 4)
    prev_block = round_key(data_key, 0)
    block_counter = 1
    chunk_idx = 0
    while True:
        header = in_fileobj.read(4)
        if len(header) != 4:
            raise ValueError("Truncated file")
        chunk_size = struct.unpack(">I", header)[0]
        if chunk_size == 0:
            break
        lens_raw = in_fileobj.read(16)
        if len(lens_raw) != 16:
            raise ValueError("Truncated file")
        tree_len, noisy_len, tree_bytes_len, cipher_len = struct.unpack(">IIII", lens_raw)
        tree_bytes = in_fileobj.read(tree_bytes_len)
        cipher_bytes = in_fileobj.read(cipher_len)
        if len(tree_bytes) != tree_bytes_len or len(cipher_bytes) != cipher_len:
            raise ValueError("Truncated file")

        if is_v2:
            tree_bytes = _xor_tree_bytes(tree_bytes, tree_key, chunk_idx)
        chunk_idx += 1

        tree_bits = bits_from_bytes(tree_bytes)[:tree_len]
        try:
            tree, _ = bits_to_tree(tree_bits)
        except Exception as e:
            raise ValueError("Invalid Huffman tree") from e
        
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
        try:
            for bit in huff_bits:
                if not isinstance(node, tuple):
                    # Root may be a leaf (single-symbol chunk)
                    if isinstance(node, int):
                        out.append(node)
                        node = tree
                        if len(out) == chunk_size:
                            break
                        continue
                    raise ValueError("Invalid Huffman tree traversal")
                node = node[0] if bit == "0" else node[1]
                if isinstance(node, int):
                    out.append(node)
                    node = tree
                    if len(out) == chunk_size:
                        break
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("Invalid decrypted payload") from e
        if len(out) != chunk_size:
            raise ValueError("Invalid decrypted payload length")
        out_fileobj.write(out)
        progress("Decrypting", in_fileobj.tell(), end, quiet)
        
    # MAC was already verified in pass 1 (supports new+legacy formats).
    progress("Decrypted", 100, 100, quiet)
