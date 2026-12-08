import struct

MAGIC = b"HUFP"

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

def bits_from_bytes(data): return "".join(f"{b:08b}" for b in data)

def bytes_from_bits(bits):
    if not bits: return b""
    out = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i + 8]
        out.append(int(chunk + "0" * (8 - len(chunk)), 2))
    return bytes(out)

def compress_huf(raw):
    if not raw: raise ValueError("Empty input")
    tree = build_tree(raw)
    codes = make_codes(tree)
    huff_bits = "".join(codes[b] for b in raw)
    
    tree_bits = tree_to_bits(tree)
    tree_padded = tree_bits + "0" * ((8 - len(tree_bits) % 8) % 8)
    tree_bytes = bytes_from_bits(tree_padded)
    
    huff_padded = huff_bits + "0" * ((8 - len(huff_bits) % 8) % 8)
    huff_bytes = bytes_from_bits(huff_padded)
    
    header = MAGIC + struct.pack(">Q", len(raw)) + struct.pack(">I", len(tree_bits)) + struct.pack(">I", len(huff_bits))
    return header + tree_bytes + huff_bytes

def decompress_huf(blob):
    if blob[:4] != MAGIC: raise ValueError("Invalid HUFP signature")
    raw_len = struct.unpack(">Q", blob[4:12])[0]
    tree_len = struct.unpack(">I", blob[12:16])[0]
    huff_len = struct.unpack(">I", blob[16:20])[0]
    
    tree_bytes_len = (tree_len + 7) // 8
    tree_bits = bits_from_bytes(blob[20:20+tree_bytes_len])[:tree_len]
    huff_bits = bits_from_bytes(blob[20+tree_bytes_len:])[:huff_len]
    
    tree, _ = bits_to_tree(tree_bits)
    out = bytearray()
    node = tree
    for bit in huff_bits:
        node = node[0] if bit == "0" else node[1]
        if isinstance(node, int):
            out.append(node)
            node = tree
            if len(out) == raw_len: break
    return bytes(out)