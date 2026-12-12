import struct
import utils

MAGIC = b"HUFS"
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
            # Attach leaf to parent frames
            while frames:
                frames[-1][1].append(node)
                if len(frames[-1][1]) == 1:
                    # need right child; break to parse right
                    break
                # frame complete
                left, right = frames[-1][1]
                node = (left, right)
                frames.pop()
            else:
                # no frames => top-level node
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

def compress_stream(in_fileobj, out_fileobj, quiet=False):
    total_size = utils.get_stream_size(in_fileobj)
    processed = 0
    out_fileobj.write(MAGIC)
    while True:
        chunk = in_fileobj.read(CHUNK_SIZE)
        if not chunk: break
        
        tree = build_tree(chunk)
        codes = make_codes(tree)
        huff_bits = "".join(codes[b] for b in chunk)
        
        tree_bits = tree_to_bits(tree)
        tree_bytes = bytes_from_bits(tree_bits)
        huff_bytes = bytes_from_bits(huff_bits)
        
        out_fileobj.write(struct.pack(">I", len(chunk)))
        out_fileobj.write(struct.pack(">I", len(tree_bits)))
        out_fileobj.write(struct.pack(">I", len(huff_bits)))
        out_fileobj.write(tree_bytes)
        out_fileobj.write(huff_bytes)

        processed += len(chunk)
        if total_size > 0:
            utils.progress("Compressing", processed, total_size, quiet)
        
    out_fileobj.write(struct.pack(">I", 0))
    utils.progress("Compressed", 100, 100, quiet)

def decompress_stream(in_fileobj, out_fileobj, quiet=False):
    total_size = utils.get_stream_size(in_fileobj)
    magic = in_fileobj.read(4)
    if magic != MAGIC: raise ValueError("Invalid HUFS signature")
    
    terminated = False
    while True:
        header = in_fileobj.read(4)
        if not header:
            break
        if len(header) < 4:
            raise ValueError("Truncated HUFS chunk header")
        chunk_size = struct.unpack(">I", header)[0]
        if chunk_size == 0:
            terminated = True
            break
        if chunk_size > CHUNK_SIZE:
            raise ValueError("Invalid HUFS chunk size")

        tree_len_bytes = in_fileobj.read(4)
        huff_len_bytes = in_fileobj.read(4)
        if len(tree_len_bytes) < 4 or len(huff_len_bytes) < 4:
            raise ValueError("Truncated HUFS header")
        tree_len = struct.unpack(">I", tree_len_bytes)[0]
        huff_len = struct.unpack(">I", huff_len_bytes)[0]

        # Sanity limits to avoid memory exhaustion on malformed inputs
        max_tree_bytes = 1024 * 1024  # Huffman tree for byte alphabet is tiny in practice
        max_huff_bytes = CHUNK_SIZE * 2
        tree_bytes_len = (tree_len + 7) // 8
        huff_bytes_len = (huff_len + 7) // 8
        if tree_bytes_len > max_tree_bytes:
            raise ValueError("Invalid HUFS tree size")
        if huff_bytes_len > max_huff_bytes:
            raise ValueError("Invalid HUFS payload size")
        if huff_len > chunk_size * 256:
            # Defensive bound: each output symbol needs at least 1 bit in extreme cases,
            # but malformed trees can force long walks; cap to avoid CPU abuse.
            raise ValueError("Invalid HUFS bitstream length")

        tree_blob = in_fileobj.read(tree_bytes_len)
        huff_blob = in_fileobj.read(huff_bytes_len)
        if len(tree_blob) != tree_bytes_len or len(huff_blob) != huff_bytes_len:
            raise ValueError("Truncated HUFS data")
        
        tree_bits = bits_from_bytes(tree_blob)[:tree_len]
        huff_bits = bits_from_bytes(huff_blob)[:huff_len]
        
        try:
            tree, _ = bits_to_tree(tree_bits)
        except Exception as e:
            raise ValueError("Invalid HUFS tree") from e

        out = bytearray()
        node = tree
        try:
            for bit in huff_bits:
                if not isinstance(node, tuple):
                    if isinstance(node, int):
                        out.append(node)
                        node = tree
                        if len(out) == chunk_size:
                            break
                        continue
                    raise ValueError("Invalid HUFS tree traversal")
                node = node[0] if bit == "0" else node[1]
                if isinstance(node, int):
                    out.append(node)
                    node = tree
                    if len(out) == chunk_size:
                        break
        except ValueError:
            raise
        except Exception as e:
            raise ValueError("Invalid HUFS payload") from e
        if len(out) != chunk_size:
            raise ValueError("Invalid HUFS payload")
        out_fileobj.write(out)
        if total_size > 0 and hasattr(in_fileobj, "tell"):
            try:
                utils.progress("Decompressing", in_fileobj.tell(), total_size, quiet)
            except Exception:
                pass
    if not terminated:
        raise ValueError("Truncated HUFS stream (missing terminator)")
    extra = in_fileobj.read(1)
    if extra:
        raise ValueError("Invalid HUFS stream (trailing data)")
    utils.progress("Decompressed", 100, 100, quiet)
