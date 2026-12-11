#!/usr/bin/env python3
"""Probe the block structure of gameos.xvd at 2MB boundaries."""
import zlib
import struct
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "gameos.xvd"
d = open(path, "rb").read()
print(f"size={len(d)} ({len(d)/0x200000:.1f} chunks of 2MB)", flush=True)

CHUNK = 0x200000
nchunks = len(d) // CHUNK

print("\n--- first 8 bytes at each 2MB boundary ---")
for ci in range(min(nchunks, 16)):
    base = ci * CHUNK
    hdr = d[base:base+8]
    u32 = struct.unpack_from("<I", d, base)[0]
    print(f"chunk {ci} @0x{base:08x}: bytes={hdr.hex()} u32={u32} ({u32/1024/1024:.2f} MB)")

print("\n--- try: 4-byte size header + raw deflate per chunk ---")
for ci in range(min(nchunks, 12)):
    base = ci * CHUNK
    if base + 4 > len(d):
        break
    comp_size = struct.unpack_from("<I", d, base)[0]
    cdata = d[base+4:base+4+comp_size]
    try:
        out = zlib.decompressobj(-15).decompress(cdata)
        print(f"chunk {ci}: hdr_size={comp_size} -> decompressed {len(out)} bytes, first16={out[:16].hex()}", flush=True)
    except Exception as e:
        # maybe comp_size is wrong; try decompressing full 2MB
        try:
            out = zlib.decompressobj(-15).decompress(d[base+4:base+CHUNK])
            print(f"chunk {ci}: hdr_size={comp_size} (full 2MB) -> {len(out)} bytes", flush=True)
        except Exception as e2:
            print(f"chunk {ci}: hdr_size={comp_size} -> FAILED {e2}", flush=True)
