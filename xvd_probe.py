#!/usr/bin/env python3
"""Probe gameos.xvd for how it is compressed. Try several strategies."""
import zlib
import sys
import struct

path = sys.argv[1] if len(sys.argv) > 1 else "gameos.xvd"
d = open(path, "rb").read()
print(f"size={len(d)} first16={d[:16].hex()}", flush=True)

# Strategy 1: whole file as one zlib stream
for name, wb in [("zlib", -15), ("raw-deflate", -1), ("gzip", 31)]:
    try:
        out = zlib.decompressobj(wb).decompress(d)
        print(f"[{name}] decompressed {len(out)} bytes (from {len(d)}), ratio {len(d)/len(out):.2f}", flush=True)
        print(f"   first32={out[:32].hex()}", flush=True)
    except Exception as e:
        print(f"[{name}] FAILED: {e}", flush=True)

# Strategy 2: chunked - each 2MB (0x200000) chunk zlib-compressed
CHUNK = 0x200000
print("\n--- chunked zlib probe (first 5 chunks) ---", flush=True)
try:
    for ci in range(5):
        chunk = d[ci*CHUNK:(ci+1)*CHUNK]
        if not chunk:
            break
        try:
            o = zlib.decompressobj(-15).decompress(chunk)
            print(f"chunk {ci}: {len(chunk)} -> {len(o)} bytes, first16={o[:16].hex()}", flush=True)
        except Exception as e:
            print(f"chunk {ci}: FAILED {e}", flush=True)
except Exception as e:
    print("chunk probe failed:", e, flush=True)
