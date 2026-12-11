#!/usr/bin/env python3
"""
The on-disk XVD magic is 0x1DD3014E (compressed XVD). The canonical
uncompressed XVD magic is 0x1D3D014E. The difference is 0x00EE0000,
which suggests the header is XOR-encrypted with a repeating 4-byte key
whose first word is 0x0000EE00 (LE bytes 00 00 EE 00).

Try XOR-decrypting the header with candidate keys and check whether the
fields become sane (data_offset < filesize, file_count small, etc.).
"""
import struct
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "gameos.xvd"
d = open(path, "rb").read()
filesize = len(d)

REAL_MAGIC = 0x1D3D014E
ON_DISK_MAGIC = 0x1DD3014E
key_hint = REAL_MAGIC ^ ON_DISK_MAGIC
print(f"real magic=0x{REAL_MAGIC:08X} disk=0x{ON_DISK_MAGIC:08X} xor=0x{key_hint:08X}", flush=True)

def try_key(key4):
    magic, = struct.unpack_from("<I", d, 0)
    magic_p = magic ^ key4
    if magic_p != REAL_MAGIC:
        return None
    (data_off,) = struct.unpack_from("<I", d, 0x04)
    (ft_size,) = struct.unpack_from("<I", d, 0x08)
    (ft_off,) = struct.unpack_from("<I", d, 0x0C)
    (fcount,) = struct.unpack_from("<I", d, 0x10)
    (dcount,) = struct.unpack_from("<I", d, 0x14)
    (dtree_off,) = struct.unpack_from("<I", d, 0x1C)
    (ftree_off,) = struct.unpack_from("<I", d, 0x24)
    (hdr_size,) = struct.unpack_from("<I", d, 0x28)
    (total,) = struct.unpack_from("<I", d, 0x2C)
    data_off ^= key4
    ft_size ^= key4
    ft_off ^= key4
    fcount ^= key4
    dcount ^= key4
    dtree_off ^= key4
    ftree_off ^= key4
    hdr_size ^= key4
    total ^= key4
    return dict(data_off=data_off, ft_size=ft_size, ft_off=ft_off, fcount=fcount,
                dcount=dcount, dtree_off=dtree_off, ftree_off=ftree_off,
                hdr_size=hdr_size, total=total)

def sane(h):
    return (h["data_off"] < filesize and 0 < h["ft_off"] < filesize
            and 0 < h["fcount"] < 100000 and h["total"] <= filesize + 10**6
            and h["hdr_size"] <= filesize)

# Try the derived 4-byte key (repeating)
key4 = key_hint & 0xFFFFFFFF
h = try_key(key4)
if h:
    print(f"candidate key word 0x{key4:08X} ->", flush=True)
    print(f"  {h}", flush=True)
    print(f"  sane? {sane(h)}", flush=True)

# Also try treating the key as the 4 bytes on disk XOR real magic per-position
# and brute a few common patterns
print("\n--- scan: for each 4-byte aligned position, XOR header with key=disk[pos:] and check magic ---", flush=True)
# Simpler: assume key repeats every 4 bytes = first 4 bytes XOR'd to real at each field
# Just report the raw header fields decoded as if key is single repeating word
for kw in [key4]:
    h = try_key(kw)
    if h and sane(h):
        print("FOUND SANE with word 0x%08X" % kw, flush=True)
        for k, v in h.items():
            print(f"    {k} = {v} (0x{v:08X})", flush=True)
