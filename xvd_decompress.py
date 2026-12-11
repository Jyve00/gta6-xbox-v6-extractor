#!/usr/bin/env python3
"""
Decrypt + decompress the GTA6 gameos.xvd drive data and locate the PE.

Dynamic XVD layout (offsets from 0x0):
  0x000-0x200: RSA signature
  0x200-0xE00: XvdHeader
  0x3000:      Drive Data Offset (start of encrypted/compressed blocks)
  BlockSize = 0xAA000 (430080), each block = 1000 XPRESS hash blocks of 2048 bytes

Algorithm for one drive-data block:
  1. Read 0xAA000 bytes at (drive_data_offset + blockIndex*BlockSize)
  2. AES-XTS decrypt with CIK (tweak = VDUID[0:8] + headerId 1)
  3. Decompress the 1000 XPRESS hash blocks -> 1000*2048 bytes
  4. Search decompressed stream for MZ / PE
"""
import struct, hashlib, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

XVD = sys.argv[1] if len(sys.argv) > 1 else "gameos.xvd"
ODK_HEX = sys.argv[2] if len(sys.argv) > 2 else "1042d17b3d6b9348319739de266a9c89d7e10869956903940568a85043575016"

PAGE = 0x1000
BLOCK = 0xAA000
HDR = 0x200
DRIVE_DATA = 0x22D0000

d = open(XVD, "rb").read()

vk = d[HDR + 0x14C:HDR + 0x16C]
vduid = d[HDR + 0x20:HDR + 0x30]

# Decrypt CIK with ODK (AES-ECB)
odk = bytes.fromhex(ODK_HEX)
dec = Cipher(algorithms.AES(odk), modes.ECB()).decryptor()
cik = dec.update(vk) + dec.finalize()
print(f"ODK={ODK_HEX[:16]}.. CIK={cik.hex()} sha256={hashlib.sha256(cik).hexdigest().upper()}", flush=True)
print("TestCIK expected: 6786C11B788ED5CCE3C7695425CB82970347180650893D1B5613B2EFB33F9F4E", flush=True)


def xts_decrypt(raw, data_unit):
    tweak = bytearray(16)
    tweak[0:8] = vduid[0:8]
    struct.pack_into("<I", tweak, 8, 1)  # headerId
    cipher = Cipher(algorithms.AES(cik + cik), modes.XTS(bytes(tweak))).decryptor()
    return cipher.update(raw) + cipher.finalize()


def decompress_hash_block(comp):
    """Decompress one XPRESS hash block (2048 bytes output)."""
    out = bytearray()
    pos = 0
    while len(out) < 2048 and pos < len(comp):
        flags = comp[pos]
        pos += 1
        for b in range(8):
            if len(out) >= 2048:
                break
            if flags & (1 << b):
                # match: 2 bytes -> 12-bit ref; low 3 bits = length-3
                if pos + 2 > len(comp):
                    break
                ref = (comp[pos] | (comp[pos + 1] << 8)) & 0x7FF
                pos += 2
                length = 3 + (ref & 0x7)
                ref >>= 3
                start = len(out) - ref - 1
                if start < 0:
                    return bytes(out), False
                for i in range(length):
                    out.append(out[start + i])
            else:
                out.append(comp[pos])
                pos += 1
    return bytes(out), (len(out) == 2048)


# Decrypt + decompress the first block, search for MZ
raw_block = d[DRIVE_DATA:DRIVE_DATA + BLOCK]
dec_block = xts_decrypt(raw_block, 0)
print(f"decrypted block size={len(dec_block)}", flush=True)

# Try decompressing all 1000 hash blocks
stream = bytearray()
ok_blocks = 0
for i in range(1000):
    hb = dec_block[i * 2048:(i + 1) * 2048]
    out, ok = decompress_hash_block(hb)
    stream.extend(out)
    if ok:
        ok_blocks += 1
print(f"decompressed {ok_blocks}/1000 hash blocks, stream len={len(stream)}", flush=True)

mz = stream.find(b"MZ")
print(f"MZ at offset {mz} in decompressed stream", flush=True)
if mz >= 0:
    print(f"context: {stream[mz:mz+64].hex()}", flush=True)
