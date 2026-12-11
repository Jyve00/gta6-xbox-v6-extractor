#!/usr/bin/env python3
"""
Extract game_scarlett_master.exe from the GTA6 gameos.xvd (Dynamic XVD).

Format (from LukeFZ/xvdtool):
  - 0x000-0x200: RSA signature (ignore)
  - 0x200: XvdHeader (0xE00 bytes)
  - Header fields (offsets from 0x200):
      0x18 DriveSize (ulong)
      0x80 Type (uint)  1=Dynamic
      0x84 ContentType (uint)
      0x88 EmbeddedXVDLength (uint)
      0x8C UserDataLength (uint)
      0x90 XvcDataLength (uint)
      0x94 DynamicHeaderLength (uint)
      0x98 BlockSize (uint) 0xAA000
      0x14C KeyMaterial (0x20) = CIK (encrypted with ODK via AES-ECB)
      0x18C SandboxId (8 chars)
      0x19C ProductId (0x10)
      0x1AC PDUID (0x10)
      0x29C ODKKeyslotID (uint)
  - Constants: PAGE_SIZE=0x1000, BLOCK_SIZE=0xAA000 (430080)
  - UserDataOffset = XVD_HEADER_INCL_SIGNATURE_SIZE (0x3000) + NumberOfMetadataPages*PAGE
      NumberOfMetadataPages = UserDataPageCount + XvcInfoPageCount + DynamicHeaderPageCount
      UserDataPageCount = ceil(UserDataLength/0x1000)
      XvcInfoPageCount = ceil(XvcDataLength/0x1000)
      DynamicHeaderPageCount = ceil(DynamicHeaderLength/0x1000)
  - DriveDataOffset = XVD_HEADER_INCL_SIGNATURE_SIZE + NumberOfMetadataPages*PAGE
  - Data is AES-XTS encrypted with CIK (tweak = VDUID[0x20..0x30] + headerId 0x1)
  - Compressed with XPRESS hash blocks (16KB uncompressed / 2KB compressed blocks)
  - For Dynamic XVD, each drive-data page maps via BAT to a physical block.

Steps:
  1. Decrypt CIK with standard ODK (AES-ECB, no pad).
  2. For a target virtual offset, map page -> physical block via BAT.
  3. Read the block, decompress XPRESS hash blocks, AES-XTS decrypt pages.
  4. Reconstruct the exe bytes and write them.
"""
import struct, hashlib, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

XVD = sys.argv[1] if len(sys.argv) > 1 else "gameos.xvd"
OUT = sys.argv[2] if len(sys.argv) > 2 else "game_scarlett_master.exe"

PAGE = 0x1000
BLOCK = 0xAA000  # 430080
HDR = 0x200
HDR_TOTAL = 0x3000  # 0x200 sig + 0xE00 header
Odk = bytes.fromhex("e6451745859fa4c72e367aa57a250c82357946070a50549300623b265b48161b")

d = open(XVD, "rb").read()

def u32(o): return struct.unpack_from("<I", d, o)[0]
def u64(o): return struct.unpack_from("<Q", d, o)[0]

hdr = HDR
drive_size = u64(hdr + 0x18)
vtype = u32(hdr + 0x80)
ctype = u32(hdr + 0x84)
embedded_len = u32(hdr + 0x88)
userdata_len = u32(hdr + 0x8C)
xvc_len = u32(hdr + 0x90)
dynhdr_len = u32(hdr + 0x94)
block_size = u32(hdr + 0x98)
vk = d[hdr + 0x14C:hdr + 0x16C]
sandbox = d[hdr + 0x18C:hdr + 0x194]
product = d[hdr + 0x19C:hdr + 0x1AC]
pduid = d[hdr + 0x1AC:hdr + 0x1BC]
odk_slot = u32(hdr + 0x29C)
vduid = d[hdr + 0x20:hdr + 0x30]
print(f"drive_size={drive_size} type={vtype} ctype=0x{ctype:X} embedded={embedded_len} "
      f"userdata_len={userdata_len} xvc_len={xvc_len} dynhdr_len={dynhdr_len} "
      f"block_size=0x{block_size:X} odk_slot={odk_slot}", flush=True)
print(f"sandbox={sandbox!r} product={product!r} pduid={pduid.hex()}", flush=True)

def ceil_div(a, b): return (a + b - 1) // b

userdata_pages = ceil_div(userdata_len, PAGE)
xvc_pages = ceil_div(xvc_len, PAGE)
dynhdr_pages = ceil_div(dynhdr_len, PAGE)
meta_pages = userdata_pages + xvc_pages + dynhdr_pages
drive_data_offset = HDR_TOTAL + meta_pages * PAGE

print(f"userdata_pages={userdata_pages} xvc_pages={xvc_pages} dynhdr_pages={dynhdr_pages} "
      f"meta_pages={meta_pages} drive_data_offset=0x{drive_data_offset:X}", flush=True)

# Decrypt CIK with ODK (AES-ECB)
dec = Cipher(algorithms.AES(Odk), modes.ECB()).decryptor()
cik = dec.update(vk) + dec.finalize()
print(f"CIK (decrypted)={cik.hex()} sha256={hashlib.sha256(cik).hexdigest().upper()}", flush=True)
print(f"CIK is zeros? {cik == b'\\x00'*32}", flush=True)

# AES-XTS decrypt a single page given its data unit number
def xts_decrypt_page(page_bytes, data_unit):
    tweak = bytearray(16)
    tweak[0:8] = vduid[0:8]
    struct.pack_into("<I", tweak, 8, 0x1)  # headerId
    key = cik  # 32 bytes: split into data + tweak keys internally by cryptography? No.
    # cryptography's AES-XTS takes a 64-byte key (dataKey || tweakKey)
    full_key = cik + cik
    cipher = Cipher(algorithms.AES(full_key), modes.XTS(tweak)).decryptor()
    return cipher.update(page_bytes) + cipher.finalize()

# BAT lives at DynamicHeaderOffset + blockIndex*4
dynhdr_offset = HDR_TOTAL + meta_pages * PAGE  # same as drive_data_offset? check
# Actually DynamicHeaderOffset = XVD_HEADER_INCL_SIGNATURE_SIZE + NumberOfMetadataPages*PAGE
bat_offset = HDR_TOTAL + meta_pages * PAGE
print(f"BAT offset=0x{bat_offset:X}", flush=True)

def bat_entry(block_index):
    return u32(bat_offset + block_index * 4)

def virtual_to_physical(virt_offset):
    # Dynamic XVD mapping
    data_start = virt_offset + meta_pages * PAGE
    page_num = data_start // PAGE
    in_block_off = data_start % PAGE
    # first dynamic page
    # QueryFirstDynamicPage: for Dynamic, firstDynamicPage = NumberOfMetadataPages + ...
    # From LibXboxOne XvdMath: QueryFirstDynamicPage(NumberOfMetadataPages)
    #   = NumberOfMetadataPages + (blocks * entries_per_block) ... need actual formula
    # Simpler: the embedded XVD + metadata are before drive_data. Dynamic pages start at
    #   drive_data_offset. BAT maps block number -> physical page.
    block_num = data_start // BLOCK
    in_block_off = data_start % BLOCK
    phys_page = bat_entry(block_num)
    if phys_page == 0xFFFFFFFF:
        return None, in_block_off
    phys_off = phys_page * PAGE + in_block_off
    return phys_off, in_block_off

# For a fixed/dynamic XVD, static data (before dynamic region) is at drive_data_offset directly.
# The exe is likely in the "static" portion (early in drive data). Let's just try direct mapping:
# page N of drive data -> drive_data_offset + N*PAGE, decompressed.

# XPRESS hash-block decompress
def xpress_decompress_block(comp):
    """Decompress a 0xAA000-byte hash block (1000 hash blocks of 2KB each)."""
    out = bytearray()
    pos = 0
    while pos < len(comp) and len(out) < BLOCK:
        flags = comp[pos]
        pos += 1
        for b in range(8):
            if len(out) >= BLOCK:
                break
            if flags & (1 << b):
                # match
                if pos + 2 > len(comp):
                    break
                ref = (comp[pos] | (comp[pos+1] << 8)) & 0x7FF
                pos += 2
                length = 3 + (ref & 0x7)
                ref >>= 3
                start = len(out) - ref - 1
                for i in range(length):
                    out.append(out[start + i])
            else:
                if pos >= len(comp):
                    break
                out.append(comp[pos])
                pos += 1
    return bytes(out)

# Test: decrypt + decompress the first drive-data page and look for MZ
def read_drive_page(page_num):
    phys_off = drive_data_offset + page_num * PAGE
    raw = d[phys_off:phys_off + PAGE]
    if not raw:
        return None
    dec_page = xts_decrypt_page(raw, page_num)
    # decompress: a page is 16KB, comes from hash blocks
    # The 2KB hash blocks within a block are compressed; a full page may span multiple.
    # For simplicity, try decompressing assuming the page's data is stored in hash blocks.
    # Actually hash block structure: 0xAA000 = 1000 * 2048. Each 2KB is a compressed block.
    # A 16KB page = 8 hash blocks. We need to find which hash block(s) hold this page.
    # This requires the hash tree. For now, try treating whole page as raw (uncompressed).
    return dec_page

# Check first page for MZ
p0 = read_drive_page(0)
if p0:
    print(f"page0 first 32: {p0[:32].hex()}", flush=True)
    mz = p0.find(b"MZ")
    print(f"page0 MZ at: {mz}", flush=True)
