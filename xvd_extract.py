#!/usr/bin/env python3
"""
Minimal Xbox Virtual Disk (XVD) parser.
Extracts named files from a .xvd package.

XVD layout (all offsets/lengths little-endian, 32-bit unless noted):
  Header (128 bytes):
    0x00  u32 Magic          = 0x1D3D014E
    0x04  u32 DataOffset     (offset to start of file data region)
    0x08  u32 FileTableSize
    0x0C  u32 FileTableOffset
    0x10  u32 FileCount
    0x14  u32 DirectoryCount
    0x18  u32 DirectoryTreeSize
    0x1C  u32 DirectoryTreeOffset
    0x20  u32 FileTreeSize
    0x24  u32 FileTreeOffset
    0x28  u32 HeaderSize
    ...
  File Table entry (64 bytes each, at FileTableOffset):
    0x00  u32 FileAttributes
    0x04  u32 FileAttributes2
    0x08  u32 FileOffset
    0x0C  u32 FileLength
    0x10  u32 DataOffset     (absolute offset in file, points into data region)
    0x14  u32 DataLength
    0x18  u32 FileNameOffset (offset from FileTableOffset to the UTF-16 file name)
    0x1C  u16 FileNameLength (in bytes)
    0x1E  u16 FileNameLength2
    0x20  u32 PathOffset
    0x24  u16 PathLength
    0x26  u16 PathLength2
    0x28  16x u8 FileHash
    ...
"""
import struct
import sys
import os

MAGIC = 0x1DD3014E
ENTRY_SIZE = 64


def parse_xvd(path):
    with open(path, "rb") as f:
        data = f.read()
    print(f"read {len(data)} bytes", flush=True)
    magic, = struct.unpack_from("<I", data, 0x00)
    if magic != MAGIC:
        raise ValueError(f"not an XVD (magic=0x{magic:08X})")
    (data_off, file_tbl_size, file_tbl_off, file_count,
     dir_count, dir_tree_size, dir_tree_off, file_tree_size, file_tree_off,
     header_size) = struct.unpack_from("<10I", data, 0x04)
    print(f"magic=0x{magic:08X} header_size={header_size} "
          f"data_off={data_off} file_tbl_off={file_tbl_off} "
          f"file_count={file_count} file_tbl_size={file_tbl_size}", flush=True)
    files = []
    for i in range(file_count):
        off = file_tbl_off + i * ENTRY_SIZE
        (attrs, attrs2, file_off, file_len,
         data_off_e, data_len, fn_off, fn_len, fn_len2,
         path_off, path_len, path_len2) = struct.unpack_from("<12H", data, off)
        name_bytes = data[file_tbl_off + fn_off:file_tbl_off + fn_off + fn_len]
        name = name_bytes.decode("utf-16-le", errors="replace")
        files.append((name, data_off_e, data_len, attrs))
        if (i + 1) % 20 == 0 or i == file_count - 1:
            print(f"  parsed {i+1}/{file_count}", flush=True)
    return files


def main():
    if len(sys.argv) < 2:
        print("usage: xvd_extract.py <file.xvd> [name ...]")
        print("  no names -> list; with names -> extract those files")
        sys.exit(2)
    xvd = sys.argv[1]
    wanted = set(sys.argv[2:]) if len(sys.argv) > 2 else None
    files = parse_xvd(xvd)
    print(f"\n{len(files)} entries found:")
    extracted = 0
    for name, doff, dlen, attrs in files:
        if wanted is None:
            print(f"  {dlen:>12d}  {name}")
        else:
            base = name.rsplit("\\", 1)[-1]
            if base in wanted or name in wanted:
                out = os.path.join(".", base)
                with open(xvd, "rb") as f:
                    f.seek(doff)
                    blob = f.read(dlen)
                with open(out, "wb") as o:
                    o.write(blob)
                print(f"  extracted {dlen:>12d}  {name} -> {out}")
                extracted += 1
    if wanted is not None and extracted == 0:
        print("no matching file found")
        sys.exit(1)


if __name__ == "__main__":
    main()
