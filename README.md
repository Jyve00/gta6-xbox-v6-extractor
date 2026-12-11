# GTA VI — Xbox Series X Build Extractor

Tooling for unpacking the **Xbox Series X** build of *Grand Theft Auto VI*
(`gameos.xvd`, a Dynamic XVD container) on macOS.

## What this does

The Xbox build of GTA VI ships as a single `gameos.xvd` file. An XVD is an
encrypted, compressed, block-addressed container — not a plain archive. This
project decrypts and decompresses it so the underlying game files
(`*.rpf`, DLLs, `game_scarlett_master.exe`, etc.) can be read.

## Container format (Dynamic XVD)

| Region | Offset | Notes |
|--------|--------|-------|
| Signature | `0x000–0x200` | RSA signature of the header (ignored) |
| XvdHeader | `0x200` (0xE00 bytes) | Volume flags, CIK, hashes, BAT metadata |
| Metadata pages | after header | UserData / XvcInfo / DynamicHeader pages |
| Drive data | computed | AES-XTS encrypted + XPRESS hash-block compressed |

Key header fields (offsets from `0x200`): `DriveSize`, `Type`, `ContentType`,
`EmbeddedXVDLength`, `UserDataLength`, `XvcDataLength`, `DynamicHeaderLength`,
`BlockSize` (`0xAA000`), `KeyMaterial` (0x20, the **CIK**), `ODKKeyslotID`,
`VDUID` (`0x20–0x30`).

## Encryption / decryption

- **CIK** (`KeyMaterial`) is AES-ECB decrypted with the ODK from the header's
  `ODKKeyslotID`.
- **Drive data** is **AES-XTS** with the CIK split into `(tweakKey, dataKey)`.
- The XTS tweak is `[VDUID (8) || headerId (4, little-endian) || 4 pad]`.
- Compressed with **XPRESS hash blocks**: one `0xAA000`-byte block = 1000
  2 KB hash blocks; each hash block is 16 KB uncompressed.

## Tooling in this repo

- `xvdtool/` — LukeFZ/xvdtool (LibXboxOne + XVDTool), built for macOS. Parses
  the XVD, verifies the hash tree, and decrypts the CIK + data.
- `xvd_extract.py` / `xvd_extract2.py` — extract `game_scarlett_master.exe`
  from the dynamic XVD.
- `xvd_decompress.py` — XPRESS hash-block decompressor.
- `xvd_key.py` — CIK/ODK handling.
- `xvd_probe.py` / `xvd_block.py` — header probing and block inspection.

## Current status

- ✅ XVD header parsing works (drive size, type, content type, userdata length).
- ✅ Hash-tree verification succeeds over the encrypted data (confirms the
  AES-XTS decryption is correct).
- ⚠️ Full extraction is blocked on the **StandardOdk (ODK slot 0)** key. The
  tool knows RedOdk by SHA-256 hash but does not store its bytes; the game's
  header ODK slot is `0` (StandardOdk), which the tool cannot decrypt. Once the
  StandardOdk key bytes are supplied (e.g. via `-odkfile`), extraction should
  proceed.

## How to run

```bash
# Inspect the header
./xvdtool/XVDTool -i ~/Games/GTA6.Xbox.v1.0.2.1-CYBERLEEK/gameos.xvd

# Extract an embedded exe (needs the StandardOdk key)
./xvdtool/XVDTool -xf ~/Games/GTA6.Xbox.v1.0.2.1-CYBERLEEK/gameos.xvd -odkfile <odk.bin>

# Python helpers
python3 xvd_extract.py ~/Games/GTA6.Xbox.v1.0.2.1-CYBERLEEK/gameos.xvd out.exe
```

## Notes

- Game data (`gameos.xvd`, ~209 GB) is **not** committed here — supply your own.
- The Xbox Series X build is x86-64 C++. This extractor only unpacks the files;
  it does not recompile the game.
