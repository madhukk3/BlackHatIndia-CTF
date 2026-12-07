# KRAIT KR-1200 UART / U-Boot Flash Dump — Writeup

**Flag:** `BlackHatIndia{u4rt_h34d3r_n0_p4ssw0rd_s0_1_dump3d_th3_fl4sh_599ce448}`

## Challenge
A KRAIT KR-1200 router's UART console bridged over TLS TCP:
`ncat --ssl l-d77ca416bbdf4b2f-16354.cb917a97.tb7.in 443`
A "secure" recovery token lives in a write-protected SPI-flash area; firmware shell is password-locked. Hint: "console talks long before Linux does."

## Solution
1. Connect (TLS TCP). Device boots **U-Boot 2020.10-krait-r3** on MediaTek MT7621.
2. Spam keys during "Hit any key to stop autoboot" to reach the `=>` prompt (U-Boot has no auth).
3. `mtdparts` → `secure` partition: offset `0xff0000`, size `0x10000`, marked `ro`.
   Write-protection blocks writes, **not reads**.
4. Dump it:
   ```
   sf probe
   sf read 0x81000000 0xff0000 0x10000
   md.b 0x81000000 0x100
   ```
   Returns an obfuscated `SBLK` blob.
5. Read format from `factory` partition (`sf read 0x81000000 0x40000 0x200`):
   `SBLKv1 hdr=<magic[4],ver:u16,len:u16,key:u32,crc32:u32> payload^=key (LE)`
6. Parse: ver=1, len=69, key=`0xe3ee1662` (bytes `62 16 ee e3`), crc32=`0xad483e10`.
   XOR the 69-byte payload (offset 16) with the repeating 4-byte key.
   CRC32 of decoded plaintext matches the header → confirmed.

## Decode script
```python
b = bytes.fromhex("53424c4b0100450062 16eee3103e48ad ...")  # secure partition
ln  = int.from_bytes(b[6:8],'little')   # 69
key = b[8:12]                           # 62 16 ee e3
pay = b[16:16+ln]
flag = bytes(pay[i]^key[i%4] for i in range(ln)).decode()
```

## Key lesson
SPI-flash write protection (status-register BP bits / mtd ro flag) only prevents erasing/writing.
Data remains fully readable from a pre-OS bootloader console, which often has no authentication.
