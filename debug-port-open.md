# Debug Port Open — Write-up

- **Event:** BlackHat India CTF
- **Category:** Hardware
- **Difficulty:** Easy (150 pts)
- **Target:** KRAIT KR-1200 router, MediaTek MT7621AT SoC, `U-Boot 2020.10-krait-r3`
- **Flag:** `BlackHatIndia{u4rt_h34d3r_n0_p4ssw0rd_s0_1_dump3d_th3_fl4sh_599ce448}`

## Challenge

Four unpopulated pins (`GND RX TX VCC`) next to the SoC are a UART debug header. A USB-serial
adapter bridges the console to TCP (115200 8N1). The vendor claims a device recovery token lives
in a write-protected "secure" area of the SPI flash and "can never be read out." The firmware
shell wants a password we don't have — but *"the console starts talking long before Linux does."*

That last line is the whole hint: the thing talking before Linux is the **bootloader**, and U-Boot
never asks for the firmware password.

## Solution

### 1. Catch the bootloader prompt

Connect to the TLS-wrapped UART bridge and spam Enter during U-Boot's 3-second autoboot countdown
to drop into the `=>` prompt.

```
U-Boot 2020.10-krait-r3 (Jul 14 2023 - 09:12:47 +0800)
CPU:   MediaTek MT7621AT ver 1, eco 3
Model: KRAIT KR-1200 (rev C2)
Hit any key to stop autoboot:  3  2  1  0
=>
```

### 2. Enumerate the flash layout

`printenv` / `mtdparts` reveal six partitions:

```
spi0.0: 192k(u-boot)ro, 64k(u-boot-env), 64k(factory)ro,
        4096k(kernel), 11904k(rootfs), 64k(secure)ro

 5: secure   0x00010000   0x00ff0000   mask_flags=1   <- "write-protected"
```

### 3. Read the "unreadable" region

The write-protect (`ro`) bit only blocks **erase/write**, not reads. `sf read` pulls the secure
partition straight into RAM:

```
=> sf probe 0
=> sf read 0x80800000 0xff0000 0x10000
=> md.b 0x80800000 0x400
80800000: 53 42 4c 4b 01 00 45 00 62 16 ee e3 10 3e 48 ad   SBLK..E.b....>H.
80800010: 20 7a 8f 80 09 5e 8f 97 2b 78 8a 8a 03 6d 9b d7    z...^..+x...m..
...
```

Not plaintext — an `SBLK` container.

### 4. Learn the container format from `factory`

The `factory` partition (offset `0x40000`) conveniently documents the format:

```
=> sf read 0x80800000 0x40000 0x10000
=> md.b 0x80800000 0x200
KRAIT-FACTORY v2
model=KR-1200
serial=KR1200-2307-004417
mac0=e4:9a:dc:3f:71:0c
...
sec_store=mtd5 fmt=SBLKv1 hdr=<magic[4],ver:u16,len:u16,key:u32,crc32:u32> payload^=key (LE)
```

So the 16-byte header is `magic | ver | len | key(u32) | crc32`, and the payload is simply XORed
with the repeating 4-byte key — and **the key is stored in the header itself**.

### 5. Decrypt

```python
import zlib
blob = bytes.fromhex(
"53424c4b010045006216eee3103e48ad"
"207a8f80095e8f972b788a8a036d9bd7"
"1062b18b51228ad01049800d3d66..."  # full secure-partition blob
)
ver = int.from_bytes(blob[4:6], "little")
ln  = int.from_bytes(blob[6:8], "little")   # 69
key = blob[8:12]                            # 62 16 ee e3
crc = int.from_bytes(blob[12:16], "little") # 0xad483e10
payload = blob[16:16+ln]
pt = bytes(payload[i] ^ key[i % 4] for i in range(len(payload)))
assert zlib.crc32(pt) & 0xffffffff == crc
print(pt.decode())
```

Output (CRC32 matches — clean decrypt):

```
BlackHatIndia{u4rt_h34d3r_n0_p4ssw0rd_s0_1_dump3d_th3_fl4sh_599ce448}
```

## Takeaways

- A UART debug header with an interruptible bootloader is a full pre-auth read primitive; the
  firmware shell password is irrelevant.
- Flash **write protection is not read protection.** `sf read` dumps "secure" regions regardless.
- Secrets stored with their own decryption key alongside them (the `SBLK` key u32) offer no real
  confidentiality — obfuscation, not encryption.
- The flag text spells out the intended lesson: UART header, no password, so dump the flash.
