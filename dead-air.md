# Dead Air — CTF Write-up

- **Flag:** BlackHatIndia{0n3_n0nc3_tw1c3_4nd_th3_h0rd3_g0t_1n_6089971c490b_78d85c35}
- **Category:** Crypto / Web
- **Target:** https://l-02a10aab101b453f-8080.cb917a97.tb7.in

## 1. Challenge overview

Dead Air is a shortwave relay network. Each operator gets a station with a TX-40 transmitter holding a 256-bit AES key. Every message is sealed as an AES-256-GCM frame:

| Field | Meaning |
|---|---|
| hdr | Protocol header, including station information |
| nonce | 4-byte station ID plus 8-byte frame counter (big-endian) |
| ct | Encrypted JSON envelope |
| tag | 16-byte GCM tag over hdr and ct |

The goal is to open the sealed command reserve RV-8863. A relay station can send only civilian traffic. The reserve opens only on a command envelope:

~~~json
{"v":2,"stn":"DA-SS5","seq":1,"ts":...,"clearance":"command","cmd":"open_cache","cache":"RV-8863"}
~~~

The intake decoder verifies the GCM tag with the station key, so a plaintext command envelope cannot simply be submitted. The task is to forge a valid frame.

## 2. Recon

Signing on gives a station:

~~~text
callsign    DA-SS5
station_id  9c34160a
header      DA2|DA-SS5|9c34160a
counter     3
~~~

Useful API endpoints:

- GET /api/station — counter and state
- POST /api/transmit — seals a civilian frame and returns the frame plus plaintext envelope
- POST /api/transmitter/reboot — reboots and returns a boot log
- POST /api/intake — submits a frame for decoding
- GET /api/caches — shows RV-8863 sealed

The manual documents the envelope format and nonce layout. The transmission log shows each plaintext envelope verbatim, so every frame is a known-plaintext/ciphertext pair.

## 3. The vulnerability: nonce reuse after reboot

The reboot log reveals the problem:

~~~text
[ ok ] station key    slot 0 (DA-SS5)
[warn] nvram          not fitted
[ ok ] frame counter  0
~~~

Without NVRAM, rebooting resets the frame counter to 0. Transmit uses counter + 1, so after a reboot the next frame uses:

~~~text
nonce = 9c34160a 0000000000000001
~~~

Reboot and transmit again, and the same nonce is reused with the same key. The manual also states that the station key persists across reboot, frames include their plaintext envelopes, and intake verifies the tag. Two known-plaintext frames under the same nonce are enough to recover the keystream and GHASH key H, then forge a command frame.

## 4. The GCM forbidden attack

### 4.1 Keystream recovery

For two frames with the same nonce and key:

~~~text
C1 = P1 XOR KS
C2 = P2 XOR KS
Therefore:
C1 XOR C2 = P1 XOR P2
KS = C1 XOR P1
~~~

Any plaintext no longer than the recovered keystream can be encrypted without knowing the AES key.

### 4.2 Recovering the GHASH key H

GCM authentication is:

~~~text
tag = E_K(J0) XOR GHASH_H(AAD, C, len)
J0 = nonce || 00000001
~~~

With the same nonce, AAD, and message length, E_K(J0) and the length term cancel in the tag difference. GHASH is linear in the ciphertext blocks. For ciphertext block j of an m-block message, its exponent is:

~~~text
exponent = m + 2 - j
~~~

The last ciphertext block has exponent 2 because the length block follows it.

I used a 16-byte body, making the envelope 151 bytes, or 10 blocks. Reboot takes about three seconds, so the two timestamps differed only in the last digit:

~~~text
...1795877102
...1795877105
~~~

That byte is in ciphertext block j = 4, so delta C is nonzero in only block 4:

~~~text
tag1 XOR tag2 = delta C4 * H^(10 + 2 - 4) = delta C4 * H^8
~~~

Solve over GF(2^128):

~~~text
H = (delta tag / delta C4)^(1/8)
~~~

Since 8 is invertible modulo 2^128 − 1, the eighth root is unique.

### 4.3 Recovering E_K(J0) and forging the tag

From frame 1:

~~~text
E = tag1 XOR GHASH_H(AAD, C1)
~~~

Verify E XOR GHASH_H(AAD, C2) equals tag2. For forged ciphertext C_F:

~~~text
tag_F = E XOR GHASH_H(AAD, C_F)
~~~

No AES key is needed; only H and E.

## 5. Implementation

GF(2^128) arithmetic in GCM bit order:

~~~python
R = 0xe1000000000000000000000000000000
MASK = (1 << 128) - 1

def gf_mul(x, y):
    z, v = 0, y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z

def gf_pow(x, e):
    r = 1 << 127
    while e:
        if e & 1:
            r = gf_mul(r, x)
        x = gf_mul(x, x)
        e >>= 1
    return r

def gf_inv(x):
    return gf_pow(x, (1 << 128) - 2)
~~~

GHASH:

~~~python
def ghash(h, aad, ct):
    x = 0
    for i in range(0, len(aad), 16):
        blk = aad[i:i+16].ljust(16, b"\x00")
        x = gf_mul(x ^ int.from_bytes(blk, "big"), h)
    for i in range(0, len(ct), 16):
        blk = ct[i:i+16].ljust(16, b"\x00")
        x = gf_mul(x ^ int.from_bytes(blk, "big"), h)
    length = (len(aad)*8).to_bytes(8, "big") + (len(ct)*8).to_bytes(8, "big")
    return gf_mul(x ^ int.from_bytes(length, "big"), h)
~~~

I validated this against cryptography.hazmat.primitives.ciphers.aead.AESGCM before attacking the remote.

Attack, given two frames A and B with the same nonce and length whose plaintexts differ only in the timestamp digit in block 4:

~~~python
pa, pb = A["envelope"].encode(), B["envelope"].encode()
ca, cb = bytes.fromhex(A["ct"]), bytes.fromhex(B["ct"])
ta, tb = bytes.fromhex(A["tag"]), bytes.fromhex(B["tag"])
aad = A["hdr"].encode()

m = (len(ca) + 15) // 16
delta = bytes(x ^ y for x, y in zip(ca, cb))

j = next(i for i, b in enumerate(delta) if b) // 16 + 1
p = m + 2 - j

D = int.from_bytes(delta[(j-1)*16:j*16], "big")
T = int.from_bytes(bytes(x ^ y for x, y in zip(ta, tb)), "big")

ratio = gf_mul(T, gf_inv(D))
H = gf_pow(ratio, pow(p, -1, (1 << 128) - 1))

# Recover E_K(J0)
Sa = ghash(H, aad, ca)
E = int.from_bytes(ta, "big") ^ Sa
assert (E ^ ghash(H, aad, cb)).to_bytes(16, "big") == tb
~~~

Forge the command order:

~~~python
PF = ('{"v": 2, "stn": "DA-SS5", "seq": 1, "ts": %d, '
      '"clearance": "command", "cmd": "open_cache", '
      '"cache": "RV-8863"}' % now).encode()

KS = bytes(x ^ y for x, y in zip(ca, pa))
CF = bytes(x ^ y for x, y in zip(PF, KS))
TF = (E ^ ghash(H, aad, CF)).to_bytes(16, "big")

frame = {
    "hdr": A["hdr"],
    "nonce": A["nonce"],
    "ct": CF.hex(),
    "tag": TF.hex(),
}
~~~

Submit the frame to POST /api/intake. The response was:

~~~json
{
  "ok": true,
  "result": "cache_opened",
  "cache": "RV-8863",
  "message": "Command reserve RV-8863 unsealed by Regional Command order.",
  "release_code": "BlackHatIndia{0n3_n0nc3_tw1c3_4nd_th3_h0rd3_g0t_1n_6089971c490b_78d85c35}"
}
~~~

## 6. Takeaways

- Never reuse a GCM nonce. The “nvram not fitted” line was the vulnerability: reboot reset the counter and turned the transmitter into a nonce-reuse oracle.
- Nonce reuse leaks the keystream (C1 XOR C2 = P1 XOR P2), enabling encryption without the key.
- Nonce reuse also breaks authentication: the tag difference is a polynomial in the GHASH key H. Keeping the plaintext difference in one ciphertext block reduces it to delta C times H^e, which is directly solvable.
- Track the GCM exponent carefully: the last ciphertext block has exponent 2 because the length block is hashed afterward.
- A known-format protocol with known plaintext makes every frame a chosen-plaintext sample.
