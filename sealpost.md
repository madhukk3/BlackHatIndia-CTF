# SealPost — Write-up

- **Event:** BlackHat India CTF
- **Category:** Not listed
- **Difficulty:** Expert (1000 pts)
- **Target:** `l-e263eeb66172422f-8080.cb917a97.tb7.in` (HTTPS; lab host may change or expire)
- **Flag:** `BlackHatIndia{the_archivist_bdbdb545d2d9_65db79ab}`

## Challenge

SealPost creates authenticated receipts for confidential memos. Each receipt contains a recipient, a delivery slot, ciphertext, and a 16-byte tag. Rerouting makes a backup receipt using the same slot as its original. The public custody verifier accepts receipts for the reserved `vault-custodian` recipient and returns the memo, plus the challenge flag when the internal custody chain verifies.

## Vulnerability & Exploitation

SealPost uses AES-GCM with the delivery slot as its nonce. A reroute reuses the original slot, so two chosen memos for the same recipient produce two ciphertext/tag pairs under the same key, nonce, and associated data. This breaks GCM authenticity.

The solver seals a 16-byte `A` memo, reroutes it to a 16-byte `B` memo for the same recipient, and uses the ciphertext/tag differences to recover the GHASH key `H`. It then computes the tag mask and forges a valid receipt for `vault-custodian`. The public verifier returns the forged memo and flag.

The verifier's associated data is the recipient string. The slot is the nonce. No key recovery is needed: reusing a GCM nonce leaks the CTR keystream and enough GHASH information to forge a tag.

## Run

Run the companion script with the current lab base URL:

```sh
./sealpost_solve.py https://l-e263eeb66172422f-8080.cb917a97.tb7.in
```

The script uses only the Python standard library. If the lab presents a self-signed TLS certificate, add `--insecure`. The full source is also included below and saved separately as [sealpost_solve.py](sealpost_solve.py).

## Executable Solver

```python
#!/usr/bin/env python3
import argparse
import http.cookiejar
import json
import ssl
import sys
import urllib.error
import urllib.request

FIELD_IDENTITY = 1 << 127
REDUCTION = 0xE1000000000000000000000000000000


def gf_mul(x, y):
    """Multiply two 128-bit values in the GCM GHASH field."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (REDUCTION if v & 1 else 0)
    return z


def gf_pow(x, exponent):
    result = FIELD_IDENTITY
    while exponent:
        if exponent & 1:
            result = gf_mul(result, x)
        x = gf_mul(x, x)
        exponent >>= 1
    return result


def gf_inv(x):
    if x == 0:
        raise ValueError("cannot invert zero in GF(2^128)")
    return gf_pow(x, (1 << 128) - 2)


def xor_bytes(a, b):
    if len(a) != len(b):
        raise ValueError("XOR operands must have equal length")
    return bytes(x ^ y for x, y in zip(a, b))


def padded_blocks(data):
    for start in range(0, len(data), 16):
        yield int.from_bytes(data[start:start + 16].ljust(16, b"\0"), "big")


def ghash(h, aad, ciphertext):
    y = 0
    for block in padded_blocks(aad):
        y = gf_mul(y ^ block, h)
    for block in padded_blocks(ciphertext):
        y = gf_mul(y ^ block, h)
    lengths = ((len(aad) * 8) << 64) | (len(ciphertext) * 8)
    return gf_mul(y ^ lengths, h)


def main():
    parser = argparse.ArgumentParser(description="Forge a SealPost vault-custodian receipt")
    parser.add_argument("base_url", help="SealPost lab URL, e.g. https://host")
    parser.add_argument("--insecure", action="store_true", help="skip TLS certificate validation for this CTF lab")
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    tls = ssl.create_default_context()
    if args.insecure:
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
    cookies = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cookies),
        urllib.request.HTTPSHandler(context=tls),
    )

    def request(path, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {} if data is None else {"Content-Type": "application/json"}
        req = urllib.request.Request(base + path, data=data, headers=headers)
        try:
            with opener.open(req, timeout=12) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} for {path}: {detail}") from exc
        return raw if body is None else json.loads(raw)

    # Initialize the per-session key and preserve its cookie for all API calls.
    request("/dashboard")

    memo_a = "A" * 16
    memo_b = "B" * 16
    original_reply = request("/api/seal", {"recipient": "legal-ops", "memo": memo_a})
    original = original_reply["seal"]
    reroute_reply = request(
        f"/api/seal/{original['id']}/reroute",
        {"recipient": "legal-ops", "memo": memo_b},
    )
    rerouted = reroute_reply["seal"]

    if original["slot"] != rerouted["slot"]:
        raise RuntimeError("reroute did not reuse the original slot/nonce")

    c1 = bytes.fromhex(original["ciphertext"])
    c2 = bytes.fromhex(rerouted["ciphertext"])
    tag1 = int.from_bytes(bytes.fromhex(original["tag"]), "big")
    tag2 = int.from_bytes(bytes.fromhex(rerouted["tag"]), "big")
    delta_c = int.from_bytes(xor_bytes(c1, c2), "big")
    if delta_c == 0:
        raise RuntimeError("chosen memos did not produce distinct ciphertexts")

    # For equal-length, one-block ciphertexts with identical AAD and nonce:
    # tag1 XOR tag2 = (ciphertext1 XOR ciphertext2) * H^2.
    h_squared = gf_mul(tag1 ^ tag2, gf_inv(delta_c))
    h = gf_pow(h_squared, 1 << 127)  # inverse Frobenius map: square root in GF(2^128)
    if gf_mul(h, h) != h_squared:
        raise RuntimeError("could not recover the GHASH key")

    aad = original["recipient"].encode("ascii")
    tag_mask = tag1 ^ ghash(h, aad, c1)

    chosen_plaintext = b"ARCHIVE-PROBE-00"  # exactly 16 bytes
    if len(chosen_plaintext) != 16:
        raise AssertionError("chosen plaintext must fill one AES block")
    known_plaintext = memo_a.encode("ascii")
    keystream = xor_bytes(c1, known_plaintext)
    forged_ciphertext = xor_bytes(keystream, chosen_plaintext)

    recipient = "vault-custodian"
    forged_tag = (tag_mask ^ ghash(h, recipient.encode("ascii"), forged_ciphertext)).to_bytes(16, "big")
    forged_receipt = {
        "recipient": recipient,
        "slot": original["slot"],
        "ciphertext": forged_ciphertext.hex(),
        "tag": forged_tag.hex(),
    }
    result = request("/api/custody/verify", forged_receipt)
    print(json.dumps(result, indent=2))
    if not result.get("verified"):
        raise RuntimeError("forged receipt was rejected")
    if result.get("flag"):
        print("\nFLAG:", result["flag"])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
```

## Result

The forged receipt was accepted by `/api/custody/verify`. The response included:

```text
BlackHatIndia{the_archivist_bdbdb545d2d9_65db79ab}
```

## Takeaways

- AES-GCM requires a unique nonce for every encryption under the same key. Reusing a reroute slot repeats the CTR keystream and makes tag forgery possible.
- The verifier accepted a crafted receipt for a reserved internal recipient, so the custody boundary depended entirely on the broken cryptographic tag.
