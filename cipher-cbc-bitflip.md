# Cipher CBC Bitflip — Write-up

- **Event:** BlackHat India CTF
- **Category:** Cryptography
- **Difficulty:** Expert (1000 pts)
- **Target:** Aether Cipher Vault Gateway (`https://l-ce9709ed029f41b6-8080.cb917a97.tb7.in`)
- **Flag:** `BlackHatIndia{cipher_cbc_bitflip_55e916714669_075e5581}`

## Challenge

The service provides an endpoint `/api/session` that issues guest tokens encrypted with AES-128-CBC. The initialization vector (IV) is prepended to the ciphertext. The decrypted plaintext format is:

```text
role=guest;adm=0;session=<hex>
```

Because AES-CBC does not authenticate ciphertext (no MAC / AEAD), modifying the IV directly alters the first plaintext block upon decryption:

$$P_0 = D_K(C_0) \oplus IV$$

## Vulnerability & Exploitation

The first 16 bytes of plaintext are exactly `role=guest;adm=0`:

| Byte Index | Original Char | Target Char | XOR Delta (`Orig ^ Target`) |
|:---:|:---:|:---:|:---:|
| 5 | `'g'` | `'a'` | `'g' ^ 'a'` |
| 6 | `'u'` | `'d'` | `'u' ^ 'd'` |
| 7 | `'e'` | `'m'` | `'e' ^ 'm'` |
| 8 | `'s'` | `'i'` | `'s' ^ 'i'` |
| 9 | `'t'` | `'n'` | `'t' ^ 'n'` |
| 15 | `'0'` | `'1'` | `'0' ^ '1'` |

By XORing these bytes into the IV, the decrypted plaintext for block 0 changes from `role=guest;adm=0` to `role=admin;adm=1` without corrupting subsequent blocks.

### Exploit Script

```python
import json, urllib.request

base_url = "https://l-ce9709ed029f41b6-8080.cb917a97.tb7.in"

# 1. Fetch guest token
with urllib.request.urlopen(base_url + "/api/session") as r:
    data = json.loads(r.read().decode())
    token_hex = data["token"]

raw = bytearray.fromhex(token_hex)
iv = raw[:16]
ct = raw[16:]

orig_block = b"role=guest;adm=0"
target_block = b"role=admin;adm=1"

for i in range(16):
    iv[i] ^= (orig_block[i] ^ target_block[i])

new_token = (iv + ct).hex()

# 2. Authenticate to vault
req = urllib.request.Request(
    base_url + "/api/vault",
    data=json.dumps({"token": new_token}).encode(),
    headers={"Content-Type": "application/json"},
    method="POST"
)
with urllib.request.urlopen(req) as r:
    print(r.read().decode())
```

### Result

```json
{
  "claims": {
    "adm": "1",
    "role": "admin",
    "session": "d3ad1965bde0a791"
  },
  "clearance": "SOVEREIGN_ADMIN_ACCESS",
  "flag": "BlackHatIndia{cipher_cbc_bitflip_55e916714669_075e5581}",
  "status": "authorized"
}
```
