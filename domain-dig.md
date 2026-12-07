# Historic-infrastructure workup for a data-broker ring

## Source

- Archive: `/home/ubuntu/Videos.tar.gz`
- Extracted to: `/tmp/opencode/bundle/`
- Files: `pdns_export.json`, `whois_nightshade-logistics.json`, `whois_glimmerpress.json`, `whois_cedarline-tours.json`, `whois_frostbyte-dns.json`

## Evidence

### Shared operator (two zones)

`nightshade-logistics.example` and `glimmerpress.example` are run by the same operator:

| Signal | nightshade-logistics.example | glimmerpress.example |
|---|---|---|
| WHOIS admin handle | `VESPER-OPS` | `VESPER-OPS` |
| WHOIS registrant | REDACTED PER LEGAL HOLD | REDACTED PER LEGAL HOLD |
| NS | ns1/ns2.frostbyte-dns.example | ns1/ns2.frostbyte-dns.example |
| MX | 10 mx1.frostbyte-dns.example | 10 mx1.frostbyte-dns.example |
| SOA hostmaster | hostmaster.vesper-ops.example | hostmaster.vesper-ops.example |

References: `whois_nightshade-logistics.json`, `whois_glimmerpress.json`, `pdns_export.json`.

### Hidden TXT note

`glimmerpress.example` carries a TXT record not meant to be read (`pdns_export.json`, 2026-07-28):

```
"NOTE=340912130e3a17113a1e011b171e0543160245172c02560445511f033a461a090e"
```

## Decode

The operator alias resurfacing across shared infrastructure is `vesper` (from `VESPER-OPS` / `vesper-ops.example`), used as the lowercase key. XOR-decoding the hex NOTE with repeating key `vesper`:

```python
import binascii
ct = binascii.unhexlify("340912130e3a17113a1e011b171e0543160245172c02560445511f033a461a090e")
key = b"vesper"
pt = bytes(c ^ key[i % len(key)] for i, c in enumerate(ct))
print(pt.decode())  # BlackHatIndia{v3sp3r_r3v34ls_4ll}
```

## Flag

`BlackHatIndia{v3sp3r_r3v34ls_4ll}`
