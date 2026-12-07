# Aether ZK Notary — Write-up

- **Event:** BlackHat India CTF
- **Category:** Cryptography
- **Difficulty:** Expert (1000 pts)
- **Target:** Aether ZK Notary Gateway (`https://l-7cd271c735bc4173-8080.cb917a97.tb7.in`)
- **Flag:** `BlackHatIndia{zk_notary_51e118ea2237_0010d2cd}`

## Challenge

The Aether ZK Notary signs state transition vouchers with a cluster master `secp256k1` key. In `/api/v1/telemetry`, the system reveals synchronization parameters and two signed vouchers:

- Curve order: $n = \text{0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141}$
- Affine synchronization relation: $k_2 = (a \cdot k_1 + b) \pmod n$, with:
  - $a = \text{0x5a17e29b14c330f14d89a2b771e8c04f9810a72cb3f104d55b0a7c41a2de9187}$
  - $b = \text{0x192837465bcdf012a34567890ef123456789abcdef0123456789abcdef012345}$
- Voucher 1: $(z_1, r_1, s_1)$
- Voucher 2: $(z_2, r_2, s_2)$

## Cryptographic Analysis & Private Key Recovery

In ECDSA:
$$s = k^{-1}(z + r \cdot d) \pmod n \implies d = r^{-1}(s \cdot k - z) \pmod n$$

Because both vouchers are signed with the same master private key $d$:
$$r_1^{-1}(s_1 \cdot k_1 - z_1) \equiv r_2^{-1}(s_2 \cdot k_2 - z_2) \pmod n$$

Substituting $k_2 \equiv a \cdot k_1 + b \pmod n$:
$$r_2(s_1 \cdot k_1 - z_1) \equiv r_1(s_2(a \cdot k_1 + b) - z_2) \pmod n$$

Grouping by $k_1$:
$$k_1(r_2 \cdot s_1 - r_1 \cdot s_2 \cdot a) \equiv r_1 \cdot s_2 \cdot b - r_1 \cdot z_2 + r_2 \cdot z_1 \pmod n$$

Solving for $k_1$:
$$k_1 \equiv (r_1 \cdot s_2 \cdot b - r_1 \cdot z_2 + r_2 \cdot z_1) \cdot (r_2 \cdot s_1 - r_1 \cdot s_2 \cdot a)^{-1} \pmod n$$

Then the private key $d$ is directly recovered:
$$d \equiv r_1^{-1}(s_1 \cdot k_1 - z_1) \pmod n = \text{0x5fb106c0e2e7245988e134efaf4b92c5e1db5635650f964d10b88c90c2128741}$$

## Forging the Genesis Notarization Claim

With the private key $d$, we sign the target root authorization message:
`AETHER_ROOT_GENESIS_AUTHORIZATION_2026`

Using SHA-256 for $z$:
- $r = \text{0x6e03396326c853db0b8bac06fd8b95a76e9d00904f94f62cb486d72d7886e5d2}$
- $s = \text{0x308de029eeef5ddd24ab20da2e2c9f5b25255d1758bda5acbbbed39304234448}$

Posting `{"r": r, "s": s}` to `/api/v1/notary/genesis_claim` returns:

```json
{
  "authority": "Aether Genesis Root",
  "clearance_token": "BlackHatIndia{zk_notary_51e118ea2237_0010d2cd}",
  "message": "Genesis state transition verified. Treasury master token granted.",
  "status": "authenticated"
}
```
