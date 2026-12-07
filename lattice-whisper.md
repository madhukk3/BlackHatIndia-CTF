# Lattice Whisper — Write-up

- **Flag:** BlackHatIndia{quill_3e83ef317f08_c76e6e06}

- **Category:** Crypto / ECDSA biased-nonce lattice attack (Hidden Number Problem)
- **Case:** 03/10 — signature QUILL · Difficulty: Hard · 600 pts
- **Target:** https://l-96b9cac934124b80-8080.cb917a97.tb7.in (SignRelay)

"They never forged anything in their life — they just asked for enough real signatures to stop needing to."

That line is the whole attack: you don't forge a signature by breaking ECDSA math — you collect enough real signatures to recover the private key, then sign the admin grant yourself.

---

## 1. Recon

SignRelay is an ECDSA-over-JSON signing service. From /docs and /dashboard:

~~~text
┌────────────────────────────┬────────────────────────────────────────────────────────────────────────────────┐
│          Endpoint          │                                   Behaviour                                    │
├────────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
│ POST /api/sign             │ returns {r, s} — except messages mentioning admin grants ("manual review")     │
│ {"message":...}            │                                                                                │
├────────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
│ GET /api/pubkey            │ {curve: secp256k1, x, y}                                                       │
├────────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
│ POST /api/redeem           │ returns the flag iff the signature verifies against your session's pubkey for  │
│ {message,r,s}              │ your exact grant phrase                                                        │
└────────────────────────────┴────────────────────────────────────────────────────────────────────────────────┘
~~~

Key facts:
- secp256k1, messages hashed with SHA‑256.
- Per-session keypair, cookie-bound, quota 100 signatures.
- Dashboard shows a session-specific grant phrase, e.g. grant:admin:c5ad0c51fe9f3aa8.
- The giveaway in Implementation notes: nonces come from "a lightweight, low-overhead generator ... we trade a little entropy per signature."

Translation: the per-signature nonce k is short / low-entropy, not a full 256-bit CSPRNG value. That is textbook biased-nonce ECDSA → Hidden Number Problem (HNP) → lattice.

Because the keypair is tied to the session cookie, everything must happen in one session: pull pubkey + grant phrase, collect signatures, recover the key, forge, redeem.

## 2. Collect signatures

Signed 94 arbitrary messages (whisper-0 … whisper-93) in one session, recording for each:
- z = SHA256(message) as an integer,
- r, s from the response,
- the dashboard grant phrase and the session cookies.

## 3. The math (HNP)

ECDSA: s = k⁻¹ (z + r·d) mod n ⟹ k = s⁻¹z + s⁻¹r·d (mod n).

Write each signature as a linear relation in the unknown key d:

k_i ≡ b_i + a_i·d   (mod n),   with   a_i = r_i·s_i⁻¹,   b_i = z_i·s_i⁻¹

If every k_i is small (only the low L bits are random, i.e. 0 ≤ k_i < 2^L), the d that makes all b_i + a_i·d mod n simultaneously tiny is unique — and a lattice finds it.

Models I ruled out first (cheap, algebraic, all failed d·G == pubkey): LCG mod n, additive counter k_i=base+i·step, multiplicative k_i=base·stepⁱ, quadratic. So it's a genuine short-nonce lattice, not a recoverable PRNG recurrence.

## 4. The lattice (Boneh–Venkatesan)

Build a basis whose shortest vector encodes the small nonces. The one pitfall that cost time: the naive basis leaves the d-column at full ~2²⁵⁶ magnitude, so the "solution" vector isn't actually short and LLL never finds it. Fix: scale the whole basis by n so the d-column weight becomes 2^L and all coordinates of the target vector are comparable (≈ 2^(256+L)).

For m signatures and nonce bound K = 2^L, the (m+2)×(m+2) integer basis:

[ n²·I_m        0        0   ]
[ n·a_0 … n·a_{m-1}      K   0   ]   ← d-tracking row (weight K)
[ n·b_0 … n·b_{m-1}      0   n·K ]   ← constant row  (weight n·K)

After LLL, the row whose last entry is ±n·K carries ±d·K in column m; divide by K, reduce mod n, and verify against the public key (d·G == (x,y)), which makes the whole sweep self-validating.

Result: success at L = 40, m = 64 — the nonces are only ~40 bits. Recovered:

d = 0xce022842f2b74e8ea971af813c97fce31ca8174b6788654414728e531ca20bd1
d·G == pubkey  ✓

## 5. Forge & redeem

The server never had to sign the admin phrase — I hold the key. Standard ECDSA sign of SHA256("grant:admin:c5ad0c51fe9f3aa8") with a fresh random nonce, posted to /api/redeem with the same session cookies:

POST /api/redeem
{"message":"grant:admin:c5ad0c51fe9f3aa8","r":"36f645ec…","s":"e4f7279e…"}
→ 200 {"flag":"BlackHatIndia{quill_3e83ef317f08_c76e6e06}"}

## 6. Root cause & fix

Each ECDSA nonce must be full-entropy from a CSPRNG, or deterministic per RFC 6979. Here the "throughput-optimized" generator emitted ~40-bit nonces (~216 missing bits), so a lattice recovered the key from a few dozen signatures — far under the 100-signature quota. Biased/partial nonces leak the private key; reused nonces leak it from two signatures.

TL;DR: short (~40-bit) ECDSA nonces → Hidden Number Problem → scaled Boneh–Venkatesan lattice + LLL recovers the per-session private key from ~64 signatures → sign the admin grant phrase yourself → redeem the flag.

---

Note: the suffix (c76e6e06) is derived from this instance's session keypair/grant, so it's unique to this run — a fresh lab session yields a different suffix.
