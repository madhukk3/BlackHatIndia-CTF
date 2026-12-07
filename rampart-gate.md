# Rampart Gate — Writeup

- **Event:** BlackHatIndia CTF
- **Category:** Hardware
- **Difficulty:** Hard (600 pts)
- **Flag:** `BlackHatIndia{s33d_k3y_s1ph0n3d_fr0m_th3_g4t3_bus_74eca70194d1_e1121ba5}`

## Scenario

Northwall's perimeter gates run GW-4 CAN gateway controllers. Each controller holds
a **master release code** (DID `D1F0`) that opens every bolt on the wall, readable
only after a technician unlocks UDS **security access level 1**. The Millrace (NW-02)
controller is on a maintenance bench with its GW-4 gateway attached.

The fleet console hands out the running gateway firmware and a `candump` capture from
the gate's last service visit. The challenge address serves two things on one TLS/443
port: stay quiet after the handshake and you get the gateway's **raw CAN/UDS console**;
speak HTTP and you get the **Rampart Fleet Console** web app. Every console connection
is its own power-on of the bench controller.

Goal: read the master release code off the bench controller.

## Recon

### The address is two services on one TLS port

```
# raw console (stay quiet, like nc --ssl)
openssl s_client -quiet -connect <host>:443
  -> Rampart GW-4 gateway, rampartd 3.2.1
     diagnostics 0x7A0/0x7DF -> 0x7A8. type help for commands.

# web console (speak HTTP/1.1)
curl -sk --http1.1 https://<host>/   -> Rampart Fleet Console
```

ALPN / first-bytes routing decides which you reach.

### Web console

Sign-in required only a callsign (no password). `/downloads` served:

- `rampartd` — the running firmware (ELF 64-bit x86-64, stripped)
- `candump-2026-11-17_063542.log` — the service-visit capture
- `RELEASE-NOTES.txt`

`/docs` documented the full UDS stack:

- Diagnostic IDs `0x7A0` (request) / `0x7A8` (response), ISO-TP (ISO 15765-2), AA padding.
- Service `0x10` session control, `0x3E` tester present, `0x27` security access, `0x22` read DID.
- **DID `D1F0` = master release code, access: level 1.**
- Security access rules: extended session only; 10 s seed lockout after power-on
  (NRC 37); one key per seed; 3 wrong keys = NRC 36 + 15 s lockout.
- Bench console limits: ≤ 30 s per session, closes after 20 s idle.

## The crux: key derivation

`RELEASE-NOTES.txt` (3.2.0): the level-1 key is derived from the seed **and** a
per-settlement provisioning record `sa_l1` written to the gateway at every boot — no
longer compiled into the image, so a firmware dump from one settlement does not open
another's gates. Seeds are fresh every boot, so the captured keys in the candump are
useless against a fresh live seed.

### Candump pairs

Extracted from the capture (same Millrace controller, same settlement `sa_l1`),
big-endian seed -> key, all answered `67 02` (unlocked):

```
B0AD92C8 -> 008C0268
697007ED -> 047D9BD6
41A42557 -> 8F008DBA
EBE69F9D -> FC0E5936
```

Note: `22 D1F0` never appears in the capture, so the master code must be read live.

### Reversing rampartd (radare2)

The `27 02` key verifier is at `0x310d`. Reconstructed, over big-endian 32-bit values,
using a 6-entry constant table `T` at `0x46b0` and `sa_l1` split into
`hi = [0xa680]`, `lo = [0xa684]`:

```
T = [9e3779b9, 7f4a7c15, f39cc060, 5cedc834, b1a83721, 2f2e1e8b]

a = seed ^ hi
c = (lo - 1 - seed)
for i in 0..5:
    edx = ((a*a) | 5) + a
    a   = T[i] + edx
    a   = a ^ c
    c   = a * 0x2c1b3c6d
    a   = ((a << 7) ^ lo)        # reuse: a2
    c   = c + a2
    a   = hi + c*8
    a   = a ^ edx
key = a ^ (2*hi ^ c)             # all math mod 2^32
```

Seed `getrandom`-sourced (unpredictable) -> must read the live seed and compute the key.

### Recovering sa_l1 with z3

- `hi = 0` brute-force (2^32) found no match -> genuine 64-bit secret, 2^64 infeasible.
- The routine is pure bitvector arithmetic (add / mul / xor / shift), so it was modeled
  in **z3** and solved against all 4 candump pairs:

```
sa_l1 = DEB9C2CF6E42D540   (hi=DEB9C2CF, lo=6E42D540)
```

z3 reports two solutions differing only in hi's top bit (which `add edi,edi` discards);
both produce identical keys for every seed, so the oracle is reliable.

## Live exploit

Each TLS connect = fresh power-on. Sequence (scripted, since the session is short):

1. Stay quiet, read the banner.
2. Wait out the 10 s seed lockout.
3. `7A0#021003` — extended session (-> `50 03 ...`).
4. `7A0#022701` — request seed (-> `67 01 s1 s2 s3 s4`).
5. Compute `key = keycalc(seed)` with recovered `sa_l1`.
6. `7A0#062702 k1 k2 k3 k4` — send key (-> `67 02`, unlocked).
7. `7A0#0322D1F0` — read DID (multi-frame first frame `10 4B 62 D1 F0 ...`).
8. `7A0#300000` — ISO-TP flow control, then reassemble the 75-byte response.

Result:

```
seed=8D266AA4 key=5ECB82F8
[27 02] 02 67 02 ...            (unlocked)
[22 D1F0] 75 bytes
MASTER RELEASE CODE: BlackHatIndia{s33d_k3y_s1ph0n3d_fr0m_th3_g4t3_bus_74eca70194d1_e1121ba5}
```

## Root causes & remediation

- **Reversible seed/key algorithm.** A UDS key derived by a reversible routine from a
  value recoverable via captured seed/key pairs is not real security. One firmware dump
  plus one service capture breaks it. Use asymmetric challenge-response where the
  controller verifies a signature it cannot itself forge.
- **Shipping the exact running firmware.** Handing out the live build lets an attacker
  reverse the key routine directly. Keep diagnostic firmware off public download.
- **Downloadable captures containing security-access exchanges.** The candump leaked
  valid seed/key pairs, which anchored the z3 recovery. Scrub or restrict diagnostic logs.
- **Provisioning record as the only secret.** `sa_l1` being a static 64-bit value shared
  across a settlement means recovering it once opens every gate. Rotate per-controller
  secrets and avoid shared static keys.
```
