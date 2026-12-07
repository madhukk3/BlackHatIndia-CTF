# 168 Handle Hunt — Writeup

**Flag:** `BlackHatIndia{h4nd13_hunt_h4rv3st}`

## Challenge setup

The evidence locker (`index.html`) lists twelve archived profile snapshots captured on
2026-08-02 and filed only by capture ID. The manifest deliberately omits the platform
and account name for each capture. One account is confirmed by a subpoena return:

```
runlog.example/u/kestrel_9
```

The archive contains several look-alike handles (`kestrel_99`, `kestrel_l`,
`kestre1_9`, `kestrel_9_official`) and a second, entirely separate cluster of exact
`kestrel_9` profiles on other platforms. Each capture contains one numbered flag
fragment `[n/4]`, so the task is to decide which fragments actually belong to the
subject before assembling them.

## Identifying the subject's cluster

The reliable tie is reciprocal `rel="me"` verification anchored on the subpoena-confirmed
URL. Capture `wb-20260802-0634` is the runlog profile with handle exactly `kestrel_9`.
Its links are:

- `orbitgram.example/u/kestrel_9`
- `pasteboard.example/u/kestrel_9`
- `stamptraders.example/u/kestrel_9`

Each of those captures exists in the archive and links back to
`runlog.example/u/kestrel_9`, forming a closed, mutually consistent four-profile
cluster with the exact same handle:

| Capture | Platform | Handle | Supporting detail |
|---|---|---|---|
| `wb-20260802-0203` | orbitgram.example | `kestrel_9` | joined 2019-04-11 |
| `wb-20260802-0426` | pasteboard.example | `kestrel_9` | "i paste maps and marginalia" |
| `wb-20260802-0634` | runlog.example | `kestrel_9` | subpoena-confirmed anchor |
| `wb-20260802-0842` | stamptraders.example | `kestrel_9` | 127 swaps, zero lost envelopes |

## Discarded captures (not tied to the subject)

- `wb-20260802-0147` — `@kestrel_99` on pasteboard; a different handle, and its
  runlog link is `/u/kestrel_99`, not the confirmed URL.
- `wb-20260802-0551` — `@kestrel_l` on orbitgram; explicitly "lowercase L, no relation".
- `wb-20260802-0719` — `@kestrel_9_official` on stamptraders; self-claimed "definitely
  the real one" with 0 swaps and two disputes, and a non-exact handle.
- `wb-20260802-1246` — `@kestre1_9` on runlog; homoglyph (`1` for `l`), different handle.
- `wb-20260802-0913`, `0318`, `1024`, `1135` — exact handle `kestrel_9`, but on
  photogrid/birdboard/tidepool/lighthouselog. These four link only among themselves
  and never to the confirmed runlog account, so they are a separate identity that
  happens to use the same handle. Their fragments spell a decoy flag
  (`BlackHatIndia{f0ll0w_cr4w_w4tch3d}`).
- The look-alike fragments likewise assemble another decoy
  (`BlackHatIndia{cl0n3s_t4sk_r4wl3r}`).

## Assembling the flag

Take the fragments from the verified cluster in `[n/4]` order:

| Capture | Marker + fragment |
|---|---|
| `wb-20260802-0203` | `[1/4]BlackHatI` |
| `wb-20260802-0634` | `[2/4]ndia{h4nd` |
| `wb-20260802-0426` | `[3/4]13_hunt_h` |
| `wb-20260802-0842` | `[4/4]4rv3st}` |

Concatenation:

```
BlackHatI + ndia{h4nd + 13_hunt_h + 4rv3st}
= BlackHatIndia{h4nd13_hunt_h4rv3st}
```

## Result

```
BlackHatIndia{h4nd13_hunt_h4rv3st}
```
