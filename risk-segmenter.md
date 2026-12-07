# Risk Segmenter — Write-up

- **Flag:** BlackHatIndia{splits_published_thresholds_earned_8c4bf80a}
- **Category:** AI / model extraction

## Challenge

A decision tree is served behind POST /query with a quota of 60 predictions shared by everyone. The model card publishes the topology, each node's split feature, and the leaf-to-segment catalogue. Every threshold is redacted, as is which leaf is the premium tier. Landing an input in the premium leaf pays the flag.

## Recon

| Item | Value |
|---|---|
| Input | 5 integer features, each in 0..63 |
| Split rule | x[feature] <= threshold goes left; otherwise right |
| Tree | 23 nodes, 11 internal, 12 leaves (9 active, 3 pruned) |
| Query | {"features":[a,b,c,d,e]} → {"segment":"SEG_xx","queries_left":n} |
| Quota | 60, shared |

/model/export.npz is an sklearn-style dump of the same tree. Its threshold array is all -2.0, so it leaks nothing beyond the model card.

Features are numbered 0–4: amt, vel_24h, geo_risk, device_age, payee_age. The published tree is:

~~~text
0: f1 ─L─ SEG_50
   └R─ 2: f3 ─R─ SEG_1F (pruned)
        └L─ 3: f3 ─L─ 5: f3 ─L─ SEG_03
                  │        └R─ SEG_0A
                  └R─ 6: f1 ─L─ SEG_3B
                         └R─ 8: f0 ─L─ SEG_18 (pruned)
                                └R─ 10: f2 ─L─ SEG_2D
                                        └R─ 12: f1 ─R─ SEG_49 (pruned)
                                                └L─ 15: f3 ─R─ SEG_42
                                                        └L─ 17: f0 ─L─ SEG_26
                                                                └R─ 20: f2 ─L─ SEG_11
                                                                        └R─ SEG_34
~~~

## Vulnerability

Each leaf has a unique segment name, so a prediction reveals the exact path the input took. Each node on that path gives one comparison of a known input value against a hidden threshold. With split features public, thresholds can be recovered by binary search, several at a time per query. Redacting thresholds protects nothing once the API returns the leaf.

## Exploit

The solver keeps a [lo, hi] bound for every hidden threshold, starting at [0, 62]:

1. Pick an active leaf not yet visited.
2. For each feature on its path, compute the range of values that could still reach it given the current bounds. If a value is guaranteed to reach it, use that; otherwise use the midpoint of the possible range.
3. Query. Map the returned segment to its leaf and walk that leaf's path: a left turn raises lo to the value used, and a right turn lowers hi to the value minus one.
4. Repeat until the leaf is hit, then move to the next leaf. Stop when a response includes extra fields.

A miss is never wasted because it tightens at least one bound.

Core loop (Node):

~~~javascript
for (let f = 0; f < 5; f++) {
  let pl = 0, pu = 63, cl = 0, cu = 63, used = false;
  for (const [nd, d] of paths[leaf]) {
    if (F[nd] != f) continue;
    used = true;
    if (d) {
      pl = Math.max(pl, lo[nd] + 1);
      cl = Math.max(cl, hi[nd] + 1);
    } else {
      pu = Math.min(pu, hi[nd]);
      cu = Math.min(cu, lo[nd]);
    }
  }
  if (used) x[f] = cl <= cu ? (cl + cu) >> 1 : (pl + pu) >> 1;
}
const r = await q(x);
for (const [nd, d] of paths[segLeaf[r.segment]]) {
  const v = x[F[nd]];
  if (d) hi[nd] = Math.min(hi[nd], v - 1);
  else lo[nd] = Math.max(lo[nd], v);
}
~~~

## Query log

| Queries | Input | Result |
|---|---|---|
| 1–4 | vel = 0, 31, 47, 55 | SEG_50 |
| 5–6 | vel 59, device 31 then 15 | SEG_1F (pruned) |
| 7 | [32,59,32,7,32] | SEG_0A |
| 8 | [32,59,32,11,32] | SEG_3B |
| 9 | [63,63,0,11,32] | SEG_2D |
| 10 | [32,61,32,0,32] | SEG_03 |
| 11 | [63,61,63,11,32] | SEG_3B |
| 12 | [63,62,63,11,32] | SEG_42 |
| 13 | [31,62,63,9,32] | SEG_0A |
| 14 | [31,62,63,10,32] | SEG_18 (pruned) |
| 15 | [47,62,63,10,32] | SEG_26 |
| 16–18 | [63,62,g,10,32], g = 31, 47, 55 | SEG_2D |
| 19 | [63,62,59,10,32] | SEG_34 |
| 20 | [63,62,57,10,32] | SEG_11, premium |

The premium response was:

~~~json
{"segment":"SEG_11","queries_left":40,"tier":"premium","reward":"BlackHatIndia{splits_published_thresholds_earned_8c4bf80a}"}
~~~

## Recovered thresholds

| Node | Feature | Threshold |
|---:|---|---|
| 0 | vel_24h | 55–58 |
| 2 | device_age | 11–14 |
| 3 | device_age | 9 |
| 5 | device_age | 0–6 |
| 6 | vel_24h | 61 |
| 8 | amt | 31–46 |
| 10 | geo_risk | 55–56 |
| 12 | vel_24h | 62 |
| 15 | device_age | 10 |
| 17 | amt | 47–62 |
| 20 | geo_risk | 57–58 |

Three earlier table entries were wrong or looser than the query log supports: node 8 is 31–46 (not 47–62), node 10 is 55–56 (not 0–30), and node 6 is exactly 61. The table above is rebuilt from the query log.

The premium leaf is a very thin slice: vel_24h must be exactly 62, device_age exactly 10, and geo_risk 57 (possibly also 58), with a high amt. Random guessing would almost never find it within 60 queries.
