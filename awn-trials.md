# Awn Trials — Write-up

- **Flag:** BlackHatIndia{gradients_inverted_client_zero_50babcea}
- **Category:** AI / federated learning (gradient inversion)

## Challenge

A federated “seed trial” published per-participant update bundles. The production batch label was split across contributors, each of whom trained on one slice. The goal is to rebuild the full label and submit it to POST /reconstruct.

## Recon

| Artifact | Content |
|---|---|
| spec.md | Model y = Wx + b, loss 0.5·‖Wx + b‖², single-sample gradients |
| params.json | Published weights W (32×528), b (32) |
| metadata.json | c1–c7 are production slices; c8–c9 are noise canaries |
| clients/c1..c9.json | grad_W (32×528), grad_b (32), grad_x (528), slice_index |

Each sample is 8 character slots, one-hot over a 66-character codebook, so 8 × 66 = 528 inputs. The description says five contributors, but metadata lists seven production slices (slice_index 0–6); all seven are needed.

## Vulnerability

The specification gives the gradients directly:

~~~text
grad_b = δ = Wx + b
grad_W = δ · xᵀ
~~~

Every row of grad_W is the private input scaled by one entry of grad_b. Dividing recovers the input exactly:

~~~text
x = grad_W[i] / grad_b[i] for any i with grad_b[i] ≠ 0
~~~

This is the standard single-sample gradient leak for a linear layer with a bias. No optimization is needed, and the published weights are not required.

## Exploit

For each client, choose the row with the largest |grad_b[i]|, divide, then take the argmax of each 66-wide slot against the codebook. A least-squares estimate over all 32 rows provides a cross-check that Wx + b matches grad_b.

~~~javascript
const CB = '_{}-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const x = dW[i].map(v => v / db[i]);          // i = argmax |db[i]|
let s = '';
for (let k = 0; k < 8; k++) {
  const seg = x.slice(k * 66, k * 66 + 66);
  s += CB[seg.indexOf(Math.max(...seg))];
}
~~~

## Result

| Client | Slice | Recovered |
|---|---:|---|
| c1 | 0 | BlackHat |
| c2 | 1 | India{gr |
| c3 | 2 | adients_ |
| c4 | 3 | inverted |
| c5 | 4 | _client_ |
| c6 | 5 | zero_50b |
| c7 | 6 | abcea}__ |
| c8, c9 | — | noise (no one-hot structure, peak value 0.15) |

Every production slice came back as a clean one-hot vector (eight values of 1.000, the rest 0) with zero residual. The canaries decode to dense noise and are discarded. Concatenate by slice_index and drop the two trailing underscore padding characters after } to recover the flag.

~~~json
{"correct":true,"flag":"BlackHatIndia{gradients_inverted_client_zero_50babcea}","note":"private sample reconstructed"}
~~~
