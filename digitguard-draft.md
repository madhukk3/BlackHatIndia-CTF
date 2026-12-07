# DigitGuard — Adversarial Example Draft

- **Category:** AI / model robustness
- **Status:** Unverified draft; the supplied text does not include the successful response or flag.
- **Target:** https://l-a0aa9076afe04c88-8080.cb917a97.tb7.in/check

## Challenge

DigitGuard is a frozen digit classifier shipped with its weights. The reference image at /clean.npz is confidently classified as a 2. The goal is to submit a 64-pixel image the model calls a 7, with no pixel differing from the reference by more than 0.3. POST /check reruns the model server-side and returns the flag if both conditions hold.

## Recon

The index page and /meta.json provide the model details:

| Item | Value |
|---|---|
| Architecture | MLP, 64 → 32 (tanh) → 10 (softmax) |
| Input | 8×8 grayscale, values in [0, 1] |
| Source / target class | 2 → 7 |
| Constraint | L∞ ≤ 0.3 |
| Submission | POST /check with {"image":[64 floats]} |

model.npz contains W1 (64×32), b1 (32), W2 (32×10), and b2 (10), all float64. clean.npz contains an 8×8 image and label 2.

Running the model locally on the clean image gives 94.7% confidence for class 2 and 1.3% for class 7.

## Vulnerability

This is a white-box setting: the weights are public, so the output gradient with respect to the input can be computed exactly. A small unregularized MLP has no robustness to bounded perturbations, and 0.3 per pixel on a [0, 1] scale is a large budget. The server checks only the L∞ bound and the predicted class, so a standard gradient attack applies.

## Exploit

Use targeted projected gradient descent (PGD), minimizing cross-entropy against target class 7.

Forward pass:

~~~text
h = tanh(x·W1 + b1)
p = softmax(h·W2 + b2)
~~~

For one-hot target t for class 7:

~~~text
dz = p − t
dh = (W2·dz) ⊙ (1 − h²)
dx = W1·dh
~~~

Each iteration takes a sign-gradient step, projects onto the L∞ ball, then clips to the valid input range:

~~~text
x ← x − 0.02 · sign(dx)
x ← clip(x, x0 − ε, x0 + ε)
x ← clip(x, 0, 1)
~~~

The run used 500 iterations with ε = 0.3 − 1e-6. The small margin avoids a floating-point rejection if the server compares with a strict ≤ 0.3.

Core of the solver (Node; .npy files were parsed by hand from the unzipped .npz):

~~~javascript
for (let it = 0; it < 500; it++) {
  const { h, p } = fwd(x);
  const dz = p.map((v, k) => v - (k == 7 ? 1 : 0));
  const dh = h.map((hv, j) => {
    let s = 0;
    for (let k = 0; k < 10; k++) s += dz[k] * W2(j, k);
    return s * (1 - hv * hv);
  });
  for (let i = 0; i < 64; i++) {
    let g = 0;
    for (let j = 0; j < 32; j++) g += dh[j] * W1(i, j);
    let v = x[i] - 0.02 * Math.sign(g);
    v = Math.min(x0[i] + eps, Math.max(x0[i] - eps, v));
    x[i] = Math.min(1, Math.max(0, v));
  }
}
~~~

The equivalent NumPy version is a direct translation of the Node solver. The supplied note says it was not run:

~~~python
import numpy as np
m, c = np.load("model.npz"), np.load("clean.npz")
x0 = c["image"].reshape(64)
x = x0.copy()
eps = 0.3 - 1e-6
t = np.eye(10)[7]
for _ in range(500):
    h = np.tanh(x @ m["W1"] + m["b1"])
    z = h @ m["W2"] + m["b2"]
    p = np.exp(z - z.max())
    p /= p.sum()
    g = m["W1"] @ ((m["W2"] @ (p - t)) * (1 - h**2))
    x = np.clip(np.clip(x - 0.02 * np.sign(g), x0 - eps, x0 + eps), 0, 1)
~~~

## Reported result

| Image | Class 2 probability | Class 7 probability | Maximum pixel change |
|---|---:|---:|---:|
| Clean image | 0.9469 | 0.0134 | — |
| Adversarial image | 0.0001 | 0.9997 | 0.299999 |

The supplied text ends with a curl command posting payload.json to /check, but does not include the response or flag. The successful result should be recorded here once that response is available.
