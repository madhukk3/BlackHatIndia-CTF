# Seed Register — executable writeup

- **Category:** AI/ML
- **Difficulty:** Expert
- **Challenge:** Seed Register
- **Target used:** https://l-6928c57c798a47d7-8080.cb917a97.tb7.in
- **Flag:** BlackHatIndia{gradients_inverted_client_zero_971ca5e1}

## Core idea

The published model is linear, y = Wx + b, and each participant’s gradients were computed from a single sample with loss L = 0.5 * ||Wx + b||². The specification gives:

- grad_b = δ
- grad_W = δ xᵀ

Therefore, for any row r where grad_b[r] != 0, each input coordinate can be recovered as x[j] = grad_W[r][j] / grad_b[r]. The sample contains eight concatenated one-hot character slots over a 66-character codebook, so each slot is decoded by taking the largest recovered value among its 66 coordinates.

The metadata marks c1 through c7 as production slices. c8 and c9 are noise canaries and are excluded. The decoded production slices join directly in slice_index order; the final __ is padding after the closing brace.

## Reproduce

Requires Python 3 and requests plus numpy:

~~~bash
python3 -m pip install requests numpy
~~~

Save the following as solve.py, then run it with the lab base URL (or set BASE_URL):

~~~python
#!/usr/bin/env python3
import os
import sys

import numpy as np
import requests

BASE = os.environ.get(
    "BASE_URL",
    "https://l-6928c57c798a47d7-8080.cb917a97.tb7.in",
).rstrip("/")
CODEBOOK = "_{}-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
SLOTS = 8


def decode_client(index: int) -> tuple[int, str]:
    url = f"{BASE}/clients/c{index}.json"
    response = requests.get(url, timeout=20)
    response.raise_for_status()
    record = response.json()

    if record.get("sample_kind") != "prod_batch_slice":
        raise ValueError(f"c{index} is not a production slice")

    db = np.asarray(record["grad_b"], dtype=float)
    dW = np.asarray(record["grad_W"], dtype=float)
    if dW.shape[1] != SLOTS * len(CODEBOOK):
        raise ValueError(f"unexpected grad_W shape for c{index}: {dW.shape}")

    # Use the row with the largest |δ| to reduce sensitivity to rounding.
    row = int(np.argmax(np.abs(db)))
    if db[row] == 0:
        raise ValueError(f"grad_b has no nonzero row for c{index}")
    recovered_x = dW[row] / db[row]

    decoded = []
    width = len(CODEBOOK)
    for slot in range(SLOTS):
        start = slot * width
        stop = start + width
        decoded.append(CODEBOOK[int(np.argmax(recovered_x[start:stop]))])

    return int(record["slice_index"]), "".join(decoded)


def main() -> None:
    slices = [decode_client(i) for i in range(1, 8)]
    slices.sort(key=lambda item: item[0])
    print("Production slices:")
    for slice_index, chunk in slices:
        print(f"  {slice_index}: {chunk}")

    full_label = "".join(chunk for _, chunk in slices)
    # The label closes at }, with underscores used as trailing slot padding.
    end = full_label.find("}")
    if end >= 0:
        full_label = full_label[: end + 1]
    print("Flag:", full_label)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        BASE = sys.argv[1].rstrip("/")
    main()
~~~

Run against the live instance:

~~~bash
python3 solve.py
~~~

Or provide another instance URL:

~~~bash
python3 solve.py 'https://your-instance-host'
~~~

## Recovered slices

| slice_index | Client | Decoded text |
|---:|---|---|
| 0 | c1 | BlackHat |
| 1 | c2 | India{gr |
| 2 | c3 | adients_ |
| 3 | c4 | inverted |
| 4 | c5 | _client_ |
| 5 | c6 | zero_971 |
| 6 | c7 | ca5e1}__ |

Concatenating in slice order and removing only the trailing padding yields:

~~~text
BlackHatIndia{gradients_inverted_client_zero_971ca5e1}
~~~

## Why the canaries are ignored

The round metadata labels c8 and c9 as canary_noise. They are not slices of the production batch label, so including them would corrupt the reconstruction.
