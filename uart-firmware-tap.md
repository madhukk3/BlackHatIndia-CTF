# UART Firmware Tap — Write-up

- **Event:** BlackHat India CTF
- **Category:** Hardware
- **Difficulty:** Expert (1000 pts)
- **Target:** `MCU_DEBUG_TX` (Pin 28), 3.3V CMOS Asynchronous Serial (`115200` baud, `8-N-1`)
- **Flag:** `BlackHatIndia{uart_firmware_tap_8c06f965f1df_75c7b4e8}`

## Challenge

Field engineers tapped a physical serial debug header (`MCU_DEBUG_TX`, Pin 28) on a compromised satellite telemetry modem and captured a digital voltage transition trace at `/handout/uart_trace.csv`. The goal is to demodulate the asynchronous `8-N-1` UART bitstream at 115200 baud and decode the hardware bootloader console output to recover the sovereign clearance token.

## Analysis

The trace (`uart_trace.csv`, 2,431 lines including the `Time,TX` header) records edge transitions as `(timestamp_seconds, logic_level)` pairs:

```csv
Time,TX
0.00000000,1
0.00100000,1
0.00101000,0
0.00101868,1
0.00102736,0
0.00103604,1
```

Key protocol parameters confirmed from the trace and probe telemetry:

- **Idle state:** Logic high (`1`), consistent with standard 3.3V CMOS UART.
- **Bit period:** $\frac{1}{115200} \approx 8.68056\,\mu\text{s}$ (matching the `0.00101000` $\to$ `0.00101868` transition delta of `8.68 µs`).
- **Frame format (`8-N-1`):**
  1. Falling edge (`1 -> 0`) marks the **start bit** (`0`).
  2. 8 data bits follow **LSB-first**, sampled at bit centers ($t_{\text{start}} + (1.5 + b) \cdot T_{\text{bit}}$ for $b \in [0, 7]$).
  3. 1 **stop bit** (`1`), sampled at $t_{\text{start}} + 9.5 \cdot T_{\text{bit}}$.

Because the CSV is edge-triggered (only state changes and initial hold samples are logged), sampling at any arbitrary timestamp $t$ resolves to the logic level of the latest row whose timestamp is $\le t$.

## Solution

```python
import csv

rows = []
with open("uart_trace.csv") as f:
    r = csv.reader(f)
    next(r)
    for t, v in r:
        rows.append((float(t), int(v)))

def get_level(t, idx_hint=0):
    while idx_hint + 1 < len(rows) and rows[idx_hint + 1][0] <= t:
        idx_hint += 1
    return rows[idx_hint][1], idx_hint

bit_period = 1.0 / 115200.0
out = bytearray()
errors = 0
i = 0

while i < len(rows):
    if rows[i][1] == 0 and (i == 0 or rows[i - 1][1] == 1):
        t_start = rows[i][0]
        lvl, hint = get_level(t_start + 0.5 * bit_period, i)
        if lvl != 0:
            errors += 1

        byte = 0
        for b in range(8):
            lvl, hint = get_level(t_start + (1.5 + b) * bit_period, hint)
            byte |= (lvl << b)

        stop_lvl, hint = get_level(t_start + 9.5 * bit_period, hint)
        if stop_lvl != 1:
            errors += 1

        out.append(byte)
        t_next = t_start + 9.5 * bit_period
        while i < len(rows) and rows[i][0] < t_next:
            i += 1
        continue
    i += 1

print(f"Bytes: {len(out)}, Errors: {errors}")
print(out.decode("utf-8", errors="replace"))
```

### Decoded Output

Demodulating the stream yields **385 bytes** with **0 framing errors**:

```text
=========================================
[BOOT] Aether Avionics Flight Telemetry Controller v4.8
[INIT] Target CPU: 480MHz ARM Cortex-M7
[INIT] Secure Enclave Notary: ATTESTED
[AUTH] Sovereign Security Perimeter Token: BlackHatIndia{uart_firmware_tap_8c06f965f1df_75c7b4e8}
[BOOT] Serial Interface Transitioning to Operational Mode.
=========================================
```

## Takeaways

- Unauthenticated UART debug headers that emit sensitive tokens or boot diagnostics during initialization expose secrets to any physical tap or logic analyzer capture.
- Edge-list logic captures (`Time,Level`) are cleanly demodulated by anchoring on each falling start-bit edge and sampling at half-bit offsets (`0.5`, `1.5..8.5`, `9.5` bit periods) to stay resilient against slight clock drift across frames.
