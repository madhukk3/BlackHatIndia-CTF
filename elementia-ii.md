# Elementia II — Conceptual Write-up

- **Event:** Black Hat India CTF
- **Category:** Mobile / Reverse Engineering (Android / Flutter)

## Underlying Mechanism
The application is a Flutter AOT-compiled Android binary (`libapp.so`) paired with a native shared library (`libeclipse_core.so`) that implements environment checks (emulator and instrumentation detection) and key derivation. Each element's verification relies on native routines and cryptographic operations over embedded assets, where decoy outputs are returned if integrity or environment checks fail.

## Defensive Mitigations
- Avoid embedding static secrets or deterministic key-derivation material in client-side native libraries or Dart AOT snapshots.
- Perform sensitive validation and entitlement checks on a trusted backend rather than relying solely on client-side anti-tampering or environment detection.
