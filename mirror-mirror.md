# Mirror Mirror — Conceptual Write-up

- **Event:** Black Hat India CTF
- **Category:** Pwnable (Binary Exploitation)

## Underlying Mechanism
Although arbitrary write ("poke") operations are constrained to the process `[stack]` mapping, unrestricted arbitrary read ("peek") primitives allow resolving `libc` base addresses via GOT entries and reading `libc`'s `environ` pointer to locate the stack. With both `libc` and stack addresses known, control-flow hijacking can be achieved by overwriting a saved return address on the stack.

## Defensive Mitigations
- Restrict arbitrary memory read primitives, as information disclosure defeats ASLR and enables stack/code address calculation.
- Enforce Control-Flow Integrity (CFI) and stack protections (such as shadow stacks) to prevent unauthorized return-address overwrites.
