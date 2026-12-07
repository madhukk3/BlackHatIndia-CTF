# Sort Yourself Out — Conceptual Write-up

- **Event:** Black Hat India CTF
- **Category:** Pwnable (Heap Exploitation / glibc 2.27)

## Underlying Mechanism
By forcing allocations into the `unsorted bin` (bypassing tcache and fastbins) and abusing a Use-After-Free (UAF) write primitive on a freed chunk's `bk` pointer, the unlinking process during a subsequent allocation writes a `main_arena` pointer into an arbitrary target address. Because `main_arena` resides in `libc`'s high address space, this single write satisfies the clearance threshold check.

## Defensive Mitigations
- Clear pointers immediately after `free()` and validate chunk state before permitting edits to prevent Use-After-Free vulnerabilities.
- Upgrade to modern `glibc` versions with hardened `unsorted bin` integrity checks and pointer mangling, and compile with Position Independent Executable (PIE) enabled.
