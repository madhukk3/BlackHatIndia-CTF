# HeapVault / MARROW (Case 02/10) — Write-up
- **Flag:** BlackHatIndia{marrow_77c7f5cf3748_af227abe}

- **Category:** Pwn / Linux heap (use-after-free → tcache poisoning → FSOP "House of Apple2")
- **Target:** nc 212.2.248.41 31149 — or ncat --ssl l-f5febf9b1f9040f0-8080.cb917a97.tb7.in 443 (same host also serves the web portal)
- **Binary:** chal (x86-64, PIE, Full RELRO, stack canaries, NX)
- **libc:** Debian GLIBC 2.36-9+deb12u14 (safe-linking on, no __malloc_hook/__free_hook)

Their rule was simple — nothing is ever really deleted, it just stops being watched.

That line is the bug: on delete, the chunk is freed but the program keeps watching it — the dangling pointer stays live and usable. A classic use-after-free.

## 1. Recon
The service is a textbook heap-note menu:

== HeapVault scratchpad ==
1) create note   2) edit note   3) show note   4) delete note   5) quit
The same host serves a web download center (/download/chal, /download/libc.so.6, /download/ld-linux-x86-64.so.2) and an Engineering notes page that helpfully confirms the defenses: -fstack-protector-all, full RELRO, PIE, NX, glibc 2.36 safe-linking, and no malloc/free hooks. Every connection is a fresh socat-forked process with a 60-second timeout, so the entire exploit has to land in a single connection (notes die on disconnect).

Note table
.bss holds 16 entries of 24 bytes: { void *ptr; size_t size; int in_use; }. do_create accepts index 0..15 and size 1..0x500.

## 2. The vulnerability
Disassembling the four handlers:

do_delete — checks in_use, then free(ptr), then sets in_use = 0. It never clears ptr or size.
do_edit — guards only on ptr != NULL, then read_n(0, ptr, size). No in_use check → UAF write of size bytes into a freed chunk.
do_show — guards only on ptr != NULL, then write(1, ptr, size). No in_use check → UAF read.
So after a delete, the slot is a fully usable read/write handle onto freed memory, with attacker-chosen size at create time. That is enough for everything.

## 3. Leaks
Heap base (safe-linking). Free a small chunk into an empty tcache bin. In glibc 2.32+, the stored fd is PROTECT(pos, next) = (pos >> 12) ^ next; with next == NULL that is just chunk >> 12. Showing the freed chunk leaks Auser >> 12, and since the chunk sits in the first page of the heap, heap_base = fd << 12.

Trap: in glibc 2.34+ the tcache key field is a random per-process value, not a pointer to tcache_perthread_struct. Leaking the key gives garbage — use the safe-linked fd instead.

libc base (unsorted bin). Allocate a 0x500 note (chunk 0x510, too big for tcache) with a guard note right after it, then free it. It goes to the unsorted bin, so its fd/bk point at main_arena + 0x60 (not mangled). main_arena isn't an exported symbol, so I recovered its offset by disassembling malloc_trim, which does lock(main_arena.mutex) via a RIP-relative lea → main_arena = libc + 0x1d3c60. Then libc_base = leak − 0x1d3cc0.

## 4. Arbitrary write — tcache poisoning
With safe-linking, poisoning needs the key chunk >> 12, which the heap leak gives.

Free two 0x20 chunks D then E, so the bin is head → E → D with E.fd = (Euser>>12) ^ Duser.
Show E (UAF read) to recover Euser>>12 = E.fd ^ Duser — no need for E's low bits, which is exactly what the poison requires.
Edit E (UAF write) to set E.fd = (Euser>>12) ^ &_IO_list_all.
Two creates from the same bin: the first returns E, the second returns a chunk at _IO_list_all. Write 8 bytes there → _IO_list_all = &fake_FILE (a heap note we fully control).
_IO_list_all is 16-byte aligned, so glibc 2.36's aligned_OK tcache check passes.

## 5. Code execution — House of Apple2 (FSOP)
No hooks and full RELRO rule out the easy targets, so I hijacked the file-stream flush that exit() performs. The fake FILE (built in a 0x500 note at a known heap address) is crafted so that _IO_flush_all_lockp → _IO_OVERFLOW → _IO_wfile_overflow → _IO_wdoallocbuf → _wide_data->_wide_vtable->__doallocate(fp) resolves to system(fp):

fp->_flags      = 0x732f6e69622f2020   ; "  /bin/s"
fp->_IO_read_ptr= 0x68                  ; ...."h"\0  -> rdi = "  /bin/sh"
fp->_IO_write_base = 0 ; _IO_write_ptr = 1 ; _mode = 0   ; pass the flush gate
fp->_lock       = &zeros                 ; survive _IO_flockfile
fp->_wide_data  = &fake_wide
fp->vtable      = libc + _IO_wfile_jumps ; passes vtable validation (real libc vtable)

fake_wide->_IO_write_base = 0
fake_wide->_IO_buf_base   = 0            ; force _IO_wdoallocbuf -> WDOALLOCATE
fake_wide->_wide_vtable   = &fake_vtable
fake_vtable[0x68]         = libc + system  ; __doallocate
Only fp->vtable is checked by glibc's vtable verification, and _IO_wfile_jumps is a legitimate libc vtable — the _wide_vtable is unchecked, which is the whole point of the technique.

Trigger: menu option 5 (quit) → exit() → _IO_cleanup walks _IO_list_all → our fake file → system("  /bin/sh"). (stdout is left intact — we only repointed _IO_list_all — so nothing breaks before the flush.)

## 6. Flag
The shell runs as ctf. start.sh launches /app/chal under socat, and gen.sh sets printf '%s' "$FLAG" > /tmp/flag (mode 400, owned by ctf). The flag is simply in the environment / /tmp/flag:

$ echo PWNED_$(id)
PWNED_uid=1001(ctf) gid=1001(ctf) groups=1001(ctf)
$ env | grep -i flag
FLAG=BlackHatIndia{marrow_77c7f5cf3748_af227abe}
$ cat /tmp/flag
BlackHatIndia{marrow_77c7f5cf3748_af227abe}
## 7. Tooling note
The solving box was Windows with no Python/pwntools and only 32-bit MinGW binutils (no x86-64 disassembly), so the whole thing ran on Node.js: raw TCP sockets with a recvuntil/send framework, a hand-written ELF64 parser for libc symbols, and capstone-wasm for disassembly (plus disassembling malloc_trim to recover the un-exported main_arena offset).

## 8. Root cause & fix
do_delete must null the slot pointer (and ideally the size) after free, and do_edit/do_show must gate on in_use, not merely ptr != NULL. Any one of those three fixes kills the UAF.

TL;DR: delete leaves a dangling pointer that edit/show still honor → UAF read/write. Safe-link leak → heap base; unsorted-bin leak → libc base; tcache-poison _IO_list_all to a fake FILE; House of Apple2 turns exit()'s flush into system("/bin/sh"); read $FLAG.
