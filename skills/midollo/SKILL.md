---
name: midollo
description: Build, verify, and test freestanding Blood kernel subsystems in midollo (kblood-compile, Sentinel DPI, NeuroGovernor, SmartZRAM, LZ4, TCP).
---

# midollo

Freestanding Blood subsystems running natively inside Linux vmlinux (AArch64) plus the kblood-compile verifier SDK.

Install:
```sh
git clone https://github.com/tedin7/midollo.git && cd midollo && ./sdk/test-all.sh
```

Verify:
```sh
./sdk/test-all.sh
```

## When to use
- Auditing or extending any of the 11 freestanding Blood packages in `packages/` (`caps: []`, `@budget(max_heap_allocs: 0)`).
- Running `./sdk/kblood-compile` to emit verified AArch64 ELF objects with zero TLS, zero `x18`, zero FP/NEON, and bounded stack frames (`<=1024 B`).
- Porting thin C shims in `linux-glue/` across Linux kernel versions.

## Key rules
- Never add `std.sys`, `libc`, `std.Unsafe`, heap allocations, TLS, or floating-point instructions to `packages/`.
- Preserve the 5-symbol allowlist (`memcpy`, `memset`, and the 3 `__blood_trap_*` shims).
- Verify with `./sdk/test-all.sh` (or `cd packages/<name> && blood check && blood test`).

