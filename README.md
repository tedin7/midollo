<p align="center">
  <a href="https://tedin7.github.io/midollo/">
    <img src="site/headline.png" alt="midollo" width="838">
  </a>
</p>

<p align="center">
  <a href="https://tedin7.github.io/midollo/"><strong>Website</strong></a> ·
  <a href="#install">Install</a> ·
  <a href="skills/midollo/SKILL.md">Agent Skill</a> ·
  <a href="JOIN.md">Join</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="llms.txt">llms.txt</a>
</p>

# Midollo

**Freestanding Blood subsystems linked and running natively inside Linux `vmlinux` (AArch64).**

<p align="center">
  <a href="https://tedin7.github.io/midollo/">
    <picture>
      <source srcset="site/demo.webp" type="image/webp">
      <img src="site/headline.png" width="800" alt="midollo live demo preview">
    </picture>
  </a>
</p>

*Midollo* (Italian for *bone marrow* — where blood is produced inside the core) is a collection of **11 freestanding Blood packages (13+ kernel subsystems)** plus a compile-time kernel verification SDK (`kblood-compile`) that compiles pure Blood into self-contained AArch64 ELF objects (`69.1 KB .text`, `0 B .data`, `0 B .bss`) linked directly into a real smartphone Linux 4.19.325 kernel (`vmlinux`), running daily-driver Android 16 (LineageOS 24.0) on a MediaTek Helio G85 (Cortex-A75/A55).

> **Independent project notice:** This is an independent project, not part of Blood (`anomalyco/blood`). Built and documented with an AI coding assistant.

---

## Guarantees & Capabilities

Every Blood package in `packages/` declares:
- **`caps: []`** (zero host capabilities, zero `std.sys`, zero `libc`, zero `std.Unsafe`)
- **`@budget(max_heap_allocs: 0)`** (zero heap allocations, verified in unit & property tests)
- **Zero TLS (`@__blood_rt_tls` / `tpidr_el0`)**
- **Zero `x18` register touches** (`-ffixed-x18`, compatible with Linux `CONFIG_SHADOW_CALL_STACK`)
- **Zero FP/NEON instructions** (`-mgeneral-regs-only`, kernel softirq/interrupt safe)
- **Bounded stack frames** (`-Wframe-larger-than=1024 -Werror=frame-larger-than` via `sdk/kblood-compile`)
- **Only 5 kernel-provided undefined symbols across all 69.1 KB:** `memcpy`, `memset`, and three non-panicking trap shims (`__blood_trap_assertion_failed`, `__blood_trap_bounds`, `__blood_trap_bounds_check`) — **`traps=0`** across millions of live kernel executions.

---

## What Is Inside

### Four From-Scratch Kernel Extensions
1. **Blood "Sentinel" (`packages/sentinel_dpi_blood`)** — Zero-VPN, zero-copy, full-MTU (1,500 B) in-kernel DPI & anti-tracker firewall on Netfilter `NF_INET_LOCAL_OUT`. Parses **RFC 1035 DNS queries**, **RFC 6066 TLS 1.2/1.3 ClientHello SNI** (including multi-segment post-quantum ClientHellos), and **RFC 9000/9369 QUIC v1/v2 Initial headers** with strict bounds checks. Fuzz-tested on **100,000 adversarial mutated packets (`traps=0`)**.
2. **Blood "NeuroGovernor" (`packages/neuro_gov_blood`)** — Unified 4-state predictive CPU frequency co-scheduler (`ScreenOffEco → TouchAnticipate → FrameLock → ThermalGlide`) fusing touchscreen input events (`EV_ABS`/`BTN_TOUCH`), display blank state (`FB_EVENT_BLANK`), CPU utilization EWMA, SoC thermal derivative `dT/dt`, and ZRAM memory pressure into one deterministic integer state machine.
3. **Blood "SmartZRAM" (`packages/smart_zram_blood`)** — `O(1)` (~28 ns/page) 8-cache-line co-located SWAR + pure-GPR 64-bit bitset page entropy classifier sitting in front of ZRAM LZ4 compression (`zram_drv.c`). Skips incompressible pages (JPEG/MP4/ciphertext/already-compressed) before wasting LZ4 cycles (**0.000% false-rejects across 5,000 real ARM64 ELF/text/mixed pages**, **99.26% true-skip on incompressible pages**).
4. **Blood "kBlood-BPF" (`sdk/kblood-compile` + `packages/latency_probe`)** — Compile-time-verified kernel extension builder and audit tool replacing fragile runtime eBPF verifiers with Blood's own type/ownership/bounds checks + LLVM IR & ELF binary audit, emitting a signed-format JSON certificate (`VERIFIED_KERNEL_SAFE`). Ships with a live hardware-`clz` log2 latency histogram & tail-anomaly detector plugin (`latency_probe`).

### Nine Core Linux Subsystems in Blood
| Package | Linux Subsystem | Highlights |
|---|---|---|
| `packages/tcp_blood` | TCP Congestion Control (`blood` / `BloodCC`) | Explicit 4-phase state machine, HyStart, RTT-gradient BDP tracking, 0.75× gentle loss backoff, real top-level `const` (verified with `anomalyco/blood#11885` fix) |
| `packages/schedutil_blood` | CPUFreq `schedutil` Governor | Exact mode-0 Linux parity (`mismatches=0`) + EWMA turbo mode |
| `packages/lz4_blood` | ZRAM / Crypto API LZ4 (`lz4-blood`) | 64-bit GPR word-load safe compressor & decompressor, 100% wire-compatible with `liblz4`, 100k fuzz streams (`traps=0`) |
| `packages/crypto_nf_blood` | Crypto API `sha256-blood` + Netfilter IPv4 | FIPS 180-4 SHA-256 (all 4 NIST vectors) + fast IPv4 header inspector |
| `packages/crc32_blood` | `crc32_le` & Crypto API `crc32c-blood` | Slicing-by-8 pure integer implementation |
| `packages/crypto_ext_blood` | ChaCha20, BLAKE2s-256, XXHash64 | RFC 8439 ChaCha20, RFC 7693 BLAKE2s-256, XXH64 |
| `packages/thermal_pid_blood` | Thermal PID Overclock Governor | Integer PID frequency capper with monotonic thermal safety bounds |

---

## Real-Hardware Benchmarks (Blood vs Linux C inside `vmlinux`)

<p align="center">
  <img src="docs/charts/blood_vs_c_throughput.svg" alt="Midollo Blood vs Linux C Throughput Benchmarks" width="100%"/>
</p>
<p align="center">
  <img src="docs/charts/revolutions_latency.svg" alt="Midollo Four From-Scratch Kernel Extensions Latency" width="100%"/>
</p>

Measured live via in-kernel `ktime_get_ns()` and `iperf3` on a **MediaTek Helio G85 (AArch64 Cortex-A75/A55, Linux 4.19.325, Clang/LLVM 21, Blood v0.0.26 + `#11885` fix)**:

### Core Subsystems (Blood vs Linux C on identical hardware)

| Subsystem | Workload | Linux C | **Blood (freestanding in `vmlinux`)** | Delta |
|---|---|---|---|---|
| **LZ4 Decompress** | 1000 × 4 KiB ZRAM pages | `3,173.23 MB/s` | **`10,146.10 MB/s`** | **3.20× faster**, bit-exact cross-interop `PASS` |
| **LZ4 Compress** | 1000 × 4 KiB ZRAM pages | `1,841.57 MB/s` | **`1,648.90 MB/s`** | 90% of unsafe C, 100% bounds-checked |
| **CRC32C** | 4 MiB slicing-by-8 | `867.31 MB/s` | **`1,338.55 MB/s`** | **+54.3% faster**, `PASS` |
| **CRC32-LE** | 4 MiB slicing-by-8 | `879.56 MB/s` | **`1,328.59 MB/s`** | **+51.1% faster**, `PASS` |
| **SHA-256** | 16 MiB (`sha256-generic` vs `sha256-blood`) | `97.29 MB/s` | **`114.00 MB/s`** | **+17.2% faster**, bit-exact `PASS` |
| **ChaCha20** | 4 MiB 64 B blocks | `226.89 MB/s` | **`232.09 MB/s`** | **+2.3% faster**, RFC `PASS` |
| **XXHash64** | 4 MiB (`lib/xxhash` vs Blood) | `2,471.48 MB/s` | **`2,507.71 MB/s`** | **+1.5% faster**, `PASS` |
| **BLAKE2s-256** | 4 MiB | — | **`206.94 MB/s`** | `PASS` |
| **TCP Congestion (`iperf3` loopback 1-stream)** | 5 s, 0 retrans | `4.19 Gbps` (Reno) | **`4.94 Gbps`** (`blood`) | **+17.9% faster** |
| **TCP Congestion (`iperf3` real Wi-Fi LAN)** | 5 s, 8.9 ms RTT | `8.07 Mbps` (BBRv1) / `105 Mbps` (Reno) | **`85.6 Mbps`** (`blood`) | **10.6× faster than Linux 4.19 BBR on Wi-Fi** |

### From-Scratch Kernel Revolutions (in-kernel `ktime_get_ns()` on Helio G85)

| Subsystem | Workload | Measured Result | Live Verification |
|---|---|---|---|
| **Blood Sentinel DPI** | 100,000 real DNS + TLS 1.3 SNI pkts | **`102.82 ns/pkt`** (~9.73 Mpps) | Live Wi-Fi: `lineageos.org` `HTTP 200`, `pagead2.googlesyndication.com` & `graph.facebook.com` & `stats.doubleclick.net` **dropped in-kernel at 0 VPN** (`blocked_tls=13`, `blocked_dns=1`, `malformed=0`, `traps=0`) |
| **Blood NeuroGovernor** | 100,000 unified 4-state ticks | **`42.02 ns/tick`** | >1,076,000 live scheduler calls, `ScreenOffEco` + `TouchAnticipate` + `FrameLock` active, `traps=0` |
| **Blood SmartZRAM** | 2,000 × 4 KiB incompressible pages | **`128 ns/page`** vs C LZ4 `3,407 ns/page` | **26.6× faster than Linux C LZ4** (**41.1×** vs raw Blood LZ4), >7,600 live Android ZRAM pages classified |
| **kBlood-BPF `latency_probe`** | 100,000 events | **`18.45 ns/event`** (~54M events/s) | >381,000 live kernel packet inspections profiled (`99.84% < 1 µs`, `p99 = 1,024 ns`, `anomalies=0`) |

---

## Compiler Bug Discovered & Fixed Upstream

During freestanding kernel integration, we discovered that Blood `v0.0.26` forced `@__blood_rt_tls` (`thread_local(initialexec)`), `@__blood_export_enter`, and `Impure` memory effects whenever any `@export` function referenced a plain top-level `const` (`BirOp.LoadConstDef`).

- **Upstream Issue:** https://github.com/anomalyco/blood/issues/11885
- **Verified Fork Fix Branch:** https://github.com/tedin7/blood/tree/fix/export-load-const-def
- Verified end-to-end on `packages/tcp_blood`: **0 `@__blood_export_enter` calls, 0 `@__blood_rt_tls`, 0 `tpidr_el0`, 0 `x18`**, identical `1,774 B .text` using 15 real top-level `pub const` items.

---

## Quick Start (Host Tests & Freestanding Build)

Requires **Blood `v0.0.26+`** (with `#11885` fix for top-level `const` in `@export` modules) and **Clang 16+** (`aarch64-linux-gnu` target for kernel object emission).

```sh
# 1. Type-check and run all unit & zero-heap @budget tests across all 11 packages
./sdk/test-all.sh

# Or test any single package directly
cd packages/sentinel_dpi_blood && blood check && blood test

# 2. Compile and verify a freestanding AArch64 kernel plugin with kBlood-BPF
./sdk/kblood-compile packages/latency_probe blood_ext_latency_ latency_probe.o
cat latency_probe.o.cert.json
```

---

## Limits & Notes

- **Experimental / Research:** Blood is pre-alpha (`0.x`) and its crypto/kernel integrations here are experimental research artifacts — **not audited for production security-critical deployments**.
- **Target Architecture:** The kernel glue in `linux-glue/` targets **Linux 4.19 AArch64** (`-ffreestanding -mgeneral-regs-only -ffixed-x18`). Porting to newer Linux versions (5.x/6.x) only requires updating the thin C glue in `linux-glue/` (`struct proc_ops`, `nf_hook_ops`, `scomp_alg`); all 11 Blood packages under `packages/` are kernel-version independent.
- **Standalone `kblood-compile`:** Emits LLVM IR from Blood (`blood build main --release --emit ir`), privatizes blame metadata and internal helpers, compiles with Clang freestanding AArch64 flags, and audits the resulting ELF `.o` for zero TLS, zero `x18`, zero FP/NEON, bounded stack (`<= 1024 B`), and allowlisted undefined symbols only.

---

## License

- Blood packages (`packages/`) and SDK (`sdk/`): **MIT** ([LICENSE](LICENSE))
- Linux kernel C glue (`linux-glue/`): **GPL-2.0-only** (matching Linux kernel SPDX headers)

---

## Agent Skill

Give your coding agent exact knowledge of `midollo`:

```sh
npx skills add tedin7/midollo
```

## Help build it

Pick an open issue at [https://github.com/tedin7/midollo/issues](https://github.com/tedin7/midollo/issues) or read [JOIN.md](JOIN.md), then send your agent:

> Clone `https://github.com/tedin7/midollo`, install the skill (`npx skills add tedin7/midollo`), read `AGENTS.md`, pick an open `good first issue`, implement the smallest tested fix (`./sdk/test-all.sh`), and open a PR summary.
