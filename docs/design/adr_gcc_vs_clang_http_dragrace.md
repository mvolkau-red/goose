# ADR: GCC 15.2 vs Clang 21.1.8 HTTP/1.1 Dragrace Gap (`235k` vs `302k req/s`)

- **Date**: 2026-12-22 (`Step 46-0`, `CP-156`)
- **Status**: **DECIDED — Root-caused via `goose asm --mca --format=json` (`gfork.asm_mca.v1`) & `objdump`**
- **Context**: On WSL2 Ubuntu 26.04 (`--release --cpu=x86-64-v3`), `bench/fourneau/server.goose` achieves **`301,944 req/s`** on `/plaintext` (H1) when built with Clang 21.1.8 (`0.98×` `fourneau-zig` `307,219 req/s`), vs **`~235k req/s`** (`-22%` / `1.28×` gap) when built with GCC 15.2.0.

---

## 1. Empirical Hardware & Disassembly Evidence (WSL2 `x86-64-v3`)

Measured directly from `bench/fourneau/server.goose` built with `--release --cpu=x86-64-v3` on **GCC 15.2.0** vs **Clang 21.1.8** (`nm -S`, `objdump -d -M intel`, and `goose asm --mca --format=json`):

| Hot Symbol | GCC 15.2 (`code_bytes` / `insns` / `stack_mem`) | Clang 21.1.8 (`code_bytes` / `insns` / `stack_mem`) | Key Finding |
| :--- | :--- | :--- | :--- |
| **`http_parse_request_g4`** | **`5,822 B` / `1,298` insns / `72` stack / `148` SIMD / `17` traps / `dsb_safe: false`** | **`3,139 B` / `762` insns / `40` stack / `0` SIMD / `10` traps / `dsb_safe: true`** | **GCC `1.85×` larger (`+2,683 B`), blows DSB µop cache!** |
| **`web_rt_process_h1_proactor_g6_704`** | **`3,383 B` / `805` insns / `156` stack** | **`2,214 B` / `565` insns / `93` stack** | **GCC `1.53×` larger, `1.68×` more stack spills** |
| **`web_rt_serve_worker_proactor_g6_*`** | **`34,388 B` (`> 32 KiB L1i`!)** | **`31,060 B` (`< 32 KiB L1i`)** | **GCC exceeds 32 KiB L1i cache (`+3.3 KiB` × 4 specs)** |
| **`web_rt_process_h2_g6_678`** | **`15,137 B`** | **`6,960 B`** | **GCC `2.17×` larger** |
| **`__web_dispatch_g`** | `3,446 B` / `802` insns / `42` stack | `3,437 B` / `779` insns / `18` stack | Equivalent size; Clang `2.33×` fewer stack refs |
| **`goose_ior_wait` (`io_ring.c`)** | `10,207 B` | `10,328 B` | Identical (`0.99×`) — C `io_ring.c` is NOT the gap! |

---

## 2. Root Cause Analysis

1. **Not `io_ring.c` and Not `__web_dispatch`**: Both `goose_ior_wait` (`0.99×`) and `__web_dispatch_g` (`1.00×`) compile to nearly identical machine code under GCC 15.2 and Clang 21.1.8.
2. **GCC `-O3` Over-Vectorization & Epilogue Bloat on Short-Trip HTTP Byte Loops**:
   - In `http_parse_request_g4`, HTTP request lines and header keys are typically `4–32 B`. GCC 15.2 `-O3` auto-vectorizes these tiny byte scans with peeled prologue/epilogue AVX2 loops (`148` SIMD ops, `+2,683 B`), pushing `http_parse_request_g4` from **`3,139 B` (`dsb_safe: true`)** to **`5,822 B` (`dsb_safe: false`)** — spilling out of the CPU's decoded µop cache (DSB) on every single HTTP request!
   - GCC also fails to eliminate 7 redundant bounds/overflow traps (`17` vs `10`) and emits `1.68–2.33×` more `[rsp+...]` register spills across `http_parse_request`, `web_rt_process_h1_proactor`, and `__web_dispatch`.
3. **L1i Pressure in `web_rt_serve_worker_proactor`**:
   - GCC's aggressive inlining inflates each of the 4 proactor worker specializations to `34,388 B` (`> 32 KiB` L1i), whereas Clang keeps each under `32 KiB` (`31,060 B`).

---

## 3. Decision & Actionable Recommendations

1. **Recommended Release Toolchain (`--release`)**: Prefer **Clang 21+** (`--cc clang` / `GOOSE_CC=clang`) for Linux release & dragrace builds (`+28.5%` H1 throughput, `dsb_safe: true` on `http_parse_request_g4`, `<32 KiB` proactor worker loop, `0` source changes).
2. **Keep `stdlib/http.goose` & `packages/http_io/src/io_ring.c` Compiler-Agnostic**: Do **not** add GCC-only `#pragma GCC optimize` hacks or benchmark-only C flags (preserves Invariant #1).
3. **Future Cross-Compiler Win (Tracked as Opportunity)**: Consolidating the 4 identical `web_rt_serve_worker_proactor` specializations (currently `31–34 KiB × 4`) and outlining cold error/upgrade branches (`@cold`) in `stdlib/web_rt.goose` + `stdlib/http.goose` will help BOTH GCC (pulling `http_parse_request` back into DSB and `serve_worker` under 32 KiB L1i) and Clang (reducing I-cache pressure under multi-route workloads).
