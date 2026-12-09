# Follow-Up Roadmap (Phases 22+): Closing Remaining Gaps & Open Opportunities

**Date**: 2026-12-09
**Branch**: `fork` (following completion of Phases 11–21; synced with upstream `origin/master` `fb318d84`)
**Predecessors**:
- [Next Horizon Plan (Phases 11–15)](next_horizon_plan.md)
- [Next Stage Plan (Phases 16–21): Verified Mechanical Sympathy, TLA+ Parity & Fourneau Dragrace](next_stage_plan_phases16_19.md)
- [Research: Mechanical Sympathy, SIMD/SWAR & APL](research_mechanical_sympathy_simd_swar_apl.md)
- [Research: Bend2, Interaction Nets & Algebraic Laws](research_bend2_interaction_nets_laws.md)
- [Goose Fourneau Dragrace Suite & Comparative Benchmarks](../../bench/fourneau/README.md)

---

## 1. Step-Away Gap Audit (After Phases 11–21)

Stepping back from Phases 16–21, the Goose fork now has a cohesive end-to-end vertical stack with **0 new reserved keywords** and **100% tree-sitter parse parity (`3,681/3,681` files)**:
- Formal verification: `goose --verdict`, Z3 bitvector/struct/array/`@monoid`/`@associative`/`@commutative` proving, flat-arena `stdlib/egraph.goose`, `stdlib/linearizability.goose`, `goose sim`, and `tools/tla/` passing `tlaplus/Examples` (`DieHard`, `TwoPhase` Burnside-exact `SYMMETRY`, `MissionariesAndCannibals`, `EWD840`, `Bags`, `TLC`, `--simulate`).
- Mechanical sympathy & Fourneau web stack: `gs_lut16`, SWAR `http`/`csv`/`json`/`html`/`bits`/`swar`, RFC 7541 HPACK Huffman, `bitmap_pool<T>`, `radix_sort_u32/u64`, `eytzinger_lower_bound`, linear `ResponsePort`/`StreamPort`, and a 1.58 MiB race-ready server outperforming native C on Templates (3.34×), Echo (1.21×), and Conduit WAL Read (1.13×).

Four concrete, high-leverage gaps remain where relatively focused engineering unlocks the next order-of-magnitude jump:

| Area | Current State (End of Phase 21) | Concrete Remaining Gap | Highest-Leverage Next Step |
|---|---|---|---|
| **1. Linux Fourneau Dragrace** | Full 6-benchmark server + HTTP/2 `h2c` + `--workers N` verified on Windows `WSAPoll`; `packages/http_io` probes `io_uring` & has `SOL_TLS` kTLS helper | `packages/http_io` still dispatches events via `epoll` rather than an `io_uring` SQE/CQE ring; no live TLS 1.3 handshake glue for kTLS; H2 `POST /echo` (`H2_DATA`) & H2 SSE not yet wired | **Phase 22**: True `io_uring` SQE/CQE provided-buffer ring + TLS 1.3→`kTLS` handshake + H2 `DATA`/SSE + official Linux `c-4-intel` dragrace submission |
| **2. TLA+ Tier-2 & Scale** | `tlc.goose` supports `SYMMETRY`, `ALIAS`, `Bags`, `TLC`, `\div`/`^`, param `LET`, `--simulate`; `tla2goose` supports `\div`, `CHECK_DEADLOCK`, param `LET` | `tla2goose` Tier-2 does not yet compile `SYMMETRY`, `VIEW`, `CONSTRAINT`, `ALIAS`, `Bags`, or `SortSeq`; `nv <= 63` single-`u64` mask cap; no PlusCal translator or WASM browser build | **Phase 23**: Compile `SYMMETRY`/`VIEW`/`CONSTRAINT` into Tier-2 `tla2goose`, lift `nv` to 128+ vars, add WASM (`wasm32-wasi`) build for EveryState-like browser checking & PlusCal preprocessor |
| **3. Prover, Optimizer & IDE Loop** | 1-step Z3 contracts + `@monoid` laws + `--verdict` text output + standalone `stdlib/egraph.goose` + `--contracts-prop` | No multi-step/k-inductive proving (Spacer CHC); `--verdict` has no JSON/SARIF output or LSP live inlay hints; `sealed` proof witnesses still take 1 byte in C ABI; `--contracts-prop` lacks counterexample shrinking | **Phase 24**: Z3 Spacer k-induction (`tla2goose --contracts` + loops), `--verdict --format=json|sarif` + LSP verdict inlays, zero-byte `sealed` witness erasure, `--contracts-prop` shrinking & compiler-internal Z3-verified e-graph pass |
| **4. Hardware SIMD v2 & Ecosystem** | Portable 16-byte SSSE3/NEON `gs_lut16` & `gs_scan_any`; `x86-64-v2` default; `radix_sort` + `eytzinger` | `valid_utf8` & `crypto::base64url` still scalar; no 32-byte AVX2 `gs_lut32`/`byte_mask64` runtime dispatch; no compile-time `coro fn` frame-size budget lint; upstream PRs (`#455` `goose test`, `#362` handle views) to track | **Phase 25**: `gs_lut16` `simdutf` UTF-8 + `vpshufb` Base64URL, AVX2 32B `gs_lut32`/`byte_mask64` dispatch, `#check` `coro fn` <= 64 B frame-size lint, PGO profile guide & upstream PR sync |

---

## 2. Detailed Phase Plan (Phases 22–25)

### Phase 22 — Linux `io_uring` Ring Engine, TLS 1.3 → kTLS 1.3 & Official Fourneau Dragrace Submission
- **Goal**: Close the final gap between our local Windows `WSAPoll` victory and an official Linux `c-4-intel` Fourneau HTTP/2+TLS dragrace submission beating `roux` and `fourneau-zig` on all 6 benchmarks.
- **Deliverables**:
  1. **True `io_uring` SQE/CQE Loop (`packages/http_io/src/http_io_bridge.c`)**:
     - Implement multishot `IORING_OP_ACCEPT`, provided buffer ring (`IORING_REGISTER_PBUF_RING`), fixed file table (`IORING_REGISTER_FILES`), and batched `io_uring_enter` submission/reaping on Linux 5.19+ (keeping `epoll` fallback for older kernels and `WSAPoll` for Windows).
  2. **TLS 1.3 Handshake → `kTLS` 1.3 Handoff (`packages/tls` or optional OpenSSL/wolfSSL bridge)**:
     - Perform TLS 1.3 handshake + ALPN (`h2` / `http/1.1`) + session ticket reuse, extract AES-128-GCM TX/RX secrets, call `http_io::enable_ktls`, and drop the user-space TLS context so `io_uring` reads/writes plaintext directly via kernel crypto.
     - Complete pure-Goose ACME HTTP-01 order flow using `stdlib/crypto.goose` (`acme_jws`).
  3. **Full HTTP/2 Parity in `bench/fourneau/server.goose`**:
     - Wire `H2_DATA` stream buffering + `http::H2Conn` `WINDOW_UPDATE` flow control for `POST /echo` and `POST /api/articles` over HTTP/2, plus multiplexed HTTP/2 `GET /sse` & `GET /sse/datastar` streaming.
  4. **Linux / Podman / WSL2 Benchmark Verification**:
     - Provide a `bench/fourneau/Containerfile` (Linux build + `wrk`/`oha`/`h2load` runner) and record official Linux multi-core `io_uring` + `SO_REUSEPORT` + `h2` numbers in `bench/fourneau/README.md`.
- **Exit Gate**: All 6 benchmarks pass under `wrk`, `oha`, and `h2load` on Linux `io_uring` with `< 30 MiB` RSS and zero dropped requests.

### Phase 23 — TLA+ Tier-2 Compilation Parity, 128+ Variables, WASM Build & PlusCal
- **Goal**: Make Goose's TLA+ checker both faster than TLC/Apalache on large symmetric specs AND browser-accessible like EveryState.
- **Deliverables**:
  1. **Compiled Tier-2 `SYMMETRY`, `VIEW`, `CONSTRAINT` & `ALIAS` (`tools/tla/tla2goose.goose`)**:
     - Emit specialized `hook_sym_fp` (unrolling small permutation groups over Tier-2 raw/mask slots!), `hook_view`, `hook_constraint`, and `hook_alias` in generated checkers, plus Tier-2 support for `N_POW`, `Bags`, `SortSeq`, and `SelectSeq`.
     - Add TLC-style safety guard: reject or warn on liveness (`WF`/`SF`) combined with `SYMMETRY` unless explicitly overridden.
  2. **Lift 63-Variable Limit (`tools/tla/{front,interp,act,tla2goose}.goose`)**:
     - Replace single `u64` variable bitmasks (`read_mask`, `prime_mask`, `g_assigned`, `umask`) with a fixed 2-word `u64[2]` (128 state variables, zero heap allocation) or `u64[4]` (256 variables).
  3. **Language Gaps**:
     - Support parameterized `INSTANCE` (`I(p) == INSTANCE M WITH ...`) and higher-order operator arguments (`Op(F(_), x)`).
     - Add a compact pure-Goose PlusCal (`--algorithm`) → TLA+ preprocessor (`tools/tla/pcal.goose`) so `tlaplus/Examples` PlusCal specs (`Peterson`, `Bakery`, `Paxos`, `Raft`) run directly without Java/TLA+ Toolbox.
  4. **WebAssembly (`wasm32-wasi`) Target for `tlc.goose`**:
     - Verify `goose build --emit-c tools/tla/tlc.goose` compiles cleanly with `clang --target=wasm32-wasi -O2` (no threads) for browser/EveryState-style interactive TLA+ exploration & counterexample visualization.
- **Exit Gate**: Tier-2 compiled `TwoPhase` (4 RMs + `SYMMETRY`) runs >5× faster than interpreter; 80-variable synthetic spec passes; `tlc.wasm` checks `DieHard` & `TwoPhase` under `wasmtime`/browser.

### Phase 24 — Spacer k-Induction, Machine-Readable `--verdict` + LSP Inlays & Compiler E-Graph Synergy
- **Goal**: Close the loop between formal proof, optimizer rewrites, and live editor feedback with **0 new reserved keywords**.
- **Deliverables**:
  1. **Z3 Spacer CHC / k-Induction (`src/z3prove.h`, `tools/tla/tla2goose.goose`)**:
     - When 1-step induction fails on a loop `invariant` or a `tla2goose --contracts` transition system, optionally query Z3 Spacer (`Z3_mk_fixedpoint`) to prove k-inductive safety or synthesize a strengthening invariant automatically.
  2. **`--verdict --format=json|sarif` & LSP Live Verdict Hints (`src/main.cpp`, `src/lsp_handlers.h`)**:
     - Emit structured JSON and SARIF 2.1.0 from `goose check --verdict` for GitHub Code Scanning / CI badges.
     - Surface cached Z3 contract/law verdicts (`✓ proved`, `✓ monoid`, `⚠ kept`) as non-intrusive LSP inlay hints / code lenses in `goose lsp` (reusing the Z3 VC disk cache for <5 ms editor latency).
  3. **Zero-Byte `sealed` Proof Witnesses (`src/codegen_types.h`)**:
     - Allow `struct ValidUtf8Witness { sealed _proof: empty }` (0-byte struct via existing `empty`!) to erase proof witnesses completely to **0 bytes / 0 instructions** in emitted C while remaining unforgeable at compile time.
  4. **`--contracts-prop` Counterexample Shrinking & V1–V4 CI Gate (`src/propgen.h`)**:
     - Binary/delta-shrink failing integer & array counterexamples in `--contracts-prop` so minimal reproducing inputs are printed immediately.
  5. **Z3-Verified E-Graph Rewrite Pass (`stdlib/egraph.goose` → Stage-3 / `src/opt.h`)**:
     - Run bounded equality saturation on `@optimize_egraph`-noted pure bitvector/SWAR kernels (or inside `tla2goose` guard simplification), with every rule verified by `goose check --verdict` at build time.
- **Exit Gate**: Spacer proves a non-1-inductive TLA+ / loop spec automatically; `goose check --verdict --format=sarif` validates against SARIF 2.1.0 schema; `sizeof(ValidUtf8Witness) == 0`.

### Phase 25 — Hardware Mechanical Sympathy v2: `simdutf`, `vpshufb` Base64, AVX2 `gs_lut32` & Upstream Alignment
- **Goal**: Extract the next 2–10× throughput tier from modern x86-64 (AVX2/AVX-512) and ARM64 (NEON) CPUs while staying portable and aligned with upstream `aardappel/goose`.
- **Deliverables**:
  1. **SIMD UTF-8 (`valid_utf8`) & `vpshufb` Base64/Base64URL (`stdlib/crypto.goose`, `stdlib/swar.goose`)**:
     - Port the `simdutf` / Keiser–Lemire nibble-LUT state machine onto `gs_lut16` for 10+ GB/s UTF-8 validation and 6+ GB/s Base64URL encode/decode (accelerating JWT verification and JSON string validation).
  2. **AVX2 32-Byte Dispatch (`gs_lut32`, `byte_mask64` AVX2 fast path)**:
     - Add runtime CPUID-dispatched AVX2 (`_mm256_shuffle_epi8`, `_mm256_movemask_epi8`) fast paths behind the existing `gs_scan_any` and `gs_lut16` APIs (zero Goose API change) — targeting **>5 GB/s `csv::scan_tape`**, **>8 GB/s `json`**, and **>4 GB/s `html::escape`**.
  3. **Compile-Time `coro fn` Frame-Size Budget Lint (`stdlib/checks.goose`)**:
     - Export coroutine frame byte size in Stage-1 reflection tables (`DT_FN_LOC` / `DT_CORO`) and add `checks::max_coro_frame(64)` so Fourneau hot-path coroutines are guaranteed to fit inside a single 64-byte L1 cache line.
  4. **Upstream Sync & Contribution Hygiene**:
     - Run `scripts/upstream_watch.py` periodically to track upstream `aardappel/goose` (`#455` `goose test`, `#362` handle views, coroutine updates) and keep isolated high-value fixes (such as `tools/tla/front.goose` `clone()` value-copy fix, `GS_UNLIKELY`/`cold` runtime hints, and `const_globals` Z3 folding) clean for optional upstream PRs.
- **Exit Gate**: `valid_utf8` and `crypto::base64url` pass RFC/exhaustive tests at >5× prior throughput; AVX2 `csv::scan_tape` >4 GB/s; `checks::max_coro_frame` enforced on `bench/fourneau/server.goose`.

---

## 3. Execution Discipline (Unchanged)
- **0 new reserved keywords** across all of Phases 22–25.
- **Mandatory 3-round Ponytails review** (`.agents/skills/ponytails/SKILL.md`) before committing each phase.
- **100% tree-sitter parity** (`python tree-sitter/build.py --check`) and **zero regressions** in `tla_ci`, `tla_examples_verify`, `phase16..21`, `format.py`, and `lsp_protocol.py`.
