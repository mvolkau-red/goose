# Gfork Performance Singularity: Micro-Reuse, Futamura `PtrHash` & Pruning, BLAKE3/Brotli/FSST/ALP & Internal Compression, 9-Engine Macro Fusion, Interaction Nets (20/80) & Algebraic Cross-Cutting / Verification Pruning

> [!NOTE]
> **Implementation Feedback (`HEAD d5ec7774`, 2026-12-20 — Pre-Phase-44 Audit in `correction_plan.md` `CP-016`)**: §7.2 (`Step 42-0`, `c71b7062`) and `front.goose` `PtrHash`/split CAS (`Stage 42A`, `d5ec7774`) are **✅ SHIPPED**. **6 disproved/invalid items pruned from Phase 44**: (1) `binary::PatchScope` corrupts `pgwire` frames by `-4` B and fails on Zstd 3B / Parquet zigzag / Arrow FlatBuffers; (2) `vsimd::store_nt_u32x8` on `encode_for_u32:403` evicts `deltas` before `L413` read (fuse `v - lo` into `bitpack_u32` instead!); (3) `pattern_rag:195` is sparse `f32` scatter, not `sign_i8x32`; (4) `sse:18` needs `search::find_any(LUT_CRLF)`, not `count_byte`; (5) `gfork_stream` needs a `last_seq` map, not value-less `RollingSet`; (6) `sidecar:162` has 0 SHM TOCTOU (broken 16 KiB SHM deleted once in `42C`!). **Positive updates**: `zstd::PredefFseEnc` saves **`13.1 KiB/stream`** (2× larger!), `REV8_LUT` lives in `compress_core.goose:141` (accelerating BOTH `brotli` & `gzip`), `gs_v32_copy` (`runtime_ext.h:868`) gives 0-C `vpshufb` for `blake3` (8×8 transpose uses `permd+blendv` or `~30 C` `unpack`/`perm2`), `lz4` direct-decode uses bounded chunk-resize, and `bandit.goose` already uses `fma_f64x4` (real 5–8× win is caching `theta` + 1 `trsv_lower_buf` + `n<=32` stack path in `potrs_buf:310`!).

> **Status**: **Converged 3-Agent Performance Trio + Web Frontier Audit** (post-Phase 41A `3aaced5c`, Stage 41B in Layer-1 Mutant Gate; companion to [research_cross_domain_perf_dragrace_12dollar_cli_codecs.md](research_cross_domain_perf_dragrace_12dollar_cli_codecs.md), [research_executable_typed_specs_and_futamura_shells.md](research_executable_typed_specs_and_futamura_shells.md), & [research_verified_ml_economy_futamura_and_formal_synergies.md](research_verified_ml_economy_futamura_and_formal_synergies.md)).
> **Governing Discipline**: **Faster AND Simpler (Net-Negative Runtime LOC / Zero Bloat)** — `Step 42-0` uses **>92% Gfork-only C++** (`z3prove.h`, `unslop*.h`, `comptime.h`) to cut daily verify/test/unslop time **5–40×** before Phases 42–44; ALL of Phases 42, 43, and **Phase 44** stay **`0` C++ Compiler LOC · `0` New `stdlib/` Files · `0` New Keywords · `+0` Lines in `docs/agents.md` (`101/110`) · `0.0%` Dragrace Tax · `0%` Soundness Loss**.

---

## 1. Micro-Reuse Audit: Fast Verified Primitives Sitting Unused in `stdlib/`

Direct audit of `stdlib/` and `packages/` uncovered **14 verified zero-cost primitives** already shipped on disk with `0–3` call sites while hot siblings run slower duplicated loops:

| Already-Shipped Primitive (`file:line`) | Current Adoption | Concrete Missed Call Sites & Slow Code Today | Expected Gain & LOC Deleted |
| :--- | :---: | :--- | :--- |
| **`binary::PatchScope`** (`open_u32_scope`, `open_u32be_scope`, `open_u64_scope`, `stdlib/binary.goose:345-395`) | **0** outside `binary` | `stdlib/pgwire.goose:363,559-585` (manual `p_len_off`/`b_len_off`), `arrow_ipc.goose:307` (`var body: u8[>..]`), `parquet.goose:283` (`var payload: u8[>..]`), `zstd.goose:1486` (`var payload: u8[>..]`), `gfork_core.goose:1600-1621` | **`1.15–1.35×`** (0 scratch allocs) + linear-seal safety; **-65 LOC** |
| **`binary::SingleReadCursor`** (`stdlib/binary.goose:402-491`) + new **`SingleReadSpan<const H>`** | **0** outside `binary` | `packages/gfork_cluster/s3_dr.goose:299-350` (`decode_manifest` raw offsets), `sidecar.goose:162-174` (SHM TOCTOU!), `gfork_core.goose:1645-1665`, `gfork_wire.goose:175-206`, plus Phase 43B `SafeTensors`/`GGUF` | **`2–4×`** w/ `SingleReadSpan<const H>` (1 bounds+len check vs `2K` + eliminates 3-tuple `noinline` trap), **-45 LOC** |
| **`vsimd::store_nt_u8x32` / `store_nt_u32x8`** (`stdlib/vsimd.goose:180-201`) | **0** | `gfork_columns.goose:403-412` (`encode_for_u32` streaming writes `> LLC/2`), `zstd.goose:1334` & `lz4.goose:199` (`> 4 MiB` cold decode outputs) | **`1.25–1.60×`** (eliminates RFO cache traffic) |
| **`vsimd::fma_f64x4`** (`stdlib/vsimd.goose:325`) | 3 files | `gfork_decide.goose:85` (`tier0_b1_score` scalar 16-iter `f64` dot), `tsearch.goose:61-76` (scalar 4×4 `f64` matvec), `bandit.goose` (`D-LinUCB` `782–2,056 ns`) | **`2.5–3.5×`** (`D-LinUCB` `782 -> ~300 ns`) |
| **`vsimd::madd_i16`, `sign_i8x32`, `cvtepi8_i16x16`, `maddubs_u8_i8`** (`stdlib/vsimd.goose:327-330`) | **0** (except `maddubs`) | `gfork_search` int8/int16 rescoring, `tsearch` quantized TRM matvec, `pattern_rag.goose:195-220` (`D=256` sparse projection via `sign_i8x32`) | **`4–8×`**, **-30 LOC** |
| **`vsimd::count_byte`** (`stdlib/vsimd.goose:524`; `40.7–54.1 GB/s`) | 3 files | `packages/gfork_evolve/driver.goose:128` (byte loop counting `'\n'`), `stdlib/http.goose` & `sse.goose:18-21` | **`10–30×`**, **-10 LOC** |
| **`compress_core::match_len_fast`** (`stdlib/compress_core.goose:362`) | 3 codecs | `stdlib/lz4.goose:34-45` re-implements identical 8B XOR+`ctz` loop inline | **-12 LOC** |
| **`binary::write_uleb128`** (`stdlib/binary.goose:493`) | 2 files | `stdlib/gpu.goose:235-244` (`emu_append_uleb` clone), `gfork_columns.goose:251-259` thin wrappers | **-18 LOC** |
| **`ilp::interleave_coros`** (`stdlib/ilp.goose:473`; **`62.2M ops/s`, IPC 3.29** in KV) | 3 files | `gfork_wire.goose:223-233` (batch consecutive `OP_GET`s into `kv_mget_indices`: **`21M -> ~45–55M ops/s`**!), `gfork_search` posting/IVF fetches, `gfork_columns` hash-join probe, `sidecar` batch gets | **`1.8–3.0×`** on LLC/RAM-bound multi-key probes |
| **`ilp::DbrRope`** (`stdlib/ilp.goose:389`; `~1 ns`) | 4 files | `s3_dr.goose:85` (`s3_lag_exceeded` bool instead of publishing `dbr_stage_permille`), `gfork_wire.goose:169`, `sse.goose:415` (`SharedStream` slow-tier pressure) | Prevents tail-latency collapse at **`~1 ns`** |
| **`os::SharedPage<u8>`** (`stdlib/os.goose:197`) | 5 files | `sidecar.goose:199-205` (alloc `rem: u8[>..]` double-copy), `s3_dr.goose` cold chunk hydration cache, `parquet.goose` (`read_file` copy vs `mmap_open_shared`) | **0-copy** cross-worker sharing; **`1.5–2.5×`** lower RSS |
| **`std::AtomicSnap<T>`** (`stdlib/std.goose:355`; `2.70 ns`) | 4 files | `shard_router.goose` (epoch routing swaps), `pattern_rag.goose` (graduated Tier-A rule swaps), `ModelSlotRing` POD `ModelHandle` (Phase 43B) | **`~3 ns`** wait-free config/route/rule reloads |
| **`ilp::SingleFlight` & `ilp::RollingSet`** (`stdlib/ilp.goose:71,140`) | `RollingSet`: `oidc` only | `s3_dr.goose` cold-chunk thundering-herd (`SingleFlight`), `gfork_stream.goose:106-214` time-windowed dedup (`RollingSet`) | Eliminates duplicate S3 GETs; **~80 LOC** replaceable |
| **Per-byte `.push()` & `dig_eq32` micro-bloat** | Multiple | `gfork_columns.goose:218,881-920` & `parquet.goose:281-298` (`for b in s { dst.push(b); }` → `dst.append(s)`); `gfork_decide.goose:120-131` (byte-loop `dig_eq32` → `4× load_le64` XOR-OR); `gfork_columns.goose:146` (`mask_to_indices_u32_in` direct write) | **`3–8×`** faster appends/compares; **-35 LOC** |

---

## 2. Futamura Micro-Compilation: Comptime `PtrHash` MPHF & Dead-Computation Pruning

### 2.1 Comptime `PtrHash` Minimal Perfect Hash (Groot Koerkamp, SEA 2025)
**PtrHash** uses uncompressed 8-bit pilots (`~2.4 bits/key`, Cuckoo-style construction, per-cacheline Elias-Fano remap) hitting **`8–12 ns/key`** (`2.1–3.3×` faster than PTHash/BBHash). Compiling static string/token sets via `#insert #run` into `.rodata` `PtrHash` + SWAR replaces **5 live O(N) dispatchers** in Gfork:

| Target (`file:line`) | Current Mechanism | Current Cost | Comptime `PtrHash` / SWAR Upgrade | Projected Gain |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP Routes** (`stdlib/platform/web.goose:180-248` → `web_routes.goose` in 42B) | `StrPat` trie (exact) / linear `match` arms (`:param`) | `20–55 ns` / `O(R)`, `~6 KiB` at `N=64` | `N <= 8`: SWAR `gs_pm_le64`; `N > 8`: `.rodata` `PtrHash` (`128` routes = `38 B` pilots, `~6–9 ns`, `1` branch); `:param` indexed by `(method, static_prefix)` → **O(1)** | **`2.5–6×`** faster, **`~5×`** smaller code |
| **JSON Keys** (`stdlib/json.goose:1694-1796`, `gfork_decide/schema.goose:472-498`) | Unrolled `const for` linear branch chain (`slice_eq`) | `35–70 ns/key` at `F=24`, large I-cache | `F <= 6`: `len + 1× load_le64` SWAR (`2–3 ns`); `F > 6`: `.rodata` `PtrHash` + dense `match` jump table (`5–7 ns`) | **`4–8×`** faster, **`~50%`** smaller |
| **TLA+ Front-End** (`tools/tla/front.goose:83-141,2090-2115`) | 39-way builtin + 15-way arity + 29-way Unicode + 22-way ASCII `if/else` | `45–95 ns/lookup` | `.rodata` `PtrHash` storing `(name, id, arity)` (`~140 B`); packed `u32` `s[0..3]` 64-entry MPHF for UTF-8 ops | **`6–12×`** faster, **-35 LOC** |
| **Pattern-RAG Keywords** (`packages/gfork_evolve/pattern_rag.goose:184-189`) | 25-way `||` + runtime `fnv1a_32(tok)` | `35–60 ns/tok` | `.rodata` MPHF storing pre-baked `fnv1a_32` hashes (0 runtime hashing!) | **`~8×`** faster |
| **CLI Flags & `#sm::machine`** (`stdlib/cli.goose:47-99`, `gfork_wire.goose:219-346`) | 2× linear `const for` (`flag_name_eq`); 15-way opcode `if/else` | `O(F)` + 2× codegen | SWAR `'-'->'_'` normalized MPHF for CLI (`-50%` code); dense `.rodata` `TRANS[S * E]` matrix for `#sm::machine` enums + MPHF for string verbs (RESP3/JSON-RPC/WS) | **`3–6×`** faster, **`-50%`** code |

### 2.2 Micro-Level Dead-Computation Pruning
1. **`stdlib/json.goose:1452-1469` (`encode_fields<T>`)**: Fold `if first { push('"') } else { append(",\"") }` + `append(N)` + `append("\":")` into **1 `.rodata` literal per field** via `#for` index (`"{\"id\":"`, `",\"name\":"`) → **3× fewer buffer ops**, kills `var first` branch.
2. **`stdlib/json.goose:1694-1754` (`decode_struct<T>`)**: Gate `seen_extra: bool[>..]` & `if fi < 64` with `#if fields<T>.len > 64`; replace missing-required loop with **1 instruction** `(seen_mask & REQUIRED_MASK) != REQUIRED_MASK` on the happy path; thread `http::ValidUtf8Witness` (`0 B` `sealed` token, `http.goose:1453`) via `json::decode_utf8<T>` to skip duplicate `6.60 GB/s` UTF-8 rescans!
3. **Bake Runtime-Built Codec Tables into `.rodata` via `#run`**: `zstd::PredefFseEnc` (`zstd.goose:1349-1383`, **`-6.6 KiB/stream`**) and `gzip::fix_lit`/`fix_dist` (`gzip.goose:512-523`, **`-20 KiB/GzipDec`**).
4. **`gfork_decide/schema.goose:444-502`**: Specialize `parse_flat<const TAG: u8>` so dead `TAG_CHOICE`/`TAG_SCORE` branches vanish at compile time.

---

## 3. Outside Frontier: C# BLAKE3 (`xoofx`/`nietras`), `blake3.goose` (`5–8×`), Brotli/FSST/ALP & Internal Compression

### 3.1 Frontier Reality Check & `stdlib/blake3.goose` (`638/1,107 MB/s -> ~3,500–5,200 MB/s`)
- **Ecosystem fact-check**: **`nietras`** (Niels Rasmussen) drives **Sep** (`21–27.5 GB/s` SIMD CSV + `SepFastFloat`, 2025–2026), while **`xoofx`** (Alexandre Mutel) built **`Blake3.NET` / `Blake3.Managed` v3.0** (pure managed C# AVX-512/AVX2/NEON/SVE2 with contiguous vector transpose & one-shot parallel chunk fan-out rivaling/beating Rust on AVX-512 & multi-core one-shot inputs).
- **6 Concrete Bottlenecks Caught in `stdlib/blake3.goose` (`638 MB/s` Win / `1,107 MB/s` WSL2 @ 64 KiB vs `4.5–5.8 GB/s` Rust AVX2)**:
  1. **Scalar gather + x86 STLF stall (`L287-305, L378-390`)**: `2,048` scalar `load_le32` + stack stores into `m0..m15` before 256-bit `ymm` loads → **12–15 cycle STLF stalls** + 4 KiB L1D set-aliasing across `1024 B` stride! *Fix*: 16 contiguous `vmovdqu` loads + in-register 8×8 AVX2 `vpunpck*`/`vperm2i128` transpose.
  2. **3-µop shift-or rotations (`L164, L170, L328, L332`)**: `rotr16`/`rotr8` use `(x>>k)|(x<<(32-k))` saturating Port 0/1 instead of **1-cycle `vpshufb` on Port 5** (`-22%` µops + eliminates Clang 1.73× lag vs GCC!).
  3. **42 live YMM vectors on 16 YMM registers (`L197-284`)**: Store transposed `m[16]` in one 32B-aligned `u32x8[16]` buffer so `vpaddd` folds loads as memory operands.
  4. **Exact 4K/8K one-shot discard + `2.8 KiB` zero-init (`L496, L508, L565`)**: Computes all 4/8 SIMD chunks, **throws away the last chunk**, byte-copies it into `Hasher.buf`, and re-hashes it in scalar (`25%` wasted SIMD work on every 4 KiB `GforkCore` page!). *Fix*: dedicated one-shot `hash_tree_oneshot` (zero `Hasher.buf`, never discards last chunk!).
  5. **63 serial scalar parent merges at 64 KiB (`L463-480`)** → 4/8-way SIMD parent batching.
  6. **Non-`inline` `round_scalar` & `compress_cv` (`L66, L81`) + missing 4-row XMM small-input SIMD**: Passes 112 scalar params/block! Adding `inline` + `store_le32` + 4-row XMM single-chunk SIMD + `<= 1 KiB` `keyed_hash`/`derive_key`/`cas` fast paths cuts `<= 1 KiB` (`gfork_decide` cache & `GforkLedger` `hash_pair`) from **`205 -> ~55–75 ns`** and lifts 64 KiB to **`~3,500–5,200 MB/s` (`5–8×` Win / `3.5–4.7×` WSL2)** — benchmarkable head-to-head against Rust `blake3`!

### 3.2 Brotli Speedup, LZ4 Direct-Decode, Zstd-Dict, FSST & ALP
- **`stdlib/brotli.goose` (`330/458 -> ~550–750 MB/s`, `3–5×` faster `<4 KiB` HTTP)**: Reusable `BrotliWorkspace` (kills 64 KiB stack `htab` zero-init per call at `L631` + `cmds` heap realloc at `L331`), incompressible skip-step (`L425`), 4 B prefetch (`L349`), 256 B `REV8_LUT`, packed `u32[256]` literal table, uncompressed fallback beyond `n < 256`.
- **`stdlib/lz4.goose` (`1.14 -> ~2.5–3.2 GB/s`)**: Eliminate double-copy decode (`win -> out.append(win)` at `L119-199`) by decoding directly into `out`, add skip-step + reusable `Lz4Ctx`.
- **`stdlib/zstd.goose`**: Enable RFC 8878 `dict_id` (rejected at `L1205`), add Huffman literals (`L1488`) + repeat-offsets (`L1465`), eliminate 3 heap allocs/block (`L1445-1486`) → lifts `<2 KiB` frames from `1.2× -> 3.5–6.0×`!
- **`GforkColumns` In-RAM Modern Codecs (`stdlib/gfork_columns.goose:28,652,861`)**:
  - **FSST** (VLDB '20, replacing `Codec.RawVarlen` bailout on strings `>32 B` or cardinality `>4,096`): `2 KiB` L1D 256-symbol table, **random-access single-row decode (`1.5–2.5 GB/s`)**, **2.5–4.5×** ratio, **compressed-domain equality/prefix predicates**!
  - **ALP** (SIGMOD '24, replacing uncompressed `Codec.Plain` on `F32`/`F64`): AVX2 `fma_f64x4` + existing `ForBitpack`, **`3–6 GB/s`** decode, **2–5×** 100% lossless IEEE-754 compression (auto-fallback `ALPrd`/`Plain`)!

### 3.3 External + Internal Compression Crossover Matrix
**Fundamental Inequality**: Compress iff $\frac{1}{R_{\text{enc}}} + \frac{1}{R_{\text{dec}}} < \frac{1 - 1/r}{BW_{\text{link}}}$.

| Channel | Link BW | Recommended Codec | Min Size / Guard | Payoff |
| :--- | :--- | :--- | :--- | :--- |
| **LOCALHOST `SharedPage<u8>`** (`"GWAL"`, `"GSSE"`, CQRS, UMA) | 0-copy (`~20 ns`) | **HARD BAN (Identity)** | **Always OFF** | LZ4 (`~4,000 ns`/4 KiB) is **`200×` slower** than `shared_clone` (`~20 ns`)! |
| **External HTTP / BEDD / SSE** | 1–50 MB/s WAN | **Zstd** / **Brotli** / **Gzip** (1-compress / 10k-tab `SharedStream`) | `>= 256 B` | `193×` Zstd / `219×` Brotli already proven |
| **`SharedStream` Late-Joiners** (`sse.goose:447`) | WAN | **Zstd-Dict** (RFC-concatenable pre-shared dict) | `>= 256 B` | **`~3× -> ~8–15×`** per-frame ratio |
| **Internal `OP_WAL_PUSH` Cross-AZ** (`learner.goose:254`) | 1–10 Gbps cross-AZ | **LZ4** (10G) / **Zstd-fast** (WAN) | `>= 1 KiB` (auto-bail if `r < 1.25×`) | **60–80% cross-AZ egress savings** at `<4 µs`/4 KiB |
| **Internal `gfork_wire` RPC / `OP_VSR_SYNC_RESP`** | 10–25 Gbps LAN | **None** `<1 KiB`; **LZ4** via reserved flag `rfl & 1` (`gfork_wire.goose:56,183`) `>= 2 KiB` | `>= 2 KiB` | Zero header bloat; preserves `0.19 ms` p99 on small ops |
| **Internal `s3_dr` Cold Chunks** (`s3_dr.goose:160`) | 50–500 MB/s S3 | **Zstd BEFORE AEAD** (tenant-isolated keys / 4 KiB padding where needed) | `>= 512 B` | **3–6×** lower S3 cost & faster hydration RTO |
| **Internal `GforkColumns` In-RAM** | DDR4 / L3 | **FSST** (strings) + **ALP** (floats) | Per-RG (`bail < 1.2×`) | **2–5×** more rows in L3/RAM, random-access decode |
| **Internal `Pattern-RAG` / `trace_ir` Archive** | Cold store | **Zstd-Dict** (cold only; None on hot `TraceLog.pool`) | `>= 1 KiB` | **6–12×** compression on snippets/JSONL |

---

## 4. Structured CAS Delta-Detection Expansion (7 New Targets)

1. **Per-`test_*` Semantic CAS (`src/main.cpp:5524-5539`)**: Fix `main_hermetic` rejecting `print("PASS")` by keying `test_fn1` per `test_*` via `AstSemanticHasher::HashFunction` (capturing/replaying deterministic stdout!) → editing 1 of 50 tests runs **only the 1 changed test (`10–40×` faster)**!
2. **`goose bench --changed-only` (`src/main.cpp:3044-3060`)**: Key `bench_fn1` via `AstSemanticHasher` (comment/unrelated-fn immune) + store `gfork.profile.v1` baseline.
3. **Per-Symbol Living-Doc CAS (`doc_sec1`, `stdlib/doc.goose:338`)**: Regenerate only changed symbol/scenario Markdown+Mermaid blocks.
4. **Split TLA+ Graph / Invariant CAS (`tla_graph1` + `tla_inv1`)**: Hash `(Init + Next + Constants)` separately from invariants + comment-stripped AST hash so adding 1 invariant reuses cached state-graph verdicts!
5. **`s3_dr` 35-LOC Gear-Hash FastCDC + `CompactMmr` (`1.7 KiB`)**: Content-defined `4–8 KiB` sub-chunking (`1.5–2.5 GB/s`) + existing `If-None-Match: *` (`s3_dr.goose:9`) → **`5–20×` less S3 transfer** on compactions & CoW branches!
6. **`gfork_evolve` `evolve_cand1` BLAKE3 CAS**: Key by `(alpha_canon_blake3, rule_id, shield_mask, cpu_sig)` in `stdlib/cas.goose` (replacing `synth.goose`'s custom ARX `synth_hash256`!) → `<0.1 ms` hit on previously proved/rejected α-equivalent rewrites.
7. **`GforkColumns` `rg_digest` + `SharedStream` 64-bit Frame Digest**: O(ΔRGs) Parquet/S3/DBSP export skip + **0-byte skip** on identical SSE ticks (plus diff patches for late joiners).

---

## 5. Macro-Level 9-Engine Gap Matrix, Cross-Layer Fusion & GPU Roofline

| Subsystem | Live Measured | Top Live Bottleneck (`file:line`) | Cross-Layer Fusion & Complexity Dropped | GPU Roofline Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **`GforkRecords`** | `filter_score_soa` `8.63 GB/s` | Full-N `scores` alloc + scalar tag loop + 2nd scan in `argtopk_desc` (`L559-568`) | 1-pass `cmpeq_u8x16` + `fma_f32x8` + inline Top-K (`-> ~35–55 GB/s`, drops `N×4B` buffer & 2nd pass) | **Win `3–8×` ONLY `>=1M` resident** after caching `Kernel` + SMEM Top-K in `gpu_hybrid.goose:985` |
| **`GforkColumns`** | `34.7 GB/s` CPU; **`96.1 GB/s`** GPU | `G>64` rescans `ceil(G/64)×`; `topk_rows_f64` allocs **160 MB**; `table_apply_wal_op` 1-row RG explosion (`L2087`); `parquet_par` per-call thread spawn | 2,048-row morsel fusion + L1 radix `G>64` + ZoneMap TopK + 2,048-row HTAP delta buffer + persistent pool | **#1 GPU WINNER (`3.3–13×`)** `>=1M` resident (upgrade `k_hybrid_filter_gb8_u32` to SMEM+`warp_shfl_xor`) |
| **`GforkKV`** | `27M` pt / **`62.2M` AMAC**; `31.9M` wire | **9× write-path copy amp** (`gfork_kv:793` + `gfork_core:1385`); `gfork_wire:223` `OP_GET` ignores AMAC; double-probe `kv_batch_commit` | Zero-copy `rx` → `SharedPage` WAL (`9 -> 2–3` copies) + single-probe batch + wire `OP_GET` 8-lane AMAC (**`21M -> ~45–55M ops/s`**) | **Hard NO on OLTP**; offline `>=1M` fixed-64b probes only |
| **`GforkSearch`** | `13.7 ns/vec`; `0.221 ms` dense; `13.8 µs` BMW | Per-query **O(N_docs) `build_tenant_morsel_masks`** (`L1614`); ~9 heap allocs/query; `fastscan32` runs before ACL | Incremental per-tenant `MorselMask` + block ACL skip before `vpshufb` + reusable `SearchScratch` | **Win `5–15×` `>=1M` resident** w/ SMEM 4b LUT + ACL + workgroup Top-M (`~2.2 ms`) |
| **`GforkLedger`** | `8.84M` mem / `2.33M` WAL / `1.78M` MMR | Missing 2nd-hop AMAC on `accounts[di/ci]` (128 B); 5× 1.05 MiB copies + serial post-`fdatasync` BLAKE3 | 2-hop AMAC (`-> 12–16M` mem) + direct POD WAL + overlap SIMD BLAKE3 w/ `io_uring` `fdatasync` (`-> 2.3–3.0M` MMR) | **Hard NO on live TPS**; offline `>=10M` MMR audit only |
| **`gfork_stream`** | VOPR verified | **3× full-payload WAL write amp**: `claim`/`ack`/`nack` read+re-encode FULL payload + `fdatasync` (`L623-704`) | Write payload ONCE + **24 B status-delta WAL** (`3× -> 1.01×`) + 16 B binary key + zero-copy SSE | **Hard NO** |
| **`gfork_views`** | `239.9k` Live Grid in `3.05 ms` | `learner:428` copies `SharedPage` + allocs `frames`; double-probe `group_apply_delta`; O(N·K) `TopKState` demotion | Zero-copy `WAL SharedPage -> Direct #view -> SSE/WS` + single-probe + 2-tier `TopKState` | Cold `>=1M` `#view` rebuilds only |
| **`gfork_vsr`** | TLA+/VOPR verified | **2× `fdatasync` + 4× 4 MiB copies** (`Prepare` fsync #1 + `apply_committed` re-writes WAL fsync #2); stop-and-wait `learner_push_tcp` | Single-write Prepare/Commit WAL (64 B commit watermark = **2× NVMe TPS, -50% fsyncs**) + zero-copy `VSR2` + pipelined `CreditWindow` push | **Hard NO** |
| **`web_rt` / `pgwire`** | `326k` H1 / `532k` h2c / `476k` kTLS | `web_rt:422` runs **CRC32C twice** + copies `SharedPage`; WS double-copies per sub; **`pgwire:552` sends unnamed `Parse+Bind+Describe+Execute+Sync` per 1 row** | Single-CRC Pass-1 + `shared_clone` WS fan-out; **`pgwire` named prepared stmt + pipelined batch (`20–50×` CDC!)** | **Hard NO** (`0.8–1.4 ms` p99 budget) |

---

## 6. Interaction Nets (`HVM`/`Bend2`/Lafont) — Honest 20/80 Split & Clean Packaging

- **Ban on the Losing 80%**: Even Bend2 dropped Bend1's dynamic HVM heap graph reducer (`research_gpu_vx_bend2_mojo.md:69-75`) because pointer-chasing 16 B nodes destroy spatial locality, hardware prefetching, and AVX2/GDDR5 coalescing (**10–50× slower** on columnar, HTTP/codecs, and OLTP KV/Ledger!).
- **Package the Winning 20% Cleanly (`0` C++ LOC, `0` GC, `0` RC atomics, `0` data races)**:
  1. **Flat SoA Linear Active-Pair Arena (`ilp::ActivePairArena`, `~180` LOC pure Goose)**: `soa struct NetNode { tag: u8, port0: u32, port1: u32, val: u32 }` + double-buffered `u64` redex arrays + `linear WaveToken` (`begin_wave` / `commit_wave` static leak/alias freedom) + Z3 confluence + Axiom A3 `!effects<Step>().has(Alloc | Blocking)` — runs the exact same symbolic/tree/DAG reduction via **1T CPU, 12T `par for`, or `#gpu::kernel(256)` (`>= 64k` active pairs)**!
  2. **Parallel 2-Phase Active-Pair E-Graph Wave (`egraph::saturate_step_par`, `~120` LOC in `stdlib/egraph.goose`)**: Read-only `par for` match wave across `cls_csr` (0 locks, 0 union-find mutation) → canonical ordered commit respecting `EggMind` + `BackoffScheduler` (100% bit-identical determinism!).
  3. **`#sm::machine` Linear Dual-Port Wires**: Lafont 1-to-1 linear capability ownership + compile-time `ilp::dag_is_acyclic` + `U10-TempArr` deforestation (`5.21–5.93×` proven win).

---

## 7. Auto-Discovery & Algebraic Pruning of Cross-Cutting Concerns + Verification-Pass Elimination

### 7.1 7-Concern Proof-to-Pruning Table (Auto-Lower by Default, Mathematically Prune to `0 ns / 0 B` When Proven)

| Concern | Default 95% Auto-Lowering | Mathematical Condition for `0 ns / 0 B` Pruning | Fail-Closed Soundness Trap Enforced |
| :--- | :--- | :--- | :--- |
| **1. Idempotency (`_idem`)** | `flow::commit_step_batch` `_flow_idem/` lookup + WAL | Read-only (`n_ev == 0 && n_fx == 0`) OR (`n_fx == 0` AND FIFO `producer_seq` w/ `@law::idempotent`, OR arbitrary retries w/ full **join-semilattice absorption** `@law::idempotent + commutative + associative/inflationary`!) | **Trap 1**: NEVER prune if `n_fx > 0` (state-idempotent `evolve` can still double-emit `ChargeCard`!). **Trap 2**: adjacent `@law::idempotent` ≠ delayed-replay ABA! **Trap 3**: `--topology=fused` still needs external HTTP `_idem`! |
| **2. Retry / Backoff / DLQ** | `gfork_stream` exponential backoff + DLQ + `SagaState` | `n_fx == 0` OR in-process `--topology=fused` target with `!effects<H>().has(Net \| Fs \| Blocking \| Abort)` | Never prune on external/fallible IO effects. |
| **3. Explicit Ack / Outbox / Fencing** | 1-LSN fused `STREAM_TABLE_ID=61` + `ack_wal` + `fence_token` | `n_fx == 0` OR `--topology=fused` single-writer `SharedPage` projection (monotonic LSN is implicit fence) | Keep durable WAL/VSR governed strictly by `durable` tier. |
| **4. De-dup (`SingleFlight` / `RollingSet`)** | `RollingSet` (webhooks/JWT) + `SingleFlight` (S3/JWKS) + `ProducerSeq` | `producer_id = 0` inside fused `_idem` batch; prune `SingleFlight` on fast pure in-RAM reads (`!has(Net \| Fs \| Blocking)`) | **Trap 6**: `SingleFlight` on `POLICY_ROW_PRED` MUST include `(tenant_id, roles_mask)` in key (no cross-tenant coalescing leak!). |
| **5. Backpressure (`CreditWindow`/`DbrRope`)** | Default-ON `DbrRope` + `LoadShedder` + `CreditWindow` + 5 `OverflowPolicy`s | Stage-1.5/2 `ilp::dag_is_acyclic` (`0 ns` runtime cycle check); Z3 `sealed CreditWindow` elides ring bounds; prune `CreditWindow` ONLY on synchronous zero-queue pure stages | **Trap 5**: Acyclic DAGs still OOM on 100× slow async consumers — never prune `CreditWindow` on async/IO edges! |
| **6. Locking / Single-Writer WAL** | Single-writer shard mailbox + WAL serialization | Proven read-only `n_ev == 0 && n_fx == 0` (`const S&` → `2.70 ns` `AtomicSnap` / `SharedPage` read); share-nothing single-core worker | **Trap 4**: Pure `decide` proves determinism, NOT read-onlyness! Still honor `X-Gfork-LSN` RYW when requested. |
| **7. AuthZ / Audit / Redaction** | `VerifiedViewer` + Z3 `#policy` + `merkle_log` + `!holds_note` | `POLICY_ALWAYS_ALLOW && !holds_note<S, "secret"\|"pii">` → `_can_read` folds to `true` (`0 ns` ACL, unlocks `SharedStream`); read-only `GET` prunes audit log | **Trap 7**: `POLICY_ALWAYS_ALLOW` NEVER bypasses `#secret`/`#pii` projection stripping or mutator `checks::audit_coverage()`! |

### 7.2 Eight Live Wasted Verification Passes & Runtime Checks (Step 42-0 — >92% Gfork-Only C++, 0% Soundness Loss!)
1. **BCE → Z3 Re-Proving (`src/bce.h:5013` → `src/z3prove.h:2041,4788`)**: Honor `ife->nobc == true` on `requires` clauses (`~15` LOC) → **-1 to -4 Z3 solver calls per BCE-discharged clause (`-10–30%` Z3 time)**.
2. **Pass-0 `sealed_precheck` Double-Run + Disabled `z3fn1` (`src/z3prove.h:1728-1752,2007-2016`)**: Add `sealed_inv_hash` to `z3fn1` + commit leaf Pass-0 verdicts directly → **`2×` cold / `5–20×` warm Z3** on `sealed invariant` engines.
3. **`--verdict=full` Uncached `Mutate()` + Empty-`pc` `Vacuous()`/`core.minimize` (`src/z3prove.h:5648-5683,5819-5829`)**: Short-circuit `Vacuous()` when `st.pc.empty()`, skip 2nd `core.minimize` solver when `st.pc.size() == 0`, cache verdict payload in `z3fn1` → **`-33% to -66%` cold / `5–20×` warm `--verdict=full` & `@law`**.
4. **Measured `1,532 ms` WSL2 `unslop --level=structural` (`src/unslop.h:885-908`, `src/unslop_structural.h:173-249`)**: Linearize $O(N^2)$ `CollectWrittenVars`, pre-filter stdlib/`--diff-base` before walks, cache per-fn `unslop1` by `pre_opt_fn_hashes[sf]` → **`1,532 ms -> <150 ms` cold (`~10×`) / `<15 ms` warm (`~100×`)**.
5. **Eager Full `ComptimeDeclTables` on `#check #run` CAS Hits (`src/comptime.h:2986`)**: Lazy per-bit build driven by cached `@decls_mask` → **-60–75% warm `#check #run` overhead**.
6. **Plain `goose check` Running Full 2-Pass `BCE::RunAll` on Stdlib (`src/bce.h:4366`)**: Fast-skip non-`checkfree` stdlib specs during plain `goose check` (`-40–60%` `bce_ms`).
7. **`SingleReadCursor` Per-Field Checks (`stdlib/binary.goose:421-480`)**: Bulk `SingleReadSpan<const H>` collapses `2K` branches → `1` (**`2–4×`** faster wire/header decode).
8. **`json::decode_struct` `seen_extra` + `ValidUtf8Witness` (`stdlib/json.goose:1694`, `http.goose:1453`)**: `#if fields<T>.len > 64` + `ValidUtf8Witness` zero-cost rescan skip (**`1.5–3×`** faster DTO decode).

---

## 8. Integrated Placement Across Phases 42–44 (Zero Duplication, Zero Phase-41B Disturbance)

- **Phase 41 (`41C`, `41D`)**: Untouched core scope; `41C`'s `@law::idempotent`/`commutative`/`associative`/`inflationary` directly feeds Phase 42C's algebraic `_idem` pruning!
- **`Step 42-0` (Pre-42A Velocity Sprint — `~160–210` C++ [>92% Gfork-only in `z3prove.h`/`unslop*.h`/`comptime.h` + `<=17` LOC in `main.cpp`/`bce.h`])**: Land Findings #1–#6 + per-`test_*` semantic CAS (`test_fn1`) + `bench_fn1 --changed-only` BEFORE Phase 42A so all of Phases 42, 43, and 44 run **5–40× faster** daily!
- **Phase 42 (`42A–42C`)**: Integrate `PtrHash` into `tla/front.goose` (`42A`) + `tla_graph1`/`tla_inv1` CAS, `PtrHash` into `web::p()`/`json::decode_struct`/`cli` + `json` folded literals/`ValidUtf8Witness` + `doc_sec1` CAS (`42B`), and the **7-Concern Proof-to-Pruning Table + 7 Soundness Traps** into `#sm::machine` (`42C`).
- **Phase 43 (`43A–43B`)**: Integrate `fma_f64x4`/`madd_i16`/`sign_i8x32`, `pattern_rag` 25-kw MPHF, `evolve_cand1` BLAKE3 CAS (replacing `synth_hash256`), and `SingleReadSpan<const H>` (used immediately by SafeTensors/GGUF!).
- **Phase 44 — Mechanical-Sympathy, Codec & Macro-Fusion Singularity (`44A–44D`, `0` C++, `0` New `stdlib/` Files, `0` New Keywords, `+0` `docs/agents.md`, `0.0%` Dragrace Tax)**:
  - **`44A`**: `blake3.goose` (`5–8×`, head-to-head vs Rust `blake3`), `brotli`/`zstd-dict`/`lz4` direct-decode & `.rodata` codec tables, zero-cost micro-reuse sweep (`PatchScope`, `SingleReadSpan`, `store_nt`, `count_byte`, `match_len_fast`, `write_uleb128`, `dig_eq32`/`.append()`, `-180+` LOC deleted!).
  - **`44B`**: All 9 macro-engine cross-layer fusions (`GforkRecords`, `GforkColumns`, `GforkKV` `9×->2×` + wire AMAC, `GforkSearch`, `GforkLedger`, `gfork_stream` 24 B status-delta, `gfork_views`, `gfork_vsr` single-write Prepare/Commit WAL, `web_rt`/`pgwire` `20–50×` pipelined CDC) + `gpu_hybrid` cached `Kernel` & SMEM Top-K/Top-M.
  - **`44C`**: Internal compression crossover (`OP_WAL_PUSH`, `gfork_wire` `rfl & 1`, `s3_dr` Zstd-before-AEAD + **35-LOC Gear-Hash FastCDC + `CompactMmr`**, `SharedStream` Zstd-Dict + 0-byte frame skip; HARD BAN on localhost `SharedPage`) + `GforkColumns` in-RAM **FSST** + **ALP** + `rg_digest`.
  - **`44D`**: Flat SoA `ilp::ActivePairArena` (`linear WaveToken` + Z3 confluence + Axiom A3 `!Alloc`, CPU `par for` / GPU `>=64k`) + `egraph::saturate_step_par` + Phase-44-Close full Win11+WSL2 re-benchmark (incl. `blake3` vs Rust!) & live-doc sync.
