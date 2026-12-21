# F*, Low*, HACL*, EverParse & DICE* — Deep Ecosystem Audit & Gfork Synergies

> [!NOTE]
> **Implementation Feedback (`HEAD baead99c`, 2026-12-21)**: `Track 39B-F*` (`b1759f49`) & `Track 39B-AC` (`f9eecadd`) **✅ SHIPPED** `B1–B6` and Tier-1/Tier-2 (`admitted_by_assert`, POD/`Contract`/`U128` Z3 bridge, deterministic `rlimit`-only Z3 + `z3fn8`, `SecretU64`/`ct_sort`, `@law::non_malleable`, `CompactMmr`/`FrameCursor`/`SingleReadCursor`/`DICE*` `evidence_bundle`).  
> **2026-12-21 Follow-Up Security & Soundness Audit** (see [`research_coq_rocq_synergies.md`](research_coq_rocq_synergies.md), [`research_agda_and_peer_pl_synergies.md`](research_agda_and_peer_pl_synergies.md), & [`correction_plan.md`](correction_plan.md)): Three live residual gaps were caught and scheduled into **`Step 44-0`**: (1) **`CP-025`** — 4 live `evidence_bundle`/`verify_claims` TCB holes (binding weak v1 `spec_lock` instead of `hardened_spec_lock_blake3`, regex-only `merkle_sig_hex`, skipped `verify_claims` invocation, `"cond_proved"` 0-edge gap); (2) **`CP-029`** — 5 live `#secret` CT/taint bypasses (field-projection stripping taint, missing `sbox[secret]` cache-timing check, unspecialized AST check skipping generic `fn leak<T>`, skipped `isnested`/local/global `#secret`, missing `secret::declassify` flow); and (3) **`CP-026`** — `z3prove.h:164` global `ufs` map never cleared between functions, poisoning `use_qfbv` and disabling `TryBvToModInt` (`QF_LIA`) for unrelated `U128` functions! Treat `B1–B6` below as historical baseline context.

> **Date**: 2026-12-18 *(Synthesized from Two Full 3-Agent Trios: Pass 1 Core F\*/Low\*/HACL\*/EverParse/Pulse + Pass 2 Widened EverParse/EverCrypt/Vale/UInt128/KaRaMeL/Eurydice/DICE\*/hax/libcrux/.fsti — Live-Verified Against `HEAD f9c58638`)*  
> **Scope**: Audit the **F\*** programming language and **Project Everest** ecosystem (`Low*`, `KaRaMeL`, `HACL*`, `EverCrypt`, `EverParse`/`3D`, `Vale`, `Pulse`/`Steel`, `DICE*`, `hax`/`libcrux`, `Eurydice`) to extract every high-leverage soundness, proof-engineering, constant-time, parsing, scaling, and measured-evidence technique that fits Gfork's **5-Axiom Verification Core**, **95/5 zero-config DX**, **0-keyword budget**, and **Principle #9 Upstream Merge-Conflict Firewall** — while explicitly rejecting dependent-type/SMT/DSL tarpits.

---

## 1. Executive Verdict & Architectural Fit

F\* is a full-spectrum dependent-type proof assistant targeting Z3, paired with **Low\*** (a stack/buffer C-extractable subset compiled by **KaRaMeL**), **HACL\*/EverCrypt** (formally verified constant-time crypto with CPUID agility), **EverParse/3D** (zero-copy verified binary parsers with canonical non-malleability and double-fetch resistance), **Pulse/Steel** (Concurrent Separation Logic), and **DICE\*** (measured-boot attestation chains).

**Core Architectural Finding**: Gfork does **not** want to become F\* (dependent types, higher-order refinement subtyping, Z3 quantifiers, `.hints` files, or a tactic language would destroy Gfork's `<4 ms` comptime, 0-keyword grammar, TinyCC JIT, and Principle #9 upstream firewall). Instead, Gfork's **5-Axiom Core** (`linear`/`sealed invariant`, `requires`/`ensures`/`old` + `QF_BV` Z3, `effects<F>()`, `@spec::model` + VOPR/TLA+, phased comptime reflection) already sits in the exact **Low\* sweet spot** — and auditing F\*/Everest against live `HEAD f9c58638` immediately uncovered **6 concrete soundness, caching, security, and scaling bugs** that can be closed for **~250–285 Gfork-only C++ LOC + ~35 C LOC + ~405–435 Goose LOC** (**0 hot-upstream edits**, **0 new keywords**, **0 `docs/agents.md` lines**, **0% `--release` tax**):

| Tier | Steal / Fix | Location (`100%` Firewall-Safe) | Est. LOC | Primary Impact |
| :--- | :--- | :--- | ---: | :--- |
| **T1 #1** | Close silent `admit()` via unproved `assert(P)` | `src/z3prove.h` | ~20 C++ | Closes live soundness loophole in `--verdict=full` & `spec_audit` |
| **T1 #2** | POD struct-return field propagation + `Contract` fields + `U128`/BV128 & `gs_mul_hi` bridge | `src/z3prove.h`, `stdlib/law.goose` | ~115–125 C++ + ~3 Goose | Upgrades all 5 `gfork_ledger.goose` Z3 proofs from `u64` proxies to **real `U128`/`U256`** + `.fsti`-style modular struct contracts for 39C (`View2D`/`CholeskyFactor`/`Dual64`) |
| **T1 #3** | Fix global `has_sealed_invs` `z3fn1` bug + deterministic `rlimit`-only Z3 + `--z3-stats` headroom + `@z3::opaque`/`@z3::fuel(N)` | `src/z3prove.h`, `src/tu_z3.cpp`, `src/main.cpp` (+5L) | ~115–140 C++ | Restores Stage 38B `z3fn1` CAS program-wide (1-LOC bugfix!), eliminates wall-clock Z3 flakiness, decouples Z3 opacity from `-O3` inlining |
| **T2 #4** | HACL\* Opaque Scalar Secret (`#secret sealed struct SecretU64`) + harden `ct_sort.goose` | `stdlib/secret.goose`, `stdlib/ct_sort.goose` | ~65–85 Goose | Eliminates plain-`bool` `a[0] > a[1]` leak before `gs_ct_mask`, blocks `lut[secret]` & `secret / d` at typecheck |
| **T2 #5** | EverParse `@law::non_malleable` + `law::check_streaming_parity` | `stdlib/law.goose` | ~50 Goose | Proves canonical serialization (`decode(b)==(x,true) ==> encode(x)==b`) + chunk-split streaming equivalence (`blake3`/`zstd`/`gzip`/`brotli`) |
| **T2 #6** | `1.7 KiB` `CompactMmr` + 3-state `FrameCursor` + unified `gs_hw_caps()` + `SingleReadCursor` + `DICE*` `evidence_bundle` | `merkle_log.goose`, `gfork_wire.goose`, `src/runtime/runtime*.h`, `stdlib/vsimd.goose`, `stdlib/blake3.goose`, `stdlib/binary.goose`, `tools/evidence_bundle.goose` | ~35 C + ~290 Goose | Fixes O(N) MMR memory, ~256× wire header re-parse, 3 duplicate CPUID probes, `blake3` `stack_len < 54` guard, TOCTOU double-fetch, & `audit_policy_ok = false` |
| **0-LOC** | Inline `assert(step)` chains (`FStar.Calc`) + Staged `#insert #run` / `@verify::shadow` / Farkas (EverCrypt/Vale idiom) | Phase 39B & 39C kernels | **0 LOC** | Immediate proof-splitting & SIMD kernel verification for RaBitQ FastScan & 4×4 `f64x4` Cholesky |

---

## 2. Live-Code Ground Truth: 6 Real Bugs & Gaps Caught on `HEAD f9c58638`

| # | Live File & Line | Verified Live Defect / Gap | Why F\* / Everest Catches It |
| :--- | :--- | :--- | :--- |
| **B1** | `src/z3prove.h:2904-2916`, `:4513-4546` | When an inline `B_ASSERT(P)` fails to prove (`trap_counts[3]++`), the prover **still pushes `P` into `st.pc`**, allowing downstream `ensures` to prove trivially from an unproved assumption — a silent F\* `admit()`! Meanwhile `--verdict` `pass` checks `kept == 0` without flagging `ensures` whose unsat core depends on an unproved `B_ASSERT`. | F\* strictly separates proved lemmas from `admit()` and tracks axiom/admit dependencies in verification reports. |
| **B2** | `src/z3prove.h:2205` (`NK_StructLit`), `packages/gfork_ledger/gfork_ledger.goose:171-219` | `z3prove.h` does not propagate field bindings across `NK_StructLit` returns, `NK_InlineBlock`, or callee `Contract` structs (`f1`/`f2`), and leaves `gs_mul_hi` uninterpreted. Because of this, **all 5 Z3 proofs in `gfork_ledger.goose:171-219` were downgraded to `u64` proxies** instead of proving real `U128` / `U256` conservation and carry-free bounds! | `FStar.UInt128` + `.fsti` modular interface contracts prove full 128-bit limb arithmetic cleanly across function boundaries. |
| **B3** | `src/z3prove.h:1258, 1343, 1571, 3430`, `src/tu_z3.cpp:102, 143` | **(a)** `try_z3fn_cache` checks `has_sealed_invs || uses_sealed` (`:1343`) — the global `has_sealed_invs` flag **silently disables Stage 38B `z3fn1` per-function CAS program-wide** whenever *any* imported stdlib struct declares a `sealed invariant`, even on functions where `uses_sealed == false`! **(b)** Wall-clock `timeout=500ms` (`z3prove.h:3430`) and `timeout=5000ms` (`tu_z3.cpp:102, 143`) race deterministic `rlimit`, causing machine-load proof flakiness. **(c)** No visibility into how close a proof sits to its `rlimit` cliff, and no Z3 opacity/fuel control decoupled from `-O3` C inlining. | F\* enforces deterministic `rlimit`-only proofs (`--z3rlimit`), `--query_stats` headroom auditing, `--quake` stability probing, and `irreducible`/`opaque_to_smt` + `--fuel` / `--ifuel` decoupling SMT unfolding from runtime codegen. |
| **B4** | `stdlib/ct_sort.goose:15` | `ct_cswap(a[0] > a[1], a[0], a[1])` evaluates `a[0] > a[1]` as a **plain `bool` before the `gs_ct_mask` asm barrier**, giving LLVM/GCC permission to emit a secret-dependent branch before the barrier! Ordinary `u64` scalars can also silently flow into `lut[secret]` (cache timing) or `secret / d` (variable-latency `div`). | `HACL*` `Lib.IntTypes.SEC` makes secret integers an **opaque abstract type** whose comparisons return a secret mask (never a public `bool`) and forbids array indexing, division, and leaking casts at typecheck time. |
| **B5** | `stdlib/law.goose:9, 33, 137` | `@law::roundtrip("decode")` checks `decode(encode(x)) == x`, which catches **injection** bugs but misses **malleability** (two distinct wire byte strings decoding to the same value `x` — e.g., non-canonical varints, trailing garbage, non-zero padding bits, duplicate keys). No built-in streaming chunk-split parity helper exists for incremental hashers/codecs. | EverParse mandates **canonical non-malleability** (`serialize(parse(b)) == b` for valid `b`) and HACL\*/EverCrypt mandate **streaming vs. one-shot equivalence** across arbitrary chunk splits. |
| **B6** | `merkle_log.goose:56, 155`; `gfork_wire.goose:170-199`; `src/runtime/runtime*.h`; `blake3.goose:431, 474`; `sqlite_mmap.goose`; `evidence_bundle.goose:341, 409` | **(a)** `merkle_log.goose:155` stores all $O(N)$ MMR `nodes: u8[32][>..]` instead of the $O(\log N)$ frontier, and `largest_pow2_lt` (`:56`) loops linearly instead of $O(1)$ `clz`. **(b)** `gfork_wire.goose:170-199` re-parses the 16 B frame header on every TCP read chunk (~256× on a 4 MiB VSR2 ledger frame!). **(c)** 3 duplicate x86 CPUID probes exist across `runtime.h:450`, `runtime_impl.h:1722-1760`, and `runtime_os.h:3563`, while pure-Goose SIMD modules (`blake3.goose`) cannot query runtime caps directly; `blake3.goose:474` also lacks a `requires h.stack_len < 54` contract on `cv_stack: u32[432]`. **(d)** Direct `mmap` reads (e.g., `bench/twelve_dollar/sqlite_mmap.goose`) lack a zero-cost single-read cursor enforcing EverParse's copy-once TOCTOU rule on untrusted shared memory. **(e)** `tools/evidence_bundle.goose:341, 409` hardcodes `audit_policy_ok: false` without binding policy, binary hash, compiler hash, or signature into a compound digest. | EverCrypt CPUID agility, EverParse `SingleRead` / streaming framing, HACL\* Merkle frontier compression, and DICE\* measured-boot CDI chains close all 5 gaps cleanly in pure Goose + ~35 C LOC. |

---

## 3. Tier 1 & Tier 2 Approved Steals (Detailed Design)

### Tier 1 — Compiler Proof Soundness, `U128`/Struct Modularity & Deterministic Z3 (`~250–285` Gfork-Only C++ LOC + `5L` `main.cpp` Dispatch)

All Tier 1 edits live strictly in **100% Gfork-only files** (`src/z3prove.h`, `src/tu_z3.cpp`), plus a 5-line CLI flag dispatch in `src/main.cpp` (0 lines in `typecheck*.h`, `ast.h`, `lexer.h`, `codegen*.h`, or `bce.h`).

#### T1 #1 — Close Silent `admit()` via Unproved `assert(P)` (`~20 C++` in `src/z3prove.h`)
- **Mechanism**:
  1. When `B_ASSERT(P)` at `src/z3prove.h:2904-2916` is **not** proved (incrementing `trap_counts[3]`), still push `P` into `st.pc` (preserving defensive runtime-assert flow and producing **0 false positives** on normal runtime assertions), **and** record its assertion tracking ID in `st.unproved_assert_pc_ids`.
  2. When proving any `ensures` (or `sealed invariant`) via `Z3ExtractUnsatCore`, intersect the minimized unsat core `core_ids` with `st.unproved_assert_pc_ids`.
  3. Any `ensures` whose proof *actually depended* on an unproved `B_ASSERT` increments `admitted_by_assert` (and logs the offending `(file, line)` in `--verdict=audit|full` JSON).
  4. **`--verdict=full` Gate**: Fail closed (`pass: false`) whenever `admitted_by_assert > 0`. Defensive `assert(x)` calls that are *not* needed by any `ensures` core remain 100% valid with zero noise.

#### T1 #2 — POD Struct-Return Field Propagation + `Contract` Struct Fields + `U128` BV128 / `gs_mul_hi` Bridge (`~115–125 C++` in `src/z3prove.h` + `~3 Goose` in `stdlib/law.goose`)
- **Mechanism**:
  1. **POD Struct-Return & `NK_StructLit` Field Tracking**: Extend `z3prove.h`'s local scalar-field map (`var.field -> Z3_ast`) across `NK_StructLit` returns (`src/z3prove.h:2205`), `NK_InlineBlock`, and multi-return tuple bindings so small POD structs (`U128 { lo, hi }`, `View2D { w, h, stride }`, `CholeskyFactor`, `Dual64`) keep exact per-field BV terms across function calls.
  2. **Modular `Contract` Struct Fields (`.fsti`-Style Abstraction Without Duplicate Header Files!)**: Propagate callee `requires`/`ensures` references to struct parameter/return fields (`f1`, `f2`, `result.lo`, `result.hi`) directly into the caller's Z3 context without re-inlining the callee body.
  3. **`U128` BV128 & `gs_mul_hi` Exact Bridge**: Recognize `U128 { lo: u64, hi: u64 }` as `Z3_mk_concat(ctx, hi, lo)` (128-bit `QF_BV`) in `requires`/`ensures` and model `gs_mul_hi(a, b)` exactly as `Z3_mk_extract(ctx, 127, 64, Z3_mk_bvmul(ctx, zext64(a), zext64(b)))` (fixing uninterpreted `gs_mul_hi`!).
  4. **`stdlib/law.goose` (+3 LOC)**: Add `U128` boundary generators (`0`, `1`, `U64_MAX`, `1 << 64`, `U128_MAX`) to `law.goose` property fuzzers.
- **Immediate Payoff**:
  - Upgrades **all 5 `packages/gfork_ledger/gfork_ledger.goose:171-219` Z3 proofs** from `u64` proxies to **real 128-bit `U128`/`U256` conservation, carry-free addition, and pending/posted balance invariants**!
  - Unblocks clean modular struct contracts in Stage 39C (`packages/gfork_opt/` `View2D`, `CholeskyFactor`, `Dual64`) without blowing Z3 `rlimit`.

#### T1 #3 — Fix Global `has_sealed_invs` `z3fn1` Bug + Deterministic `rlimit`-Only Z3 + `--z3-stats` + `@z3::opaque` / `@z3::fuel(N)` (`~115–140 C++` in `src/z3prove.h`, `src/tu_z3.cpp`, +5L `src/main.cpp`)
- **4 Tight, Synergistic Fixes**:
  1. **1-LOC `z3fn1` CAS Bugfix (`src/z3prove.h:1343`)**: Delete `has_sealed_invs ||` from `try_z3fn_cache` (keeping per-function `uses_sealed` already computed at `:1571`). Immediately restores Stage 38B per-function `z3fn1` Z3 CAS across every program importing `stdlib/` sealed structs!
  2. **Deterministic `rlimit`-Only Z3 (`src/z3prove.h:3430`, `src/tu_z3.cpp:102, 143`)**: Remove wall-clock `timeout=500ms`/`5000ms` parameters that race `rlimit` on loaded CPUs; wire `--z3-rlimit` uniformly to `ContractProver`, `Z3ExtractUnsatCore`, and `RunSpacerChc`. Same AST + same `--z3-rlimit` = **100% reproducible proof verdict across Windows, WSL2, and CI**!
  3. **`--z3-stats` Headroom Auditing + Opt-In `--z3-quake=N`**: Query `Z3_solver_get_statistics` for `"rlimit count"` after every proof (0× extra solver runs!); emit per-function `rlimit_used / rlimit_max` headroom % in `--z3-stats` and flag fragile proofs exceeding **`>70%`** `rlimit` headroom as warnings in `--verdict=audit|full`. Optional `--z3-quake=N` (~45 C++) re-runs proofs with `N` Z3 random seeds (`smt.random_seed`) to detect brittle proofs before they regress in CI.
  4. **`@z3::opaque` & `@z3::fuel(N)` Annotations**: Read existing `sf->notes` (already BLAKE3 CAS-hashed at `src/ast_hash.h:1090` — **0 parser/lexer/AST edits!**) to keep helper bodies opaque to Z3 (relying solely on their `ensures` contract) or cap recursive/loop unfolding to `N` steps — completely decoupling Z3 proof opacity from C `-O3` runtime inlining!

---

### Tier 2 — Pure-Goose Constant-Time, Canonical Wire/Parser, Scaling, CPUID Agility & `DICE*` Evidence (`~35 C` + `~405–435 Goose`, 0 C++ Compiler Edits)

#### T2 #4 — HACL\* Opaque Scalar Secret (`#secret sealed struct SecretU64`, `~65–85 Goose` in `stdlib/secret.goose` + harden `stdlib/ct_sort.goose:15`)
- **Design (95/5 Minimalism — ONE Type, NOT a 12-Type Zoo!)**:
  - Add `#secret sealed struct SecretU64 { val: u64 }` in `stdlib/secret.goose` (reusing existing `#secret` + transitive `holds_note<T, "secret">` so `format`/`json`/`log`/`trace_ir`/`wasm_safe` automatically reject it at compile time!).
  - Expose only barrier-hardened constant-time operations backed by `runtime_ext.h`'s `gs_ct_mask`/`gs_ct_select`/`gs_ct_cswap`: `secret_u64(v)`, `ct_add`, `ct_sub`, `ct_xor`, `ct_and`, `ct_or`, `ct_shl`/`ct_shr` (public shift amount), `ct_eq_mask`, `ct_lt_mask`, `ct_gt_mask`, `ct_select(mask, a, b)`, `ct_cswap(mask, &a, &b)`, and explicit `declassify(s) -> u64` (auditable via `goose query` / `--audit-policy`).
  - **Blocks 3 Classic Side-Channel Bugs at Typecheck Time**:
    1. Secret-dependent branches (`ct_gt_mask` returns a `SecretU64` mask, never a `bool`!),
    2. Cache-timing table lookups (`lut[secret]` fails typecheck because `SecretU64` is not an index integer),
    3. Variable-latency hardware division (`secret / d` fails typecheck).
  - **Immediate Live Fix (`stdlib/ct_sort.goose:15, 129`)**: Replace plain-`bool` `ct_cswap(a[0] > a[1], ...)` with mask-returning `ct_gt_mask` before `gs_ct_mask`, verified by `goose asm --ct=strict` + `prof::dudect_t_stat`.

#### T2 #5 — EverParse Canonical Non-Malleability & Streaming Parity (`~50 Goose` in `stdlib/law.goose`)
- **`@law::non_malleable("decode_fn")` (~30 Goose)**: Complements `@law::roundtrip` (`law.goose:137`) by checking the converse: for every generated/fuzzed/mutated byte buffer `b` (including flipped reserved bits, non-minimal varints, trailing bytes, out-of-range tags), if `decode_fn(b)` succeeds returning `(x, true)`, then `encode(x) == b` byte-for-byte! Immediately hardens `gfork_wire`, `gfork_vsr` `VSR2` headers, `#bits` frames, `s3` manifests, and `oidc` token decoders against parser-differential / malleability attacks.
- **`law::check_streaming_parity(one_shot, init, update, finish)` (~20 Goose)**: Verifies that incremental `update()` over adversarial chunk boundaries (`0, 1, 63, 64, 65, 1024, 1025` bytes + PRNG cuts) produces the bit-identical output of `one_shot(buf)` — immediately testing `blake3`, `Sha256`, `zstd`, `gzip`, `brotli`, and `gfork_wire`.

#### T2 #6 — Scaling, Wire Framing, Unified CPUID Agility, `SingleReadCursor` & `DICE*` Evidence (`~35 C` + `~290 Goose`)
1. **`1.7 KiB` $O(\log N)$ Frontier `CompactMmr` + $O(1)$ `clz` (`~90 Goose` in `packages/gfork_cluster/merkle_log.goose`)**:
   - Replace O(N) `nodes: u8[32][>..]` (`merkle_log.goose:155`) for append/root-only ledgers (including `GforkLedger` MMR checkpoints!) with a fixed `peaks: u8[32][54]` (`1,728 B`, covering $2^{54}$ leaves — zero heap growth!) and replace the linear loop in `largest_pow2_lt` (`:56`) with $O(1)$ `clz` (`1 << (63 - clz(n - 1))`), proved equivalent to the linear spec via Z3 `QF_BV`! (Keep full-tree inclusion-proof `MerkleLog` alongside for audit callers.)
2. **3-State `FrameCursor` (`~40 Goose` in `packages/gfork_cluster/gfork_wire.goose`)**:
   - Cache the parsed 16 B frame header (`NeedHeader` → `NeedPayload { op, klen, vlen, total }` → `Ready`) so 1–4 MiB `GforkLedger` / `VSR2` frames streaming across `io_ring` socket reads parse the 16 B header **exactly once** instead of ~256× (`gfork_wire.goose:170-199`).
3. **Unified `gs_hw_caps()` Bitmask + `vsimd::caps()` + `blake3` Stack Guard (`~35 C` + `~20 Goose`)**:
   - Collapse the 3 duplicate x86 CPUID probes (`src/runtime/runtime.h:450`, `src/runtime/runtime_impl.h:1722-1760`, `src/runtime/runtime_os.h:3563`) into ONE cached `uint64_t gs_hw_caps()` bitmask (`SSE42`, `SSSE3`, `AVX2`, `FMA`, `AVX512F`, `PCLMUL`, `AESNI`, `SHA`, `NEON`, `SVE`) exposed as `vsimd::caps()` in `stdlib/vsimd.goose` (EverCrypt runtime agility pattern).
   - Add `requires h.stack_len < 54` on `stdlib/blake3.goose:474` (making the 54-entry `cv_stack: u32[432]` Z3-verified overflow-free!) and cleanly select 8-way AVX2 vs. 4-way 128-bit SIMD via `vsimd::caps()`.
4. **Pure-Goose `sealed linear binary::SingleReadCursor` (`~65 Goose` in `stdlib/binary.goose`)**:
   - Mirrors Stage 36B's `linear PatchScope` with **0 C++ compiler edits**: every `read_u16be`/`read_u32le`/`read_bytes` strictly advances `pos` monotonically (enforcing EverParse's single-read / copy-once rule on untrusted shared-memory / `mmap` / DMA buffers so a concurrent writer cannot cause TOCTOU double-fetch validation bypasses, directly addressing `bench/twelve_dollar/sqlite_mmap.goose`!).
5. **`DICE*` Measured-Boot Evidence Chain (`~75 Goose` in `tools/evidence_bundle.goose:327-347, 409`)**:
   - Upgrade `tools/evidence_bundle.goose` with `--policy <name>` (actually invoking `--audit-policy` instead of hardcoding `audit_policy_ok = false`), `--bin <path>` (`artifact_blake3`), `compiler_blake3`, optional `--sign-key <ed25519>` (via `tls_crypto`), and a **DICE\*-style compound BLAKE3 CDI digest** (`CDI = BLAKE3(compiler_blake3 || source_merkle || verdict_manifest_hash || policy_hash || artifact_blake3)`) so every release artifact carries a cryptographically bound, offline-verifiable proof chain.

---

## 4. Zero-LOC F* / EverCrypt Idioms Already Supported in Gfork

Two celebrated F\*/Everest proof techniques require **zero new compiler or library code** because Gfork's existing 5-Axiom Core already supports them:

1. **Inline `assert(step)` Equational Proof Chains (`FStar.Calc` Equivalent — 0 LOC)**:
   - Once **T1 #1** closes unproved-`assert` soundness, writing intermediate `assert(step_1); assert(step_2);` inside a function body already splits complex nonlinear or multi-step bitvector invariants into small linear Z3 queries (`src/z3prove.h:2904-2916`) — giving 100% of `FStar.Calc`'s solver speedup with 0 syntax!
2. **Staged `#insert #run` + `@verify::shadow` + Z3/BCE Farkas (EverCrypt/Vale Kernel Verification — 0 LOC)**:
   - Instead of building a Vale assembly verification DSL, Gfork generates unrolled/tiled SIMD kernels via deterministic `#insert #run` cogens, checks exact bit-level equivalence against a 15-line pure-Goose reference via Stage 34B **`@verify::shadow`**, proves 0-overflow bitvector safety in Z3 (`QF_BV`), and certifies 0 bounds traps via Stage 38A BCE Farkas — directly powering:
     - **Stage 39B `GforkSearch`**: 4-step `vpaddb` + Faiss even/odd `u16` AVX2 `pshufb` RaBitQ FastScan (`0` overflow + shadow equivalence vs. scalar dot product),
     - **Stage 39C `GforkOpt`**: 4×4 blocked AVX2 `f64x4` Cholesky / `trsm` / `syrk` (`checkfree` BCE Farkas + `@verify::shadow` vs. reference scalar Cholesky).

---

## 5. Explicit Rejections & Tarpit Audit (Pruned Permanently)

Every rejected F\*/Everest mechanism was tested against Gfork's **5 Axioms**, **0-keyword budget**, **<4 ms CAS comptime**, and **Principle #9 Upstream Firewall**:

| Rejected F\* / Everest Feature | Why Gfork Rejects It (Empirical & Architectural Ground Truth) |
| :--- | :--- |
| **Dependent Types & Higher-Order Refinement Subtyping (`x:int{P x}`)** | Destroys nominal C-ABI / `soa struct` layout determinism, blows TinyCC JIT & `<4 ms` comptime, and collides with 100% of hot-upstream `src/typecheck*.h` (Principle #9). Gfork's `sealed invariant` + `requires`/`ensures` captures 90% of value with 0 type-system complexity. |
| **Z3 Quantifiers (`forall`/`exists`), `SMTPat` Triggers & Checked-In `.hints` Files** | Quantifier matching loops are F\*'s #1 usability cliff (requiring `.hints` unsat-core replay files checked into Git!). Gfork stays strictly **`QF_BV` quantifier-free** + per-function BLAKE3 `z3fn1` CAS (automatic, zero `.hints` churn in Git!). |
| **C++ `Ghost<T>` (`erased`) Proof Mode** | Requires pervasive `typecheck*.h` + `codegen*.h` erasure tracking (~1.5k–2.5k hot-upstream C++ LOC). Gfork's `requires`/`ensures`/`old` + `const if` + `@spec::model` already erase at 0 runtime cost. |
| **Dijkstra Monads (`DM4Free`) / Indexed Effect Lattice** | Monadic WP-transformer inference is orthogonal to Goose's flat imperative/value semantics; Stage 36B transitive **`effects<F>()`** + static monomorphized capability seams `<E>` already give zero-overhead effect isolation & deterministic testing. |
| **Pulse / Steel Concurrent Separation Logic (CSL)** | ~15k+ LOC of framing tactics & fractional permissions; Goose's **share-nothing thread model + `linear` ownership + `AtomicSnap<SharedPage<T>>` + `@spec::model` / VOPR / `gfork_tla`** eliminates shared mutable aliasing by architecture instead of proving lock protocols in CSL. |
| **Meta-F\* Tactics & `FStar.Calc` Surface Syntax** | Tactic metaprogramming fragments codebases and breaks deterministic `QF_BV` checking; inline `assert(step)` chains (under T1 #1) give the proof-splitting win for 0 LOC. |
| **Standalone EverParse `3D` Parser DSL & C++ `SingleRead` Linear Compiler Mode** | Duplicates Gfork's native `#bits`, `stdlib/binary.goose`, `@law::non_malleable`, and `linear binary::SingleReadCursor` (~65 Goose LOC, 0 C++). |
| **Vale Assembly Verification DSL & `KaRaMeL` Multi-Pass C Extraction** | Goose already compiles directly to clean C11 with LLVM/GCC `-O3` + `simd fn` + `vsimd` intrinsics + `goose asm --ct=strict` + `@verify::shadow`. |
| **`.fsti` Duplicate Interface Header Files** | Doubles file count and sync overhead; **T1 #2** (modular `Contract` struct-field propagation) + **T1 #3** (`@z3::opaque`) gives 100% of `.fsti`'s SMT modularity inside a single `.goose` file! |
| **Heavyweight `miTLS` / `EverQUIC` / `hax` / `libcrux` / `Streaming.Functor` Clones** | Violates Principle #3 (*OWN the vertical moat, INTEGRATE at the edge*): Stage 37A `packages/tls_crypto/` already binds audited system OpenSSL/BoringSSL/AWS-LC over non-blocking memory-BIOs, and `law::check_streaming_parity` (~20 Goose LOC) covers streaming correctness without a functor framework. |

---

## 6. Staged Integration Plan (Zero Disruption to In-Flight Stage 39B)

Because **Phase 38 (`3f4f55c4`)** and **Stage 39A (`f9c58638`)** are already committed and **Stage 39B (`packages/gfork_search/`)** is actively in progress, all approved F\* steals integrate cleanly as **`Track 39B-F*` (Post-39B / Pre-39C Hardening Track)** — landing immediately after Stage 39B completes and **before** Stage 39C (`GforkOpt`) begins:

1. **During In-Flight Stage 39B (0 Disruption, Zero-LOC Idiom)**: Use inline `assert(step)` chains + `#insert #run` / `@verify::shadow` / Z3 `QF_BV` on the RaBitQ 4-bit FastScan kernel as convenient; do not interrupt 39B's active tree.
2. **Immediately After Stage 39B → `Track 39B-F*` (Pre-39C Verification, Security & Systems Hardening)**:
   - *(Prerequisite check: execute Phase 39 Step 0 `ccache`/`goose_wsl_mod`/`tu_comptime.cpp` if not yet landed, making the C++ `z3prove.h` edits compile in seconds!)*
   - **Wave 1 (Tier 1 Compiler Proof Soundness & Velocity, `~250–285` Gfork-only C++ + `5L` `main.cpp`)**: Land **T1 #1** (unproved-`assert` `admit()` closure), **T1 #2** (POD struct-return / `Contract` fields / `U128` BV128 & `gs_mul_hi` bridge + upgrade all 5 `packages/gfork_ledger/gfork_ledger.goose:171-219` proofs from `u64` proxies to real `U128`/`U256`!), and **T1 #3** (delete global `has_sealed_invs` at `z3prove.h:1343`, deterministic `rlimit`-only Z3, `--z3-stats` >70% headroom check + optional `--z3-quake=N`, `@z3::opaque` + `@z3::fuel(N)`).
   - **Wave 2 (Tier 2 Pure-Goose Security, Wire, Scaling & Evidence, `~35 C` + `~405–435 Goose`)**: Land **T2 #4** (`#secret sealed struct SecretU64` + `ct_sort.goose:15` fix), **T2 #5** (`@law::non_malleable` + `law::check_streaming_parity`), and **T2 #6** (`CompactMmr` `1.7 KiB` + $O(1)$ `clz`, 3-state `FrameCursor`, unified `gs_hw_caps()` + `vsimd::caps()` + `blake3` `stack_len < 54` guard, `linear binary::SingleReadCursor`, and `DICE*` `evidence_bundle.goose` CDI chain).
   - **Exit Gate (`Track 39B-F*`)**:
     - Negative test proving a deliberately unproved `assert(false)` / `assert(unprovable)` inside a function whose `ensures` relies on it **fails `--verdict=full`** (`admitted_by_assert > 0`), while an unrelated defensive `assert` passes (`0` false positives);
     - `test/phase39a_z3_proofs.goose` upgraded to **real `U128`/`U256` proofs** (0 `u64` proxies remaining, 100% proved, 0 vacuous, `rlimit` headroom `<70%`);
     - `z3fn1` CAS hit-rate verified on a program importing `stdlib/` sealed structs (proving `:1343` fix);
     - `goose asm --ct=strict` + `prof::dudect_t_stat` green on `SecretU64` + `ct_sort.goose`;
     - `@law::non_malleable` green on `gfork_wire`/`VSR2` + `check_streaming_parity` green on `blake3`/`zstd`/`gzip`/`brotli`;
     - `CompactMmr` root parity vs. full `MerkleLog` + `SingleReadCursor` linear compile-fail double-read test + `evidence_bundle.goose` CDI verification;
     - Layer-1 Adversarial Red-Team & Mutant Gate (**0 surviving mutants**), `docs/agents.md` unchanged (`≤103/110` lines), and **0 hot-upstream C++ edits**.
3. **Into Stage 39C (`GforkOpt` Lean)**: Immediately leverage T1 #2 modular struct contracts on `View2D<T>` / `CholeskyFactor` / `Dual64`, T1 #3 `@z3::opaque` + `--z3-stats`, and zero-LOC `assert(step)` + `@verify::shadow` on 4×4 AVX2 `f64x4` Cholesky!
