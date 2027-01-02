# Gfork Machine-Checked Bug & Soundness Regression Index (`CP-192b` `E7`)

1:1 bidirectional index mapping Gfork compiler/runtime/formal bugs (`GF-xxx`) to their permanent regression tests (mirroring upstream `test/cc_bugs/README.md`).

| ID | Subsystem | Root Cause | Regression Test |
| :--- | :--- | :--- | :--- |
| `GF-001` | `src/gpu_emit.h` | Slice length param `p_<name>_len` collided with user scalar param `cur_len` (`ptxas rc=218`) | `test/phase50a1_verify.goose` |
| `GF-002` | `src/par.h` | `gpu::warp_ballot`/`warp_all`/`warp_any` marked thread-varying instead of warp-uniform | `test/phase50a1_verify.goose` |
| `GF-003` | `src/codegen_emit.h` | `par for` env struct field `gs_gl` collided with `#define gs_gl` under `libtcc` (`goose run`) | `test/phase50a2_verify.goose` |
| `GF-004` | `src/z3prove.h` | `MayAlias` / `ApartByFlatType` / `ParamUnwrittenByClass` ignored `distinct`, byteview safety, & `z3fn10` cache key | `test/phase50a2_verify.goose` |
| `GF-005` | `src/par.h` | Cross-thread GPU buffer read/write/atomic aliasing accepted without `distinct` | `test/errors_tc/gpu_kernel_alias_read.goose`, `test/errors_tc/gpu_kernel_alias_write.goose`, `test/errors_tc/gpu_kernel_alias_atomic.goose` |
| `GF-006` | `src/runtime/runtime_threads.h` | `gs_region_limit` guarded `gs_mutex` with `#if GS_NEED_THREADS` without `!defined(__wasi__) && !defined(__wasm__)` | `test/phase50b_verify.goose` |
| `GF-007` | `src/runtime/runtime_impl.h` | WASM `dlmalloc` `sbrk` poisoned `GS(0)` tail growth; 4 GiB leak & uncoalesced freelist | `test/phase50b_verify.goose` |
| `GF-008` | `packages/tls_crypto/src/tls_crypto.c` | Weak `<2048b` RSA JWT, empty SNI with `verify_peer=1`, ALPN UAF on `ctx_free`, unzeroed privkey PEM | `test/phase50b_verify.goose` |
| `GF-009` | `stdlib/bits.goose` | `bf_choose_params` chose `sl=256` at `n=65536` causing 24-attempt `124.7 ms` peeling cliff | `test/phase50b_verify.goose` |
| `GF-010` | `tools/tla/front.goose` | `T_MINUS:11 > T_PERCENT:10` precedence bug (`10 - 7 % 3 == 0`) + `T_RA` `_` lexing for `<><<A>>_v` | `test/phase50a1_verify.goose`, `test/phase50a2_verify.goose` |
