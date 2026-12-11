# Goose Stdlib Gap Audit & Stealable Upstream Branches / Community Forks

> **Snapshot Date:** 2026-12-09 (verified live against `e:\Dev\goose` `fork` branch — 43 `stdlib/*.goose` modules — and live GitHub API state of `aardappel/goose`, its branches, open PRs, and active community forks).
> **Goal:** Give the main agent a prioritized, ready-to-execute shopping list of **(A) exact upstream commits, branches, and community fork PRs worth cherry-picking/stealing today**, and **(B) genuine remaining stdlib gaps & Ponytails deduplication wins** after Phases 11–15's rapid expansion.

---

## Part 1: Upstream Branches, PRs & Forks You Can Steal Today

### 1.1 Upstream `aardappel/goose:master` — 8 Commits Ahead of Local `master` (`052dc6ff`)
Your local `master` stops at `052dc6ff` (Dec 8). Upstream `master` landed **8 high-value commits on Dec 9** that you should merge/cherry-pick immediately:

| Commit | PR | What It Fixes / Gains | Priority |
|---|---|---|---|
| `7c52cdf8` | #491 | **Avoid per-element copies in `std`'s read-only array functions** | **Steal Now** (free perf across `std.goose`) |
| `c7511b66` | #499 | **Rewind flow before rechecking inferred coroutine yield** | **Steal Now** (`coro fn` soundness!) |
| `191c959e` | #433 | Give a grow-shrink array reference decayed to a slice its own provenance | **Steal Now** (memory soundness) |
| `0e20619d` | #468 | Track shrinks through owner links with expected-failure fixtures | **Steal Now** (memory soundness) |
| `23ebae41` | #467 | Pin a resizable with no header of its own when a ref variable reaches it | **Steal Now** (memory soundness) |
| `6b89de6a` | #473 | Address `&r` of a resizable reference as its referent in codegen | **Steal Now** (codegen bugfix) |
| `fb318d84` | — | Upgrade `cute_spirv` to v1.15 (upstreamed Goose's local patches) | Merge cleanly |

---

### 1.2 Upstream `aardappel/goose:rfc-par-for` (14 Commits — Goldmine!)
Upstream has an active branch `rfc-par-for` (`97cb346f`) that directly resolves **nearly every SIMD/`par for` deficiency** listed in [docs/design/deficiencies.md](deficiencies.md#L89-L102):

| Commit | Feature | Why It Matters to Our Fork |
|---|---|---|
| `71262162` | **`distinct` parameter qualifier (`__restrict`, verified at every call site)** | Solves [llm_frontier.md §4.1](llm_frontier.md#L77-L83)! Unlocks Clang/GCC/MSVC auto-vectorization on multi-slice kernels (`soa`, SIMD/SWAR, image/audio/math) **soundly**. |
| `830fcb2e` | **`chunk` and `chunk_at` array builtins** | Contiguous slices for tiled `par for` / 2D indexing (`dst[y*W+x]`), previously rejected! |
| `692123dc` | **Pass `par for` fixed-size captures by value** | Fixes the 1.5× single-thread regression caused by non-`restrict` capture pointers! |
| `3d8c63b4` & `97cb346f` | **Deterministic tree-shaped float reductions (`reduce var`) + `min`/`max` reductions** | Directly pairs with our Z3 monoid-confluence check research! |
| `1644e9d2` | **Force-inline every call in `simd for` (reject uninlinable callees)** | Guarantees `simd for` never silently degrades to scalar calls! |
| `550be37d` | **`pure` on `extern fn` + math externs declared pure** | Lets `simd for`, `par for`, and `z3prove.h` treat `math` & pure C intrinsics cleanly! |

---

### 1.3 High-Value Open PRs & Community Fork Branches Worth Stealing Today

#### Tier A — Immediate Stdlib, Runtime & Build Wins
| Source (Fork / PR) | What It Does | Why Steal / Adapt |
|---|---|---|
| **`bsandham/goose:feat/circular-buffer`** (`f5a8ba1b`, `f5495b80`) | **Native circular buffers & streaming spans** (with benchmarks + docs) | Fills the **#1 missing core data structure** in Goose stdlib (`deque`/ring buffer for `http_io`, SSE, BFS queues, sliding windows)! |
| **`Adiuk24/goose:read-file-direct`** (`37942c55`..`3681f824`) | **`read_file` reads straight into the builder** (no 64 KB staging copy; handles Windows guard pages & pipes!) | Free **zero-copy I/O speedup** in `src/runtime/runtime_os.h`! |
| **`Adiuk24/goose:native-find-bytes`** (PR **#501**) | **Native `find` on bytes checking 8 positions at a time** | Direct SWAR/SIMD speedup for `std::find` on byte slices! |
| **`haydenflinner/goose:find-all`** (PR **#347**) + **`neon-byte-scan`** | **Collect every `ByteSet` hit in one scan (`find_all`) + ARM64 NEON byte scanning** | Boosts ARM64/Apple Silicon parity for our `byte_mask64` / `bits::from_byte_set` scanners! |
| **`Fasky05/goose:issue-147-format-utc`** (PR **#416**) | **UTC timestamp formatting in `os`** | Fills a glaring web/logging/DB gap (HTTP `Date:`, ISO-8601, JWT `exp`, SQLite timestamps)! |
| **`aguspiza/goose:rebuild-on-header-change`** (PR **#444**) | **Rebuilds a package's C when an included `.h` changes** | Fixes stale C-package builds in `src/native.h` for `packages/http_io` & `packages/sqlite`! |
| **`krataia/goose:feature/goose-test`** (PR **#455**) | **First-class `goose test` subcommand + `testing` module** | Unifies `--contracts-prop` (`contracts_smt_comptime.md §1.7` was already designed to plug straight into PR #455!) and `stdlib/test.goose`! |

#### Tier B — Compiler Soundness, Correctness & Platform Fixes (Low Risk, High Safety)
| Source (Fork / PR) | What It Fixes |
|---|---|
| **`Christian-SC26/goose`** (PRs **#497**, **#495**, **#493**, **#492** + `fix-inlined-call-into-limited`) | 4 critical `linear` / `replace()` / optional-narrowing / self-relative-link-into-`T[>..<]` soundness fixes + index types on fixed-size globals! |
| **`DanielHesslow/goose:fix-big-struct-copy`** (PR **#426**) | Fixes aliasing corruption when copying fixed structs >256 bytes that a slice/ref may mutate! |
| **`peterkmg/goose`** (PRs **#510**, **#511**, **#512**, **#513**) | Disables LTO on `goose_symbols` tables (fixes LTO link failures!), dynamically allocates TinyCC `-ar` temp paths (fixes Windows long paths!), preserves JIT include paths with `-o`. |
| **`louisdibiasi/goose`** (PRs **#475**, **#476**, **#478**, **#479**) | Fixes integer format width underflow in `std`, LSP case-insensitive `Content-Length`, Linux shared-lib `soname`, false queue warnings on nested `const`. |
| **`fjralf/goose:android-fix`** (PR **#461**) | Fixes Android/Termux Bionic (`getentropy`/`aligned_alloc`) — helpful for our cross-compilation targets! |
| **`faustojc/goose`** (PRs **#481**, **#484**) & **`epidemicz/goose`** (PR **#443**) | LSP editor features + hover on imports, builtins, and `const` initializer values! |

#### Tier C — Bigger Language / Verification Ideas from External Forks to Study
| Source | Idea Worth Watching / Stealing Selectively |
|---|---|
| **`dvadura/goose:dv-dispatch-enum`** (PR **#489**) | Dispatch enums with associated functions, constants, names, ordinals, and ordering — check ergonomics vs. `const for <N, V> in variants<E>`. |
| **`chiselapp.com/user/achavasse/repository/goose`** (tracked in [research_metaprogramming.md](research_metaprogramming.md#L52)) | **k-induction for loops in Z3** (upgrades `src/z3prove.h` past 1-pass havocked loops!) and lightweight value refinement syntax (`where [...]`). |
| **`Roadbobek/goose`** (`expand-binary-search`, `fix-next-pow2`, `fix-each-chunk`, `89edd1e2`) | Compiler spill of deeply nested expressions to temporaries + small `std` edge-case fixes. |

---

## Part 2: Complete Gap Audit of Goose's 43-Module `stdlib/` Today

First, acknowledge the impressive progress already landed in `stdlib/` (43 modules!):
- **Strong today:** `std` (sort, stable_sort, binary search, heap, Eisel-Lemire, Schubfach, ByteSet, UTF-8), `dictionary` & `string_dictionary` (SwissTable `soa struct`), `bits` (`where`/`compress`/`prefix_xor`), `swar`, `csv` (`scan_tape`), `json`, `dust`, `regex` (DFA + prefilters), `base64`, `binary`, `html`, `http` (HTTP/1.1 + HTTP/2 + HPACK + `soa struct ReqHeader`), `sse`, `datastar`, `dmax`, `sql`, `crypto` (SHA-256, HMAC, HS256 JWT), `os`, `fs`, `proc`, `cli`, `cap`, `checks` (`must_use`, `forbid_effects`, `api_diff`), `comptime`, `build`, `egraph`, `sim`, `linearizability`, `tla`, `test`, `slot_pool` (`bitmap_pool`), `slice_pool`, `vec`/`mat`/`quat`/`math`.

Here are the **genuine remaining gaps** that block real production apps, CLIs, web services, and data pipelines — ordered by real-world impact:

### Category 1 — Critical Functional Gaps (Missing Modules / Primitives)

| Gap | Why It Hurts Right Now | Recommended 80/20 Addition | ~LOC |
|---|---|---|---|
| **1. `ring_buffer` / `deque`** | Zero O(1)-both-ends queue in `stdlib/` — blocks clean TCP/HTTP/2 streaming buffers, BFS queues, sliding windows, and work queues. | Steal/adapt `bsandham/goose:feat/circular-buffer` (power-of-2 ring buffer + contiguous two-slice view `readable_slices`). | ~120 |
| **2. `time` / UTC Calendar & HTTP-Date** | `os` only has raw `time_ns()`/`clock_ns()`. HTTP `Date:` headers, ISO-8601 logs, JWT `exp`/`iat` checks, and SQLite timestamps all require manual math. | Steal PR **#416** + Howard Hinnant's branchless 15-line `days_from_civil`/`civil_from_days` -> `stdlib/time.goose` (`format_iso8601`, `parse_iso8601`, `format_http_date`, `Duration`). | ~160 |
| **3. Checksums & Compression (`crc32`, `gzip`/`deflate`, `lz4`)** | Every production HTTP server needs `Content-Encoding: gzip`; every storage/wire tool needs `crc32` (PNG/gzip/WAL) and fast compression (`lz4`). | Add `stdlib/crc32.goose` (slice-by-8 SWAR, ~60 LOC) + pure-Goose `lz4` block codec (~150 LOC) + `deflate`/`gzip` (or thin C `miniz`/`zlib` package compiled via `zig cc`!). | ~200 |
| **4. Streaming File I/O, `stat`, `mmap_ro`, Signals & TTY (`os.goose`)** | `os.goose` has no streaming `linear File` handle (can't stream >1 GB files/logs without re-opening), no `file_size`/`mtime_ns` (forces `build.goose` to read every file!), no `SIGINT`/`SIGTERM` handler for graceful HTTP server shutdown, no `is_tty`, and no `mmap_ro` (a natural match for Goose's zero-copy slices!). | Add thin externs in `runtime_os.h` + `os.goose`: `stat(path) -> FileInfo, bool`, `on_signal`, `is_tty`, `pid`, `linear File` (`open`/`read`/`write`/`close`), and `mmap_ro`. | ~220 C + ~60 Goose |
| **5. Full Web & Networking Ergonomics (`url`, `cookie`, `multipart`, HTTP Client, WebSocket)** | `http.goose` is currently server-only (`parse_request`/`write_response`), has no `parse_response`/`write_request` client, no full RFC 3986 `url` parser + `url_encode`, no `Cookie`/`Set-Cookie` or `multipart/form-data` parser, no MIME extension table, and no RFC 6455 WebSocket framing. | Add `stdlib/url.goose` (ada-style flat offsets + `url_encode`/`url_decode`), `http::parse_response`/`write_request`, `http::parse_cookie`, `http::mime_for_ext`, and optional `stdlib/ws.goose` (SHA-1 + SWAR 8-byte XOR mask). | ~300 |
| **6. Streaming Crypto, AEAD & UUID (`crypto.goose`)** | `sha256` is one-shot only — `hmac_sha256` ([crypto.goose:121](../../stdlib/crypto.goose#L121)) copies the entire message into a new buffer! Also missing `ChaCha20-Poly1305` (AEAD), `HKDF`, `UUIDv4`/`UUIDv7`, and `Ed25519` (for ACME/signed tokens). | Add streaming `Sha256` (`init`/`update`/`finish` — fixes `hmac_sha256` zero-copy!), `uuid_v4`/`uuid_v7` (~30 LOC), `hkdf_sha256` (~35 LOC), and pure-Goose constant-time `chacha20_poly1305` (~180 LOC). | ~240 |
| **7. Structured Logging (`log.goose`) & `.env`/TOML Config** | No standard logger using Goose's `src_file()`/`src_line()` parameter defaults, and no `.env` / TOML config parser for servers & CLIs. | Add `stdlib/log.goose` (~80 LOC: levels, `src_file()`/`src_line()`, key-value text/JSON sink) + `stdlib/dotenv.goose` (~60 LOC). | ~140 |

---

### Category 2 — Data Structure & Collection Gaps

| Gap | Current State | 80/20 Fix |
|---|---|---|
| **String Interner / Arena (`str_pool.goose`)** | Copy-pasted **5+ times** across `tools/tla/vals.goose`, `build.goose`, `sim.goose`, `tla.goose`, `http.goose` (`buf: u8[>..]`, `off: i64[>..]`, `len: i64[>..]`)! | Extract one reusable `root struct StrPool` / `Interner` (`u32` IDs + SwissTable dedup) and delete 5 copies! |
| **Ordered Range Container (`btree.goose`)** | All 3 maps (`dictionary`, `ordered_dictionary`, `string_dictionary`) are hash maps — zero ordered range-query / prefix-scan container! | Flat `soa struct` B-Tree using **4-byte base-relative `Node&<u32 in pool>`** + 16-key SIMD node search (from our Mechanical Sympathy report). |
| **Generational Handle Pool (`gen_pool.goose`)** | `slot_pool` + `bitmap_pool` handle dense allocation and `linear` ownership, but non-owning handles lack ABA protection. | Add `gen_pool<T>` (32-bit index + 32-bit generation packed in `u64`, backed by `bitmap_pool`) — ~80 LOC. |
| **Ergonomic `set<K>`** | Users have to know the `dictionary<K, empty>` trick and pass `empty {}` on insert. | Tiny ~45-line `stdlib/set.goose` wrapping `dictionary<K, empty>` with `add`, `has`, `remove`, `union_into`, `intersect_into`. |
| **`fs::glob` & `fs::normalize`** | `fs.goose` has `walk_dir`, `join`, `base`, `dir`, `ext`, `stem`, but no glob matching (`**/*.goose`) or `..` path canonicalization. | ~70 LOC added to [stdlib/fs.goose](../../stdlib/fs.goose). |

---

### Category 3 — Ponytails Cleanup & Performance Parity Inside Existing Stdlib

Real inconsistencies found by reading the 43 modules live:

1. **Upgrade [ordered_dictionary.goose](../../stdlib/ordered_dictionary.goose#L22-L43) to SwissTable `soa struct { tag: u8, idx: u32 }`:**
   - Both `dictionary.goose` and `string_dictionary.goose` are now SwissTable `soa struct` with `match_byte16` at 87.5% load — **only `ordered_dictionary.goose` was left behind** on AoS `struct { tag: u32, idx: u32 }` linear probing at 66.7% load!
2. **Deduplicate `eq_ci` (3 copies!) & `parse_i64` (4 copies!):**
   - `eq_ci` is re-implemented byte-by-byte in [http.goose:31](../../stdlib/http.goose#L31), [html.goose:11](../../stdlib/html.goose#L11), and [sql.goose:395](../../stdlib/sql.goose#L395). Unify into **one** SWAR `ascii::eq_ci` in `std.goose`!
   - Decimal integer parsers are hand-rolled separately in `http.goose`, `cli.goose`, `build.goose`, `sim.goose`, and `tla.goose` instead of reusing `std::parse_int`!
3. **Deduplicate `base64url` in [crypto.goose:133](../../stdlib/crypto.goose#L133):**
   - `crypto.goose` has a scalar byte-at-a-time `base64url_encode`/`decode`, duplicating [base64.goose](../../stdlib/base64.goose)'s AVX2/AVX-512 `simd fn`. Parameterize `base64.goose` (`url_safe: bool` or `encode_url`/`decode_url`) and remove the scalar duplicate!
4. **Fix `hmac_sha256` full-message allocation ([crypto.goose:121](../../stdlib/crypto.goose#L121)):**
   - Switching `sha256` to a streaming `Sha256` struct eliminates the `O(msg.len)` temporary buffer allocation inside `hmac_sha256`.
5. **Audit `std::to_hex` / `from_hex`:**
   - Currently `to_hex` lives inside `crypto.goose` and `hex_val` is duplicated in `http.goose` and `json.goose` — unify `hex::encode`/`hex::decode` cleanly in `std.goose` or `binary.goose`.

---

## Part 3: Recommended Execution Order ("Steal First, Fill Gaps Second")

```mermaid
flowchart LR
    S1["1. Sync Upstream (Today)\nMerge 8 master commits\n(#491 std perf, #499 coro, #433/#467/#468/#473)\n+ cherry-pick rfc-par-for (`distinct`, `chunk`, reductions)"]
    S2["2. Cherry-Pick High-ROI PRs\n• Adiuk24: read-file-direct + #501 find\n• aguspiza: #444 header-change rebuild\n• Christian-SC26: #492/#493/#495/#497\n• peterkmg: #510/#512 LTO + Win tcc-ar\n• Fasky05: #416 UTC time\n• bsandham: circular-buffer"]
    S3["3. Fill Top 4 Stdlib Gaps\n• stdlib/time.goose (ISO-8601 + HTTP-date)\n• stdlib/ring_buffer.goose\n• os.goose: stat + linear File + signals\n• crypto.goose: streaming Sha256 + UUID + AEAD"]
    S4["4. Ponytails Consolidation\n• ordered_dictionary -> SwissTable soa\n• Unify ascii::eq_ci, parse_int, base64url, hex\n• Extract stdlib/str_pool.goose (kills 5 copies)\n• Track PR #455 (`goose test`)"]

    S1 --> S2 --> S3 --> S4
```

### Quick Wins Checklist for the Main Agent
- **Lowest risk, biggest immediate correctness gain:** Merge upstream `master` (`fb318d84`) + cherry-pick Christian-SC26's 4 soundness PRs (#492/#493/#495/#497) + `aguspiza` #444 (C header rebuild) + `peterkmg` #510/#512 (LTO + Windows long paths).
- **Biggest immediate perf gain from upstream/forks:** Upstream `rfc-par-for` (`distinct` + `chunk` + by-value captures + float/`min`/`max` reductions) + `Adiuk24` `read-file-direct` & PR #501 (`native-find-bytes`) + `haydenflinner` PR #347 (`find_all` + NEON).
- **Biggest missing stdlib capabilities for Phase 15 Fourneau & real apps:** `ring_buffer` (`bsandham/goose`), `time` (PR #416 + Hinnant calendar), `os::stat` + `linear File` + signals, streaming `Sha256` + `crc32`/`gzip`, and `url` + HTTP client (`parse_response`/`write_request`).
