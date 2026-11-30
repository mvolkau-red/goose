# Dictionary research (2026-11-30)

Bench sources: [bench/research/dict_bench.goose](../../bench/research/dict_bench.goose), [dict_bench.cpp](../../bench/research/dict_bench.cpp), [dict_layout.cpp](../../bench/research/dict_layout.cpp) (Goose's algorithm cloned in C++, two layouts), [probe_bench.goose](../../bench/research/probe_bench.goose) / [probe_bench.cpp](../../bench/research/probe_bench.cpp). WSL, gcc 15.2 (`goose build`, -O2), g++ -O2 -std=c++20, ankerl::unordered_dense 4.5.0 (single header, fetched to the scratchpad, not vendored). **The machine had load 12-16 on 12 threads** (compiler builds): each cell is the minimum of 5 in-process reps times 5 alternating process runs, and still expect +-30-50%; ratios between rows of one run are more reliable than absolute ns. ns per operation, xorshift64 keys, short string keys are "k" + 7..15 letters (slices into one text buffer, `std::string_view` in C++).

## 1. Goose's dictionary

`stdlib/dictionary.goose`, 193 lines. One table, no set type.

- **Algorithm**: open addressing, **linear probing**, power-of-two slots, home = `hash & mask`, **backward-shift deletion (no tombstones)**, doubles at **2/3 load**, starts at 8 slots. `reserve(n)` exists.
- **Metadata**: a `u32 tag` per slot, `(h as u32) | 0x80000000`; 0 = empty. Keys are compared only when tags agree (31 hash bits, so a false compare is ~1 in 2^31). While the table has <= 2^31 slots the tag *is* the home slot, so growth and remove never rehash:
  ```
  struct dictionary_slot<K, V> { key: K, val: V, tag: u32 }
  struct dictionary<K, V> { count: i64 = 0, slots: dictionary_slot<K, V>[>..<] = [] }
  ```
- **Layout: AoS**, tag inside the slot. u64->u64 is 24 B/slot (20 used), `u8[:]`->u64 is 32 B (28 used). A miss walks 24-32 B strides to find an empty tag.
- **Allocation**: zero heap calls. The slots are one grow-shrink array on a data stack; `dict_grow` resizes **in place** and re-places entries by a cyclic walk from an empty slot ("no entry yet to be moved ever lies on a moved entry's probe path"). Peak memory during growth is the new table only (others hold old + new: ~1.5x).
- **Hash**: `std.goose:176` `hash_mix` = Fibonacci multiply + xor-shift for integers; `hash(u8[:])` is a wyhash-like 8-bytes-at-a-time with overlapping tail, two lanes past 24 B. **No seed**: deterministic, which TLC/DST want, but open to hash flooding on untrusted keys.
- **Order**: slot order, "no particular order"; deterministic for a given insert history and capacity, changes on growth and remove. Not insertion order.
- **Deletion cost**: probe + backward shift of the run (cheap at 2/3 load); churn never degrades (no tombstones). Strong point.
- **Safety**: references from `get`/`get_or_insert` cannot live across the next mutating call; the checker enforces it (the price of in-place growth).
- **SIMD**: none. Probing compares one 4-byte tag per step.
- **Set**: none. `void` is not a type (`unknown type: void`); `dictionary<K, E>` with `struct E {}` works but E is 1 byte in C (`uint8_t gs_empty`), so a u64 set costs 16 B/slot, same as `dictionary<u64, bool>`.

## 2. Where dictionaries are used

| user | key -> value | dominant ops |
|---|---|---|
| bench/kostya words, log_parser, lzw, template, calculator; samples 15/16/25; bench/goose/words_dictionary | `u8[:]`/`const u8[:]` -> count/id | `update` (hit-heavy insert-or-increment), `get` |
| bench/kostya cache_simulation, bench/plb/lru | `u8[:]`/`u32` -> pool ref | `get`, `insert`, `remove` (churn) |
| bench/kostya distance, plb/knucleotide | `u32`/packed code -> count | `update` |
| samples/17_calc | `u8[..16]` -> f64 | `get`, `insert` |
| stdlib/regex.goose:817 | `const u8[:]` -> i32 (compiled-pattern index) | `get`, `insert` |
| the TLA+ checker's `engine.goose` `xlat` | `(worker<<32 \| id)` u64 -> i64 | `get` per value of a worker batch, `insert` on miss, `clear` per batch |

Totals over these files: get 16, insert 16, clear 19, update 9, each 8, reserve 5, remove 2. **String keys and hit-heavy update/get dominate**; remove is rare.

Not using it:
- **test/goose_in_goose** (the self-hosted compiler, 3321 lines): no hash table at all. `types.goose:119 find_symbol` scans *all* symbols backwards for every name lookup, O(symbols) per lookup, O(n^2) per compile. Fine at fixture size; the first thing to fix if it ever compiles big inputs.
- **the TLA+ checker value interning** (`vals.goose:57 intern`, the hottest table): hand-rolled `vtab: i64[>..<]` of id+1 over `vh: VH[>..]` headers, half load, linear probing. A dictionary cannot express it: the key is a payload *already pushed* on `words`/`sbytes` (kind, off, len) compared by content, and a duplicate is popped again. That needs lookup by (precomputed hash, equality block) with the stored key being an id, i.e. heterogeneous lookup; `dictionary<K, V>` only takes a K with `==`.
- **the TLA+ checker fingerprint set** (`engine.goose:91 fps_add`, 12M states): hand-rolled `u64[>..<]` of fingerprints, 0 = empty, half load. 8 B/slot, the fingerprint is its own hash. `dictionary<u64, E>` would be 16 B/slot plus a `hash_mix` per probe: 2x the memory on a table already called "a cache miss on a 32 MB table" (engine.goose:143). Measured below: 1.3-1.7x slower.

## 3. Benchmarks (1M and 100K entries, ns/op)

| 1M | goose dictionary | ankerl (wyhash) | ankerl (goose hash_mix) | std::unordered_map |
|---|---:|---:|---:|---:|
| u64 insert | 167 | 161 | 136 | 702 |
| u64 insert, reserved | 96 | 93 | 93 | 449 |
| u64 lookup hit | 70 | 44 | 40 | 97 |
| u64 lookup miss | **109** | 38 | 26 | 113 |
| u64 remove + insert churn | **358** | 232 | 181 | 580 |
| u64 iterate (per entry) | **16** | 2.3 | 2.3 | 145 |
| str insert | 225 | 234 | 213 | 974 |
| str hit | 162 | 102 | 120 | 374 |
| str miss | **133** | 63 | 82 | 414 |
| str churn | 466 | 296 | 329 | 1207 |
| str iterate | **19** | 3.0 | 3.1 | 147 |
| bytes at 1M (computed) u64 / str | 48 MB / 64 MB | ~32 / ~40 MB | | ~40 / ~56 MB |

| 100K (cache-resident-ish) | goose | ankerl (wyhash) | ankerl (hash_mix) | std |
|---|---:|---:|---:|---:|
| u64 insert / reserved | 75 / 45 | 60 / 44 | 58 / 34 | 375 / 187 |
| u64 hit / miss | **21** / 29 | 26 / 14 | 25 / 14 | 46 / 58 |
| u64 churn / iterate | 120 / 20 | 183 / 0.9 | 165 / 0.8 | 235 / 65 |
| str insert / hit / miss | 132 / 67 / **82** | 132 / 44 / 26 | 116 / 44 / 25 | 307 / 167 / 189 |
| str churn / iterate | 270 / 24 | 260 / 1.2 | 250 / 1.1 | 603 / 43 |
| set: dict<u64,E> vs hand 8 B table, 1M ins + 1M miss | 100 vs 59 (1M: 211 vs 158) | | | |

Reading:
- Goose is **3-10x faster than std::unordered_map** everywhere and **on par with ankerl on insert and on hits** (u64 hit at 100K is the best of all). It loses on **misses (2-3x)**, **iteration (7-20x)** and churn at 1M (1.5x), and uses **1.5x ankerl's memory**.
- The miss gap is the layout: a miss reads slots until an empty tag, and each slot is 24-32 B, so ~2 cache lines per miss vs ankerl's 8 B buckets. Verified with the Goose algorithm cloned in C++ (`dict_layout.cpp`, 3 runs): moving the tags into their own `u32[]` changes **miss 28-37 -> 15-18 ns at 100K and 100-157 -> 48-68 ns at 1M (~2x)**, insert 1.3-2x, hit unchanged (+-noise).
- Iteration walks all slots (1/3-2/3 empty) through 24-32 B strides; ankerl walks a dense entries vector.
- The string hash is fine: 7-8 ns per short key vs 5 ns for ankerl's wyhash (probe_bench); the string gap is the layout, not the hash.
- No reallocation copy and no rehash on growth: insert matches ankerl even though ankerl's hash is stored.

## 4. Prior art

| design | what makes it fast | trade-offs | license |
|---|---|---|---|
| **Odin** `base/runtime/dynamic_map_internal.odin` (built-in `map`) | Robin Hood, linear probing, 75% load; keys and values in separate arrays packed into 64-byte **cells** (no element straddles a line), hashes in a third array (0 = empty, top bit = tombstone); **one aligned allocation** for all, log2 capacity in the pointer's low 6 bits | tombstones only when the next slot is displaced, cleared by later backward shifts; FNV-style default hash; no order | zlib |
| **Zig** `std.HashMap` | 1 metadata byte/slot (7-bit fingerprint + used bit), linear probing, 80% load, metadata/keys/values SoA in one allocation | tombstones (load counts them; `putAssumeCapacity` can land on one, PR #10337); no order | MIT |
| **Zig** `std.ArrayHashMap` | entries in a `MultiArrayList` (keys, values, hashes SoA), **insertion ordered**, index header of u8/u16/u32 indices sized to the count with Robin Hood; **no index at all for <= 8 entries** (linear scan) | extra indirection; `swapRemove` reorders, `orderedRemove` is O(n) | MIT |
| **Jai** `Hash_Table.jai` (read from a fork copied 2025-08-22, fda0/Treasure) | AoS `Entry {hash, key, value}`, hash 0 = never used, 1 = removed, `FIRST_VALID_HASH = 2`; **triangular-number quadratic probing** (comment: chosen over double hashing, 15.5 s vs 17.8 s at 128M entries, early probes stay cache-coherent); 70% load | the fixes: `REFILL_REMOVED` (insert reuses a tombstone, default on), `slots_filled` counts tombstones toward the load so heavy remove triggers a rebuild instead of endless probing, and entries zero-initialized again (jblow, 2024-11-24: uninitialized strings crashed global copies). I found no official changelog text; this is what the module shows | Jai license (closed beta) |
| **Roc** `Dict` (`src/build/roc/Builtin.roc`, Zig rewrite) | **ankerl design**: `entries: List((k, v))` dense + `buckets: List({dist_and_fingerprint: U32, entry_index: U32})`, Robin Hood; iterate = iterate a list | insertion ordered until a remove (last entry moves into the hole); **`Set(a)` is `Dict(a, {})`** with a zero-size value; runtime-random seed (seed 0 for compile-time constants) | UPL-1.0 |
| **Vx** (github.com/vx-lang/Vx) | `HashMap`/`HashSet` are FFI wrappers over Rust's std (hashbrown = SwissTable, SipHash-1-3, random per-map seed); `std::bulk_hash` is a batch u32->u32 table on the GPU or all CPU cores: linear probing, CAS claim, murmur fmix32, no delete/resize | nothing to port for the CPU map; bulk_hash is the idea "batch the probes" (cf. engine.goose:143) | Apache-2.0 WITH LLVM-exception |
| **ankerl::unordered_dense** | 8 B bucket {dist+fingerprint u32, index u32}, Robin Hood with backward shift, dense values vector, 80% load | remove swaps the last entry in (order changes), one extra indirection on hit | MIT |
| **Swiss table** (abseil, hashbrown) | 1 control byte/slot (7-bit H2), **16-wide SSE2 group match**, 87.5% load | tombstones (kDeleted) and rehash-in-place; best on big misses | Apache-2.0 / MIT |
| **F14** (folly), **boost::unordered_flat_map** | 14/15-slot chunks with tag bytes + **overflow counters instead of tombstones**, SIMD match; F14Vector = dense values + index | more complex; 87.5% load | Apache-2.0 / BSL-1.0 |

Common thread of the fast ones: **metadata separate from payload** (1-8 B per slot) so probes touch few lines, and either a **dense entries array** (Zig AAHM, Roc, ankerl, F14Vector: fast iterate, compact, ordered) or **SIMD groups** (Swiss, F14, boost: fast misses at high load). Goose already has the two things several of them lack: no tombstones and allocation-free in-place growth.

## 5. Recommendation

**Free wins for the dictionary**, in order:
1. **Split the tags out (SoA)**: `tags: u32[>..<]` beside `slots: {key, val}[>..<]`, both grown in place by the same walk. Measured on the clone: **misses ~2x faster**, insert 1.3-2x, hits unchanged; memory -17% (u64: 24 -> 20 B/slot, str 32 -> 28). ~40 changed lines, API unchanged. Biggest effect for `contains`-heavy users and for every insert of a new key (an insert is a miss first).
2. **Iterate tags, not slots**: with (1), `each` skips empty slots by scanning 4 B tags (16 per line); expect several x on iterate. If ordered iteration is wanted, go to (4).
3. **Heterogeneous lookup**: `find_slot(d, h: u64) { slot_key => equal }` / `insert_at` taking a precomputed hash and an equality block. That is exactly what the TLA+ checker `intern` needs, and lets a caller avoid re-hashing (fingerprints, interned ids). Small, and it moves the hottest hand-rolled table onto the stdlib.
4. **Later, measure first: dense entries (ankerl/Roc/Zig AAHM)**. Iterate 7-20x faster, insertion order (deterministic and *meaningful*, good for TLC traces and serialization), ~33% less memory, set = entries of keys. Costs: a hit does one more dependent load (ankerl hit 44 vs Goose 70 at 1M, so not a loss in practice), and remove reorders (or O(n) ordered remove). It is a rewrite (~250 lines); do it only if (1)-(2) leave iteration as a measured bottleneck.
5. **Not now: SIMD groups.** At 2/3 load with no tombstones, linear probing over packed tags is already 1-2 lines per probe; Swiss-style groups pay at 87.5% load. Revisit only with a `u8` tag array and a high-load use (fingerprint set).
6. Keep: backward shift, in-place growth, unseeded hash (add `hash_seeded` only for untrusted keys; a web-facing dictionary should get it).

**Set story**: make a zero-size value cost nothing rather than add a second container. Either (a) let `struct E {}` (or a `void`/unit type) be zero bytes in a slot, as Roc does with `Dict(a, {})`; after win (1) the slot is then exactly K and a u64 set is **8 B + 4 B tag per slot, vs 16 B now**; or (b) a thin `set<K>` = `dictionary<K, E>` with `add`/`contains`/`remove` names. Do (a), then (b) is 10 lines of naming. Measured cost of today's workaround: dict<u64,E> is **1.3-1.7x slower** than the 8 B hand table. A key-is-its-own-hash, sentinel-0 variant (what fps_add does) stays hand-rolled: too special for the stdlib.

**Other foundations to probe the same way** (probe_bench, 1M items, same load caveats):
1. **Float to text: 17x slower than std::to_chars.** `format(o, f64)` = 1488-2294 ns vs 88 ns on random [0,1) doubles (16-17 digits, the bignum worst case; short values like 0.5 are cheaper). `runtime_inline.h:3408 gs_float_digits` is Burger-Dybvig over 36-limb bignums for every float. Port Ryu, Schubfach or Dragonbox (Apache-2.0/Boost; Schubfach ~300 lines of C) into the runtime; keep the bignum path as the test oracle. Hits printing, json `format_number`, csv. **Top win.**
2. **`each_split(s, sep: u8)` is a byte loop: 26-29 ns/word vs 7-8 with memchr** (3.5x). The runtime already has a SIMD byte search (`runtime_inline.h:2820`, SSSE3 tables, memchr for one byte); route `each_split`, `split` and `find(u8)` through it. Hits every word-count bench and csv.
3. **Integer to text is fine** (22 ns vs to_chars+append 77-87 ns here; two-digit table at runtime_inline.h:3282), and **byte push is fine** (8 vs 26 ns per word). No work.
4. **Short-string hash**: 7-8 ns vs 5 ns wyhash. Small; try wyhash's 128-bit multiply fold (`mum`) for 9-16 B keys if (1)-(2) of the dictionary are done and strings still lag.
5. **goose_in_goose symbol lookup** (`types.goose:119`, linear scan over all symbols per name): a `dictionary<u64(name hash, scope), i64>` would make it O(1); measure with a 10x-scaled fixture before touching it.

Not checked: Windows/MSVC and tcc codegen; Odin/Jai/Zig maps not benchmarked (no toolchains in WSL); memory figures are computed from slot sizes, not RSS; absolute timings carry the load-12-16 noise.

## Result (2026-11-30, branch stdlib-wins)

How to read the numbers: the machine had load 15-23 on 12 threads for the whole session (compilers and TLC runs of other sessions), so every figure is 3-6x slower than section 3's and one cell swings +-30% (the untouched hand-rolled 8 B set, a control inside the same program, moved 0.69-1.38 between runs). Timings are CPU time (`clock()`), best of 5 reps inside a program; [dict_runs.py](../../bench/research/dict_runs.py) starts the two builds at the same moment (so they meet the same load), 5-9 pairs, and reports base/new as the least ns/op of the pairs and the median of the per-pair ratios. Above 1 means new is faster. Read a ratio only where it holds in both columns and at both sizes.

### 1. Dictionary

**Tags in their own array: not landed, because the language does not allow it without an API change.** An ordinary struct owns one resizable array, on its tail (spec §3.3); a dictionary with `tags` and `slots` arrays has to be a `root struct`, which cannot be a field of another struct, an array element or a result. The repository's own users do exactly that (bench/kostya calculator_interpreter's `Interpreter { variables: dictionary<...> }`, plb/knucleotide `fn count(...) -> dictionary<Code, i32>`), so the change is breaking, and the task said to keep the API. I measured both ways (the root struct variant is [dictionary_soa.goose](../../bench/research/dictionary_soa.goose), to put over `dictionary.goose` in a copy of stdlib/):

| base/new, 1M / 100K entries (least, median) | root struct, tags + slots arrays | one array of groups of 8 {8 tags, 8 slots} (ordinary struct) |
|---|---|---|
| insert | 1.19, 1.14 / 1.20, 1.37 | 0.81, 0.83 / 0.73, 0.95 |
| insert, reserved | 0.90, 0.82 / 1.31, 2.07 | 0.86, 0.87 / 0.33, 0.78 |
| hit | 0.97, 0.82 / 0.86, 0.90 | 0.93, 0.91 / 0.45, 0.24 |
| **miss** | **2.73, 1.72 / 1.96, 3.98** | 0.88, 0.87 / 1.61, 0.99 |
| churn (remove + insert) | 1.05, 1.07 / 1.63, 1.48 | 0.83, 0.87 / 1.06, 0.89 |
| iterate | 0.87, 0.89 / 1.56, 1.40 | 0.92, 0.89 / 0.82, 0.87 |

The SoA layout reproduces the C++ clone's result for misses (about 2x at 1M, 2-4x at 100K), inserts 1.1-1.4x, and costs a little on hits (the key now sits on another line than its tag); iteration, the other thing the split was meant to buy, gains only at 100K (1.4-1.6x; at 1M the walk is bound by the entries it finds). Groups of 8 inside one array, which keep the API, lose everywhere at 1M: the 160 B group is not line sized, and every access pays `i >> 3`, `i & 7` and a group-index check. So the miss win is real but sits behind a decision for the owner: a root-struct `dictionary` (misses 2-4x, inserts 1.2x, hits 0.9x, memory -17%, `each` scanning the tag array) against a dictionary that can still be a field and a result. The patch is about 40 changed lines (`dict_probe`, `dict_slot`, `dict_grow`, `remove`, `each` change only their array access) plus the three users above.

**Lookup by a hash the caller computes, with an equality block: landed** (`find_hashed`, `get_or_insert_hashed`, docs/stdlib.md). The plain operations became the same probe loop with the block `{ k => k == key }`, so the new entry points are not a second copy of it: C lines of dict_bench 5426 -> 5568 (+142, 2.6%), Goose to C 0.61 -> 0.55 s CPU, gcc -O2 10.4 -> 10.3 s, and the dict_bench ratios (1M and 100K, 5 and 7 pairs) are within the control's noise (u64 hit 1.03 / 1.12, miss 1.14 / 0.91, insert 0.88 / 1.38, string hit 1.00 / 1.24). `test/stdlib/stdlib_dictionary_hashed.goose` is a fixture doing what the TLA+ checker's `vals.goose` `intern` does (a table of ids, equality by the payload a value has on top of `words`, a duplicate popped again), checked against a model by linear scan, with the hash masked to 6 bits in half the runs so that every probe compares keys. The existing `stdlib_dictionary_model.goose` is the random-ops property test (inserts, updates, get_or_insert, removes, growth, clear, reserve, colliding and wrapping hashes, slice and inline keys) against an array model, and passes unchanged. The one limit: a table filled through these functions must not pass 2^31 slots (an assert), since growth above that rehashes the keys with `K.hash()`. Moving the TLA+ checker's `vtab` onto it was not done (that repository is not mine to edit); the fixture shows the shape.

### 2. Set

Not done; what blocks it. A zero-size struct value cannot be a struct field in this language: §3.3 lists the zero-size values (`T[0]`, a variant without fields) as never a field of a struct, and `struct E {}` is not one of them but one byte in C (`uint8_t`), so `dictionary_slot<u64, E>` is `{key: 8, val: 1, tag: 4}` = 16 bytes whatever E. Making a slot's `val` take no bytes is a compiler change in struct layout, construction, field access, copies, serialization and relative references (Appendix C.2), not a stdlib one, and a thin `set<K>` over `dictionary<K, E>` without it is a rename at 16 B/slot, which is today's `dictionary<K, bool>`. So no `set` was added; the measured cost stays what section 3 says (1.3-1.7x slower than a hand-rolled 8 B table, which a fingerprint set will keep being).

### 3. Float to text

`gs_float_digits` is now Schubfach (Giulietti 2020) instead of Burger-Dybvig over bignums, in `src/runtime/runtime_impl.h`: about 80 lines plus a 617-entry table of 128-bit powers of ten (about 10 KB, generated by exact integer arithmetic). I did not copy a reference implementation: the code is written from the paper's figures and checked against the old one. The same code serves f64 and f32; only the significand width and the least exponent differ.

| 1M random [0, 1) doubles, ns per value | before | after |
|---|---:|---:|
| `format(o, f64)`, least of 7 paired runs (median of the ratios) | 910 | 44 (15.9x; least 20.8x) |
| `format(o, i64)` (untouched) | 22 | 11 (noise) |

Check: `test/float_digits.c` keeps the bignum algorithm as the reference and compares digits and exponent for every f64 exponent with edge and random significands, short decimals and quotients, `m * 10^e`, random f64 bit patterns and every 1021st f32 bit pattern (development run: 0 differences over 2.3M f64 and 4.2M f32 values); the suite runs 100000 random f64 and every 8209th f32 (`test/float_digits.py`, about 15 s of CPU, mostly the reference). `test/stdlib/stdlib_float_text_roundtrip.goose` checks `parse(format(x)) == x` and that neither spelling one digit shorter reads back, for 40000 random significand-times-power-of-two values and the edges; the pinned texts of `test/runtime/float_text_digits.goose` and the json and std tests are unchanged. Compile time: Goose to C and C lines of a program are unchanged (the runtime is compiled once and cached; its object gained the table). Not checked: Windows/MSVC, and the tcc JIT beyond the suite's own JIT mode (the 4-multiply high-half fallback, used there, is arithmetic the f64 test exercised only through gcc's `__int128`).

### 4. each_split on a byte

`find_byte(s, b)` is a new std function over the C library's `memchr` (`gs_find_byte` in `runtime_ext.h`); `split(s, u8)`, `each_split(s, u8)` and `split_once(s, u8)` use it instead of a byte loop. probe_bench, words of 8-16 bytes, 7 paired runs: `each_split ' '` 22.5 -> 8.8 ns per word (least 2.56x, median 2.57x; the research measured 3.5x on a quieter machine). `memchr` pays from words of a few bytes up in this data; 1-2 byte fields (csv) were not measured. Compile time: Goose to C 0.057 -> 0.056 s, C lines 3324 -> 3379 for probe_bench.
