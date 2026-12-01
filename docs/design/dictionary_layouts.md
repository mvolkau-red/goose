# Dictionary layouts: dense entries, index-only meta, index width (2026-12-01)

Follows [research_dictionary.md](research_dictionary.md) (today's dictionary, the tags-apart variant) and the
column structs proposal (`multi_column.md`, being implemented on another branch). Sources, all new, in
[bench/research/dictlayout/](../../bench/research/dictlayout/):

| file | what |
|---|---|
| `dense.goose` (142 lines) | **A**: `meta: {tag: u32, idx: u32}[>..<]` + `entries: {key, val}[>..<]` dense, insertion order; stdlib probe, tag, in-place growth and backward shift moved onto meta; swap-remove |
| `sdict.goose` (119) | **A for owned string keys**: entries `{start: u32, len: u32, val}` into one `u8[>..<]` arena, keys appended and never moved |
| `indexed.goose` (165) | **C**: meta holds only `entry index + 1` as u8 up to 256 slots, u16 up to 65536, then u32, rebuilt from a `hashes: u32` column on growth; **B** is the same file at u32 only (Zig ArrayHashMap's layout) |
| `dl_bench.goose`, `dl_runs.py` | dict_bench's data and operations, repeated `max(1, 1M/N)` rounds so N = 100 and 10K are measurable; all five builds started together per round |
| `dl_check.goose` | random insert/remove/get against an array model (key ranges 40, 300, 70000: collisions, swap-removes, both width switches); passes for A, C and the arena dict |

**Implemented (2026-12-01):** `stdlib/ordered_dictionary.goose` (A, with `remove_ordered` and the hashed
variants) and `stdlib/string_dictionary.goose` (A + byte arena), documented in [stdlib.md](../stdlib.md),
measured against `dictionary` by `dl_stdlib.goose` / `dl_stdlib.py` (same workloads as `dl_bench.goose`).
Both are root structs as in the study. `stdlib/regex.goose` interns its DFA states in a `string_dictionary`
(`dl_regex.goose`: compile time unchanged, one key buffer fewer).

Compared with **base** (stdlib/dictionary.goose, AoS slot `{key, val, tag}`) and **soa** (dictionary_soa.goose,
tags in their own array). All variants except base are root structs today (two or more growables).

**Method.** WSL, gcc 15.2 -O2 via `goose build`. **Load 20-27 on 12 threads for the whole session**
(other builds and TLC runs). A cell is the least ns/op over 5 rounds, each round the best of 5 in-process
reps (CPU time); the five builds run at the same moment, so they meet the same load. Three full runs;
the tables are the third, ranges in the text span all three (the scattered-hit rows exist in the third only). Two built-in controls: the hand 8 B set and
the `arena str` rows run identical code in every build and still differ by up to 15% (1M) and 25% (10K)
between columns. Read only differences above that. u64 keys are xorshift64; string keys are "k" + 7..15
letters, slices into one text buffer. Memory is computed from array lengths (bytes per live entry,
fresh table of N entries, key text of slice keys not counted).

## 1. Results (ns/op, N = 100 / 10K / 1M)

| | base | soa (tags apart) | A dense | B index-only u32 | C index width |
|---|---|---|---|---|---|
| u64 insert | 17 / 46 / 133 | 22 / 42 / 138 | 19 / 41 / 121 | 20 / 41 / 158 | 18 / 37 / 167 |
| u64 hit, insertion order | 2.8 / 14 / 58 | 3.0 / 12 / 79 | 3.3 / 12 / 50 | 10 / 24 / 126 | 8.3 / 23 / 144 |
| **u64 hit, scattered** | 5.4 / 23 / **132** | 5.5 / 18 / 150 | 6.6 / 24 / **182** | 9.8 / 35 / 403 | 11 / 31 / 385 |
| u64 miss | 5.6 / 27 / 105 | 4.2 / 23 / **54** | 3.9 / 22 / 82 | 8.4 / 32 / 144 | 7.2 / 33 / 164 |
| u64 churn (remove + insert) | **15** / 96 / 343 | 22 / 96 / 331 | **25** / 123 / 345 | 39 / 135 / 508 | 40 / 147 / 563 |
| **u64 iterate** | 3.3 / 7.2 / 16.7 | 3.7 / 8.3 / 17.8 | **1.2 / 1.2 / 2.7** | 0.9 / 0.8 / 2.2 | 0.8 / 0.8 / 2.4 |
| str insert | 25 / 68 / 236 | 28 / 66 / 175 | 23 / 59 / 176 | 26 / 53 / 188 | 27 / 53 / 198 |
| str hit, insertion order | 13 / 31 / 167 | 14 / 31 / 197 | 13 / 29 / 123 | 22 / 37 / 193 | 20 / 35 / 203 |
| str hit, scattered | 17 / 44 / 396 | 23 / 46 / 436 | 16 / 56 / 620 | 24 / 60 / 758 | 24 / 59 / 701 |
| str miss | 7.8 / 51 / 181 | 11 / 41 / **95** | 12 / 43 / 130 | 17 / 47 / 191 | 18 / 43 / 214 |
| str churn | 35 / 138 / 522 | 45 / 141 / 546 | 54 / 166 / 468 | 63 / 164 / 719 | 78 / 168 / 794 |
| str iterate | 4.2 / 7.7 / 19.3 | 4.0 / 8.2 / 18.6 | 0.8 / 0.8 / 3.6 | 0.7 / 0.8 / 3.4 | 0.7 / 0.9 / 3.3 |
| set `dictionary<u64, E>` insert + miss | 26 / 89 / 251 | 25 / 73 / 173 | 21 / 62 / 190 | 15 / 63 / 193 | 20 / 62 / 245 |
| control: hand 8 B set | 19 / 66 / 177 | 19 / 68 / 159 | 17 / 70 / 169 | 21 / 61 / 158 | 17 / 64 / 151 |
| **bytes/entry u64->u64** | 61 / 39 / 50 | 51 / 33 / 42 | **36 / 29 / 33** | 30 / 27 / 28 | **23 / 23 / 28** |
| bytes/entry str->u64 (+ key text) | 82 / 52 / 67 | 72 / 46 / 59 | 44 / 37 / 41 | 38 / 35 / 36 | 31 / 31 / 36 |
| bytes/entry `<u64, E>` (E = 1 B in C) | 41 / 26 / 34 | 51 / 33 / 42 | 36 / 29 / 33 | 30 / 27 / 28 | 23 / 23 / 28 |

Owned string keys (`sdict.goose`, A + byte arena; identical code in all five builds, so the five columns
are one measurement): insert 30-37 / 62-74 / 163-215, hit in order 14-17 / 29-36 / 103-140, scattered
17-23 / 49-64 / 606-722, miss 8-12 / 37-47 / 123-149, churn 53-70 / 155-188 / 423-560, iterate 1.4-1.7 /
1.2-1.7 / 2.7-3.6, **45 bytes/entry at 1M including the key bytes** (base: 67 plus the caller's text).

Compile cost (dl_bench, 3 runs): C lines base 7614, soa 7467, A 7359, B/C 8371/8445; Goose to C 0.14-0.36 s
and a full build 2.9-5.6 s for every variant (noise covers the differences). Width specializations, measured on a
small program using `dictionary<u64, u64>` and `dictionary<const u8[:], u64>`: C with three widths is
4192 C lines and 82.4 KB of text against 3234 lines and 76.2 KB for the same file cut to u32 only, i.e.
**+30% C lines and about 1.5 KB of machine code per extra width per K/V instantiation**.

### Reading

* **A (dense)**: iteration **3-8x faster** at every size (a dense walk instead of a walk over all slots),
  memory **-26% to -41%** (u64: 8 B meta per slot + 16 B per entry instead of 24 B per slot), insert equal or
  better, misses between base and soa (an 8 B meta stride against soa's 4 B tags). Hits in insertion order
  look 1.2-1.9x faster at 1M (runs: A 50-60, base 58-96), but that is the bench walking `entries` in order.
  **Scattered hits at 1M are 1.4x slower for u64 (182 vs 132) and 1.6x for slice strings (620 vs 396)**: one
  more dependent cache miss (meta, then entry) where base finds key and value in the slot. At 100 and 10K
  scattered hits are equal for u64 (6.6 vs 5.4, 24 vs 23) and up to 1.25x slower for strings. **Churn
  is 1.6-2x slower at 100 and 1.1-1.3x at 10K** (equal at 1M): swap-remove hashes the moved last key
  again to find its meta slot. Caveat on strings: in this bench a slice key's stored bytes are the query's
  own bytes, so base's compare is already in cache; with keys from another buffer its advantage shrinks.
* **B (meta = index only, hash column)**: **1.7-3.6x slower hits and 1.2-2.5x slower misses at every size**:
  every occupied slot a probe visits costs a load from the hash column at a random place. The memory it
  saves (-10% against A) does not pay. Zig ArrayHashMap avoids part of this with Robin Hood distances;
  ankerl and Roc keep a fingerprint in the meta, as A does. **Drop B.**
* **C (width by capacity)**: on top of B it saves memory only where the table is small (23 vs 30 B/entry at
  100, 23 vs 27 at 10K, equal at 1M), and its speed is B's (hits 8-9 vs 9-11 ns at 100, within the noise).
  At 100 entries both fit in L1 anyway, so a narrower meta buys no time here; it pays only with many small
  tables alive at once. Code: +30% C, +1.5 KB per width. **Drop C**; if small tables ever matter, the
  cheaper form is A's meta at `{tag: u16, idx: u16}` up to 32768 slots (one more instantiation, not
  measured), not an index-only meta.
* **Arena string keys**: against slice keys in base, **insert 1.3x, hit in order 1.5x, miss 1.3x faster,
  iterate 6x, 33% less memory with the key bytes counted**; scattered hits at 1M are 1.5x slower (three
  dependent misses: meta, entry, arena). The table owning its keys also removes today's rule that the
  caller's text must outlive the dictionary.
* **Set**: `dictionary<u64, E>` gains with every split layout (1M: base 251, soa 173, A 190, hand 8 B 151-177);
  A and soa sets are within 1.2x of the hand-rolled table. With zero-size fields (below) A's entries would be
  8 B and soa's slots 12 B: 25 B/entry at 1M for both, against 17 for the hand table and 34 for base today.

**Deletion: swap-remove.** It keeps removal O(1) and the entries dense; insertion order holds until the
first remove, which is what ankerl, Roc and Zig's `swapRemove` give. Tombstones + compaction would keep the
order, but every `each` then tests a dead flag, the entries array grows under churn until a compaction (a
pause of O(n) that rebuilds meta), and the churn row above is already A's weak spot. Removes are rare in
this repository's users (2 of 75 calls, research_dictionary.md section 2); add `remove_ordered` (O(n) shift +
meta rebuild) only when a user needs order after removes.

## 2. How the winners look in Goose

**For a user, nothing changes in the API.** A adds a guarantee: `each` visits entries in insertion order
until a remove.

```goose
var count = dictionary<u8[:], i64> {};
for w in words { count.update(w, 0) { c => c += 1 }; }
count.each() { w, c => print(w, " ", c); };    // A: first-seen order, deterministic and meaningful
var seen = dictionary<u64, E> {};               // a set; 8 B per key with zero-size fields
var names = string_dictionary<i64> {};          // owns its keys: `line` may be reused after insert
names.insert(line[a..b], id);
```

**For the stdlib author**, A is dense.goose. What is not clean today, and what fixes it:

1. **Two growables of different lengths** (meta has the table's length, entries the count) make A a root
   struct: no field, no result, which breaks `Interpreter { variables: dictionary<...> }` and
   `fn count(...) -> dictionary<Code, i32>`. Column structs do not fix this by themselves: they give one
   length to all columns. They can hold A only with the entries column at the table's length, dense in
   `[0, count)` (as multi_column.md's `small_map` does):
   ```goose
   columns struct dict_row<K, V> { sealed meta: dict_meta, e: dictionary_entry<K, V> }
   struct dictionary<K, V> { count: i64 = 0, t: dict_row<K, V>[>..<] = [] }   // ordinary struct
   fn each<K, V, F>(d: dictionary<K, V>&) { for &e in d.t.e[0..d.count] { F(e.key, &e.val); } }
   ```
   That keeps A's iterate and order but gives back its memory win (24 B per slot for u64, today's figure;
   soa in columns is 20). B/C's `hashes` + `entries` are one length and would be one column array.
2. **A set pays for E**: `struct E {}` is one byte, 8 with alignment. Zero-size fields (multi_column.md (d))
   make `dictionary<K, E>` the set with no second container.
3. **Owned string keys** need a third region (the arena). Today they work as a root struct (sdict.goose)
   or with the arena owned by the caller through `find_hashed` / `get_or_insert_hashed` and an equality
   block over the arena (the interning pattern; remove would also need the hash from a block, since the
   key `{start, len}` cannot hash itself). A `{start: u32, len: u32}` handle is 8 B against 16 B for a slice
   and needs no new type: `u8[>..<]` plus two u32 is all of it.

Not needed, checked: **swap-remove** is `std.swap_remove` already (std.goose:1123), and A writes it inline
because it must also repoint the meta slot. **Generic width** compiles today: `cw_slot<K, V, M, F>(m: M[>..<]&,
...)` with `as! M` instantiates for u8/u16/u32 without change; a runtime switch is three meta fields and one
dispatch per operation, so no width tag type and no comptime selection are needed (and C is dropped anyway).
**Index types** cannot type `entries[meta.idx]`: `u32 in a` needs `a` to be a global grow-only array
(spec 3.11), and the dictionary's entries are a field of a local; extending them to fields of locals is a
dependent-type change for one predictable compare per hit. Not worth it. **Generic type aliases**
(`type set<K> = dictionary<K, E>`, absent in the spec) are replaceable by a 10-line wrapper struct.

## 3. Recommendation

**One layout change now, one type later.**

1. **`dictionary` (and `set` = `dictionary<K, E>`): soa in a column struct**, as multi_column.md plans.
   It wins misses 1.6-2.2x at 1M, string inserts 1.3x, the set rows 1.45x, memory -17% (-26% for a set
   with zero-size fields), with hits equal to base; its one cost is 1.3x on insert and churn at 100 entries
   (all three runs).
   Not A as the default: A's scattered hits at 1M are 1.4-1.6x slower and its small-table churn 1.6-2x
   slower, and inside a column struct its memory advantage is gone.
2. **`ordered_dictionary<K, V>` = A, later, when a user needs order** (JSON objects, deterministic
   serialization, TLC traces) or iterates a lot: same API, `each` 3-8x faster, insertion order, swap-remove.
   As a column struct (entries column at table length) it is an ordinary struct at today's memory; as a root
   struct (dense.goose as is) it saves 26-41% but cannot be a field.
3. **`string_dictionary<V>`** (sdict.goose: A + byte arena) only on demand; it is the fastest string table
   measured here except for scattered hits at 1M, and frees the caller from keeping key text alive.
4. **Drop** B (index-only meta), C (width switching; +1.5 KB per width for memory only on tiny tables),
   tombstone-ordered remove, comptime width selection, index types for entries, generic type aliases.

**Language changes, in order**: (1) column structs (in progress; unblocks soa as an ordinary struct and A
at today's memory); (2) zero-size fields (~150-250 lines; the set at 12 B/slot, A's set entries at 8 B);
(3) nothing else for the dictionary. Two independently sized growables in an ordinary struct (multi_column.md
option (b)) is the one feature that would give A its full memory win as a field; at the thousands of lines
estimated there, only if a measured user needs both the order and the memory.

Not checked: Robin Hood or a fingerprint-plus-distance meta for A (ankerl's 8 B bucket); A at
`{u16, u16}` width; tcc and MSVC; RSS (memory is computed); hit-heavy workloads with a key order between
"insertion" and "scattered". Absolute numbers carry the load-20-27 noise; the conclusions rest on gaps of
1.4x and more that held in all three runs, except the scattered hits (one run).
