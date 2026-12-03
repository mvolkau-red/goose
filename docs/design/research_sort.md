# Sort research (2026-11-30)

Bench sources: [bench/research/sb.goose](../../bench/research/sb.goose) and [sb.cpp](../../bench/research/sb.cpp) (same xorshift64 data in both). WSL, gcc 15.2 (`goose build`, -O2) and g++ -O2 / clang++ -O2, glibc qsort. Best of 3 reps per cell; the machine had load 2.5-4 from other sessions, so expect +-30% noise. ms per sort, i64 unless noted.

## 1. Goose's sort

- `stdlib/std.goose:774` `sort<T, F>`: unstable, in place, no allocation. pdqsort / Rust ipnsort style: one-pass check for an already sorted or strictly descending input, pseudo-median-of-9 pivot (>=128), **branchless Lomuto partition**, pdqsort's equal-pivot trick (few-unique is linear-ish), explicit range stack (no recursion), heapsort after 2 log2(n) bad rounds, insertion sort <= 10.
- `stdlib/std.goose:899` `stable_sort<T, F>`: natural bottom-up merge sort, runs extended to 16 by insertion, ping-pong into one temp of n elements (allocates), branchless/branchy merge chosen adaptively (`chaotic`).
- Specialization: fully monomorphized per T and per comparator block. F is a block parameter (`sort(xs) { a, b => a.key < b.key }`), inlined; no function-pointer call. Default comparator is `<`.

| 1M i64            | goose sort | goose stable_sort | qsort (glibc) | std::sort g++ | std::sort clang | std::stable_sort g++ |
|-------------------|-----:|-----:|-----:|-----:|-----:|-----:|
| random            | 31 | 115 | 215 | 82 | 98 | 97 |
| sorted            | 1.4 | 1.4 | 60 | 9.7 | 17 | 12 |
| reversed          | 2.4 | 2.1 | 56 | 5.8 | 8.4 | 16 |
| few-unique (16)   | 7.8 | 59 | 96 | 27 | 33 | 44 |
| struct {i64 key,a,b} by key | 48 | - | 267 | 76 | 103 | - |

| 10M i64           | goose sort | goose stable_sort | qsort | std::sort g++ | std::sort clang | std::stable_sort g++ |
|-------------------|-----:|-----:|-----:|-----:|-----:|-----:|
| random            | 511 | 1895 | 2629 | 1145 | 1272 | 1147 |
| sorted            | 11 | 12 | 420 | 119 | 227 | 362 |
| reversed          | 22 | 19 | 686 | 125 | 158 | 541 |
| few-unique (16)   | 71 | 779 | 1354 | 441 | 716 | 1162 |
| struct by key     | 808 | - | 5225 | 1572 | 1599 | - |

Reading: `sort` beats std::sort 2-3x on random ints (branchless partition) and 1.6-2x on the struct; sorted/reversed are one pass. `stable_sort` is the weak one: 1.2-1.6x slower than std::stable_sort on random, 1.4x on few-unique.

## 2. Sorting in the compilers

| site | sorts what | how often / size |
|---|---|---|
| `src/typecheck_calls.h:185` std::sort | same-name local fns of one scope (overload set) | per local-fn name lookup; 1-few items |
| `src/main.cpp:492` stable_sort | globals by import rank | once; #globals |
| `src/resolve.h:238` stable_sort | diagnostics by position | once; #errors |
| `src/native.h:37` stable_sort | packages by depth | once; #packages |
| `src/codegen.h:168` stable_sort | dylibs by first use | once; #dylibs |
| `src/runtime_inline.h:4751` qsort | runtime: os dir listing names | user programs, not the compiler |

None is on a hot path: all inputs are tens to hundreds of items. Whole compile of the goose-in-goose fixture (`test/goose_in_goose/main.goose`, 14 modules, 1.24 MB C out) takes 0.41 s wall; sort cost is below measurement (no perf/valgrind in WSL to attribute it, and not worth a rebuild). The Goose-written compiler (`test/goose_in_goose/*.goose`) calls no sort at all.

## 3. Odin hodgepodge sort

- PR https://github.com/odin-lang/Odin/pull/8618 by gingerBill, merged 2026-11-29 (+4592 lines). File `core/slice/hodgepodge_sort.odin`, 3083 lines; it replaces every sort in core:slice and core:sort.
- Algorithm: **stable, in place, no heap**, 16 KB stack buffer. Not pdqsort: a scandum-family hybrid. blitsort/quadsort/fluxsort code (Unlicense) for small sorts (sorting networks < 8, quad swap + parity merge <= 96), branchless bidirectional cross merge, rotation merges, Huang-Langston block merge; input analysis per quarter picks the route: Powersort run merging with Glidesort lazy runs, drop-merge sort for nearly sorted input, fluxsort stable partition (cube-root sample pivot) with IPS4o-like block distribution, **American flag radix sort for plain integers**, SSE shuffle-table partition for f32 and a SIMD bitonic network for 4-byte ints.
- License: Odin is zlib; the blitsort-derived parts are Unlicense (public domain). Both allow porting into Goose with attribution.
- Published numbers (PR, clang-cl, x86-64-v2, ns/item, 1M): u32 random hodgepodge 8.4 vs pdqsort 18.5, std::sort 52.7, std::stable_sort 47.3, qsort 81.4; f64 random 19.1 vs pdqsort 24.3; records {i64,i64} inline comparator random 28.0 vs pdqsort 47.5, std::sort 58.8, std::stable_sort 55.8; few-16 u32 0.6 vs pdqsort 3.2.
- Scaled to this machine by the std::sort ratio: hodgepodge would be roughly 1.5-2x faster than Goose `sort` on structs and random floats, ~3-5x on plain integers (radix), and 3-4x faster than Goose `stable_sort` while being stable without allocation. Not measured here (no Odin toolchain in WSL).
- Port effort: ~3000 lines of Odin, est. 2500-3500 Goose lines. Needs: generics with a comparator block (Goose has), a fixed stack buffer of T (Goose `T[..N]` fixed arrays, but N must be in elements: 16 KB / sizeof(T) needs a compile-time size_of), compile-time dispatch on "T is a plain integer/float with <" (Odin `$KIND` + `type_is_ordered`; Goose needs an equivalent `when`/trait check), clz/u128 or mulhi, bit sets, branchless select (`if` expression compiles to cmov, already used), SIMD shuffle (optional; drop it). Odin uses `#no_bounds_check`; Goose would rely on BCE or lose speed. It is three days old upstream: expect follow-up fixes.

## Recommendation

- Do not replace `sort` now. Goose `sort` is already a lean branchless pdqsort, 2-3x faster than std::sort here; hodgepodge's main extra win on unstable keys is the integer radix path, which is ~200 lines to add on its own (American flag sort for `sort(xs)` with T an integer and the default `<`).
- Replace `stable_sort` first, that is where hodgepodge pays: stable, no allocation (today's allocates n elements), and 3-4x faster per the PR. If that lands well, consider making `sort` an alias of it as Odin did (one instantiation per comparator), only if it is not slower than the current `sort` on random structs.
- Compiler: no. Neither compiler sorts anything big; nothing to gain.
- Measure first: (1) port only fluxsort's stable partition + quadsort's cross merge (the core, ~800 lines) as `stable_sort` and rerun `bench/research/sb.goose`; (2) bench the radix path for i64/u32 against current `sort`; (3) code size of one specialization (`goose build --stats`, C bytes per instantiation), since 3000 lines monomorphized per comparator hits Goose compile time and binary size; (4) stability + permutation property test on tie-heavy inputs.

## Result (2026-11-30, branch sort-hodgepodge)

Adopted: `stable_sort` is now fluxsort's stable partition over a merge-sort leaf. `sort` is unchanged: the radix path did not win, and `sort` as the stable algorithm is slower on random input (below).

How to read the numbers: the laptop had load 10-20 on 12 cores for the whole session, so every figure is 2-3x slower than section 1's and one cell can swing +-30%. They are CPU time (`clock()`), the best of 5 reps inside one run of `bench/research/sb.goose` / `sb.cpp`, then the least over 3 runs (1M) or 1 run (10M). The ratios in one row are what to read, not the absolute ms. "base" is the stdlib before this branch, built with the same compiler.

1M, ms:

| pattern | sort base | sort new | stable base | stable new | std::sort g++ | std::stable g++ | std::sort clang | std::stable clang | qsort |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| random | 70.4 | 74.5 | 217.9 | 99.4 | 163.2 | 241.4 | 189.8 | 139.5 | 420.0 |
| sorted | 1.2 | 1.3 | 1.3 | 1.3 | 27.1 | 57.8 | 27.6 | 78.3 | 102.1 |
| reversed | 2.3 | 2.8 | 2.4 | 2.4 | 18.9 | 65.4 | 11.3 | 80.2 | 122.6 |
| few-unique (16) | 12.6 | 11.7 | 120.1 | 24.5 | 46.8 | 123.7 | 69.9 | 164.8 | 244.6 |
| struct {key,a,b} by key | 131.9 | 119.0 | 321.2 | 205.3 | 199.4 | 326.7 | 195.5 | 305.6 | 616.4 |

10M, ms (one run of each program; "new" is the least of two):

| pattern | sort base | sort new | stable base | stable new | std::sort g++ | std::stable g++ | std::sort clang | std::stable clang | qsort |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| random | 910.1 | 981.4 | 3174.5 | 1145.8 | 2943.0 | 4455.3 | 1327.6 | 1112.8 | 2670.0 |
| sorted | 14.8 | 14.7 | 13.4 | 20.0 | 698.6 | 1112.2 | 623.0 | 670.3 | 1956.4 |
| reversed | 36.7 | 30.1 | 32.6 | 28.4 | 463.8 | 1343.7 | 155.3 | 647.5 | 1914.9 |
| few-unique (16) | 143.3 | 165.3 | 1424.5 | 324.6 | 994.0 | 2510.7 | 463.3 | 1570.7 | 1754.4 |
| struct {key,a,b} by key | 1586.0 | 1719.9 | 4898.7 | 943.5 | 2579.1 | 4497.5 | 3281.8 | 4260.8 | 8513.4 |

Reading, `stable_sort` against the old one: random 2.2x (1M) and 2.8x (10M) faster, few-unique 4.9x and 4.4x, struct by key 1.6x (1M; at 10M two runs gave 1.5x and 5x, the machine swung); sorted and reversed unchanged (one pass). It also beats `std::stable_sort` on random, few-unique and struct input, by 1.6-5x with g++ and 1.0-7x with clang (the one tie is 10M random against clang), and its random i64 time is under `std::sort`'s (g++ and clang). `sort` did not change, bar sharing instantiations (below); its columns differ by noise. Nearly sorted input (ascending with 1% random elements, 500k): 20-29 ms against 21-25 ms before, even, because a sample of 256 pairs sends such input to the merge sort whole. 24 to 5000 elements (400000 elements in all, sorted in arrays of that size): `stable_sort` of i64 takes 26-121 ns per element against 45-141 before, and no size is slower. A BWT's prefix-doubling rounds (bench/research/sb_bwt.goose, a comparator that loads what it compares, unsorted first round then nearly sorted ones): 1.3-1.6x faster than before at 100k and 300k, alphabets of 4 and 256, same checksum.

What the port is, and what it is not. Taken from hodgepodge (fluxsort/quadsort part): the stable partition that stores each element to both its places and lets the count pick the store, the partition of ranges equal to the pivot's maximum into a second partition, the cross merge (both ends at once, selection by index), the 8-in-a-row copies, merge sort leaf. Not taken, and why:

- The fixed 16 KB scratch (no allocation). A 512-element scratch needs the block partition (collect each side in blocks, put the blocks in order along the cycles of their permutation, ~60 lines) for every range over 512: it costs 5.5 ns per element per level against 2.3 for the buffered partition, and the whole sort was 1.3x faster than the old one on 500k random i64, against 2.6x with a scratch of n (4096: 1.4x, 65536: 1.7x). I wrote and measured it and dropped it: `stable_sort` keeps the one temporary of `xs.len` elements on a data stack that the old one had, so memory is as before, and 60 lines and the block permutation are gone. The lifetime check also made the small scratch awkward: the fallback needed a third scratch whose elements may not be stored into `xs` (§9.2). Allocation-free `stable_sort` remains possible; it costs 1.3x against 2.6x.
- Sorting networks and quad swaps: a parity-merge sort of 8 elements measured slower (15-20 ns per element) than insertion sort of blocks of 8 (12-14), so insertion stays; blocks of 32 beat blocks of 8 on random input (40 against 55 ms at 500k) and on nearly sorted input.
- The input analysis (quarters, drop-merge, Powersort, rotation merges, block merge, SIMD): the sample of 256 pairs is the only analysis kept, for input that is mostly in order. Each of the others is hundreds of lines and generated C per instantiation, and the cases they win are not the common ones.
- The integer radix path for `sort`: an American flag sort in place for i8..u64 with the default `<` (about 70 lines) measured 1.2-1.5x faster up to 200k random i64 elements, 1.3x on 17-bit keys at 1M, but 1.4x slower at 1M and 1.2x slower at 4M random 63-bit keys (the in-place cycle is a chain of dependent loads and misses the cache) and 1.9x slower on few-unique input. With an out-of-place first pass it would need an n-element scratch, which `sort` does not have. Dropped.
- `sort` as the stable algorithm (what Odin did): `stable_sort` costs 1.2-1.6x `sort` on random i64 and 1.7-2x on random structs here (the tables above), so `sort` stays pdqsort.

Compile-time cost, one program that instantiates `sort` and `stable_sort` for three element types (`bench/research/sort_compile.goose`, `bench/compile_cost.py --prog`, CPU seconds, least of 5 for Goose, of 3 for gcc -O2):

| | goose to C | C lines | gcc -O2 |
|---|---:|---:|---:|
| before (old sort, stable_sort) | 0.32-0.34 s | 7618 | 3.1-3.6 s |
| after | 0.23-0.27 s | 7410 | 3.8-4.0 s |

The first version of the new code cost 11043 C lines and 8.2 s of gcc: the helpers took the comparator as a block, `{ a, b => F(a, b) }`, and each call site with its own block is its own instantiation. Passing `F` itself on (`sort_pivot(v, F)`) shares one instantiation per comparator, cut `sort`'s own helpers by the same sharing, and brought the whole to fewer C lines than before.

Verification: `test/stdlib/stdlib_sort.goose` has a property test over random sizes 0..100000 and key spans from 2 values to 2^62, in four orders (random, ascending, descending, ascending with a tenth shuffled): the result of `stable_sort` is a permutation, in order, and equal keys keep their input order; `sort` and `stable_sort` of plain keys agree. The random-comparator check now also runs 70000 elements. The whole suite (`python3 test/run_tests.py -j 4`, 3210 s on the loaded machine): everything passes except two checks of the group "native builds, packages and runtime I/O" that have nothing to do with sorting: the concurrent `goose fetch` of the git-packages test timed out after its 60 s (raised as a runner exception), and "runtime io" found mode 777 where it expected 600 after `write_file_atomic` (the worktree was on a Windows-mounted filesystem). Neither touches sorting (runtime io is the check that may flake under load); neither was rerun.

## Sources
- https://github.com/odin-lang/Odin/pull/8618
- https://github.com/odin-lang/Odin/blob/master/core/slice/hodgepodge_sort.odin
- https://github.com/odin-lang/Odin/blob/master/LICENSE
- https://github.com/scandum/blitsort , https://github.com/scandum/fluxsort , https://github.com/scandum/quadsort
- https://github.com/orlp/glidesort , https://arxiv.org/abs/1805.04154 (Powersort)
