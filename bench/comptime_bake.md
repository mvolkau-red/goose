# A table baked by `#run` against one printed as Goose literals

2026-12-01. The same table two ways (`bench/comptime_bake/`, driven by `bench/comptime_bake.py`):

- baked: `let T = #run table(1000000);` The generator's program returns a `u32[>..]`, and the
  compiler writes its bytes into the C as static data (docs/goose_spec.md 11.4).
- literal: `#insert #run literal_table("T", 1000000);` The generator prints `let T: u32[1000000] = [...]`
  and the compiler parses it again. The 10K-entry struct table is the same two ways (`Rec { id, a, b }`).

CPU seconds (user + system) of `goose -o x.c prog.goose`, at `-O2`: *cold* with an empty cache, so the generator is
compiled, run and its result kept; *kept* with the result in the cache; then `gcc -O2 -c` on the C. The machine
was shared and loaded (load average 20-35), so read the ratios, not the seconds.

| table | cold s | kept s | C size | gcc -O2 s |
|---|---:|---:|---:|---:|
| 1M `u32`, baked | 0.30 | 0.23 | 14.5 MB | 1.6 |
| 1M `u32`, literal | 2.78 | 2.12 | 34.7 MB | not done in 10 CPU minutes (ended at 1.5 GB) |
| 10K `Rec`, baked | 0.27 | 0.13 | 0.6 MB | 0.5 |
| 10K `Rec`, literal | 0.72 | 0.42 | 1.3 MB | 118 |

What it shows:

- Goose's own time is 9 times less for the million `u32` and 3 times less for the 10K structs, with the result kept
  or not: nothing is printed, tokenized, parsed, typechecked or compiled as code. A cold run costs 0.1 s
  more than a kept one: TinyCC compiles the generator, which the two ways have in common.
- The large cost of a literal is the C compiler's. An array literal is code (one initialization per element), and
  gcc -O2 takes minutes and gigabytes for it; baked data is a `static const uint8_t` list, which gcc takes in about
  a second and a half for 4 MB.
- The C is 2.4 times smaller for the 1M table, and 2.2 times for the structs (a list of byte values against an
  initialization of each element).

A program without `#run` pays nothing: the new code runs only at a `#`. `bench/compile_cost.py` on the self-hosted
compiler (min of 15 runs, the same loaded machine, base is the commit before this change): goose 0.68 s and 0.69 s
before, 0.60 s and 0.66 s after; 29845 C lines before and 29846 after (the declaration of one more runtime function).
