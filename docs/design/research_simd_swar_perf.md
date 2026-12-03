# SIMD, SWAR, Hardware Sympathy, and World-Class Hash Tables for Goose

Research note, 2026-12-03. Builds on [research_simd_parallel.md](research_simd_parallel.md),
[research_lemire.md](research_lemire.md), [research_dictionary.md](research_dictionary.md),
[dictionary_layouts.md](dictionary_layouts.md), and [soa_structs.md](soa_structs.md).

Scope: how to capture the remaining order-of-magnitude hardware performance in Goose — across
vectorization, SWAR bit-parallelism, hash tables, fused dataflow, prefetching, and cache-line
alignment — without turning Goose into an intrinsics soup or violating its flat-memory,
zero-allocation-surprise design.

---

## 1. Executive Summary

Goose's existing design already delivers ~80% of the structural foundation that C++ and Rust
libraries spend thousands of lines fighting the language to emulate:

| Foundation | Already in Goose | What it unlocks |
|---|---|---|
| Contiguous flat regions + `soa struct` | `soa struct` splits columns in one growable region (`src/runtime/runtime_impl.h` `gs_cols_place`) with 4K-alias stagger and one shared `.len` | Cache-compact metadata arrays (control bytes, tags, bit-planes) without `root struct` restrictions or separate heap allocations |
| Separated-tag `dictionary` + zero-size `empty` | `stdlib/dictionary.goose` (`soa struct dictionary_slot { sealed tag: u32, kv }`) + zero-size `empty` (12 B/slot set) | Ready-made two-column substrate for SIMD/SWAR 1-byte control-group probing (SwissTable / Boost / SWAR-RH) |
| Bit-masks & word primitives | `stdlib/bits.goose`, `bool as i64`, `retain` write-then-advance, `popcount`/`clz`/`ctz`/`mul_hi`/`mul_wide`/`load_le64`/`load_le32` | Stage-1 classify-to-bitmask + `ctz` walks and 8-byte SWAR kernels in pure Goose |
| Free top-of-stack overrun room | A topmost growable owns reserved virtual address space up to the guard page | Vector-width tail loads/writes without per-iteration scalar epilogues or caller-supplied 64 B input padding |
| Runtime SIMD dispatch + `simd for` / `par for` | `simd fn` (`GS_SIMD` AVX2/AVX-512 `cpuid` dispatch), `GS_IVDEP`, `GS_VEC`, `mul_add`, `gs_scan_any` (SSE2/SSSE3/NEON) | Auto-vectorized loops and ISA-specialized kernels without forcing `-march=native` |
| Z3 bitvector contract prover | `src/z3prove.h` (`goose check -O0 --contracts-report`) models exact wraparound bitvectors and shift masking | Mechanically proves loop-free SWAR bit-tricks bug-free (and refutes cross-lane borrow bugs with counterexamples) |

### Where peak performance is still left on the floor

1. **ISA baseline (`src/build.h:59`) compiles with plain `-O2` (x86-64-v1: SSE2 only).** Every
   `popcount` call emits a software bit-count loop or libgcc call instead of one `popcnt`
   instruction; `ctz`/`clz` emit `bsf`/`bsr` with zero-check branches instead of `tzcnt`/`lzcnt`;
   SSSE3 `pshufb` and SSE4.2 are off globally. Worse, `simd fn` multi-versioning (`runtime.h:328`)
   is gated on `defined(__clang__)`, so GCC builds — the default on Linux — silently drop to
   `GS_SIMD 0` (baseline scalar/SSE2 only).
2. **Dictionary probing is still scalar 4-byte linear probing at 2/3 load.** Moving `tag: u32` to
   its own `soa` column already sped up misses by 1.6–3x (`dictionary_layouts.md`), but each probe
   still inspects one 4-byte tag per step and caps load at 66.7%. Upgrading to 1-byte control
   metadata cuts metadata bandwidth 4x (16 slots per SSE2 register / 64 slots per cache line),
   lifts load factor to 87.5% (SwissTable / Boost) or >90% (SWAR Robin Hood), and matches 8–16
   slots per probe in 1–3 instructions.
3. **Byte classification is exposed as find-next (`find_any`), not block-to-bitmask.** Measuring
   `find_any` on JSON strings (`research_lemire.md` §2) proved it *slower* than a byte loop when
   delimiters are ~50 bytes apart (3125 vs 2773 ns/KB): per-token call setup eats the SIMD win.
   The runtime already owns the SSSE3 `pshufb` / NEON `vqtbl1q_u8` tables inside `gs_scan_any`;
   it only needs a 64-byte `byte_mask64` entry point feeding `bits` / `ctz`.
4. **Loop reductions and `par for` BCE are incomplete.** `par for` / `simd for` still reject
   integer/bitwise reductions, and `par for` at 1 thread loses up to 1.5x (`research_simd_parallel.md`
   §5) because the outlined thunk loses the caller's bounds facts, keeping `GS_IDX` checks that
   block vectorization.
5. **64-byte alignment and software prefetching are absent where they actually pay.**
   `gs_cols_place` (`runtime_impl.h:731`) rounds `rows` to multiples of 16 (`& ~15`), which gives
   only 16-byte alignment for 1-byte columns (such as hash-table control bytes), not 64-byte
   cache-line alignment. Meanwhile, hash-table lookups and graph/tree traversals have no
   `prefetch_read` hint to overlap control-group matching with the dependent slot cache miss.
6. **SWAR bit-parallelism has no reusable stdlib/comptime layer.** Goose has `load_le64` and Z3
   proofs, yet writing non-power-of-two packed fields, lane comparisons, or sublane metadata still
   means hand-crafting error-prone masks.

---

## 2. Daniel Lemire's Performance Playbook Distilled into Goose Patterns

Across `simdjson`, `simdutf`, `fast_float`, `CRoaring`, `streamvbyte`, and `ada`, Lemire's 5–20x
speedups do not come from isolated intrinsics. They come from six repeatable architectural patterns,
nearly all of which map cleanly onto Goose:

### Pattern 1: Branchless Stage-1 Classify-to-Bitmask + `ctz` Walk

In `simdjson` (Langdale & Lemire, VLDB Journal 2019), parsing splits into:
- **Stage 1 (data-parallel, zero data-dependent branches):** load 64 bytes, classify every byte in
  parallel into 64-bit masks (`quotes`, `backslashes`, `structurals`, `whitespace`), compute string
  interiors via carry-less prefix-XOR (`pclmulqdq` or log-step shift-XOR), and emit a dense `u32`
  structural index.
- **Stage 2 (tight state machine over the index):** branch only on actual tokens, never per byte.

**Key micro-detail from `simdjson` §3.1.4 (unconditional 8-index extraction):** a naive
`while mask != 0 { out.push(base + ctz(mask)); mask &= mask - 1; }` suffers one unpredictable
branch misprediction per 64-byte block (the loop exit count varies). `simdjson` unrolls 8
unconditional `tzcnt` + `blsr` writes into a flat buffer and advances the write cursor by
`popcount(mask)`, falling back to a loop only when `popcount(mask) > 8`. Overwriting up to 7
slack slots eliminates the loop-exit mispredict entirely.

**Goose fit:**
- Goose's `bits::mask` (`stdlib/bits.goose`) is already this bitmask representation, and
  `stdlib/json.goose` already parses into a flat `Node[>..]` tape.
- Goose's **top-of-stack overrun room** makes unconditional 8-slot index extraction safe without
  caller-managed padding buffers: a topmost `u32[>..]` owns reserved pages above `.len`.
- Adding one 60-line runtime helper `gs_byte_mask64(const uint8_t *p, const gs_byteset *set) -> u64`
  (reusing `gs_scan_any`'s existing SSE2/SSSE3/NEON `gs_bsm_tables`) lets `json.goose` and
  `csv.goose` classify 64 bytes per call instead of paying call overhead every ~50-byte token.

### Pattern 2: Vectorized Nibble Lookup Tables (`pshufb` / `vqtbl1q_u8`)

Checking membership in 6–10 character classes (JSON structurals + whitespace, UTF-8 byte classes,
base64 alphabets, URL percent-encoding sets) with scalar compares takes 10+ compares/ORs per byte.
Muła & Lemire's two-nibble `vpshufb` trick uses two 16-byte tables indexed by `byte & 0x0F` and
`byte >> 4` and combines them with bitwise `AND`: two lookups classify up to **8 independent
character classes simultaneously** (one bit per class in the resulting byte).

**Goose fit:** `src/runtime/runtime_impl.h:1562` (`gs_bsm_tables`) *already implements this exact
3-table algorithm* on both SSSE3 (`_mm_shuffle_epi8`) and NEON (`vqtbl1q_u8`), supporting all 256
byte values. Rather than exposing raw `_mm_shuffle_epi8` in user Goose code, expose a small,
portable primitive (`byte_mask64` for `ByteSet`, and optionally a 16-byte LUT lookup for codecs)
in `runtime_ext.h` / `stdlib/bits.goose`.

### Pattern 3: SWAR as the Portable First-Class Kernel (Not an Afterthought)

In `fast_float` (`parse_eight_digits_unrolled`: 8 ASCII digits parsed with 3 multiplies and no
branches) and `simdutf`'s scalar fallbacks, 64-bit SWAR delivers 3–6x over byte loops on every
architecture (including WASM, TinyCC, and older x86/ARM) using only `load_le64` + integer ALU ops.

**Goose fit:** `stdlib/std.goose:217` now has `load_le64`/`load_le32` (one unaligned `memcpy`
load). Remaining friction noted in `research_lemire.md` Result (#5): `load_le64` still keeps two
asserts per word inside loops where BCE cannot prove `i <= s.len - 8` (costing ~3x vs C SWAR).
Extending BCE (or Z3) to eliminate `i + K <= s.len` under `while i + K <= s.len` immediately closes
the remaining SWAR gap across UTF-8 validation, `parse_int`, and hashing.

### Pattern 4: Padding & Overrun Safety by Construction

`simdjson` requires callers to allocate `SIMDJSON_PADDING` (64 bytes) past every input buffer so
aligned/unaligned 32- or 64-byte vector loads never cross into an unmapped page. `simdutf` uses
overlapping tail loads (`p + n - 16`, just as Goose's `gs_scan_any` already does at
`runtime_impl.h:1599`).

**Goose fit:** Goose uniquely guarantees that any topmost resizable array (`T[>..]` / `T[>..<]`)
has uncommitted-but-reserved virtual memory above `.len` up to the guard gap. For **reads** of
arbitrary `u8[:]` slices (which might point into a fixed buffer or slice end near a page boundary),
keep the overlapping-tail pattern (`n >= 16` -> final load at `n - 16`, masked). For **writes**
into a topmost output array (compress, stage-1 index extraction), Goose can write one vector/batch
past `.len` and commit `.len = w` once at loop exit — zero per-iteration capacity checks, zero
scalar tail branches.

### Pattern 5: One-Time Runtime ISA Dispatch & Compiler-Enforced Isolation

Both `simdjson` (`doc/implementation-selection.md`, `HACKING.md`) and Google Highway
(`g3doc/quick_reference.md`) converge on the same rules:
1. Compile the base binary for a conservative baseline so non-dispatched code never emits illegal
   instructions.
2. Compile specialized kernels with per-function target attributes (`__attribute__((target(...)))`),
   never passing wide vector values across the dispatch boundary (ABI mismatch).
3. Detect CPU features **once** via `cpuid` + `xgetbv` (verifying OS XCR0 saves YMM/ZMM state),
   cache the choice in a relaxed atomic or function pointer, and amortize dispatch over a whole
   block/buffer rather than a single short call.
4. Measure wider ISAs — never assume wider is faster. (`simdjson` explicitly disabled 256-bit LASX
   on Loongson 3A6000 because bitmask extraction to GPRs made 256-bit 5–14% slower than 128-bit;
   on x86-64, AVX-512 downclocking on older Intel parts requires benchmarking against AVX2.)

**Goose fit:** `src/runtime/runtime.h:328-385` already implements `gs_simd_detect()` (with XCR0
checking!) and relaxed-atomic caching in `gs_simd_level()`. Its only major bug is gating
`GS_SIMD` on `defined(__clang__)` — GCC 9+ supports the exact same `__attribute__((target(...)))`
and inline `cpuid`/`xgetbv` (or `__builtin_cpu_supports`). Enabling GCC gives every Linux `goose
build` user AVX2/AVX-512 `simd fn` dispatch immediately.

### Pattern 6: Batching Out-of-Cache Accesses + Oracle-Backed Measurement

Lemire's 2018 cache studies ("For greater speed, try batching your out-of-cache data accesses",
"Is software prefetching useful?") show two disciplined rules:
1. **Batching beats naïve software prefetching:** computing a batch of hash indices into a small
   L1 buffer and then probing them in a tight second loop lets the CPU's out-of-order engine issue
   8–12 independent DRAM loads in parallel (Memory-Level Parallelism, MLP), dropping random lookup
   cost from ~46 cycles to ~32 cycles and halving cache-miss stalls — often beating hand-placed
   `__builtin_prefetch`.
2. **Keep the simple algorithm as a test oracle** (Goose already did this for Eisel-Lemire float
   parsing, Schubfach float formatting, and `valid_utf8`), and report best-of-N + variance +
   instructions/byte under controlled load.

---

## 3. World-Class Hash Tables (`dictionary` & `set`)

### 3.1 Where Goose's `dictionary` Stands Today

`stdlib/dictionary.goose` (231 lines) is already far ahead of chained tables like
`std::unordered_map` (3–10x faster, zero heap allocations, no tombstones, in-place growth):

```goose
struct dictionary_entry<K, V> { key: K, val: V }
soa struct dictionary_slot<K, V> { sealed tag: u32, kv: dictionary_entry<K, V> }
struct dictionary<K, V> { count: i64 = 0, slots: dictionary_slot<K, V>[>..<] = [] }
```

Its measured strengths and bottlenecks (`dictionary_layouts.md`, `soa_structs.md` Result):
- **Strong:** misses are already 1.6–3x faster than AoS; `dictionary<u64, empty>` is 12 B/slot
  and within 1.06x of a hand-rolled 8 B table at 1M; backward-shift deletion never accumulates
  tombstones; `dict_grow` grows **in place** on one data stack without a 2x peak memory spike.
- **Left on the floor:**
  1. **4 bytes of metadata per slot (`u32 tag`) instead of 1 byte:** only 16 tags fit per 64 B
     cache line (vs 64 in SwissTable), and probing checks 1 tag per loop iteration instead of 8–16
     in parallel.
  2. **66.7% max load factor (`2/3`):** at 1M `u64 -> u64` entries, capacity is 2^21 slots (42 B/entry
     effective). At 87.5% load (`7/8`), 1M entries fit in 2^20.2 -> same power-of-two breakpoint
     shifts by +31% more entries before doubling (cutting memory up to 2x near doubling boundaries,
     e.g., 700K–900K entries stay in 2^20 instead of 2^21!).
  3. **No slot prefetch during probe:** when a tag matches, the `kv` cache line miss is purely
     serialized behind the tag loop.

### 3.2 Comparing the Four S-Tier Designs for Goose

All four modern S-tier open-addressing designs separate compact 1-byte metadata from payload slots,
but solve deletion, overflow, and probing differently:

| Design | Metadata / group | Parallelism | Max load | Deletion / tombstones | Rehash / growth | Fit for Goose |
|---|---|---|---|---|---|---|
| **SwissTable** (Kulukundis CppCon 2017; Abseil, Rust `hashbrown`, Go 1.24+) | 1 B/slot (`0x80` empty, `0xFE` deleted, `0x00..0x7F` 7-bit H2, `0xFF` sentinel); 16-byte group (8-byte SWAR fallback) | SSE2 (`cmpeq`+`movemask`) / NEON / 8-byte SWAR | **87.5%** (7/8) | `WasNeverFull` writes `kEmpty` when group had an empty slot; else `kDeleted` tombstone + `growth_left` same-size rehash | Rehashes into new array (or in-place rehash when clearing tombstones) | **High** — simplest SIMD match; minor complexity from mirror bytes + tombstones |
| **Boost `unordered_flat_map`** (López Muñoz 2022) | 16 B per **15-slot** aligned group: 15 reduced-hash bytes (`0`=empty, `1`=sentinel, `2..255`=H2) + **1 overflow byte** (`ofw` bit `h % 8`) | SSE2 / NEON / portable 64-bit bit-interleaved SWAR | **87.5%** (7/8) | **Zero tombstones!** Erase always writes `0`; `ofw` stays sticky until rehash (with load-cap backoff on stale overflow) | Aligned 15-slot groups (`15 * 2^k` slots) | **Very High** — aligned groups need **no mirror bytes**; zero tombstones; 7.99 bits of H2 |
| **Meta F14** (Bronson & Shi, Folly) | 16 B per **14-slot** chunk: 14 tags (`0`=empty) + 4-bit hosted count + 8-bit saturating `outboundOverflowCount` | SSE2 / NEON | **87.5%** (14/16 = 87.5% group utilization; ~85% effective) | **Zero tombstones** AND decrements overflow counter on erase (reclaims probe stop immediately) | Chunked 14-slot layout; double-hashing probe | **Medium** — chunked AoS or split layout is rigid (`14` baked into arithmetic; `soa_structs.md` measured non-power-of-2 grouping overhead) |
| **SWAR Robin Hood** (Eduardo Madrid & Scott Bruce, CppCon 2022 `IMnbytvHCjM`) | 1 B/slot (configurable): **sublane-packed `[hoisted_hash : 4 | PSL : 4]`** (or 3+5), `PSL=0` empty | **100% portable 64-bit SWAR** (8 slots/word, scales to SIMD); exact match + RH deadline in ~20 branchless ALU ops | **90–99.9%** (measured 99.9% in talk!) | **Zero tombstones:** backward shift until `PSL <= 1` (just like Goose today, preserving Goose's best churn property!) | Rehash, OR steal 1 hash bit to widen PSL without rehashing! | **High (unique fit)** — zero SIMD intrinsics required, zero tombstones, matches Goose's backward-shift model & Z3 verification |

> **Important correction / synthesis:** CppCon 2022's *"Implementing Understandable World Class
> Hash Tables in C++"* (`IMnbytvHCjM`) is **Eduardo Madrid & Scott Bruce's SWAR Robin Hood table**,
> while Google's **SwissTable** (`absl::flat_hash_map`) is Matt Kulukundis's CppCon 2017 talk
> (*"Designing a Fast, Efficient, Cache-friendly Hash Table, Step by Step"*, `ncHmEUmJZf4`). Both
> converge on the exact same hardware principle — pack 1-byte metadata apart from keys/values and
> test 8–16 slots per cycle with zero branches — and comparing them directly yields the cleanest
> upgrade path for Goose.

### 3.3 Concrete SwissTable Upgrade Design on Top of Goose's `soa struct`

Goose's `dictionary.goose` can evolve into a SwissTable-class container **without changing its
public API or becoming a `root struct`**, keeping `dictionary<K, V>` as an ordinary value-returning
struct field:

#### Layout (2-column `soa struct` + 1-byte control column)

```goose
struct dictionary_entry<K, V> { key: K, val: V }
soa struct swiss_slot<K, V> { sealed ctrl: u8, kv: dictionary_entry<K, V> }
struct dictionary<K, V> {
    count: i64 = 0,
    growth_left: i64 = 0,               // empty slots remaining before rehash/grow
    slots: swiss_slot<K, V>[>..<] = [], // len = cap + 16 (cap is power of 2, >= 16; last 16 bytes mirror ctrl[0..16])
}
```

Why `len = cap + 16` (or `cap` with aligned 16-slot groups)?
- **Option A — Abseil-style unaligned 16-byte window (`len = cap + 16`):** probing can start at
  *any* slot `h1 & mask`, reading 16 consecutive control bytes `ctrl[pos .. pos+16]` with one
  unaligned load. To avoid wraparound checks, `ctrl[cap .. cap+15]` mirrors `ctrl[0 .. 15]` (with
  `ctrl[cap] = kSentinel` if iterating via sentinel). Every write to `ctrl[i]` for `i < 16` also
  writes `ctrl[i + cap]` (branchless: `ctrl[((i - 16) & mask) + 16]` or a simple `if i < 16`).
  *Cost in `soa struct`:* 16 extra unused `kv` slots at the tail (for `u64->u64`, 256 bytes once
  per table — negligible above 64 entries).
- **Option B — Aligned 16-byte groups (no mirror bytes, Go/Boost style):** probe at group-aligned
  offsets `(h1 & mask) & ~15` (i.e. `group_idx * 16`). Every 16-byte load is **naturally 16-byte
  aligned**, never wraps across the end of the array, and needs **zero mirror bytes** and **zero
  extra `kv` slots**! With triangular group probing (`group = (group + step) & group_mask; step += 1`),
  every group is visited in a permutation of `0 .. num_groups - 1` (since `k*(k+1)/2 mod 2^m` is a
  bijection on `Z / 2^m Z`!).
  - **Winner for Goose: Option B (aligned 16-byte groups).** Why?
    1. Eliminates mirror-byte bookkeeping on every insert/erase and eliminates 16 wasted `kv` slots
       in small tables.
    2. Guarantees every control-group load sits inside a single 64-byte cache line (zero cache-line
       splits on metadata loads — in Abseil's unaligned scheme, 15/64 ≈ 23% of group loads cross a
       64 B cache line boundary!).
    3. Simplifies `WasNeverFull` tombstone-free deletion to a **single group check**: if the group
       containing `i` currently has *any* `kEmpty` byte (`ctrl_empty_mask(g) != 0`), then no probe
       ever overflowed this aligned group — so erasing `i` writes `kEmpty` directly and increments
       `growth_left`! (Unaligned SwissTable needs *two* group loads, `index` and `index - 16`,
       counting consecutive non-empties on both sides; aligned groups need only **one**!)

#### Control byte encoding (Abseil's SSE2/SWAR-optimal encoding)

| State | Binary | Hex | Signed `i8` | Why this exact bit pattern |
|---|---|---|---|---|
| `EMPTY` | `1000_0000` | `0x80` | `-128` | Only byte where `psignb(c, c)` keeps MSB=1 (SSSE3), and `(c & ~(c << 6)) & 0x80` is 1 in SWAR |
| `DELETED` | `1111_1110` | `0xFE` | `-2` | Sign bit=1 (never matches 7-bit H2); `(c & ~(c << 7)) & 0x80` catches both EMPTY and DELETED in 1 op |
| `FULL(h2)` | `0hhh_hhhh` | `0x00..0x7F` | `0..127` | 7 bits of hash (`(h >> 57) as u8`, or `(h & 0x7F)` if H1 uses top bits) -> 1/128 false-positive rate |

#### Group matching primitive: 16-byte SSE2/NEON + 8-byte SWAR fallback

Instead of exposing raw vector intrinsics in `dictionary.goose`, expose **three tiny, pure
runtime primitives** in `src/runtime/runtime_ext.h` (total ~45 lines of C):

```c
/* Match 16 control bytes at p against byte needle -> 16-bit mask (bit k = lane k matched). */
static inline uint32_t gs_match_byte16(const uint8_t *p, uint8_t needle) {
#if defined(__SSE2__) || (defined(_MSC_VER) && defined(_M_X64))
    __m128i g = _mm_loadu_si128((const __m128i *)p);
    return (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8((char)needle)));
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint8x16_t g = vld1q_u8(p);
    uint8x16_t eq = vceqq_u8(g, vdupq_n_u8(needle));
    /* Pack 16 byte masks into 16 bits via pairwise add with bit weights {1,2,4,8,16,32,64,128}. */
    static const uint8_t bits[16] = {1,2,4,8,16,32,64,128, 1,2,4,8,16,32,64,128};
    uint8x16_t m = vandq_u8(eq, vld1q_u8(bits));
    uint8x8_t lo = vget_low_u8(m), hi = vget_high_u8(m);
    return (uint32_t)vaddv_u8(lo) | ((uint32_t)vaddv_u8(hi) << 8);
#else
    /* Portable exact SWAR (Knuth TAOCP 4A / Eduardo Madrid equals: ZERO false positives). */
    uint64_t w0, w1;
    memcpy(&w0, p, 8); memcpy(&w1, p + 8, 8);
    const uint64_t L = 0x0101010101010101ULL, H = 0x8080808080808080ULL;
    uint64_t b = L * needle;
    uint64_t d0 = w0 ^ b, m0 = H & ~(d0 | ((d0 | H) - L));
    uint64_t d1 = w1 ^ b, m1 = H & ~(d1 | ((d1 | H) - L));
    /* Compress 8 MSB bits into low byte via magic multiply (1 cycle on x86/ARM64): */
    uint32_t r0 = (uint32_t)(((m0 >> 7) * 0x0102040810204080ULL) >> 56);
    uint32_t r1 = (uint32_t)(((m1 >> 7) * 0x0102040810204080ULL) >> 56);
    return r0 | (r1 << 8);
#endif
}
```

And two companion 10-line helpers:
- `gs_match_empty16(p)` — matches `0x80` (on SSSE3: `_mm_movemask_epi8(_mm_sign_epi8(g, g))`,
  else `gs_match_byte16(p, 0x80)`).
- `gs_match_empty_or_deleted16(p)` — returns bitmask of lanes with `ctrl >= 0x80` (all non-full
  slots: in SSE2, `_mm_movemask_epi8(g)` is **one single instruction** because both `EMPTY` and
  `DELETED` have bit 7 = 1 and all `FULL` bytes have bit 7 = 0! For aligned groups without
  sentinel, `movemask(g)` finds every insertable slot in 1 instruction!).

#### Lookup loop in Goose (reads like pseudocode)

```goose
fn swiss_find<K, V, F>(d: dictionary<K, V>&, h: u64) -> i64 {
    if d.count == 0 { return -1; }
    let gmask = (d.slots.len >> 4) - 1;          // number of 16-slot groups - 1
    let h2 = (h >> 57) as u8;                    // top 7 bits, bit 7 == 0
    var g = ((h as i64) & gmask);                // group index
    var step = 0;
    loop {
        let base = g << 4;
        prefetch_read(&d.slots.kv[base]);        // overlap slot cache miss with tag compare
        var m = match_byte16(d.slots.ctrl, base, h2);
        while m != 0 {
            let idx = base + ctz(m as u64);
            if F(d.slots.kv[idx].key) { return idx; }
            m &= m - 1;
        }
        if match_empty16(d.slots.ctrl, base) != 0 { return -1; }
        step += 1;
        g = (g + step) & gmask;                  // triangular probing: visits every group
    }
}
```

#### Solving Goose's In-Place Growth Constraint

Goose's current `dictionary` grows **in place** without a temporary allocation (`dict_grow` walks
cyclically from an empty slot, which works because linear probing is contiguous and the `u32 tag`
stores 31 hash bits). With 1-byte H2 tags, `dict_grow` cannot reconstruct the full group index from
`ctrl` alone, so rehash must call `key.hash()` (just as `dictionary.goose:98` already does above
2^31 slots) — **which is fine for `insert`/`get`/`remove`,** with one nuance:
- **In-place rehash (`same-size` or `2x` growth without a second buffer):** Abseil's
  `DropDeletesWithoutResize` / in-place cycle-chasing rehash works on **one** array! Mark every
  `FULL` byte as `DELETED`, then walk `i = 0..old_cap`: whenever `ctrl[i] == DELETED`, extract
  `kv[i]`, compute its new home group `g`, find an `EMPTY` slot `j`: if `j` is in the same group
  as `i`, write `ctrl[i] = h2` and move on; if `ctrl[j] == EMPTY`, move `kv[i]` to `j` and set
  `ctrl[i] = EMPTY`; if `ctrl[j] == DELETED` (still holds an unmoved entry), swap `kv[i]` and
  `kv[j]`, write `ctrl[j] = h2`, and continue placing the evicted entry!
  - **Result:** Goose preserves its **zero-heap-allocation, zero-2x-peak-memory in-place growth**!
  - **Caveat for `find_hashed` / `get_or_insert_hashed`:** callers using caller-computed hashes
    cannot rehash from `key.hash()`. Keep either the current `u32 tag` table for `*_hashed` (or
    `ordered_dictionary`, which already stores `tag: u32` in `meta`), or make `swiss_dictionary`
    the default `dictionary` and keep `hashed_dictionary` / `ordered_dictionary` for caller-hashed
    interning.

#### Tombstone-Free Alternative: Boost `unordered_flat_map`'s Overflow Byte

If profiling shows heavy insert+delete churn causing same-size rehashes in SwissTable, switching
the 16th byte of each aligned 16-byte group from a 16th slot to Boost's **overflow byte** (`ofw`)
eliminates tombstones completely:
- Each 16-byte group holds 15 H2 bytes (`0`=empty, `1..255` -> `2..255` with `0->8, 1->9` so
  `h2 % 8 == h % 8`) plus 1 `ofw` byte.
- On overflow out of a full group, set `ofw |= 1 << (h & 7)`.
- On miss, stop immediately if `(ofw & (1 << (h & 7))) == 0` — **even if the group is 100% full**!
  That cuts miss probe length at 87.5% load because 7 out of 8 hashes stop on the first group even
  when one unrelated hash overflowed it.
- On erase, simply write `ctrl[i] = 0` (no tombstones, ever).
- Trade-off: `cap = 15 * 2^k` (multiplication by 15 for `base = g * 15 = (g << 4) - g`, 1 extra
  `sub`), and `ofw` bits only clear on rehash.

#### Expected Gains vs Current `stdlib/dictionary.goose`

| Metric (1M entries, `u64->u64` / `str->u64`) | Current `soa` `dictionary` (`u32 tag`, 2/3 load) | SwissTable upgrade (aligned 16B `u8 ctrl`, 7/8 load) | Why |
|---|---|---|---|
| Metadata size per slot | 4 B (16 tags / cache line) | **1 B** (64 tags / cache line — **4x denser**) | Fits 4x more table metadata in L2/L3 |
| Bytes/entry at 1M (`u64->u64`) | ~42 B (2^21 slots × 20 B) | **~19–35 B** (2^20 slots × 17 B up to 917K entries; 2^21 above 917K -> ~35 B) | 7/8 load shifts doubling threshold +31%; 3 B/slot saved |
| Bytes/entry for set (`dictionary<u64, empty>`) | 12 B/slot (~25 B/entry) | **9 B/slot** (~10.3–18.8 B/entry) | Matches hand-rolled 8 B set within 12%! |
| Miss latency (1M) | 54 ns (u64) / 95 ns (str) | **~20–30 ns (u64) / ~40–55 ns (str)** (~1.8–2.5x faster) | 16 slots checked in 1 cache line + 3 SIMD ops; stops at 1st group ~85% of misses |
| Hit latency (1M, scattered) | 150 ns (u64) / 436 ns (str) | **~90–115 ns (u64) / ~300–350 ns (str)** (~1.3–1.5x faster) | `prefetch_read(&kv[base])` overlaps slot fetch with SIMD match; 1/128 false positive rate |
| Iteration (`each`) | 17.8 ns/entry (walks 4 B tags) | **~5–8 ns/entry** (walks 16 ctrl bytes at once via `movemask` + `ctz`) | Skips 16 empty slots in 2 instructions |

---

## 4. Eduardo Madrid's SWAR Techniques & Z3-Verified Bit-Parallel Kernels

### 4.1 The Tiered Cost Model and Philosophy

In CppCon 2019 (*"Using Integers as Arrays of Bitfields a.k.a. SWAR Techniques"*, `H-bm71KmYTE`),
CppCon 2022 (*"Implementing Understandable World Class Hash Tables in C++"*, `IMnbytvHCjM` with
Scott Bruce), and the open-source `thecppzoo/zoo` library (`inc/zoo/swar/SWAR.h`), Eduardo Madrid
argues that counting only comparisons or only cache misses misleads performance engineering. His
tiered instruction cost model (cycles on modern out-of-order CPUs):

| Tier | Operations | Typical cost | Design rule |
|---|---|---|---|
| 0 | Bitwise `&`, `|`, `^`, `~`, shifts | < 1 cycle (3–4/cycle ILP) | Spend 10–20 of these freely to eliminate 1 branch miss or 1 division |
| 1 | Integer `+`, `-` | ~1 cycle | Parallel across all SWAR lanes if carries/borrows are contained |
| 2 | Multiply `*`, predicted branch | 1–3 cycles | Broadcast a lane via `v * L`, compress MSBs via magic multiply |
| 3 | Mispredicted branch | 10–60 cycles | Replace data-dependent branches with `BooleanSWAR` masks |
| 4 | Integer `/`, `%` (runtime divisor) | 15–40 cycles | Ban from hot paths; avoid non-power-of-two lane counts on hot index math |
| 5 | L2/L3/DRAM cache miss | 12–150+ cycles | Pack metadata tightly (1 B or sub-byte lanes) so working sets stay in cache |

Madrid calls SWAR **"tactical / ad-hoc SIMD"**: it shines when lane widths are **non-standard**
(3-bit counters, 4-bit nibbles, 5-bit PSL + 3-bit hash sublanes, 7-bit flags) or when SIMD
registers/intrinsics are unavailable or would waste cycles moving bitmasks back to GPRs.

### 4.2 Core SWAR Algebra from `thecppzoo/zoo` (`SWAR.h`)

For a `u64` divided into `K = 64 / B` lanes of `B` bits (`B >= 2`, top `64 % B` padding bits kept
0, no straddling across words):
- `L` = LSB of every lane (`sum_{j=0}^{K-1} 1 << (j*B)`), e.g. `0x0101010101010101` for `B = 8`.
- `H` = MSB of every lane (`L << (B - 1)`), e.g. `0x8080808080808080` for `B = 8`.
- `LOW` = `H - L` (lower `B - 1` bits of every lane, never polluting top padding bits).

Six composable primitives cover ~90% of SWAR algorithms:

1. **Broadcast lane 0 to all lanes (1 multiply):**
   `broadcast(v) = v * L` (precondition: `v < (1 << B)`).
2. **`BooleanSWAR` representation:** the MSB of each lane holds the lane's boolean (`0` or `1`),
   all other bits `0`.
   - Logical `not`: `H ^ b` (flips only MSBs — never `~b`, which would corrupt non-MSB bits!).
   - Logical `and`/`or`/`xor`: plain `&`, `|`, `^`.
   - **`MSBtoLaneMask(b)`** (expand boolean MSB `10..0` to full lane mask `11..1` for branchless
     lane-wise `select`):
     ```goose
     let m = (b - (b >> (B - 1))) | b;      // 1000 -> (1000 - 0001) | 1000 = 1111; 0000 -> 0000
     let selected = (a & m) | (c & ~m);     // branchless lane-wise select(b, a, c)
     ```
   - Iterate matching lanes: `while b != 0 { let lane = ctz(b) / B; ...; b &= b - 1; }` (for
     power-of-two `B`, `ctz(b) >> log2(B)` — zero division).
3. **Exact lane-wise equality vs fast first-match (Knuth TAOCP 4A p. 152):**
   - **Fast first-match** (Abseil `GroupPortableImpl::Match`, `firstMatchingLane`):
     `d = a ^ b; mask = H & (d - L) & ~d;`
     *Hazard:* **has false positives in lanes above a zero lane!** When lane `j` is `0x00`, `0x00 - 0x01`
     borrows `1` from lane `j + 1`; if lane `j + 1` was `0x01`, `0x01 - 0x01 - borrow = 0xFF`, and
     `0xFF & ~0x01 & 0x80 = 0x80` — a spurious match! Safe *only* when you inspect just the lowest
     set bit (like `memchr`/`strlen`) or double-check every hit (like SwissTable).
   - **Exact all-lanes equality** (`zoo::swar::equals` — **zero false positives**):
     ```goose
     let d = a ^ b;
     let eq = H & ~(d | ((d | H) - L));
     ```
     Setting `| H` guarantees the lane's own MSB absorbs `- L`'s borrow when the lower `B - 1` bits
     are zero, isolating every lane completely. Cost: just 1 extra `|` and `~` vs the hazard form!
4. **Lane-wise unsigned `>=` (Knuth TAOCP 4A p. 152):**
   - **General full-width `a >= b`:**
     ```goose
     let z = (a | H) - (b & ~H);
     let lt = H & ~((a | ~b) & (~b | z) & (a | z));   // ~median(a, ~b, z)
     let ge = H ^ lt;
     ```
   - **Fast `MSB_off` `a >= b`** (when both operands are guaranteed to have MSB = 0 in every lane):
     ```goose
     let ge = H & ((H | a) - b);                      // 3 ops total for all K lanes!
     ```
5. **Sublanes (the key insight of Madrid & Bruce CppCon 2022):**
   Split each 8-bit lane into two sublanes: `[hoisted_hash : 4 | PSL : 4]` (or `3 + 5` for tables
   up to billions of entries).
   - Construct a **needle** for home offset 0: `PSL = [1, 2, 3, 4, 5, 6, 7, 8]` in the low nibbles,
     `hoisted_hash` broadcast in the high nibbles (`needle = base_psl | broadcast(h_hi << 4)`).
   - **Candidate matches across 8 slots:** `equals(haystack, needle)` — matches *both* exact PSL and
     hoisted hash bits at once, slashing false positives exponentially (each PSL bit *and* each
     hoisted hash bit cuts false key compares in half!).
   - **Robin Hood early-exit deadline across 8 slots:** mask out the high hash sublanes
     (`hay_psl = haystack & 0x0F0F0F0F0F0F0F0F`, `nee_psl = needle & 0x0F0F0F0F0F0F0F0F`). Because
     bit 7 of every byte is now guaranteed `0`, `greaterEqual_MSB_off(hay_psl, nee_psl)` checks in
     **3 instructions** whether any slot in the 8-slot block is richer than the needle (violating
     the Robin Hood invariant -> key is absent!).
   - **Unaligned start without losing half the SWAR width:** load two adjacent `u64` metadata words
     and shift-combine them branchlessly (`(w0 >> sh) | (w1 << (64 - sh))`, guarding `sh == 0`) so
     even the very first probe compares 8 full slots!
6. **Intra-lane shifts & lane-wise arithmetic:**
   - Shift right by `s` within lanes without cross-lane bleed: `(v & protective_mask) >> s`.
   - Carry-free lane addition: `((a & ~H) + (b & ~H)) ^ ((a ^ b) & H)`.
   - Saturating lane increment/add: detect saturated lanes with
     `full = v & (v >> 1) & ... & L` and add `L & ~full`.

### 4.3 Mechanically Proving SWAR Kernels Bug-Free with Goose's Z3 Tier

Hand-written SWAR tricks are notorious for off-by-one carry bugs (even `thecppzoo/zoo` hit a
subtle `1 << 32` UB bug in `PopcountLogic<6>`, PR #113!). Goose already has a decisive advantage
that C++ lacks: **`src/z3prove.h` proves arbitrary loop-free bitvector contracts at `-O0` in
hundreds of milliseconds** (`goose check -O0 --contracts-report`).

Because Z3 models Goose's exact fixed-width wrapping bitvectors and shift masking, a free lane
index parameter `k` replaces quantifiers:

```goose
// Exact 8-byte equality (TAOCP 4A / zoo::swar::equals) — PROVEN for all a, b, k < 8:
fn swar_eq8(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    ensures ((result >> (8 * k + 7)) & 1) ==
            (if ((a >> (8 * k)) & 0xFF) == ((b >> (8 * k)) & 0xFF) { 1 } else { 0 })
{
    let L: u64 = 0x0101010101010101;
    let H: u64 = 0x8080808080808080;
    let d = a ^ b;
    return H & ~(d | ((d | H) - L));
}

// Fast MSB-off unsigned >= across 8 lanes — PROVEN for all MSB-clear a, b, k < 8:
fn swar_ge8_msb_off(a: u64, b: u64, k: u64) -> u64
    requires k < 8
    requires (a & 0x8080808080808080) == 0
    requires (b & 0x8080808080808080) == 0
    ensures ((result >> (8 * k + 7)) & 1) ==
            (if ((a >> (8 * k)) & 0x7F) >= ((b >> (8 * k)) & 0x7F) { 1 } else { 0 })
{
    let H: u64 = 0x8080808080808080;
    return H & ((H | a) - b);
}
```

If someone writes the naive `H & ((a ^ b) - L) & ~(a ^ b)` against the `swar_eq8` postcondition,
`goose check -O0 --contracts-report` **immediately refutes it** with a concrete counterexample
(e.g., `k = 1`, `a = 0x0100`, `b = 0x0000`). Combined with `#insert #run` comptime generation of
constants (`L`, `H`, `LOW`) for any lane width `B in 2..16`, Goose can ship a **100% mechanically
verified `stdlib/swar.goose`** (or `#run swar::gen(B)`) where every bit trick is proven at CI time.

---

## 5. Natural SIMD & Hardware-Sympathy Surface for Goose

Goose should **not** expose raw `_mm256_*` / `vqtbl1q_*` intrinsics or force users into manual
vector-width management. Instead, split hardware sympathy cleanly across three layers:

| Layer | Responsibility | Concrete items |
|---|---|---|
| **Language & compiler** | Semantics, safety proofs, schedule keywords, ISA codegen | `simd for` / `par for` + `reduce(op)`, `simd fn` on GCC + Clang, `-march=x86-64-v2` default, `GS_RESTRICT`, BCE/Z3 check elision for `par` thunks and `i + K <= len`, `gs_cols_place` 64 B alignment |
| **Stdlib (pure Goose + `#run`)** | Composable data-oriented abstractions | `bits` (block masks), `swar` (Z3-verified lane/sublane ops & `packed_uints`), upgraded `dictionary`/`set`, fused single-loop helpers |
| **Runtime C (`runtime_ext.h` / `runtime_impl.h`)** | Tiny portable hardware-backed primitives (<50 lines each) | `gs_match_byte16` / `gs_match_empty16` / `gs_match_nonfull16`, `gs_byte_mask64`, `gs_prefetch_read` / `gs_prefetch_write`, `gs_add_sat` / `gs_sub_sat`, `gs_lut16` (if codecs need it) |

### 5.1 `simd for` + `reduce` + `soa struct` + `bits` Synergy

For 90% of numeric and data-oriented code (physics/particles, stencils, histograms, image filters,
column scans), users should write **ordinary scalar bodies** over `soa struct` columns:

```goose
// Algorithm in the body, schedule in the keywords; zero intrinsics:
let count = par simd for x in points.x reduce(+) { (x >= lo && x <= hi) as i64 };
```

Three small compiler fixes make this genuinely competitive with hand-tuned C++/ISPC:
1. **`reduce(+, &, |, ^, min, max)` on `simd for` and `par for`** (integer/bitwise only; float
   sums stay ordered per Goose's determinism rule): lowers to per-chunk / per-lane accumulators
   combined in deterministic chunk order.
2. **Preserve BCE facts into `par for` thunks** (fixes the 1.5x `par x1` slowdown measured in
   `research_simd_parallel.md` §5): pass the outer loop's proven `hi <= a.len` fact into the
   outlined chunk function (or assert it once at thunk entry as `GS_ASSUME` / contract fact), so
   the inner chunk loop drops `GS_IDX` and auto-vectorizes!
3. **Enable `simd fn` multi-versioning on GCC as well as Clang** (`src/runtime/runtime.h:328`):
   GCC supports `__attribute__((target("avx2,fma,bmi,bmi2,lzcnt,popcnt")))` and
   `__attribute__((target("avx512f,...")))` identically to Clang. Dropping the Clang-only gate
   unlocks AVX2/AVX-512 runtime dispatch for Linux GCC builds immediately.

### 5.2 Portable SIMD Primitives vs Explicit Vector Types

Why **not** add Zig `@Vector` / Odin `#simd[N]T` to the language yet:
- `research_simd_parallel.md` §1 proved clang/gcc already vectorize map, branchless select,
  integer reduction, and stencil loops once `GS_IVDEP` + BCE remove blockers; Goose already lowers
  float-struct arithmetic to `gs_vf32_4/8/16` (`GS_VEC`).
- The **only** things auto-vectorization cannot reliably generate from scalar loops are:
  1. **16-byte compare-to-bitmask** (`match_byte16`, `movemask`) — hash tables, memchr, parsers.
  2. **64-byte nibble-LUT classify-to-bitmask** (`byte_mask64` via `pshufb`/`vqtbl1q_u8`) — JSON,
     CSV, UTF-8, URL, lexers.
  3. **Saturating integer arithmetic** (`add_sat`/`sub_sat` on `u8`/`u16`/`i16`/`u32`) — DSP,
     clamped counters, image ops (Clang/GCC auto-vectorize `(a + b) < a ? MAX : a + b` or
     `__builtin_add_overflow` into `paddusb`/`uqadd` inside `simd for`!).
  4. **16-byte byte shuffle / LUT (`lut16`)** — base64/hex/streamvbyte codecs.

Providing these 4–6 primitives as pure `extern fn` helpers in `stdlib/std.goose` and `stdlib/bits.goose`
covers 100% of SwissTable + simdjson + simdutf + base64 needs at ~150 lines of runtime C, with
zero type-system complexity and portable SWAR fallbacks for TinyCC/WASM/MSVC. Revisit explicit
fixed-width vector types only if a real workload requires arbitrary cross-lane shuffles outside
these primitives.

### 5.3 Fused Operations (FMA + Loop Fusion Without DSL Bloat)

- **FMA (`mul_add`):** already exists in `stdlib/math.goose` and `runtime_ext.h:97-118`, with
  `GS_MUL_ADD_MODE` automatically switching to hardware `__builtin_fma` inside `simd fn` AVX2/AVX-512
  clones and on ARM64 while keeping IEEE-reproducible separate rounding elsewhere. Keep as-is (one
  small check: once GCC `simd fn` is enabled, GCC gets fused `mul_add` in `simd fn` clones too).
- **Fused filter + map + reduce (avoiding temporary arrays):** `stdlib/std.goose`'s `map` and
  `filter` allocate a new resizable array (`out: T[>..]`). Do **not** build a lazy expression-template
  fusion compiler; instead:
  1. Teach the idiomatic single-loop pattern (Goose's `for` / `simd for` / `par for` *is* fused).
  2. Add tiny zero-temporary stdlib combinators where helpful (`count(xs) { p }`, `sum_by(xs) { f }`,
     `filter_into(out&, xs) { p }` writing directly into a caller-reused buffer using branchless
     write-then-advance or block-mask compress).

### 5.4 Software Prefetching: Narrow, Disciplined, Measured

Both Daniel Lemire (2018) and Google Highway's FAQ (Q6.2) warn that indiscriminate prefetching
**hurts** performance: hardware stream prefetchers already predict linear/strided scans, and extra
`prefetcht0` instructions consume load-buffer slots and issue bandwidth. Software prefetching pays
in exactly three cases:
1. **Hash-table lookup:** `prefetch_read(&d.slots.kv[base])` right before matching the 16-byte
   control group (used in `absl::flat_hash_map` `find_large`), overlapping the `kv` cache miss with
   the control-byte SIMD match + `ctz`.
2. **Batched / pipelined hash or graph lookups:** prefetching iteration `i + K` (`K = 4..8`) while
   processing iteration `i` (e.g., graph BFS/DFS, binary search on >L3 arrays, batch dictionary
   lookups).
3. **Pointer-chasing / intrusive index hops** (`nodes.next[idx]` in `soa struct` trees/lists).

**Surface for Goose:** two zero-overhead no-op-safe stdlib builtins in `stdlib/std.goose` /
`runtime_ext.h`:

```c
static inline void gs_prefetch_read(const void *p) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __builtin_prefetch(p, 0, 3);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    _mm_prefetch((const char *)p, _MM_HINT_T0);
#else
    (void)p;
#endif
}
static inline void gs_prefetch_write(const void *p) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __builtin_prefetch(p, 1, 3);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    _mm_prefetch((const char *)p, _MM_HINT_T0);
#else
    (void)p;
#endif
}
```

Exposed safely in Goose without raw pointers: `prefetch_read<T>(s: const T[:], i: i64)` (or taking
`const T&`) — a hint cannot fault even on an invalid address on x86/ARM, and bounds-checking or
taking a valid `const T&` keeps Goose memory-safe (and BCE elides the check when `i` is in range).
For bulk workloads, also document **batching** (computing 8–16 hashes/indices first, then probing
in a tight loop) alongside `prefetch_read`.

### 5.5 64-Byte Cache-Line Alignment (On Regions & Runtime Headers, Not Packed Structs)

Goose intentionally packs structs (`#pragma pack(push, 1)`), keeping `sizeof` predictable and
unaligned loads cheap on modern x86-64 and ARM64. Do **not** add general `alignas(N)` annotations
to user struct fields in v1. Instead, enforce 64-byte cache-line alignment at the **three places
where crossing a cache line actually costs real cycles**:

1. **SoA column bases (`src/runtime/runtime_impl.h:731` `gs_cols_place`):**
   Currently `rows = ((e - at) - slack) / total & ~(int64_t)15;` aligns `rows` to 16 elements.
   For `u8` columns (SwissTable `ctrl`, bit-planes, byte tags), `rows * 1` is only 16-byte aligned,
   so `c[k]` can start mid-cache-line (and the 4K-stagger adjustment `step = (4096 / n) & ~63`
   already operates in 64-byte multiples!). Changing `& ~(int64_t)15` to **`& ~(int64_t)63`**
   (1-line change!) guarantees **every column of every `soa struct` starts on a 64-byte cache-line
   boundary**, regardless of element size (`u8`, `u16`, `u32`, `u64`, structs)! Cost: at most 48
   rows of virtual-reservation slack out of a multi-GB region (zero RSS).
2. **`par for` chunk edges:** already rounded to 64-byte multiples (`research_simd_parallel.md` §5),
   preventing false sharing across worker writes by construction.
3. **Runtime thread-pool & mailbox state (`src/runtime/runtime_threads.h`):**
   In `gs_par_for`, `gs_par_next` (the atomic/locked work counter mutated by every worker) sits next
   to read-only job descriptors (`gs_par_fn`, `gs_par_env`, `gs_par_lo`, `gs_par_hi`) and
   `gs_par_active` in static globals. Padding the hot mutable counters (`gs_par_next`,
   `gs_par_active`) and per-worker mailbox heads to `GS_CACHELINE` (64 bytes, or 128 on Apple
   Silicon M-series) eliminates false sharing on short `par for` dispatches and queue traffic — a
   10-line runtime C change with zero language surface.

### 5.6 Raising the Default x86-64 Baseline to `x86-64-v2`

`src/build.h:59` compiles C with `-O2` (x86-64-v1: 2003 SSE2 baseline). Every x86-64 CPU sold
since 2009 (Intel Nehalem / AMD Bulldozer; required by RHEL 9, Windows 11, etc.) supports
**x86-64-v2**: `POPCNT`, `SSSE3` (`pshufb`), `SSE4.1`, `SSE4.2`, `CMPXCHG16B`.

Switching default non-cross x86-64 builds in `src/build.h` to `-O2 -march=x86-64-v2` (overridable
via toolchain cflags or `--baseline` if needed) gives immediate, zero-code wins everywhere:
- `popcount(w)` compiles to 1 instruction (`popcnt`) instead of a loop/call (speeds up
  `bits::count`, SWAR reductions, and stage-1 bitmask extraction).
- `gs_scan_any` / `gs_byte_mask64` use `pshufb` without a runtime `gs_cpu_ssse3` branch.
- `gs_match_empty16` uses 1-instruction `psignb` (`_mm_sign_epi8`).
- Auto-vectorized loops gain SSE4.1 `pblendvb`, `pminsd`/`pmaxsd`, `pmulld`, and `roundss/sd`.
- Combined with `simd fn` runtime dispatch (enabled for both Clang **and** GCC), hot kernels still
  step up cleanly to AVX2 (`x86-64-v3`) and AVX-512 (`x86-64-v4`) at runtime.

---

## 6. Prioritized Implementation Shortlist (and What to Skip)

Ordered by leverage per line of code:

| # | Upgrade | Size | Expected Gain | Verification |
|---|---|---|---|---|
| **1** | **64-byte `soa` column alignment + `x86-64-v2` default + GCC `simd fn` dispatch** (`runtime_impl.h:731` `& ~63`, `build.h:59`, `runtime.h:328`, cache-line pad `gs_par_*` counters) | ~35 lines C/C++ | Hardware `popcnt`/SSSE3/SSE4.1 globally; unlocks AVX2/AVX-512 `simd fn` on Linux GCC; guarantees 64 B-aligned `soa` columns for SwissTable/SIMD; eliminates pool false sharing | Full test suite + `bits::count` / `base64` / `simd_fn` paired benchmarks |
| **2** | **SwissTable-class `dictionary` & `set`** on existing `soa struct`: aligned 16-byte `ctrl: u8` groups, `gs_match_byte16` / `gs_match_empty16` / `gs_match_nonfull16` (SSE2 + NEON + exact SWAR fallback), triangular probing, 7/8 load, single-group `WasNeverFull` tombstone-free erase, in-place rehash, `prefetch_read(&kv[base])` | ~45 lines runtime C + ~180 lines Goose | **1.8–2.5x faster misses**, **1.3–1.5x faster scattered hits**, **2–3x faster iteration**, **-15% to -45% memory** (`set` drops from 12 B -> **9 B/slot**) | `stdlib_dictionary_model.goose` random-ops oracle, churn stress test, paired `dict_runs.py` at 100 / 10K / 1M |
| **3** | **Block-to-bitmask classifier (`byte_mask64`) + `prefetch_read`/`prefetch_write` + `add_sat`/`sub_sat`** in `runtime_ext.h` / `stdlib/bits.goose` / `stdlib/std.goose` | ~110 lines C + ~40 lines Goose | Unlocks simdjson/simdcsv stage-1 parsing (2–5x on JSON string/structural scans where `find_any` lost); exposes safe prefetch for hash/graph code and saturating ops for `simd for` | Property test `byte_mask64` vs scalar `ByteSet` on random slices of len 0..257; JSON/CSV end-to-end bench |
| **4** | **Z3-verified `stdlib/swar.goose` + `#run` packed-field generator** (`swar::equals`, `swar::ge`, `swar::ge_msb_off`, `swar::msb_to_mask`, `swar::broadcast`, `packed_uints<B>`) | ~150 lines Goose | Portable 8–21x lane-parallelism on sub-byte/packed fields and SWAR-RH prototypes; every kernel mechanically proven at `-O0` | `goose check -O0 --contracts-report` (0 unproven/refuted) + `--contracts-mutate` + `u8` array oracle |
| **5** | **`reduce(op)` in `par for` / `simd for` + BCE fact propagation into `par` thunks + `i + K <= len` BCE for `load_le64`** | ~250–350 lines compiler | Eliminates the 1.5x `par x1` check penalty; vectorizes `par for` chunks; closes the remaining 3x `load_le64` assert overhead in pure-Goose SWAR (`valid_utf8`, `parse_int`) | `bench/vec_count.py`, `par for` scaling bench, `wins_bench.goose` `valid_utf8` ns/KB |
| **6** | **Optional experiment (measure after #2): Boost `ofw` byte or Madrid-Bruce SWAR Robin Hood** as a high-churn / 95%-load specialist (`compact_dictionary` or variant of #2) | ~200 lines Goose | Zero tombstones under infinite churn; up to 95–99% load factor for memory-bound tables (e.g. large state sets) | Compare against #2 on heavy churn & 90%+ load benchmarks |

### What to skip (and why)

- **Explicit language-level vector types (`f32x8`, `@Vector`, `#simd[N]T`) now:** `simd for` +
  `GS_IVDEP` + `GS_VEC` already vectorize arithmetic/stencil loops, while the 4–5 narrow runtime
  primitives (`match_byte16`, `byte_mask64`, `add_sat`/`sub_sat`, `lut16`) cover all non-auto-vectorizable
  patterns without adding ABI hazards, vector-width guesswork, or typechecker bloat.
- **Lazy expression-template array fusion (`a + b * c` on slices):** writing one `simd for` loop
  *is* perfect fusion at zero compiler cost.
- **General `alignas(N)` annotations on user struct fields:** breaks Goose's simple packed-struct
  byte-image model; 64-byte alignment on `soa` column bases and runtime thread headers captures the
  real cache-line wins.
- **BMI2 `pext`/`pdep` or AVX-512 `vpcompress` fast paths:** `pext` is microcoded on AMD Zen 1–2
  (hundreds of cycles), AVX-512 is absent on many consumer CPUs (including Alder Lake/Raptor Lake
  mobile parts), and write-then-advance + block-mask `ctz` runs fast everywhere.
- **Unconditional software prefetching on linear/strided loops:** fights the hardware prefetcher
  and wastes issue slots; restrict prefetch to irregular hash-slot and graph/tree accesses, and
  always benchmark against batched loops.

---

## 7. Sources

- **Daniel Lemire — `simdjson`:** G. Langdale, D. Lemire, *"Parsing Gigabytes of JSON per Second"*, VLDB Journal 2019 — https://arxiv.org/html/1902.08318 ; runtime dispatch docs: https://github.com/simdjson/simdjson/blob/master/HACKING.md and https://github.com/simdjson/simdjson/blob/master/doc/implementation-selection.md
- **Daniel Lemire — `simdutf` & `fast_float`:** https://github.com/simdutf/simdutf (runtime dispatch: `src/implementation.cpp`) ; https://github.com/fastfloat/fast_float
- **Daniel Lemire — Prefetching & Batching:** *"Is software prefetching (`__builtin_prefetch`) useful for performance?"* (2018) — https://lemire.me/blog/2018/04/30/is-software-prefetching-__builtin_prefetch-useful-for-performance/ ; *"For greater speed, try batching your out-of-cache data accesses"* (2018) — https://lemire.me/blog/2018/04/ ; *"Graph algorithms and software prefetching"* (2018) — https://lemire.me/blog/2018/05/24/graph-algorithms-and-software-prefetching/ ; *"Greater speed in memory-bound graph algorithms with just straight C code"* (2018) — https://lemire.me/blog/2018/05/28/greater-speed-in-memory-bound-graph-algorithms-with-just-straight-c-code/
- **Google Highway (portable SIMD, dynamic dispatch, prefetch FAQ):** https://github.com/google/highway/blob/master/g3doc/quick_reference.md , https://github.com/google/highway/blob/master/g3doc/faq.md , https://github.com/google/highway/blob/master/g3doc/std_simd_comparison.md
- **Eduardo Madrid & Scott Bruce — SWAR Robin Hood Hash Table (CppCon 2022):** *"Implementing Understandable World Class Hash Tables in C++"* — https://www.youtube.com/watch?v=IMnbytvHCjM
- **Eduardo Madrid — SWAR Techniques & Zoo Library:** *"Using Integers as Arrays of Bitfields a.k.a. SWAR Techniques"* (CppCon 2019) — https://www.youtube.com/watch?v=H-bm71KmYTE ; CppCast (2024) — https://castro.fm/episode/lf4kak ; Zoo SWAR library — https://github.com/thecppzoo/zoo and `inc/zoo/swar/SWAR.h` — https://raw.githubusercontent.com/thecppzoo/zoo/master/inc/zoo/swar/SWAR.h
- **Matt Kulukundis / Abseil SwissTable:** CppCon 2017 *"Designing a Fast, Efficient, Cache-friendly Hash Table, Step by Step"* — https://www.youtube.com/watch?v=ncHmEUmJZf4 ; Abseil Design Notes — https://abseil.io/about/design/swisstables ; Abseil control-byte SSE2 & portable SWAR implementation — https://github.com/abseil/abseil-cpp/blob/b6c18169/absl/container/internal/hashtable_control_bytes.h ; cwisstable — https://github.com/google/cwisstable/blob/main/DESIGN.md
- **Boost `unordered_flat_map` & Meta F14:** Joaquín M López Muñoz, *"Inside `boost::unordered_flat_map`"* — http://bannalia.blogspot.com/2022/11/inside-boostunorderedflatmap.html ; Boost.Unordered docs — https://www.boost.org/latest/libs/unordered/doc/html/unordered/structures.html ; Martin Ankerl, *"The Index Structures of Fast C++ Hash Maps"* (2026) — https://martin.ankerl.com/2026/09/09/hash-map-index-structures/
- **Donald Knuth:** *The Art of Computer Programming*, Vol. 4A, pp. 152–153 (SWAR broadword equality, unsigned compare via ternary median, MSB-to-index multiply).
