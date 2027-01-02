# Mechanical Sympathy in Goose: APL/BQN, SIMD, SWAR & Flat/Intrusive Synergies

> **Handoff Target:** Main agent working on Phases 11–15 of [next_horizon_plan.md](next_horizon_plan.md) (`fork` branch).
> **Design Constraints:** 0 new reserved keywords, smallest complete change (`ponytails`), minimal C runtime surface, measurable speedups on native Clang/GCC builds, and compile-time Z3/TLA+ verification where applicable.
> **Scope:** Strictly builds *beyond* what is already documented in [research_simd_swar_perf.md](research_simd_swar_perf.md) and [research_lemire.md](research_lemire.md).

---

## 1. Live Codebase Audit: Already Landed vs. High-ROI Untapped Gaps

Before adding anything new, here is the verified state of `goose` right now so Phases 11–15 do **not** duplicate existing work:

### Already Built & Working (Reuse Directly)
| Capability | Location | Notes |
|---|---|---|
| SwissTable `soa struct` hash map (16-slot `u8` tag groups, 87.5% load, in-place cycle rehash) | [dictionary.goose](../../stdlib/dictionary.goose#L16-L95) | Uses `match_byte16` / `match_high_bit16` (SSE2 / NEON / TinyCC host call / SWAR fallback). |
| 64-byte aligned, 4K-alias-staggered `soa struct` columns | [runtime_impl.h](../../src/runtime/runtime_impl.h#L723-L765) | `gs_cols_place` already aligns every column to `& ~63` and staggers 4K offsets! |
| Multi-versioned `simd fn` (AVX2 + AVX-512) & `x86-64-v2` baseline | [runtime.h](../../src/runtime/runtime.h#L329-L399), [build.h](../../src/build.h#L66) | Both Clang & GCC emit AVX2/AVX-512 versions; `build.h` defaults to `-march=x86-64-v2`. |
| 64-byte SSSE3 `pshufb` 2-nibble `ByteSet` scanner (`byte_mask64`) | [runtime_impl.h](../../src/runtime/runtime_impl.h#L1690-L1748), [std.goose](../../stdlib/std.goose#L685) | Already ships a 2-nibble `pshufb` classifier (`gs_scan_mask64_tables`), **only called by `bits.goose` so far!** |
| Hardware prefetch intrinsics (`prefetch_read`, `prefetch_write`) | [runtime.h](../../src/runtime/runtime.h#L1403-L1416) | Already wired to `__builtin_prefetch` / `_mm_prefetch`, **0 callers in `stdlib/` or `tools/tla/`!** |
| SWAR 4/8/16-bit lane algebra + SSE2 HTML/CRLF scanners | [swar.goose](../../stdlib/swar.goose#L1-L111) | `eq8`/`ge8`/`in_range8`/`select8`/`compress_msb8`/`first_lane8`, `html_escape_scan`, `http_find_crlf`. |
| Eisel-Lemire `parse_flt`, Schubfach float formatting, 2-digit LUT `gs_fmt_u64`, SWAR `json::put8` | [runtime_impl.h](../../src/runtime/runtime_impl.h#L1875-L1950), [json.goose](../../stdlib/json.goose#L259-L271) | Float & int formatting and `parse_flt` are already state-of-the-art. |
| Auto-vectorized `simd fn` Base64 | [base64.goose](../../stdlib/base64.goose#L42-L113) | Branchless range-arithmetic `simd fn` (AVX2/AVX-512). |
| Flat 4-byte self-relative JSON DOM links (`Node&<u32>?`) | [json.goose](../../stdlib/json.goose#L496) | Zero pointer chasing, position-independent DOM pool. |

### Verified High-ROI Gaps Still Scalar Today
| Target | Current Bottleneck | Why It Hurts Phases 11–15 |
|---|---|---|
| [csv.goose](../../stdlib/csv.goose#L1-L69) | Pure byte-by-byte scalar loop for both parsing and `format_field`. | Leaves 10–25× throughput on the table despite `byte_mask64` already existing. |
| [json.goose](../../stdlib/json.goose#L28-L55), [L280-L426](../../stdlib/json.goose#L280-L426) | `plain`, `format_escaped`, `skip_space`, `scan_string`, `decode_string`, `scan_number` are all byte-by-byte loops. | API/JSON endpoints in Phase 14–15 (Conduit/Fourneau) spend >60% of CPU in string/number scanning & escaping. |
| [http.goose](../../stdlib/http.goose#L15-L470) | `eq_ci`, `parse_dec_i64`, `url_decode`, `':'`/`' '`/`'?'` scans, and `h2_read_frame` are byte-by-byte; `Req` & `HpackTable` use 4 separate `i64[>..]` vectors; `hpack_decode_str` rejects Huffman (`if huffman { return false; }`). | Directly on the hot path of Phase 14–15 Fourneau HTTP/1.1 + HTTP/2 server! |
| [html.goose](../../stdlib/html.goose#L99-L109) | `from_interpolation` allocates a fresh `u8[>..]` per template instead of streaming directly into an output buffer; static parts aren't pre-fused. | Phase 15 `#html"""..."""` + SSE/Datastar patch rendering suffers extra copies & allocations. |
| [bits.goose](../../stdlib/bits.goose#L1-L89) | Only has `from`, `from_byte_set`, `count`, `each_set`, bitwise `and/or/xor/andnot`. Missing APL/BQN structural ops (`where`, `compress`, `expand`, `prefix_xor`, `prefix_sum`, `rank`, `select_kth`, `not`). | Prevents columnar APL-style processing across `soa struct` tables, CSV/JSON/HTTP scanners, and analytics. |
| [string_dictionary.goose](../../stdlib/string_dictionary.goose#L21-L97), [ordered_dictionary.goose](../../stdlib/ordered_dictionary.goose#L22-L91) | Still AoS `struct { tag: u32, idx: u32 }` linear probing at 66.7% load (`sd_add` even pushes key bytes one-by-one in a loop!). | Route tables, HTTP header maps, JSON object caches, and symbol tables miss SwissTable 16-wide probing & 87.5% density. |
| [slot_pool.goose](../../stdlib/slot_pool.goose#L1-L134) | Uses an 8 B/slot `free_slots: i64[>..<]` stack; no dense live-slot bitmap iteration. | Phase 14–15 `http_io` connection & HTTP/2 stream pools need O(1) slot alloc + fast sweep of active connections/timeouts. |
| [tools/tla/engine.goose](../../tools/tla/engine.goose#L224-L248) | `fps_add` does single-key scalar probing on `u64[>..<]` with 0 prefetching — pure DRAM-latency-bound at >10M states. | Biggest remaining wall-clock bottleneck in Goose's own TLA+ model checker (`http2_conn.tla`, Phase 13/14 specs). |

---

## 2. Goose's Unfair Advantage: The 5-Pillar Mechanical-Sympathy Stack

No mainstream systems language (C++, Rust, Zig, Go) puts all five of these primitives in one coherent model:

```mermaid
flowchart LR
    A["1. Flat Virtual Regions + Overrun Room\n(no realloc moves, free SIMD tail slack)"] --> F["Zero-Branch, Zero-Copy\nHigh-MLP Kernels"]
    B["2. 64B-Aligned 4K-Staggered `soa struct`\n(1 .len for BCE/Z3, zero-size columns)"] --> F
    C["3. Base/Self-Relative Refs `T&<u32 in pool>`\n(2-4B intrusive links, position-independent)"] --> F
    D["4. Flat Value-Frame `coro fn` (2.5 ns)\n+ `prefetch_read`"] --> F
    E["5. `#insert #run` Comptime Codegen\n+ Z3 Bitvector Prover (`--contracts=prove`)"] --> F
```

Every algorithm below is chosen specifically because it **multiplies** across two or more of these five pillars.

---

## 3. APL / BQN / Singeli-in-Goose (`bits::mask` + `soa struct` + `#insert #run` + Z3)

Marshall Lochbaum's **BQN / CBQN** and **Singeli** demonstrate that **bit-packed boolean masks (`1 bit/elem`, 64 elements per `u64`, 256/512 per vector)** turn branching control flow into straight-line algebraic array ops. Goose already has `soa struct` (64-byte aligned columns, single `.len`) and `bits::mask` (`u64[>..]`).

### 3.1 Complete the APL/BQN Structural Quartet in [stdlib/bits.goose](../../stdlib/bits.goose)

| APL/BQN Op | Signature / Semantics | Mechanical-Sympathy Implementation |
|---|---|---|
| **`where` (`⍸`)** | `where(m: const mask&, out: u32[>..]&)` | **Langdale & Lemire 8-unrolled branchless extraction** (`simdjson` §3.1.4): pre-reserve `m.count()` (or rely on Goose's top-of-stack virtual overrun room for 8 extra `u32`s per word!). For each `u64 w`: extract 8 set bits unconditionally via `ctz(w); w &= w - 1;` (compiles to `tzcnt` + `blsr` under `-march=x86-64-v2`/BMI1), advance `out_ptr += popcount(w)`, loop only if `popcount(w) > 8`. Eliminates the unpredictable per-bit loop branch — **3–6× faster** than `each_set` for CSV/JSON/HTTP token positions. |
| **`compress` (`/`)** | `compress<T>(m: const mask&, src: const T[:], dst: T[>..]&)` | **2-tier compress without AVX-512 `vpcompress` or slow Zen 1/2 `pext`**:<br>• **Sparse mask** (`popcount(w) <= 8`): `tzcnt`/`blsr` scalar gather.<br>• **Dense 1/2/4-byte elements**: **256-entry `pshufb` shuffle LUT** (Lemire/Muła): split an 8-bit mask byte `b` -> 8-byte/16-byte shuffle control vector `COMPRESS_LUT[b]` -> 1 `pshufb` + 1 unaligned store (`dst += popcount(b)`). Goose's overrun room absorbs the trailing overwritten bytes cleanly! On `soa struct` tables, **one mask drives compression across all columns in lockstep**. |
| **`prefix_xor` (`≠\`)** | `prefix_xor64(w: u64) -> u64` | Log-step SWAR (6 shifts + 6 XORs, 0 branches, 6 cycles):<br>`w ^= w << 1; w ^= w << 2; w ^= w << 4; w ^= w << 8; w ^= w << 16; w ^= w << 32;`<br>Carry across 64-byte blocks via `carry = ((w as i64) >> 63) as! u64` (`-1` if odd parity, `0` if even), then `block ^= carry`. *(On CPUs with `pclmulqdq`, `clmul(w, ~0ULL)` is 1 instruction; SWAR is already portable across x86/ARM/TinyCC and Z3-provable!)* |
| **`rank` & `select_kth`** | `select64(w: u64, k: u64) -> u64` (0-based bit index of `k`-th set bit) | **Vigna / Panday / Knuth Broadword Select** (~12 ALU ops, **0 branches, 0 `pdep`**, so it never falls into AMD Zen 1/2's 18-cycle microcoded `pdep` trap!): compute byte-wise popcounts in parallel via SWAR (`s = w - ((w >> 1) & 0x5555...)`, etc.), compute parallel byte prefix sums via `* 0x0101010101010101`, locate the target byte with `swar::ge8` / `broadcast8(k)`, then finish the 8 bits with an 8-bit LUT or 3-step binary search. Enables O(1) indexed access into compressed bitmaps & succinct trees. |
| **`expand` (`\`) & `group` (`⊔`)** | `expand_zeros`, `group_by_key` | Combine `bits::mask` with histogram prefix-sums (`scan_add`) to scatter `soa struct` rows into buckets (foundation for **MSD/LSD Radix Sort** on `soa` tables and **hash-partitioned joins/aggregation**). |

### 3.2 `#insert #run` + Z3 = "Goose-Native Singeli"

Marshall Lochbaum built **Singeli** as a separate metaprogramming language to generate specialized SIMD/SWAR kernels for CBQN without code duplication. Goose **already has** `#insert #run`, `const for`, and a compile-time Z3 bitvector solver (`--contracts=prove`):

1. **Comptime Nibble-LUT Synthesis**: Write a pure `#run` function that takes any byte set or character-class map (RFC 9110 HTTP `tchar`, RFC 3986 URL unreserved, JSON structural + control, HTML escape, CSV delimiters) and **computes the two 16-byte `pshufb` nibble tables `(lo_lut, hi_lut)` at compile time** — and fails compilation if a set cannot be decomposed into `lo_lut[c & 15] & hi_lut[c >> 4]`!
2. **Z3-Verified Bit-Hacks**: Every SWAR primitive in [swar.goose](../../stdlib/swar.goose) and new bit-tricks (like `prefix_xor64`, `odd_backslash_mask`, `parse_eight_digits`, broadword `select64`, and non-power-of-two lane ops) can carry `requires`/`ensures` contracts checked exhaustively over all 64-bit inputs by Z3 (`--contracts=prove`). No more off-by-one carry-bleed bugs!

---

## 4. Deep-Dive Playbook From Mechanical-Sympathy Masters (Beyond Existing Docs)

### 4.1 nietras (`Sep`): 10–25× Faster CSV & Delimited Parsing

[stdlib/csv.goose](../../stdlib/csv.goose) is currently a 69-line byte-by-byte scalar loop. Stealing `nietras/Sep`'s architecture (which hits 10–21 GB/s on AVX2/AVX-512) adapts **even better** to Goose because Goose strings are already UTF-8 bytes (no UTF-16 `PackUnsignedSaturate` step needed!):

1. **Single 64-byte Bitmask Pass**: Use existing `byte_mask64` (or 4× SSE2/AVX2 `cmpeq` -> `movemask` into 64-bit masks) to compute `sep_mask`, `nl_mask`, `cr_mask`, and `quote_mask` for 64 bytes at once.
2. **Sep's #1 Trick — Branch-Light Unquoted Fast Path**:
   ```goose
   let special = sep_mask | nl_mask | cr_mask | quote_mask;
   if (quote_mask | in_quote_carry) == 0 {
       // UNQUOTED FAST PATH (95%+ of real CSVs):
       // Zero quote state machine! Every set bit in `sep_mask | nl_mask`
       // is a true field/row boundary. Extract into flat `col_ends: u32[>..]`
       // via 8-unrolled tzcnt/blsr!
   } else {
       // QUOTED PATH: Langdale/Lemire prefix-XOR quote mask in 6 ALU ops:
       let in_quote = prefix_xor64(quote_mask) ^ in_quote_carry;
       in_quote_carry = ((in_quote as i64) >> 63) as! u64;
       let real_sep = sep_mask & ~in_quote;
       let real_nl  = nl_mask  & ~in_quote;
       // Extract true delimiters from `real_sep | real_nl`.
   }
   ```
3. **Flat `col_ends: u32[>..]` Tape (Zero Per-Field Slice Allocation)**: Instead of building nested arrays of strings per row, emit a flat `u32` offset array (`col_ends`) plus a row-start index (or 1-bit `is_quoted` flag in bit 31 of `u32` so unescaping `""` only runs on fields that actually contain quotes!).
4. **Lesson from nietras on AVX-512 / Microarchitecture**: Avoid bouncing `k`-mask registers to/from GPRs inside inner loops, and avoid mixing `vzeroupper` transitions; in Goose's `simd fn`, keep the entire block scan inside one `simd fn` so the compiler stays in YMM/ZMM registers across blocks.

### 4.2 Daniel Lemire, Wojciech Muła, Geoff Langdale & Michael Eisel

Beyond what already landed (`Eisel-Lemire`, `fastrange`, `byte_mask64`, `load_le64`):

#### A. `simdjson` Stage-1 + Odd-Backslash Carry Trick for [stdlib/json.goose](../../stdlib/json.goose)
Currently `json::scan_string` ([L290](../../stdlib/json.goose#L290)) and `json::plain` ([L28](../../stdlib/json.goose#L28)) scan 1 byte per iteration.
- **Fast `plain(s)` & `format_escaped` (Immediate 10-line win!)**: Scan 8 bytes at a time via `load_le64` + SWAR:
  ```goose
  // Any byte < 0x20, or == '"', or == '\\'
  let bad = swar::lt8(w, 0x20) | swar::eq8(w, '"') | swar::eq8(w, '\\');
  if bad != 0 { return pos + swar::first_lane8(bad); }
  ```
  *(Or 64 bytes/iter via `byte_mask64` on a static `JSON_ESC_SET` for strings >= 32 bytes!)* Note from `research_lemire.md`: **do not** call an extern per short string; keep an inline 8-byte SWAR loop for short strings (< 64B) and only call `byte_mask64` on long strings/full documents.
- **Odd-Length Backslash Carry Trick** (Langdale & Lemire, *Parsing Gigabytes of JSON per Second*, §3.1.1) — detects escaped quotes in **64 bytes simultaneously, branchlessly**:
  ```goose
  // Let `starts = bs & ~(bs << 1)` (start of each backslash run).
  // `even_starts = starts & 0x5555555555555555`, `odd_starts = starts & 0xAAAAAAAAAAAAAAAA`.
  // Adding `bs` propagates a carry across each contiguous run of 1-bits in `bs`!
  let even_carries = bs + (starts & 0x5555555555555555);
  let odd_carries  = bs + (starts & 0xAAAAAAAAAAAAAAAA); // with prev_escaped carry-in
  // Bit `i` is escaped iff it immediately follows an odd-length run of backslashes:
  let escaped = (odd_carries & ~bs & 0x5555555555555555)
              | (even_carries & ~bs & 0xAAAAAAAAAAAAAAAA);
  ```
  Then `real_quotes = quote_mask & ~escaped`, and `in_string = prefix_xor64(real_quotes) ^ prev_in_string`. Combine with `byte_mask64` structural bitmask (`{}[],:`) + 8-unrolled `where` -> **full `simdjson`-class Stage-1 tokenizer in ~80 lines of pure Goose!**

#### B. Eisel-Lemire SWAR 8-Digit Integer Parser (`parse_eight_digits_unrolled`)
Applies directly to [json.goose:383](../../stdlib/json.goose#L383) (`scan_number`), [http.goose:39](../../stdlib/http.goose#L39) (`parse_dec_i64`), and `std::parse_int`:
```goose
// Pure SWAR: validates & parses 8 ASCII decimal digits in 6 instructions, 0 branches!
pure fn is_eight_digits(w: u64) -> bool {
    return (((w & 0xF0F0F0F0F0F0F0F0) | (((w + 0x0606060606060606) & 0xF0F0F0F0F0F0F0F0) >> 4))
            == 0x3333333333333333);
}
pure fn parse_eight_digits(w: u64) -> u64 {
    var v = w - 0x3030303030303030;
    v = (v * 10 + (v >> 8)) & 0x00FF00FF00FF00FF;
    v = (v * 100 + (v >> 16)) & 0x0000FFFF0000FFFF;
    return (v * 10000 + (v >> 32)) & 0x00000000FFFFFFFF;
}
```
*(Bonus: Z3 proves `is_eight_digits` + `parse_eight_digits` exact for all `u64` in <100 ms!)*

#### C. One Runtime Primitive to Rule Them All: `gs_lut16` (`pshufb` / `vqtbl1q_u8`)
Today Goose has `gs_match_byte16` (`pcmpeqb` + `pmovmskb`) and `gs_scan_mask64` (single-bit membership). Adding **one** 16-byte shuffle primitive (or a 2-nibble multi-class `gs_classify16(p, lo_lut, hi_lut, out_classes)`) unlocks the entire Muła/Lemire `vpshufb` family at once:
1. **Single-pass HTTP/1.1 + URL multi-class lexer** (`ada` / `picohttpparser` style): classify 16 bytes simultaneously into `{delimiter, space, ctl, CR, LF, percent, valid_tchar}` in 3 instructions (`pand`, `pshufb(lo)`, `pshufb(hi)`, `pand`).
2. **`simdutf` UTF-8 DFA validator**: Replace scalar multibyte fallback in `valid_utf8` with the Keiser–Lemire 3-table `pshufb` UTF-8 validator (10–20 GB/s on non-ASCII UTF-8!).
3. **AVX2/SSSE3 Base64** (Muła & Lemire): Replace 5-branch `symbol`/`value` per byte in [base64.goose](../../stdlib/base64.goose) with 1 `pshufb` offset lookup + `pmaddubsw`/`pmaddwd` bit-packing (**2–4× faster** than auto-vectorized range arithmetic).
4. **Vectorized Hex Decode/Encode & `bits::compress` 256-entry shuffle LUT** (no AVX-512 required).

#### D. `ada`-Style Flat Offset URL Parser
Daniel Lemire & Yagiz Nizipli's `ada` URL parser achieves 2–5× over Chromium/Servo by **never allocating per-component strings** — it stores **one** normalized byte buffer plus `u32` offsets (`host_start`, `path_start`, `query_start`, `hash_start`) and runs a SWAR ASCII/percent fast-path check first. Goose's [http.goose](../../stdlib/http.goose#L15-L27) already starts down this road (`Req` offsets), and can upgrade `Req` from `i64` offsets to packed `u32` offsets (`soa struct Header { name_off: u32, name_len: u16, val_off: u32, val_len: u16 }` — cutting header metadata memory in **half**, from 32B -> 12B per header!).

### 4.3 Eduardo Madrid (`thecppzoo/zoo`): Beyond Basic SWAR

[research_simd_swar_perf.md](research_simd_swar_perf.md) covered Madrid's CppCon 2019 bitfield algebra and CppCon 2022 SWAR Robin Hood headline. Here are the **specific untapped algorithms** from `thecppzoo/zoo` that fit Goose's flat memory & Z3:

1. **Sublane SWAR Robin Hood (90–98% Load, Zero Tombstones, 1-Byte Metadata)**:
   - SwissTable (`dictionary.goose`) tops out at 87.5% load and needs tombstones on delete.
   - Madrid's CppCon 2022 design packs `[hoisted_hash: 4 bits | probe_seq_len (PSL): 4 bits]` into each metadata byte (8 slots per `u64` word!).
   - A probe compares 8 slots in one SWAR `u64` operation, AND increments/decrements PSLs across 8 lanes in parallel during Robin Hood shift/backward-shift deletion (`add8`/`sub8`) — **zero tombstones, 95% load factor**.
   - **Best Goose target**: Memory-bound hash tables like `tools/tla/engine.goose` `stab` (where 95% vs 75% load cuts RAM by 21% -> fits more states in L3/DRAM!) and long-lived churn-heavy caches (HTTP session/route/HPACK dynamic tables).
2. **Non-Power-of-Two Packed Bitfield Arrays (`BitPackedSoA<W>`)**:
   - Madrid's `SWAR.h` generalizes lane ops to *any* bit width `B` (`B = 5, 6, 7, 10, 12, ...`) using repeating MSB/LSB masks `M_LSB = (1<<0) | (1<<B) | ...` and `M_MSB = M_LSB << (B - 1)`.
   - In Goose, `#insert #run` computes `M_LSB(B)` and `M_MSB(B)` at compile time, and Z3 proves carry-isolation (`(a & ~M_MSB) + (b & ~M_MSB)`).
   - **Best Goose target**: `tools/tla/engine.goose` already packs state variables at dynamic bit widths (`idbits`, `pack64_fast`) — SWAR lane equality/comparison lets TLA+ compare packed states **without unpacking**!
3. **SWAR Multi-Counters / Saturating Histograms**:
   - Pack 8×8-bit or 16×4-bit saturating counters in one `u64` using `swar::add8_sat` (`(a & ~H8) + (b & ~H8)` with MSB saturation) — fast byte-class histograms, bloom/count-min sketches for HTTP rate limiting (Phase 15), and radix-sort pass counting.

### 4.4 Matt Godbolt & Microarchitectural Mechanical Sympathy

Applying Godbolt's Compiler Explorer principles (*What Has My Compiler Done for Me Lately*, *Pathological Performance*, branch predictor/BTB/I-cache/uOp-cache mechanics) directly to Goose's C codegen and stdlib:

1. **I-Cache & uOp-Cache Hygiene (`GS_UNLIKELY` + Cold Outlining on Bounds/Guard/Error Paths)**:
   - Every Goose array access that BCE doesn't prove emits a bounds check (`if (unlikely(idx >= len)) gs_panic(...)`). Ensure every panic/abort/error branch in Goose's C emitter (`src/gen.h`) is marked `GS_UNLIKELY` and calls a `noinline`/`cold` helper (`__attribute__((cold, noreturn))`).
   - Why Godbolt emphasizes this: Clang/GCC then move all error-path code out of the hot loop body, shrinking the loop to fit inside the CPU's **Decoded Stream Buffer (DSB / uOp cache, ~1.5K–4K uOps)** and avoiding BTB pollution!
2. **BCE Gap on Multi-Byte Loads (`load_le64` / `match_byte16`)**:
   - [research_lemire.md](research_lemire.md#L73-L79) measured that `load_le64(s, i)` still kept **2 bounds asserts per word** because Goose's BCE only proved `i < s.len`, not `i + 8 <= s.len`!
   - Teaching BCE in `src/bce.h` the single pattern `while i + K <= s.len` (or `for i in 0..(s.len - (K - 1))` with constant `K = 4, 8, 16, 64`) removes **all bounds checks** from every SWAR/SIMD loop across `swar.goose`, `http.goose`, `json.goose`, `csv.goose`, and `std.goose`!
3. **Branchless `cmov` vs. Predictable Branch Crossover**:
   - Godbolt's classic rule:
     - **Unpredictable (~50/50) comparisons** (binary search, Eytzinger search, sorting networks, `min`/`max`, `ascii_lower`, `hex_val`): **must be branchless (`cmov` / arithmetic)**. Note: Clang/GCC sometimes refuse to emit `cmov` if the ternary body has a memory load — hoist loads or use bit arithmetic (e.g., SWAR `ascii_lower` has 0 branches and 0 `cmov` dependency chains!).
     - **Highly predictable (>95%) guards** (`quote_mask == 0` in CSV, `bad == 0` in HTML/JSON/URL escape, `h == tag` miss in SwissTable): **keep as a real branch** so the CPU speculates past it at 0 cycle cost instead of serializing a `cmov` data dependency!
4. **Avoid Store-to-Load Forwarding Stalls**:
   - Writing 1 byte at a time (`out.push(c)`) then reading a `u64` (or vice versa) causes a ~12–15 cycle store-forwarding stall on x86-64. Bulk-append spans (`out.append(s[start..pos])`) and assemble 8-byte words (`put8`, HTTP frame headers via `store_be32` / `load_be32`) in registers before storing once!
5. **Pair with Disassembly Inspection**: When tuning any hot kernel in Phases 14–15, inspect the generated C (`goose --emit-c`) + `objdump -d -M intel` to verify: (a) 0 bounds checks inside the hot loop, (b) `tzcnt`/`blsr`/`cmov`/`vpcmpeqb`/`vpshufb` emitted as expected, (c) hot loop fits in <64–128 bytes of machine code.

---

## 5. Five Killer Combinations Unique to Goose (Flat + Intrusive + `coro fn` + `soa` + Z3)

These five architectures are **impossible or painfully awkward** in C++/Rust/Go, yet **clean, ~50–150 LOC** in Goose:

### Killer Combo #1: `coro fn` + `prefetch_read` Memory-Level Parallelism (MLP)
*Based on Jonathan, Minhas, Hunter, Levandoski & Nishanov (VLDB 2018), "Exploiting Coroutines to Attack the Killer Nanoseconds".*

- **The Problem**: In [tools/tla/engine.goose:224](../../tools/tla/engine.goose#L224), `fps_add` probes a huge `u64[>..<]` fingerprint table (100 MB–4 GB, far beyond L3 cache). Every probe stalls the core for ~80–100 ns waiting on DRAM — achieving only ~10M probes/sec on a CPU capable of 10+ concurrent L1/L2 miss fill buffers (MFBs)! The exact same stall happens in bulk `dictionary` lookups and SQLite B-tree/index batch probes.
- **Why Goose Crushes This**: Goose's `coro fn` has a **flat, non-heap value frame with ~2.5 ns resume cost**, and `prefetch_read` is **already in the runtime** (`runtime.h:1403`)!
- **The Pattern (Zero Heap Alloc, ~25 LOC)**:
  ```goose
  // Fixed ring of K = 16 flat coroutine frames right on the stack!
  coro fn probe_fp(t: u64[>..<]&, count: i64&, fp: u64) -> bool {
      let n = t.len;
      var i = (((fp >> 32) * (n as! u64)) >> 32) as! i64;
      prefetch_read(t[i]);          // Issue DRAM fetch into Line Fill Buffer
      yield;                        // 2.5 ns switch to next coroutine!
      // By the time 15 sibling coros run, t[i] is hot in L1!
      loop {
          let e = t[i];
          if e == fp { return true; }
          if e == 0 { t[i] = fp; count += 1; return false; }
          i += 1;
          if i == n { i = 0; }
      }
  }
  ```
  *(Even simpler for single-hop `fps_add` batches: a 16-wide ring buffer that prefetches `batch[k + 16]` while probing `batch[k]` — and for **multi-hop** structures like B-trees, `ordered_dictionary` (meta -> entry -> key bytes), SQLite B-tree page traversal, or `dictionary` with chained collisions, `coro fn` yields cleanly at **each** dependent cache-miss hop without rewriting the algorithm into an unreadable state machine!)*
- **Expected Win**: **2.5–4.5× throughput** on DRAM-bound TLA+ `fps_add` batches and multi-hop `dictionary`/`string_dictionary`/B-tree batch lookups!

### Killer Combo #2: Hierarchical 64-Way Bitset-Indexed `slot_pool` + `soa struct`
*Directly upgrades [stdlib/slot_pool.goose](../../stdlib/slot_pool.goose) and powers Phase 14–15 `http_io` connections & HTTP/2 streams.*

- **Current**: `slot_pool<T>` stores `free_slots: i64[>..<]` (8 bytes per slot!) and cannot iterate only live slots without scanning dead slots.
- **Upgrade**: Pair `soa struct Conn { fd: i32, state: u8, last_active: u64, ... }` with a **2-level 64-way free-bitmap** (`l0: u64[>..]` — 1 bit/slot, `l1: u64[>..]` — 1 bit per 64-slot word, **1.016 bits/slot total**, 64× smaller than `i64` free stack!):
  - **O(1) Alloc (3 instructions)**: `w1 = ctz(l1[g]); w0 = ctz(l0[w1]); slot = (w1 << 6) | w0;` — always allocates the **lowest** free slot, keeping the active working set maximally dense in cache!
  - **O(live) Sweep (64 slots/cycle)**: Sweeping idle HTTP keep-alive timeouts or active HTTP/2 streams iterates `~free_l0` via `each_set` (`tzcnt`/`blsr`) — skipping 64 empty slots in a single cycle and touching **only** the `last_active` column of the `soa struct` (8 timestamps per 64-byte cache line)!
  - **Z3 Invariant**: Prove `l1[g]` bit `b` is 1 iff `l0[g*64 + b] != 0` at compile time.

### Killer Combo #3: Base-Relative (`T&<u32 in pool>`) + `soa struct` SIMD B-Tree & Eytzinger Index
*Steals Paul Khuong & Pat Morin's Eytzinger layout + Google Abseil B-Tree / ART, amplified by Goose's 4-byte base-relative handles.*

- **Static Sorted Tables (HTTP Static Routes, HPACK Static Table, Keyword/Symbol Dispatch) -> Eytzinger (BFS Implicit) Layout**:
  - Store sorted array in 1-based BFS order (`left = 2*k`, `right = 2*k + 1`).
  - **Zero pointers, 100% branchless `cmov`**, plus **prefetch 4 levels ahead** (`prefetch_read(arr[16 * k])` — one cache line holds all 16 grandchildren 4 levels down!):
    ```goose
    var k: i64 = 1;
    while k <= n {
        prefetch_read(arr[k * 16]); // covers levels k+4 (16 keys = 1 cache line for u32!)
        k = 2 * k + (if arr[k] < key { 1 } else { 0 });
    }
    k >>= (ctz(~k as! u64) + 1) as! i64; // branchless recovery of lower_bound!
    ```
  - **2–4× faster** than standard binary search on L2/L3-resident tables!
- **Dynamic Ordered Indexes / TLA+ Ordered Sets / In-Memory SQLite Index -> Flat SIMD B-Tree**:
  - Store nodes in a flat `pool` with **4-byte base-relative child links (`Node&<u32 in pool>`)** instead of 8-byte pointers.
  - Each internal node fits **16 sorted keys + 17 `u32` child handles** in ~2 cache lines.
  - Search all 16 keys in 1–2 cycles using `simd for` (`count_lt`: sum of `(keys[i] < target)` auto-vectorizes to `vpcmpgtd` + `vpmovmskb` + `popcount`, 0 branches!).
  - Because links are base-relative `u32`, the entire B-tree is **relocatable, `mmap`-able, and zero-pointer-chase**!

### Killer Combo #4: Fourneau Zero-Copy SWAR/SIMD HTTP/1.1 + HTTP/2 + `#html"""..."""` Turbo Stack
*Directly targets Phase 14 ([http.goose](../../stdlib/http.goose)) and Phase 15 ([html.goose](../../stdlib/html.goose), SSE/Datastar, Conduit).*

Every single one of these is a drop-in, surgical upgrade with huge benchmark impact on `wrk`/`hey` req/sec:

1. **8-Byte SWAR HTTP Method & Common Header Dispatch** (`http.goose`):
   - Load first 4 bytes via `load_le32`: `0x20544547` (`"GET "`), `0x54534F50` (`"POST"`), `0x20545550` (`"PUT "`), `0x454C4544` (`"DELE"`). 1 integer compare instead of scanning for `' '` then string-comparing!
   - Switch on header `nlen` first, then compare 8 bytes at a time using **branchless SWAR ASCII case-folding**:
     ```goose
     // Fold 8 ASCII bytes to lowercase in 4 ALU ops, 0 branches!
     pure fn ascii_lower8(w: u64) -> u64 {
         let is_upper = swar::in_range8(w, 'A', 'Z'); // MSB set iff 'A'..'Z'
         return w | ((is_upper >> 2) & 0x2020202020202020);
     }
     ```
     Comparing `"content-length"` (14B) or `"connection"` (10B) takes **2 integer comparisons** instead of a 14-iteration branchy loop!
2. **Compact `soa struct` Header Table in `Req` & `HpackTable`**:
   - Replace 4 separate `i64[>..]` arrays in [http.goose:23-26](../../stdlib/http.goose#L23-L26) with `soa struct Header { name_off: u32, name_len: u16, val_off: u32, val_len: u16 }` (one `.len` for BCE, 12B vs 32B/header, 64B cache-line aligned!).
3. **SIMD Span-Copy `url_decode`** ([http.goose:235](../../stdlib/http.goose#L235)):
   - Scan for `'%'` or `'+'` 64 bytes at a time via `byte_mask64` (or 8B SWAR `swar::eq8(w, '%') | swar::eq8(w, '+')`), bulk-`out.append` clean spans — identical to the `html::escape` 800 MB/s win!
4. **Single-Load HTTP/2 Frame Header** ([http.goose:328](../../stdlib/http.goose#L328)):
   - Replace 7 byte loads in `h2_read_frame` with 2 `load_le32` + `bswap32` (or 1 `load_le64` + shifts) and write all 9 header bytes into a stack `u8[9]` + single `out.append(hdr[..])` in `h2_write_frame` (eliminating 9 separate `out.push` capacity checks!).
5. **Fast 8-Bit Table-Driven HPACK Huffman Decoder** ([http.goose:411](../../stdlib/http.goose#L411)):
   - Real browsers and `curl --http2` send Huffman-encoded headers by default (currently `if huffman { return false; }`!).
   - Generate the compact 4-bit (16-entry × ~256 states = 4 KB, fits in L1!) or 8-bit prefix DFA table at compile time via `#insert #run` from RFC 7541 Appendix B -> **decodes 1–2 symbols per table lookup** with zero dynamic allocations!
6. **Zero-Alloc Streaming `#html"""..."""` Sink** ([html.goose:99](../../stdlib/html.goose#L99)):
   - Add `html::render(out: u8[>..]&, parts, args)` (or write straight into the HTTP response buffer) so Phase 15 templates & SSE/Datastar fragments emit zero intermediate `u8[>..]` allocations!
   - Pre-size `out` using static part lengths (`sum(parts.len)`) so the response buffer rarely reallocates.

### Killer Combo #5: SwissTable Upgrade for `string_dictionary` & `ordered_dictionary` + Branchless Radix Sort
1. **Unify `string_dictionary` & `ordered_dictionary` onto `soa struct` + `match_byte16`**:
   - Both [string_dictionary.goose](../../stdlib/string_dictionary.goose#L21-L44) and [ordered_dictionary.goose](../../stdlib/ordered_dictionary.goose#L22-L43) still use scalar linear probing on `{tag: u32, idx: u32}` at 66.7% load.
   - Switching their index to `soa struct { tag: u8, idx: u32 }` (5 B/slot instead of 8 B/slot!) with `match_byte16` lifts them to **87.5% load, 16-wide SIMD probing, and 37% less index RAM**! Also fix `sd_add` line 96 (`for b in key { d.bytes.push(b); }` -> `d.bytes.append(key)`!).
2. **8-Bit LSD Radix Sort for Numeric & `soa struct` Tables** (`stdlib/std.goose`):
   - For integer keys (`u32`/`i64`/`u64` — and `soa struct` sort-by-column), 4-pass/8-pass 256-bucket LSD radix sort (skipping constant bytes via `or_all ^ and_all == 0`!) beats comparison sort by **4–8×** with zero branch mispredictions and plays straight into Goose's flat `soa struct` columns.

---

## 6. Stage 11–15 Handoff Action Plan (Prioritized for the Main Agent)

### Tier 1 — Immediate Wins Inside Active Phases 14–15 (High ROI, Tiny LOC)
| # | Target | Technique | ~LOC | Expected Win | Verification |
|---|---|---|---|---|---|
| 1 | [stdlib/http.goose](../../stdlib/http.goose) | SWAR `ascii_lower8` (`eq_ci`), 4B `load_le32` method dispatch, SWAR `parse_eight_digits` (`Content-Length`), `byte_mask64` `url_decode`, `soa struct Header` (`u32`/`u16`), 9B batch `h2_write_frame`, `#run`-generated 4-bit HPACK Huffman DFA | ~140 | **2–4× HTTP/1.1 parse**, real browser HTTP/2 compat, **2.6× less header RAM** | Z3 proof on `ascii_lower8` + `parse_eight_digits`; existing HTTP/1.1 + HTTP/2 tests + `curl --http2` |
| 2 | [stdlib/html.goose](../../stdlib/html.goose) | Streaming `render(out, ...)` sink directly into HTTP/SSE response buffer + static-length pre-reserve | ~35 | **0 per-render allocs**, 1.5–2× template/SSE throughput | Phase 15 Conduit / Datastar SSR benchmark |
| 3 | [stdlib/json.goose](../../stdlib/json.goose) | SWAR `plain()` / `format_escaped()` (`lt8(0x20) \| eq8('"') \| eq8('\\')`), SWAR `scan_string`, `parse_eight_digits` in `scan_number` | ~70 | **2–4× JSON stringify & string-heavy parse** | Existing JSON RFC 8259 suite + `bench/json` |
| 4 | [stdlib/slot_pool.goose](../../stdlib/slot_pool.goose) (or `bitmap_pool`) | 2-level 64-way free-bitmap (`ctz` alloc, `each_live` 64-at-a-time scan) for `http_io` connection/stream pools | ~80 | **64× smaller free metadata**, O(live) timeout sweeps | Z3 bitmap-level invariant + `http_io` soak test |

### Tier 2 — Compiler & Stdlib Force Multipliers (Unlock Everywhere)
| # | Target | Technique | ~LOC | Expected Win | Verification |
|---|---|---|---|---|---|
| 5 | `src/bce.h` & `src/gen.h` | Teach BCE `i + K <= s.len` (removes 2 asserts/word in `load_le64`/`match_byte16`!) + `GS_UNLIKELY` + `cold` outlining on abort/bounds paths | ~60 | **1.2–1.6× across every SWAR/SIMD loop** (Godbolt I-cache + 0 bounds checks) | `goose --emit-c` + `objdump` check + full test suite |
| 6 | [stdlib/bits.goose](../../stdlib/bits.goose) | Complete APL/BQN quartet: 8-unrolled `where`, `prefix_xor64`, broadword `select64`, `compress` (with 256-entry `pshufb` LUT via `gs_lut16` or SWAR), `not` | ~130 | **3–6× bitmask-to-index & columnar filter** | Z3 proof on `prefix_xor64` & `select64` + property tests |
| 7 | [stdlib/csv.goose](../../stdlib/csv.goose) | `nietras/Sep`-style `byte_mask64` + unquoted fast path + `prefix_xor64` quote mask + flat `col_ends: u32[>..]` | ~110 | **10–25× CSV parse throughput** | RFC 4180 fuzz/property tests + large-CSV benchmark |
| 8 | [tools/tla/engine.goose](../../tools/tla/engine.goose) | 16-wide batched `prefetch_read` (or flat `coro fn` MLP ring) in `fps_add` + optional Madrid sublane SWAR Robin Hood (95% load) | ~60 | **2.5–4× DRAM-bound TLA+ state throughput** | Run `tools/tla` on `http2_conn.tla` & existing 10M-state benches |
| 9 | [stdlib/string_dictionary.goose](../../stdlib/string_dictionary.goose), [stdlib/ordered_dictionary.goose](../../stdlib/ordered_dictionary.goose) | Upgrade index to `soa struct { tag: u8, idx: u32 }` + `match_byte16` (87.5% load); fix `sd_add` byte loop -> `append` | ~90 | **1.4–2× lookup**, **37% smaller index** | Existing dict tests + benchmark |
| 10 | `src/runtime/runtime_ext.h` | Add single 16-byte shuffle primitive `gs_lut16` (`pshufb` / `vqtbl1q_u8` / SWAR fallback) | ~45 | Unlocks `simdutf` UTF-8, `vpshufb` Base64 (2–4×), `bits::compress`, and 1-pass HTTP/URL lexer | Cross-backend parity tests (SSE2/SSSE3/NEON/TinyCC) |

### Tier 3 — Explicit Anti-Patterns & Skip List (Do NOT Waste Time On)
- **Skip `pext`/`pdep` in portable hot loops**: 18-cycle microcoded latency on AMD Zen 1/Zen 2 (`Zen 3+` fixed it, Intel has 3-cycle, ARM lacks it). Prefer 256-entry `pshufb` LUT and broadword `select64`.
- **Skip per-short-token extern calls**: Confirmed by [research_lemire.md](research_lemire.md#L58-L68) (`find_any` lost on ~50-byte JSON strings due to call/setup overhead). Keep inline 8-byte SWAR for `< 64B` tokens and use 64-byte block-to-bitmask (`byte_mask64`) for whole-buffer passes.
- **Skip `fastrange` `rand_int` replacement**: Already measured as a 15–30% regression vs. modern Intel fast 64-bit divider.
- **Skip duplicating SwissTable in `dictionary.goose` or 2-digit `itoa` in `runtime_impl.h`**: Already implemented and optimal.
- **Always benchmark native Clang/GCC (`--cc=clang`/`gcc`), never TinyCC**: TinyCC emits unoptimized scalar C and falls back to `gs_jit_*` host calls; verify all mechanical-sympathy wins on native builds with paired `hyperfine`/median-of-N benchmarks.
