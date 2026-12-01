# Column structs: several parallel arrays in one growable

Status: implemented on branch dod (2026-12-01), with the deviations under "Implementation notes" at the end and the numbers under "Result". Inputs: [research_dictionary.md](research_dictionary.md) "Result",
[soa.md](soa.md), [root_structs.md](root_structs.md), [nested_growth.md](nested_growth.md) 4.5,
[ownership.md](ownership.md) 11 (`sealed`), ImTools.cs of FastExpressionCompiler (`SmallMap`, `SmallSet`).

**Problem.** The dictionary is 1.7-4x faster on misses with its tags in an array of their own
(research_dictionary.md, Result 1: miss 2.73 least / 1.72 median at 1M, 1.96 / 3.98 at 100K),
but two arrays make it a `root struct`, which cannot be a field or a result
(`error: root struct R can only be owned by a local or global variable`), and the repository's own
users need both (`Interpreter { variables: dictionary<...> }`, `fn count(...) -> dictionary<Code, i32>`).
A set as `dictionary<K, E>` pays for `E`: `struct E {}` is one C byte (`uint8_t gs_empty`), and a
zero-size value cannot be a field (`error: field z of struct S cannot be a zero-length array: u8[0] (§3.4)`).

## 1. Why a struct owns one growable

* Spec §1.3(2): "At most one *resizable* value is live per stack, and for its entire lifetime it is
  the topmost value on that stack." Growth is `S.top += size`, and "no capacity checks are emitted".
* Spec §1.2: "Growth never moves memory; references into a data stack are stable." References and
  slices into a `[>..]` survive every push; that is the guarantee the language is built on.
* Two growables on one stack: the lower one cannot grow without moving the upper one, which moves
  bytes that references and views point into. nested_growth.md 4.5 rejects that ("it moves bytes
  that references may point into, so every reference into the tape past the insertion point would
  dangle").
* Two growables on two stacks inside one value: the value is no longer one byte image. C.2's
  "frame object" (fixed fields + one tail header, elements on one stack) and C.3's "move the
  elements where an array moves its elements" assume one destination stack; a result (§7.3), a
  by-value parameter, a generic `T` and a copy would each need N destination stacks. That is
  exactly what `root struct` gives up (§3.4: "never ... a parameter, or a result").

So the rule is about **regions**, not arrays: an ordinary value owns at most one growing region.
Nothing says that region must hold one array.

## 2. Options

| | semantics | syntax sketch | compiler cost | run-time cost |
|---|---|---|---|---|
| **(a) column structs** | one growable region holds N parallel columns with one `len`; rows grow and shrink together | `columns struct R { meta: u32, kv: KV }` and `R[>..<]` | ~450-600 lines (below) | none on access; push = N stores; one bounds check covers all columns |
| (b) several growables per struct | each on its own stack, as root fields, but by value | `struct D { a: u32[>..<], b: KV[>..<] }` | thousands: N-stack results, params, copies, generics (soa.md's full SoA was estimated at 2,300 lines for the same reason) | N stacks per live value; hidden stack args ×N; 4K aliasing between columns (soa.md: 2x) |
| (c) groups in one array | Swiss-style `{ tags: u32[8], slots: KV[8] }[>..<]` | today | 0 | measured **slower** at 1M on every op (insert 0.81, hit 0.93, miss 0.88): 160 B groups, `i >> 3`, `i & 7` |
| (d) zero-size fields | `struct E {}` takes 0 bytes as a field or column | `dictionary<K, E>` | ~150-250 lines | `dictionary<u64, E>` slot 16 -> 8 B (+4 B tag column) |

**(a) placement inside the region: split, not packed.** (The stack's top is left where it was rather than set to the region end, see the implementation notes.) The packed form (`[col0 cap][col1 cap]`,
moved apart on growth) is the obvious one and breaks §1.2: every growth past capacity moves
columns 1..N-1, so a push would invalidate views like a shrink. The region above a live resizable
already belongs to it up to the end of the reservation (§1.3(2)). At construction the group takes
`L = (remaining bytes - stagger) / sum(column sizes)` rows and places the columns back to back
so that the last one ends at the reservation's end (the slack goes below column 0), with column k
moved down by `k * 4096 / N` bytes against 4K aliasing (soa.md Measurements). Growth never moves anything, as for `[>..]`; pages are committed on touch (C.4).
Push stores the last non-empty column first, so running out of rows faults in the guard gap
as any growth does: still no capacity check. Every
column gets its share of the same bytes an array-of-structs would get, so `L` equals the AoS
array's limit. `S.top` is set to the region end while the group lives (`trim_memory` must not
discard column pages; todo: trim per column).

**(b)** is root structs by value: rejected for the cost, and because (a) covers every measured use.
**(c)** keeps the API and is measured to lose; rejected. **(d)** is independent and small; with (a),
a zero-size *column* vanishes for free (no pointer, no stores).

## 3. Recommendation: (a) column structs + (d) zero-size fields

### Syntax and rules

```goose
columns struct row<K, V> { sealed tag: u32, kv: slot<K, V> }   // two columns: tag, kv
struct dictionary<K, V> { count: i64 = 0, t: row<K, V>[>..<] = [] }  // ordinary struct: a field, a result
```

* `columns` is contextual before `struct`, like `root`. Each **top-level field is one column**;
  a struct-typed field stays packed inside its column (`kv` keeps key and value on one line). The
  programmer chooses the split depth by nesting. A row value `row<K, V> { 0, s }` is an ordinary
  fixed struct; only arrays of it are columnar. Columns are fixed-size (as §5.2 requires).
* Array kinds: `R[>..<]`, `R[>..]`, `R[..k]`, `R[k]` (fixed: `[len][col0 k][col1 k]`, any field
  position; it is SmallMap's inline part). Resizable kinds keep §3.4: a variable, param, result,
  or the final field of an ordinary struct.
* **Columns:** `xs.tag` is a slice `u32[:]` over the column, writable as the receiver is.
  `xs.tag[i]`, `&xs.kv[i]`, `xs.kv[i].val += 1`, `for &t in xs.tag`, passing `xs.kv` to any
  slice function: all existing rules (§3.10), views held by variables only (§5.2).
  `xs.tag.len` is `xs.len`. Columns cannot grow on their own: `xs.tag.push` does not exist.
  A field named like an array member (`len`, `push`, ...) is an error.
* **Rows:** `xs.push(r)`, `xs.pop() -> R`, `xs.resize(n, r)`, `xs.clear()`, `xs.append(src)` scatter
  a row value into every column. `xs[i]` reads a row by value (gather) and `xs[i] = r` writes one
  (scatter); `&xs[i]` and `for &r in xs` are errors (no row has an address). `for r, i in xs`
  iterates rows by value; the data-oriented loop is `for t, i in xs.tag`.
* **Growth and shrink:** push never moves (split placement): views of every column stay valid as
  for `[>..]`. `pop`/`resize` down/`clear` follow §5.2 with every column view counted as a view of
  `xs`. Through a reference, `xs: row<K, V>[>..<]&` grows as §7.4 says (stack identity as today).
* **Functions:** take `R[>..<]&` to grow, or a column slice `u32[:]` to read and write one column.
  Results and by-value params move N column runs where an array moves one (C.3).
* **sealed:** `sealed` on a field seals every column; `sealed` on a column seals that column, and
  every row operation (push, pop, resize, clear, `xs[i] = r`) writes it, so those are file-only.
  The dictionary seals `tag` and leaves `kv` open, since `get_or_insert` returns `V&` into it.
* **Contracts and BCE:** one length, so `xs.tag.len == xs.kv.len` is not a contract but a fact the
  checker rewrites (`.c.len` -> `.len`); Z3 sees one length variable. A checked `i < xs.len` covers
  `xs.tag[i]` and `xs.kv[i]` (the root-struct variant checks both arrays separately).
* **(d):** a type with no bytes of its own (`struct E {}`, a field-less variant) may be a struct
  field or a column and takes 0 bytes there: C omits the member, a load yields the value, a store
  through any path or `E&` emits nothing, `to_bytes` skips it; `index_of` and relative references
  to it stay errors, and zero-size array *elements* stay forbidden.

### SmallMap and SmallSet

ImTools (abridged; 550 code lines for IEq, SmallMap and the SmallMap4/8/16 and SmallSet4/8/16 wrappers,
plus the Stack/Size types elsewhere in the file):

```csharp
public struct SmallMap<K, TEntry, TEq, TStackCap, TStackHashes, TStackEntries, TEntries> where ... {
    internal byte _capacityBitShift; internal int _count;
    internal int[] _packedHashesAndIndexes;  // probe:5 | hash middle | entry index
    internal TEntries _entries;              // SingleArrayEntries: TEntry[] doubled by Array.Resize
    internal TStackHashes _stackHashes;      // Stack8<int>
    internal TStackEntries StackEntries;     // Stack8<Entry<K, V>>
}
public struct SmallSet8<K, TEq>() where TEq : struct, IEq<K> {
    public SmallMap<K, SmallMap.Entry<K>, TEq, Size8, Stack8<int>, Stack8<SmallMap.Entry<K>>,
                    SmallMap.SingleArrayEntries<K, SmallMap.Entry<K>, TEq>> Set; }
```

Goose:

```goose
struct entry<K, V> { key: K, val: V }
columns struct map_row<K, V> { h: u32, e: entry<K, V> }  // h: the hash (head) or packed meta (tail)
struct small_map<K, V> {
    count: i64 = 0,
    head: map_row<K, V>[..8] = [],      // _stackHashes + StackEntries: scanned, no index
    tail: map_row<K, V>[>..<] = [],     // _packedHashesAndIndexes + _entries; e dense in [0, count - 8)
}
// SmallSet<K> is small_map<K, E>: entry<K, E> is K bytes by (d), no Entry<K> twin, no wrappers.

fn find<K, V>(m: small_map<K, V>&, key: K) -> entry<K, V>? {
    let h = key.hash() as! u32;
    if m.count <= 8 {                   // the head alone, by a scan of its hash column
        for x, i in m.head.h { if x == h && m.head.e[i].key == key { return m.head.e[i]; } }
        return null;
    }
    let mask = m.tail.len - 1;          // past 8, the tail's meta indexes head and tail entries
    let mid = h & 0x7FFFFFF & ~(mask as u32);
    var i = (h as i64) & mask;
    var probe: u32 = 1;
    loop {
        let x = m.tail.h[i];
        if x >> 27 < probe { return null; }
        if x >> 27 == probe && (x & 0x7FFFFFF & ~(mask as u32)) == mid {
            let j = (x as i64) & mask;
            if j < 8 { if m.head.e[j].key == key { return m.head.e[j]; } }
            else if m.tail.e[j - 8].key == key { return m.tail.e[j - 8]; }
        }
        i = (i + 1) & mask;
        probe += 1;
    }
}
```

What is shorter, and why: 7 type parameters become 2 (`TEq` is `hash`/`==` found by UFCS, §11.1;
`TStackCap`/`TStackHashes`/`TStackEntries` are one `[..8]` column array; `TEntries` is the growable
column array); `IEntry`, `IEntries`, `IStack`, `ISize*`, `Use<T>`, the `Entry<K>` twin and six
wrapper structs disappear; `GetSurePresentRef` (unchecked) becomes indexing the BCE pass proves.
The probe and Robin Hood loops port line for line; the savings are all in the type plumbing.
Memory: the entries column has the table's length (`L >= count * 8/7`) where ImTools doubles
entries separately; the same order of slack. `ResizeHashes` becomes an in-place `tail.resize` plus
the re-placement walk `dict_grow` already does (no second array, no GC).

### Goose's dictionary

Today's `dictionary_slot { key, val, tag }` becomes the two lines above with
`struct slot<K, V> { key: K, val: V }`; the bodies are dictionary_soa.goose's with `d.tags` ->
`d.t.tag` and `d.slots` -> `d.t.kv`, except the two places that change shape:

```goose
d.t.resize(cap, row<K, V> { 0, slot<K, V> { default<K>(), default<V>() } });  // was two resizes
fn each<K, V, F>(d: dictionary<K, V>&) {
    for t, i in d.t.tag { if t != 0 { F(d.t.kv[i].key, &d.t.kv[i].val); } }   // 16 tags per line
}
```

It stays an ordinary struct, so its users and its API do not change, and `dictionary<u64, E>` is a
set at 12 B/slot (8 B key + 4 B tag) instead of 16.

## 4. Implementation plan

1. **Parser, AST** (~40): `columns struct`; per-column `sealed` (the field rule already parses it).
2. **Checker** (~200): `ValidateType` for columns structs (fixed columns, no member-name clash);
   column member `xs.c` as a slice rooted at `xs`; row members via the existing array builtins with
   a columns receiver; `&xs[i]`/`for &r` errors; §5.2 shrink scan counting column views; `sealed`
   per column and row ops; `.c.len` -> `.len` for BCE and the contracts tier.
3. **Codegen** (~250): header `{ T0 *c0; ...; int64_t len; }` in the frame object (C.2), so a column
   slice is `{ c_k, len }` and every existing slice path works; construction computes `L` and the
   staggered bases and sets `S.top`; push/resize scatter last-column-first; gather/scatter for
   `xs[i]`; result and by-value moves per column; `[..k]`/`[k]` as a packed C struct of k-arrays.
4. **(d) zero-size fields and columns** (~150-250): layout, loads, stores, `to_bytes`, render;
   lift §3.4's field ban for types with no bytes; arrays keep it.
5. **Spec and docs**: §3.3 table row, §3.4 bullet, §5.2 note on column views, C.2 layout, stdlib.md.
6. **stdlib**: dictionary on a column array (~40 changed lines, API unchanged); calculator_interpreter
   and knucleotide build unchanged.

Tests: a runtime fixture of every member on a local, through a reference, on a global, as a struct
tail, as a result and in a generic fn, with `// bce:` checks that one check covers both columns;
a property test of random push/pop/resize/clear/`xs[i] = r` against two plain arrays;
`test/errors_tc/` for `&xs[i]`, `xs.c.push`, a sealed column written outside, a zero-size array
element; `stdlib_dictionary_model.goose` and `stdlib_dictionary_hashed.goose` unchanged and passing;
a size check that `dictionary<u64, E>` uses 12 B per slot.

Measure (dict_runs.py, paired builds, base = today's AoS dictionary, root-struct variant as a
reference): miss, insert, insert reserved, hit, churn, iterate at 1M and 100K for u64 and string keys
(expect the root variant's miss 2-4x and insert 1.1-1.4x, hit 0.9-1.0); `dictionary<u64, E>` against
the hand 8 B set (today 1.3-1.7x slower; target under 1.2x); C lines of dict_bench, Goose-to-C time
and gcc -O2 time (today 5568 lines, 0.55 s, 10.3 s); particles AoS vs a 7-column array (soa.md's
kernel) to check the stagger.

Not checked: the split placement on wasm (no reservation: it would need the packed, moving form
behind a capacity check); per-column `trim_memory`; `for &r in xs` as a place alias (soa.md's first
extension) is left out.

## Implementation notes (2026-12-01)

What was built is the design with these differences.

* **The header is the ordinary `{ base, len }`.** `base` is column 0's address and column k >= 1 is in the word at `base - 8k`, written by the runtime's `gs_cols_place` into the slack below column 0. No new header type, so every path that reads `.base` and `.len` (views, hoists, fat references, frame objects) works unchanged, and a column slice is `{ base_k, len }`. The cost is one load per column access, which a C compiler hoists out of a loop that stores nothing through a byte pointer.
* **The stack's top is not moved.** The design set it to the region end; that breaks the stack sharing the allocator does by liveness (a second columns array on the stack of one whose last use is past found no room). The top stays at the base, and a live array has nothing built over it by the topmost rule. `trim_memory` trims such a region per column: `gs_cols_place` records where the columns are, every frame holding a columns array notes its header (`gs_cols_note`, released after the call) before a call that can reach `trim_memory`, and the runtime keeps each column's rows and discards the rest of its run; a header that does not name the region's base is ignored, the longest that does counts, and a region with none is left alone.
* **Only the growable kinds `T[>..]` and `T[>..<]`.** `T[..k]` and `T[k]` (SmallMap's inline head) are not built: a limited array is a C value `{ len, e[k] }` that literals, defaults, adaptations from slices, equality and serialization each build their own way, so a columns one touches about ten sites, not a handful. The SmallMap sample keeps one growable array and has no head scanned without probes.
* **Row literals, `copy`, printing, `for r in xs` by value and a by-value parameter work.** A literal places the columns and scatters each row (or fills each column with the one fill row); `copy` and a result copy each run. Still errors, each naming the way round: a slice of rows and anything that takes an address of a row (`&xs[i]`, `for &r in xs`, a row to a reference parameter).
* **The checker types an array of a columns struct as the array of the row struct,** with `xs.col` a `Dot` that is a value (`Dot::colidx`), so rows read and write as elements, `xs[i].col` is `xs.col[i]`, and the bounds-check pass finds one length (`LenTermOf` of a column is the array's).
* **A row `Loc` carries the base and the checked index** in two C variables (`Loc::colbase`, `colix`); a field step selects a column, a whole-row read gathers, a whole-row store scatters, last column first.
* **Wasm** has no region to divide, so it needs the packed fallback the design names: columns at fixed offsets in one allocation that a growth moves (a capacity check on the push, and views dying at a growth as at a shrink). Nothing of it is written. `goose run` (the TinyCC JIT) works as the native build does; the runtime helper is in its symbol table.
* **Tree-sitter's grammar** is not updated (its generated parser is not rebuilt here); the VS Code grammar and the compiler's parser, formatter, dump and language server accept `columns struct`.

## Result (2026-12-01, branch dod)

How to read the numbers: the machine had load 12-30 on 12 threads (other sessions' compiler builds and TLC runs) for the whole session, so each cell swings +-30% and the absolute ns/op of two runs differ by 2-4x. Timings are CPU time, best of 5 reps in the program; [dict_runs.py](../../bench/research/dict_runs.py) starts the two programs at one moment and reports base/new as the least ns/op over the pairs and the median of the per-pair ratios; above 1 means new is faster. Read a ratio only where both columns agree. Base is the same compiler building [dict_bench](../../bench/research/dict_bench.goose) against the array-of-structs stdlib dictionary (`--stdlib` a copy with the old file), so the zero-size field of step 1 is in both: the base's `dictionary<u64, E>` is already 12 B a slot, and the 16 B and the 1.3-1.7x of research_dictionary.md are the old compiler's. New cases for this table: hits in a random order (the hit keys are looked up in a shuffled order, so no layout is flattered by the order they went in) and a 100-entry table with a window of keys moving through it (remove one, add one).

### Dictionary, as landed: columns `tag` and `kv` (the design's)

First the layout landed with three columns `tag`, `key`, `val` (so the existing test could keep reading `d.slots[i].key`); its hits lost, and the owner's decision was to take the design's `kv` column and change the three lines of `stdlib_dictionary_hashed.goose` that read the key. Both were measured: base/new, least and median of the pairs.

| 1M | 3 columns | `kv`, run 1 | `kv`, final stdlib, quiet machine |
|---|---|---|---|
| insert | 1.10, 1.10 | 0.99, 1.02 | 1.12, 1.20 |
| insert, reserved | 1.20, 1.01 | 0.98, 0.99 | 0.87, 0.76 |
| hit | **0.51, 0.66** | 1.04, 0.80 | 0.97, 0.93 |
| hit, random order | 0.90, 0.85 | 1.04, 0.90 | 1.04, 0.98 |
| **miss** | 1.97, 1.94 | **3.07, 2.71** | 1.86, 1.74 |
| churn (remove + insert) | 1.05, 1.03 | 0.87, 0.99 | 1.21, 1.13 |
| churn, 100 entries | 0.84, 0.92 | 0.93, 0.97 | 1.09, 1.09 |
| iterate | 0.98, 0.98 | 1.07, 1.08 | 1.07, 1.07 |
| set dictionary<u64, E>, insert + miss | 1.20, 1.20 | 1.12, 1.23 | 1.41, 1.19 |
| str insert / hit / **miss** | 1.20 / 0.89 / 1.92 | 1.11 / 0.95 / 1.81 | 1.09 / 1.07 / 1.19 |
| str churn / iterate | 0.77, 1.00 / 1.09, 1.03 | 1.10, 1.08 / 1.12, 1.31 | 0.98, 1.15 / 1.01, 1.01 |

| 100K (`kv`, final stdlib, quiet machine) | least, median |
|---|---|
| insert / reserved | 1.14, 1.10 / 1.48, 1.53 |
| hit / random order | 1.01, 0.93 / 0.93, 0.98 |
| **miss** | **1.60, 1.61** |
| churn / 100 entries | 1.21, 1.21 / 1.07, 1.01 |
| iterate | 1.01, 1.08 |
| set insert + miss | 1.11, 1.21 |
| str insert / hit / **miss** | 1.19, 1.26 / 1.18, 1.00 / **2.18, 2.20** |
| str churn / iterate | 1.52, 1.41 / 1.06, 1.06 |

Misses are 1.6-3x faster (strings 1.2-2.2x) and nothing else loses by more than the noise: hits 0.93-1.04, random-order hits 0.93-1.04, inserts 1.1-1.2x, churn 1.2x, the 100-entry window 1.0-1.1x. The three-column layout lost hits at 1M (0.5-0.9: tag, key and value on three lines); the `kv` column keeps a hit on two. [bench/research/dictionary_3col.goose](../../bench/research/dictionary_3col.goose) is the three-column file, to measure it again. The final run is the quiet one (load 8, run alone under the machine's heavy-job lock, 7 and 5 pairs); the earlier ones shared the machine with builds, and the miss gain there (3x) is the high end of what the layout measured, 1.9x at 1M here.

### Set against the hand-written 8-byte table

`dictionary<u64, E>` insert + miss against the hand table in the same program: 1.45x slower today in research_dictionary.md (old compiler, 16 B slots); in the final quiet run 116.0 vs 109.7 ns (**1.06x**, target under 1.2x) at 1M and 72.8 vs 57.8 (1.26x) at 100K, where the base dictionary (also 12 B slots here) was 163.0 vs 125.4 (1.30x) and 80.8 vs 60.8 (1.33x). With three columns it was 1.13x at 1M.

### Memory

Slot sizes (computed, one run of each column; the table sizes are unchanged): `dictionary<u64, u64>` 20 B (tag 4, key and value 16; the array-of-structs slot was 20 packed, 24 aligned in the research's C++ clone), `dictionary<u64, E>` **12 B** (tag 4, an entry that is its 8-byte key: `test/stdlib/stdlib_set.goose` checks the two runs' lengths), 16 B before step 1. A columns array also reserves up to 4096 B of slack per column below the first, and the table is never smaller than 8 slots.

### Compile cost

dict_bench, Goose to C (CPU, least of 3), C lines, gcc -O2 -c (CPU, least of 3), `bench/compile_cost.py`: array-of-structs stdlib 0.80 s, 6623 lines, 11.7 s; three columns 0.85 s, 7014 lines (+5.9%), 11.2 s; `kv` (landed) 0.81 s, 7018 lines, 12.8 s. The new cases of the bench account for the growth over the 5568 lines of research_dictionary.md; the gcc times are within the machine's noise.

### Particles, the stagger

[bench/research/columns_particles.goose](../../bench/research/columns_particles.goose): seven f32/i32 fields, 4M particles, 8 steps, ms per step: array of structs 90.3, columns in one loop 63.6 (1.42x faster), columns in two loops (the velocity pass apart) 69.7. The columns start 4096 / 7 apart, and the 2x of soa.md's six equally placed arrays is not there.

### Not checked

The first tables are of a machine under heavy load, the final `kv` run of a quiet one, with 5-7 pairs; wasm, Windows/MSVC and TinyCC speed are not measured (the TinyCC JIT runs every fixture; the whole suite passes); the base for the set's old 16 B slot is the research's figure, not a new run.
