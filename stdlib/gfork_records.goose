// Zero-SQL `GforkRecords` (`stdlib/gfork_records.goose` — 100% Pure Goose, 0 C++ LOC):
//   - Hot/Cold `soa struct` slabs (128 B-aligned hot columns + separate cold `VarArena` blobs)
//   - Native `enum` ADT columnar storage (1-byte dense `tag: u8[]` + <=16 B inline or 8 B varlen handle)
//   - SwissTable unique indexes (`I64Idx`, zero-duplication `StrIdx`), bitmap `JunctionStore`, `DescOrderIdx`
//   - `GforkCore` crash-atomic WAL durability (`wal_put_record`/`wal_get_record`) & `version_fence` adapter
//   - Stage-1.5 `#insert(whole_program, produce|assemble)` Level-1 `app::wire` plugin (`gfork_records::p()`):
//       `#record`, `#pk`, `#unique`, `#index`, `#cold`,
//       compile-time `#policy` (<=3 residual classes + `shared_view` gate + Z3 non-interference proof),
//       and Z3-verified `#migrate(from = V1, to = V2, ver = N)`!
namespace gfork_records;

import std, math, binary, bits, comptime, app, sim, storage_sim, gfork_core, gfork_kv, vsimd, dictionary, ilp, sort_simd;

const I32_MAX: i64 = 2147483647;
const MAX_IDX_CAP: i64 = 1073741824; // 1 << 30
const JUNC_MAX_TO_ID: i64 = 16777216; // 16M dense `to_id` cap

// ============================================================================
// 1. Hot/Cold Varlen Arena & Zero-Copy `StrHandle` (8 bytes; `off = -1` = NULL)
// ============================================================================

struct StrHandle {
    off: i32 = -1,
    len: i32 = 0,
}

struct VarArena {
    buf: u8[>..] = [],
}

fn arena_put(a: VarArena&, s: const u8[:]) -> StrHandle {
    let off = a.buf.len;
    assert(s.len >= 0 && off <= I32_MAX - s.len);
    if s.len > 0 { a.buf.append(s); }
    return StrHandle { off: off as! i32, len: s.len as! i32 };
}

pure inline fn arena_null() -> StrHandle { return StrHandle { off: -1, len: 0 }; }
pure inline fn arena_is_null(h: StrHandle) -> bool { return h.off < 0; }

pure inline fn arena_view(a: const VarArena&, h: StrHandle) -> const u8[:] {
    if h.off < 0 || h.len <= 0 { return a.buf[0..0]; }
    let s: i64 = h.off;
    let e: i64 = s + h.len;
    if e > a.buf.len { return a.buf[0..0]; }
    return a.buf[s..e];
}

// Stage 43C: Live `VarArena` compaction — copies ONLY live non-null handles into a fresh tightly packed
// buffer, updates every `StrHandle.off` in place (0 dangling handles!), and returns reclaimed bytes.
fn arena_compact_handles(a: VarArena&, handles: StrHandle[:]) -> i64 {
    let old_len = a.buf.len;
    if old_len == 0 { return 0; }
    var nb: u8[>..] = [];
    for i in 0..handles.len {
        let h = handles[i];
        if h.off < 0 { continue; }
        if h.len <= 0 {
            handles[i].off = nb.len as! i32;
            continue;
        }
        let s: i64 = h.off;
        let e: i64 = s + h.len;
        if e > a.buf.len { continue; }
        assert(nb.len + h.len <= 2147483647);
        let new_off = nb.len as! i32;
        nb.append(a.buf[s..e]);
        handles[i].off = new_off;
    }
    a.buf = copy(nb);
    return max(0, old_len - a.buf.len);
}

// Cursor for applying frozen `"GWAL"` `SharedPage<u8>` batches produced by `gfork_core::flush_wal_subscribers`.
// todo: @clean unify GWAL SharedPage parser with stdlib/web_rt.goose into stdlib/gfork_core.goose in 53B.
struct GwalCursor {
    base_lsn:    u64 = 0,
    pos:         i64 = 0,
    crc:         u32 = 0,
    applied_lsn: u64 = 0,
}

// Single-CRC Pass-1 validated `"GWAL"` batch consumer firing `F(op, table_id, lsn, key, val) -> bool`.
// Validates full CRC32C chain, strict monotonic LSNs, and idempotent overlap/duplicate retries BEFORE mutating!
fn wal_apply_gwal_bytes<F>(pg: const u8[:], cur: GwalCursor&) -> bool, i64 {
    if pg.len < gfork_core::SHARED_WAL_HDR_BYTES { return false, 0; }
    if binary::u32le(pg, 0) != gfork_core::SHARED_WAL_MAGIC { return false, 0; }
    let base_lsn = binary::u64le(pg, 4);
    let start_u  = binary::u64le(pg, 12);
    let pay_u    = binary::u64le(pg, 20);
    if start_u > 0x7FFFFFFFFFFFFFFF || pay_u == 0 ||
       pay_u > ((pg.len - gfork_core::SHARED_WAL_HDR_BYTES) as! u64) {
        return false, 0;
    }
    let start_pos = start_u as! i64;
    let pay_len   = pay_u as! i64;
    var chk_base = cur.base_lsn;
    var chk_pos  = cur.pos;
    var chk_crc  = cur.crc;
    if base_lsn < chk_base { return true, 0; }
    if base_lsn != chk_base {
        if cur.applied_lsn < base_lsn { return false, 0; }
        chk_base = base_lsn;
        chk_pos  = 0;
        chk_crc  = 0;
    }
    var skip: i64 = 0;
    if start_pos != chk_pos {
        if base_lsn == chk_base && start_pos >= 0 && start_pos < chk_pos {
            let s_off = chk_pos - start_pos;
            if pay_len <= s_off { return true, 0; }
            skip = s_off;
        } else {
            return false, 0;
        }
    }
    let chunk = pg[gfork_core::SHARED_WAL_HDR_BYTES..gfork_core::SHARED_WAL_HDR_BYTES + pay_len];

    // Pass 1: verify complete CRC32C chain & monotonic LSNs before mutating any replica state.
    var v_off = skip;
    var v_crc = chk_crc;
    var v_lsn = cur.applied_lsn;
    var prev_lsn: u64 = 0;
    var has_prev = false;
    while v_off < pay_len {
        let fr = gfork_core::decode_wal_frame(chunk[v_off..], v_crc);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > pay_len - v_off { return false, 0; }
        if has_prev && (prev_lsn == gfork_core::U64_MAX || fr.lsn != prev_lsn + 1) { return false, 0; }
        if fr.lsn > v_lsn {
            if v_lsn == gfork_core::U64_MAX || fr.lsn != v_lsn + 1 { return false, 0; }
            v_lsn = fr.lsn;
        }
        prev_lsn = fr.lsn;
        has_prev = true;
        v_crc = fr.frame_crc;
        v_off += fr.total_len;
    }

    // Pass 2: zero-CRC apply + callback `F`!
    cur.base_lsn = chk_base;
    cur.pos      = chk_pos;
    cur.crc      = chk_crc;
    var applied: i64 = 0;
    var a_off = skip;
    while a_off < pay_len {
        let fr = gfork_core::decode_wal_frame_hdr(chunk[a_off..]);
        if !fr.ok || fr.total_len <= 0 || fr.total_len > pay_len - a_off { return false, applied; }
        if fr.lsn > cur.applied_lsn {
            let ko = a_off + gfork_core::WAL_REC_HDR;
            let ke = ko + fr.key_len;
            let ve = a_off + fr.total_len;
            if !F(fr.op, fr.table_id, fr.lsn, chunk[ko..ke], chunk[ke..ve]) { return false, applied; }
            cur.applied_lsn = fr.lsn;
            applied += 1;
        }
        cur.crc = fr.frame_crc;
        cur.pos += fr.total_len;
        a_off += fr.total_len;
    }
    return true, applied;
}

// ============================================================================
// 2. Native `enum` ADT Columnar Storage (1-byte dense `tag: u8[]` + <=16 B inline / 8 B varlen)
// ============================================================================

const ADT_INLINE_CAP: i64 = 16;
const ADT_OFF_INLINE: i32 = -2; // Distinct from `-1` (unit/null) and `>= 0` (VarArena offset)

// Dense 128 B-aligned SoA layout: `tag` is a contiguous `u8[]` column (AVX2/GPU-scannable!),
// `pay16` holds fixed inline payloads <= 16 B, and `var_h` holds 8 B handles into the table's `VarArena`.
soa struct AdtEntry {
    tag:   u8,
    pay16: u8[16],
    var_h: StrHandle,
}

struct AdtCol {
    rows: AdtEntry[>..] = [],
}

fn adt_push_unit(c: AdtCol&, tag: u8) -> i64 {
    let idx = c.rows.len;
    c.rows.push(AdtEntry { tag: tag, pay16: [0; 16], var_h: arena_null() });
    return idx;
}

fn adt_push_inline(c: AdtCol&, tag: u8, payload: const u8[:]) -> i64 {
    assert(payload.len <= ADT_INLINE_CAP);
    let idx = c.rows.len;
    var slot: u8[16] = [0; 16];
    if payload.len > 0 { slot[..payload.len].copy_from(payload); }
    c.rows.push(AdtEntry { tag: tag, pay16: slot, var_h: StrHandle { off: ADT_OFF_INLINE, len: payload.len as! i32 } });
    return idx;
}

fn adt_push_varlen(c: AdtCol&, arena: VarArena&, tag: u8, payload: const u8[:]) -> i64 {
    let idx = c.rows.len;
    let h = arena_put(arena, payload);
    c.rows.push(AdtEntry { tag: tag, pay16: [0; 16], var_h: h });
    return idx;
}

fn adt_set_row(c: AdtCol&, arena: VarArena&, idx: i64, tag: u8, payload: const u8[:]) {
    if payload.len <= ADT_INLINE_CAP {
        var slot: u8[16] = [0; 16];
        if payload.len > 0 { slot[..payload.len].copy_from(payload); }
        c.rows[idx] = AdtEntry { tag: tag, pay16: slot, var_h: StrHandle { off: ADT_OFF_INLINE, len: payload.len as! i32 } };
    } else {
        let h = arena_put(arena, payload);
        c.rows[idx] = AdtEntry { tag: tag, pay16: [0; 16], var_h: h };
    }
}

pure inline fn adt_payload(c: const AdtCol&, arena: const VarArena&, idx: i64) -> const u8[:] {
    let vh = c.rows[idx].var_h;
    if vh.off == ADT_OFF_INLINE {
        if vh.len <= 0 { return c.rows[idx].pay16[0..0]; }
        let n = min(vh.len as i64, ADT_INLINE_CAP);
        return c.rows[idx].pay16[..n];
    }
    if vh.off < 0 { return arena.buf[0..0]; }
    return arena_view(arena, vh);
}

pure inline fn adt_tag(c: const AdtCol&, idx: i64) -> u8 { return c.rows[idx].tag; }

pure inline fn adt_inline(c: const AdtCol&, idx: i64) -> const u8[:] {
    let vh = c.rows[idx].var_h;
    if vh.off != ADT_OFF_INLINE || vh.len <= 0 { return c.rows[idx].pay16[0..0]; }
    let n = min(vh.len as i64, ADT_INLINE_CAP);
    return c.rows[idx].pay16[..n];
}

pure inline fn adt_varlen(c: const AdtCol&, arena: const VarArena&, idx: i64) -> const u8[:] {
    let vh = c.rows[idx].var_h;
    if vh.off < 0 { return arena.buf[0..0]; }
    return arena_view(arena, vh);
}

// Fast AVX2 32B/iter dense scan over the 1-byte `rows.tag` SoA column (zero payload touch!).
fn adt_count_tag(c: const AdtCol&, tag: u8) -> i64 {
    return vsimd::count_byte(c.rows.tag[..], tag);
}

// ============================================================================
// 3. SwissTable-Style Flat Open-Addressed Unique Indexes (`I64Idx` & zero-dup `StrIdx`)
// ============================================================================

const IDX_EMPTY: i32 = -1;
const IDX_TOMB:  i32 = -2;

pure inline fn hash_i64(k: i64) -> u64 {
    var x = (k as! u64) ^ 0x9E3779B97F4A7C15;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

inline fn hash_bytes(s: const u8[:]) -> u64 {
    let h = hash(s);
    return if h == 0 { 1 } else { h };
}

pure fn next_pow2_cap(min_cap: i64, floor_cap: i64) -> i64 {
    let need = max(min_cap, floor_cap);
    assert(need <= MAX_IDX_CAP);
    var cap: i64 = 16;
    while cap < need { cap <<= 1; }
    return cap;
}

// 16-way SIMD SwissTable `I64Idx` directly wrapping `stdlib/dictionary.goose`!
struct I64Idx {
    count: i64                  = 0,
    map:   dictionary<i64, i32> = dictionary<i64, i32> {},
}

fn i64_idx_put(idx: I64Idx&, key: i64, row_idx: i32) {
    assert(row_idx >= 0);
    let _ = idx.map.insert(key, row_idx);
    idx.count = idx.map.count;
}

pure fn i64_idx_get(idx: const I64Idx&, key: i64) -> i32 {
    if idx.map.count == 0 { return IDX_EMPTY; }
    let h = key.hash();
    let h2 = dict_h2(h);
    let gmask = (idx.map.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(idx.map.slots.tag, base, h2);
        while m != 0 {
            let si = base + ctz(m);
            if idx.map.slots[si].kv.key == key { return idx.map.slots[si].kv.val; }
            m &= m - 1;
        }
        if match_byte16(idx.map.slots.tag, base, DICT_EMPTY) != 0 { return IDX_EMPTY; }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn i64_idx_del(idx: I64Idx&, key: i64) -> bool {
    let ok = idx.map.remove(key);
    idx.count = idx.map.count;
    return ok;
}

struct I64MgetCoro {
    qi:    i64 = 0,
    key:   i64 = 0,
    h2:    u8  = 0,
    g:     i64 = 0,
    step:  i64 = 0,
}

// 8-in-flight AMAC batched `I64Idx` lookup using `ilp::interleave_coros` (hides LLC tag-group misses).
fn i64_idx_mget(idx: const I64Idx&, keys: const i64[:], out_rows: i32[>..]&) {
    let n = keys.len;
    out_rows.clear();
    out_rows.resize(n, IDX_EMPTY);
    if n == 0 || idx.map.count == 0 { return; }
    let gmask = (idx.map.slots.len >> 4) - 1;
    let tags = idx.map.slots.tag;
    ilp::interleave_coros<I64MgetCoro>(n, 8) { qi, is_init, c, keep =>
        if is_init {
            let k = keys[qi];
            let h = k.hash();
            c.qi = qi;
            c.key = k;
            c.h2 = dict_h2(h);
            c.g = (h as! i64) & gmask;
            c.step = 0;
            prefetch_read(tags[c.g << 4], 3);
        } else {
            let base = c.g << 4;
            var m = match_byte16(tags, base, c.h2);
            while m != 0 {
                let si = base + ctz(m);
                if idx.map.slots[si].kv.key == c.key {
                    out_rows[c.qi] = idx.map.slots[si].kv.val;
                    keep = false;
                    break;
                }
                m &= m - 1;
            }
            if keep {
                if match_byte16(tags, base, DICT_EMPTY) != 0 {
                    keep = false;
                } else {
                    c.step += 1;
                    c.g = (c.g + c.step) & gmask;
                    prefetch_read(tags[c.g << 4], 3);
                }
            }
        }
    };
}

// Zero-duplication 16-way SIMD SwissTable unique string index (`match_byte16` + `dict_h2`!).
soa struct StrSlot {
    sealed tag: u8,
    hash:       u64,
    handle:     StrHandle,
    row:        i32,
}

struct StrIdx {
    count: i64          = 0,
    used:  i64          = 0,
    slots: StrSlot[>..] = [],
}

fn str_idx_grow(idx: StrIdx&, min_cap: i64) {
    let cap = next_pow2_cap(min_cap, max(idx.count * 2 + 1, 16));
    var ns: StrSlot[>..] = [];
    ns.resize(cap, StrSlot { tag: DICT_EMPTY, hash: 0, handle: arena_null(), row: IDX_EMPTY });
    let gmask = (cap >> 4) - 1;
    for i in 0..idx.slots.len {
        let tg = idx.slots[i].tag;
        if tg < 128 {
            let h = idx.slots[i].hash;
            var g = (h as! i64) & gmask;
            var step: i64 = 0;
            loop {
                let base = g << 4;
                let nf = match_high_bit16(ns.tag, base);
                if nf != 0 {
                    let dst = base + ctz(nf);
                    ns[dst].tag = tg;
                    ns[dst].hash = h;
                    ns[dst].handle = idx.slots[i].handle;
                    ns[dst].row = idx.slots[i].row;
                    break;
                }
                step += 1;
                g = (g + step) & gmask;
            }
        }
    }
    idx.slots = copy(ns);
    idx.used = idx.count;
}

fn str_idx_put(idx: StrIdx&, arena: const VarArena&, key_h: StrHandle, row_idx: i32) {
    assert(row_idx >= 0 && !arena_is_null(key_h));
    if idx.slots.len == 0 || (idx.used + 1) * 8 >= idx.slots.len * 7 {
        let next_cap = if idx.slots.len == 0 {
            64
        } else if idx.count * 10 < idx.slots.len * 4 {
            idx.slots.len
        } else {
            idx.slots.len * 2
        };
        str_idx_grow(idx, next_cap);
    }
    let key = arena_view(arena, key_h);
    let h = hash_bytes(key);
    let h2 = dict_h2(h);
    let gmask = (idx.slots.len >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    var first_free: i64 = -1;
    loop {
        let base = g << 4;
        var m = match_byte16(idx.slots.tag, base, h2);
        while m != 0 {
            let si = base + ctz(m);
            if idx.slots[si].hash == h && arena_view(arena, idx.slots[si].handle) == key {
                idx.slots[si].handle = key_h;
                idx.slots[si].row = row_idx;
                return;
            }
            m &= m - 1;
        }
        if first_free < 0 {
            let nf = match_high_bit16(idx.slots.tag, base);
            if nf != 0 { first_free = base + ctz(nf); }
        }
        if match_byte16(idx.slots.tag, base, DICT_EMPTY) != 0 {
            if idx.slots[first_free].tag == DICT_EMPTY { idx.used += 1; }
            idx.slots[first_free].tag = h2;
            idx.slots[first_free].hash = h;
            idx.slots[first_free].handle = key_h;
            idx.slots[first_free].row = row_idx;
            idx.count += 1;
            return;
        }
        step += 1;
        g = (g + step) & gmask;
    }
}

pure fn str_idx_get(idx: const StrIdx&, arena: const VarArena&, key: const u8[:]) -> i32 {
    let n = idx.slots.len;
    if n == 0 || idx.count == 0 { return IDX_EMPTY; }
    let h = hash_bytes(key);
    let h2 = dict_h2(h);
    let gmask = (n >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(idx.slots.tag, base, h2);
        while m != 0 {
            let si = base + ctz(m);
            if idx.slots[si].hash == h && arena_view(arena, idx.slots[si].handle) == key {
                return idx.slots[si].row;
            }
            m &= m - 1;
        }
        if match_byte16(idx.slots.tag, base, DICT_EMPTY) != 0 { return IDX_EMPTY; }
        step += 1;
        g = (g + step) & gmask;
    }
}

fn str_idx_del(idx: StrIdx&, arena: const VarArena&, key: const u8[:]) -> bool {
    let n = idx.slots.len;
    if n == 0 || idx.count == 0 { return false; }
    let h = hash_bytes(key);
    let h2 = dict_h2(h);
    let gmask = (n >> 4) - 1;
    var g = (h as! i64) & gmask;
    var step: i64 = 0;
    loop {
        let base = g << 4;
        var m = match_byte16(idx.slots.tag, base, h2);
        while m != 0 {
            let si = base + ctz(m);
            if idx.slots[si].hash == h && arena_view(arena, idx.slots[si].handle) == key {
                let has_empty = match_byte16(idx.slots.tag, base, DICT_EMPTY) != 0;
                idx.slots[si].tag = if has_empty { DICT_EMPTY } else { DICT_DELETED };
                idx.slots[si].row = IDX_TOMB;
                if has_empty && idx.used > 0 { idx.used -= 1; }
                idx.count -= 1;
                return true;
            }
            m &= m - 1;
        }
        if match_byte16(idx.slots.tag, base, DICT_EMPTY) != 0 { return false; }
        step += 1;
        g = (g + step) & gmask;
    }
}

struct StrMgetCoro {
    qi:     i64 = 0,
    h:      u64 = 0,
    h2:     u8  = 0,
    g:      i64 = 0,
    step:   i64 = 0,
    cand_m: u32 = 0,
    cand_s: i64 = -1,
    stage:  i64 = 0, // 0 = probe tag group, 1 = verify arena bytes after prefetch
}

// 8-in-flight 2-hop AMAC batched `StrIdx` lookup (hop 1: tag group, hop 2: VarArena key bytes!).
fn str_idx_mget(idx: const StrIdx&, arena: const VarArena&,
                keys_buf: const u8[:], k_offs: const i64[:], k_lens: const i64[:],
                out_rows: i32[>..]&) {
    let n = k_offs.len;
    out_rows.clear();
    out_rows.resize(n, IDX_EMPTY);
    if n == 0 || k_lens.len != n || idx.slots.len == 0 || idx.count == 0 { return; }
    let gmask = (idx.slots.len >> 4) - 1;
    let tags = idx.slots.tag;
    ilp::interleave_coros<StrMgetCoro>(n, 8) { qi, is_init, c, keep =>
        if is_init {
            let k = keys_buf[k_offs[qi]..k_offs[qi] + k_lens[qi]];
            let h = hash_bytes(k);
            c.qi = qi;
            c.h = h;
            c.h2 = dict_h2(h);
            c.g = (h as! i64) & gmask;
            c.step = 0;
            c.cand_m = 0;
            c.cand_s = -1;
            c.stage = 0;
            prefetch_read(tags[c.g << 4], 3);
        } else if c.stage == 1 {
            let si = c.cand_s;
            let k = keys_buf[k_offs[c.qi]..k_offs[c.qi] + k_lens[c.qi]];
            if arena_view(arena, idx.slots[si].handle) == k {
                out_rows[c.qi] = idx.slots[si].row;
                keep = false;
            } else {
                // Resume remaining h2 matches in current group.
                c.stage = 0;
                var found_next = false;
                let base = c.g << 4;
                while c.cand_m != 0 {
                    let s2 = base + ctz(c.cand_m as u64);
                    c.cand_m &= c.cand_m - 1;
                    if idx.slots[s2].hash == c.h {
                        let sh = idx.slots[s2].handle;
                        if sh.off >= 0 && sh.off < arena.buf.len { prefetch_read(arena.buf[sh.off], 3); }
                        c.cand_s = s2;
                        c.stage = 1;
                        found_next = true;
                        break;
                    }
                }
                if !found_next {
                    if match_byte16(tags, base, DICT_EMPTY) != 0 {
                        keep = false;
                    } else {
                        c.step += 1;
                        c.g = (c.g + c.step) & gmask;
                        prefetch_read(tags[c.g << 4], 3);
                    }
                }
            }
        } else {
            let base = c.g << 4;
            var m = match_byte16(tags, base, c.h2);
            var dispatched = false;
            while m != 0 {
                let si = base + ctz(m);
                m &= m - 1;
                if idx.slots[si].hash == c.h {
                    let sh = idx.slots[si].handle;
                    if sh.off >= 0 && sh.off < arena.buf.len { prefetch_read(arena.buf[sh.off], 3); }
                    c.cand_m = m;
                    c.cand_s = si;
                    c.stage = 1;
                    dispatched = true;
                    break;
                }
            }
            if !dispatched {
                if match_byte16(tags, base, DICT_EMPTY) != 0 {
                    keep = false;
                } else {
                    c.step += 1;
                    c.g = (c.g + c.step) & gmask;
                    prefetch_read(tags[c.g << 4], 3);
                }
            }
        }
    };
}

inline fn fss_heap_worse(s_a: f32, r_a: i64, s_b: f32, r_b: i64) -> bool {
    if s_a != s_b { return s_a < s_b; }
    return r_a > r_b;
}

inline fn fss_heap_sift_down(h_scores: f32[:], h_rows: i64[:], n: i64, i0: i64) {
    var i = i0;
    loop {
        let l = i * 2 + 1;
        if l >= n { break; }
        let r = l + 1;
        var best = l;
        if r < n && fss_heap_worse(h_scores[r], h_rows[r], h_scores[l], h_rows[l]) {
            best = r;
        }
        if !fss_heap_worse(h_scores[best], h_rows[best], h_scores[i], h_rows[i]) { break; }
        let ts = h_scores[i]; h_scores[i] = h_scores[best]; h_scores[best] = ts;
        let tr = h_rows[i];   h_rows[i] = h_rows[best];     h_rows[best] = tr;
        i = best;
    }
}

inline fn fss_heap_push(h_scores: f32[>..]&, h_rows: i64[>..]&, cap: i64, sc: f32, row: i64) {
    if h_rows.len < cap {
        var i = h_rows.len;
        h_scores.push(sc);
        h_rows.push(row);
        while i > 0 {
            let p = (i - 1) >> 1;
            if !fss_heap_worse(h_scores[i], h_rows[i], h_scores[p], h_rows[p]) { break; }
            let ts = h_scores[i]; h_scores[i] = h_scores[p]; h_scores[p] = ts;
            let tr = h_rows[i];   h_rows[i] = h_rows[p];     h_rows[p] = tr;
            i = p;
        }
    } else if fss_heap_worse(h_scores[0], h_rows[0], sc, row) {
        h_scores[0] = sc;
        h_rows[0] = row;
        fss_heap_sift_down(h_scores[..], h_rows[..], cap, 0);
    }
}

// Stage 43B: 1-pass fused AVX2 `cmpeq_u8x16` + `fma_f32x8` + inline `O(k)` min-heap + SIMD threshold reject (0 `O(N)` alloc!).
simd fn filter_score_soa(f0: const f32[:], f1: const f32[:], f2: const f32[:],
                         tags: const u8[:], want_tag: u8, min_f0: f32,
                         w0: f32, w1: f32, w2: f32, bias: f32,
                         k: i64, out_rows: i64[>..]&, out_scores: f32[>..]&) {
    out_rows.clear();
    out_scores.clear();
    let n = f0.len;
    if n <= 0 || k <= 0 || f1.len != n || f2.len != n || tags.len != n { return; }
    let cap = min(k, n);
    var h_rows: i64[>..] = [];
    var h_scores: f32[>..] = [];
    let vw0 = vsimd::splat_f32x8(w0);
    let vw1 = vsimd::splat_f32x8(w1);
    let vw2 = vsimd::splat_f32x8(w2);
    let vbias = vsimd::splat_f32x8(bias);
    let vmin = vsimd::splat_f32x8(min_f0);
    let vsent = vsimd::splat_f32x8(-3.0e38);
    let vwant = vsimd::splat_u8x16(want_tag);
    var vthresh = vsent;
    var full = false;

    var i: i64 = 0;
    while i + 16 <= n {
        let tmask16 = vsimd::movemask_u8x16(vsimd::cmpeq_u8x16(vsimd::load_u8x16(tags, i), vwant));
        if tmask16 == 0 { i += 16; continue; }
        for half in 0..2 {
            let tmask8 = (tmask16 >> ((half * 8) as! u32)) & 255;
            if tmask8 == 0 { continue; }
            let base = i + half * 8;
            let v0 = vsimd::load_f32x8(f0, base);
            let pmask = vsimd::movemask_f32x8(vsimd::cmple_f32x8(vmin, v0)) & tmask8;
            if pmask == 0 { continue; }
            let v1 = vsimd::load_f32x8(f1, base);
            let v2 = vsimd::load_f32x8(f2, base);
            let raw_s = vsimd::fma_f32x8(v2, vw2, vsimd::fma_f32x8(v1, vw1, vsimd::fma_f32x8(v0, vw0, vbias)));
            var cand_m = vsimd::movemask_f32x8(vsimd::cmplt_f32x8(vsent, raw_s)) & pmask;
            if full {
                cand_m &= vsimd::movemask_f32x8(vsimd::cmple_f32x8(vthresh, raw_s));
            }
            var m = cand_m as u64;
            while m != 0 {
                let lane = ctz(m);
                let sc = raw_s.v[lane];
                fss_heap_push(h_scores, h_rows, cap, sc, base + lane);
                if h_rows.len == cap {
                    full = true;
                    vthresh = vsimd::splat_f32x8(h_scores[0]);
                }
                m &= m - 1;
            }
        }
        i += 16;
    }
    while i < n {
        if tags[i] == want_tag && f0[i] >= min_f0 {
            let sc = mul_add(f2[i], w2, mul_add(f1[i], w1, mul_add(f0[i], w0, bias)));
            if sc > -3.0e38 {
                if !full || sc >= h_scores[0] {
                    fss_heap_push(h_scores, h_rows, cap, sc, i);
                    if h_rows.len == cap { full = true; }
                }
            }
        }
        i += 1;
    }
    let m_out = h_rows.len;
    if m_out == 0 { return; }
    // Heap-sort ascending (popping worst to the end) => final arrays are descending by score, ascending by row!
    var sz = m_out;
    while sz > 1 {
        sz -= 1;
        let ts = h_scores[0]; h_scores[0] = h_scores[sz]; h_scores[sz] = ts;
        let tr = h_rows[0];   h_rows[0] = h_rows[sz];     h_rows[sz] = tr;
        fss_heap_sift_down(h_scores[..], h_rows[..], sz, 0);
    }
    for j in 0..m_out {
        out_rows.push(h_rows[j]);
        out_scores.push(h_scores[j]);
    }
}

// ============================================================================
// 4. Bitmap Junction Store (`JunctionStore` — O(1) `has`, `count`, idempotent `put`/`del`)
// ============================================================================

const JUNC_EMPTY: u8 = 0;
const JUNC_LIVE:  u8 = 1;
const JUNC_TOMB:  u8 = 2;

pure inline fn hash_pair(a: i64, b: i64) -> u64 {
    return hash_i64(a) ^ (hash_i64(b) * 0x9E3779B97F4A7C15 + 0x517CC1B727220A95);
}

// Single `soa struct` packs five 128 B-aligned contiguous columns so `JunctionStore` embeds freely
// inside any `root struct` and supports whole-struct reset (`G_FAVS = JunctionStore { .. }`):
// `count` & `fast_bits` stay L1-hot for `from_id <= 64`, `ov_*` handles `from_id > 64`, and
// `junc_to_mask2048`/`junc_intersect_mask2048` bridge directly into Cone-0 `bits::Mask2048`.
soa struct JuncSlot {
    count:     u32,
    fast_bits: u64,
    ov_from:   i64,
    ov_to:     i64,
    ov_state:  u8,
}

struct JunctionStore {
    ov_count: i64           = 0,
    ov_used:  i64           = 0,
    slots:    JuncSlot[>..] = [],
}

fn junc_grow(j: JunctionStore&, min_cap: i64) {
    let floor_c = max(j.slots.len, max(j.ov_count * 2 + 1, 64));
    let cap = next_pow2_cap(min_cap, floor_c);
    var ns: JuncSlot[>..] = [];
    ns.resize(cap, JuncSlot { count: 0, fast_bits: 0, ov_from: 0, ov_to: 0, ov_state: JUNC_EMPTY });
    let old_n = j.slots.len;
    let mask = cap - 1;
    for i in 0..old_n {
        ns[i].count = j.slots[i].count;
        ns[i].fast_bits = j.slots[i].fast_bits;
    }
    for i in 0..old_n {
        if j.slots[i].ov_state == JUNC_LIVE {
            let f = j.slots[i].ov_from;
            let t = j.slots[i].ov_to;
            var slot = (hash_pair(f, t) as! i64) & mask;
            while ns[slot].ov_state != JUNC_EMPTY { slot = (slot + 1) & mask; }
            ns[slot].ov_from = f;
            ns[slot].ov_to = t;
            ns[slot].ov_state = JUNC_LIVE;
        }
    }
    j.slots.clear();
    j.slots.resize(cap, JuncSlot { count: 0, fast_bits: 0, ov_from: 0, ov_to: 0, ov_state: JUNC_EMPTY });
    for i in 0..cap {
        j.slots[i].count = ns[i].count;
        j.slots[i].fast_bits = ns[i].fast_bits;
        j.slots[i].ov_from = ns[i].ov_from;
        j.slots[i].ov_to = ns[i].ov_to;
        j.slots[i].ov_state = ns[i].ov_state;
    }
    j.ov_used = j.ov_count;
}

pure inline fn junc_count(j: const JunctionStore&, to_id: i64) -> u32 {
    if to_id < 0 || to_id >= j.slots.len { return 0; }
    return j.slots[to_id].count;
}

pure fn junc_has(j: const JunctionStore&, from_id: i64, to_id: i64) -> bool {
    let n = j.slots.len;
    if from_id <= 0 || to_id < 0 || to_id >= n { return false; }
    if likely(from_id <= 64) {
        return (j.slots[to_id].fast_bits & ((1 as u64) << ((from_id - 1) as! u64))) != 0;
    }
    let mask = n - 1;
    var slot = (hash_pair(from_id, to_id) as! i64) & mask;
    loop {
        let st = j.slots[slot].ov_state;
        if st == JUNC_EMPTY { return false; }
        if st == JUNC_LIVE && j.slots[slot].ov_from == from_id && j.slots[slot].ov_to == to_id { return true; }
        slot = (slot + 1) & mask;
    }
}

// Idempotent insert (`from_id > 0`, `0 <= to_id < JUNC_MAX_TO_ID`): returns `true` iff newly inserted.
fn junc_put(j: JunctionStore&, from_id: i64, to_id: i64) -> bool {
    if from_id <= 0 || to_id < 0 || to_id >= JUNC_MAX_TO_ID { return false; }
    if to_id >= j.slots.len { junc_grow(j, to_id + 1); }
    if likely(from_id <= 64) {
        let bit: u64 = (1 as u64) << ((from_id - 1) as! u64);
        if (j.slots[to_id].fast_bits & bit) != 0 { return false; }
        j.slots[to_id].fast_bits |= bit;
        j.slots[to_id].count += 1;
        return true;
    }
    if (j.ov_used + 1) * 10 >= j.slots.len * 7 {
        let nc = if j.ov_count * 10 < j.slots.len * 4 { j.slots.len } else { j.slots.len * 2 };
        junc_grow(j, nc);
    }
    let mask = j.slots.len - 1;
    var slot = (hash_pair(from_id, to_id) as! i64) & mask;
    var tomb: i64 = -1;
    loop {
        let st = j.slots[slot].ov_state;
        if st == JUNC_EMPTY {
            let dst = if tomb >= 0 { tomb } else { slot };
            if tomb < 0 { j.ov_used += 1; }
            j.slots[dst].ov_from = from_id;
            j.slots[dst].ov_to = to_id;
            j.slots[dst].ov_state = JUNC_LIVE;
            j.ov_count += 1;
            j.slots[to_id].count += 1;
            return true;
        }
        if st == JUNC_TOMB {
            if tomb < 0 { tomb = slot; }
        } else if j.slots[slot].ov_from == from_id && j.slots[slot].ov_to == to_id {
            return false;
        }
        slot = (slot + 1) & mask;
    }
}

fn junc_del(j: JunctionStore&, from_id: i64, to_id: i64) -> bool {
    let n = j.slots.len;
    if from_id <= 0 || to_id < 0 || to_id >= n { return false; }
    if likely(from_id <= 64) {
        let bit: u64 = (1 as u64) << ((from_id - 1) as! u64);
        if (j.slots[to_id].fast_bits & bit) == 0 { return false; }
        j.slots[to_id].fast_bits &= ~bit;
        if j.slots[to_id].count > 0 { j.slots[to_id].count -= 1; }
        return true;
    }
    let mask = n - 1;
    var slot = (hash_pair(from_id, to_id) as! i64) & mask;
    loop {
        let st = j.slots[slot].ov_state;
        if st == JUNC_EMPTY { return false; }
        if st == JUNC_LIVE && j.slots[slot].ov_from == from_id && j.slots[slot].ov_to == to_id {
            j.slots[slot].ov_state = JUNC_TOMB;
            j.ov_count -= 1;
            if j.slots[to_id].count > 0 { j.slots[to_id].count -= 1; }
            return true;
        }
        slot = (slot + 1) & mask;
    }
}

// Stage 52B (`CP-205`): Materializes `from_id in 1..=2048` for `to_id` into Cone-0 `bits::Mask2048`.
fn junc_to_mask2048(j: const JunctionStore&, to_id: i64) -> bits::Mask2048 {
    var m = bits::mask2048_empty(bits::MASK2048_BITS);
    if to_id < 0 || to_id >= j.slots.len { return m; }
    m.words[0] = j.slots[to_id].fast_bits;
    if j.ov_count > 0 {
        for i in 0..j.slots.len {
            if j.slots[i].ov_state == JUNC_LIVE && j.slots[i].ov_to == to_id {
                let fid = j.slots[i].ov_from;
                if fid > 64 && fid <= bits::MASK2048_BITS {
                    bits::mask2048_set(m, fid - 1);
                }
            }
        }
    }
    return m;
}

fn junc_intersect_mask2048(j: const JunctionStore&, to_id: i64, filter: const bits::Mask2048&) -> bits::Mask2048 {
    let jm = junc_to_mask2048(j, to_id);
    return bits::mask2048_and(jm, filter);
}

// ============================================================================
// 5. Pre-Sorted Descending Order Index (`(created_at DESC, id DESC)`)
// ============================================================================

struct OrderEntry {
    key_h:   StrHandle,
    id:      i64 = 0,
    row_idx: i32 = 0,
}

struct DescOrderIdx {
    // Stored ascending internally so typical newest-item append is O(1); paginated in reverse!
    asc: OrderEntry[>..] = [],
}

pure fn cmp_bytes(a: const u8[:], b: const u8[:]) -> i64 {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return if a[i] < b[i] { -1 } else { 1 }; }
    }
    return if a.len < b.len { -1 } else if a.len > b.len { 1 } else { 0 };
}

pure fn order_less(arena: const VarArena&, a_h: StrHandle, a_id: i64, b_h: StrHandle, b_id: i64) -> bool {
    let c = cmp_bytes(arena_view(arena, a_h), arena_view(arena, b_h));
    if c != 0 { return c < 0; }
    return a_id < b_id;
}

// Inserts `(key_h, id, row_idx)` maintaining `(key ASC, id ASC)` so reverse iteration is `(key DESC, id DESC)`.
// O(1) fast path when the new item is `>=` the current newest element!
fn order_insert(ord: DescOrderIdx&, arena: const VarArena&, key_h: StrHandle, id: i64, row_idx: i32) {
    let e = OrderEntry { key_h: key_h, id: id, row_idx: row_idx };
    let n = ord.asc.len;
    if n == 0 || !order_less(arena, key_h, id, ord.asc[n - 1].key_h, ord.asc[n - 1].id) {
        ord.asc.push(e);
        return;
    }
    var lo: i64 = 0;
    var hi: i64 = n;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if order_less(arena, ord.asc[mid].key_h, ord.asc[mid].id, key_h, id) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    ord.asc.push(e);
    var k = n;
    while k > lo {
        ord.asc[k] = ord.asc[k - 1];
        k -= 1;
    }
    ord.asc[lo] = e;
}

// Returns the `k`-th newest `row_idx` (`0 <= k < ord.asc.len`) in O(1).
pure inline fn order_desc_row(ord: const DescOrderIdx&, k: i64) -> i32 {
    return ord.asc[ord.asc.len - 1 - k].row_idx;
}

// Removes the entry matching `row_idx` from `ord.asc`, preserving `(key ASC, id ASC)`.
fn order_del(ord: DescOrderIdx&, row_idx: i32) {
    let n = ord.asc.len;
    var pos: i64 = -1;
    for i in 0..n {
        if ord.asc[i].row_idx == row_idx { pos = i; break; }
    }
    if pos < 0 { return; }
    var k = pos;
    while k + 1 < n {
        ord.asc[k] = ord.asc[k + 1];
        k += 1;
    }
    let _ = ord.asc.pop();
}

// Stage 43C: Tuple-backed non-unique & `i64`/composite range secondary indexes reusing Primitive 1's `SimdBTree16`!
root struct RangeI64Idx {
    bt: gfork_kv::SimdBTree16 = gfork_kv::SimdBTree16 {},
}

fn range_i64_insert(idx: RangeI64Idx&, key: i64, row_idx: i32) {
    gfork_kv::bt16_insert(idx.bt, key, row_idx, true);
}

fn range_i64_delete(idx: RangeI64Idx&, key: i64, row_idx: i32) -> bool {
    return gfork_kv::bt16_delete(idx.bt, key, row_idx, true);
}

fn range_i64_scan(idx: const RangeI64Idx&, lo: i64, hi: i64, limit: i64, reverse: bool, out_rows: i32[>..]&) {
    out_rows.clear();
    var ks: i64[>..] = [];
    var vs: i64[>..] = [];
    gfork_kv::bt16_range(idx.bt, lo, hi, limit, reverse, ks, vs);
    for v in vs { out_rows.push(v as! i32); }
}

// Composite order-preserving Tuple secondary index (supports arbitrary multi-column Tuple keys!).
root struct TupleRangeIdx {
    buf:  u8[>..]  = [],
    offs: i64[>..] = [],
    lens: i64[>..] = [],
    rows: i32[>..] = [],
}

pure fn tuple_bytes_cmp(a: const u8[:], b: const u8[:]) -> i64 {
    let lim = if a.len < b.len { a.len } else { b.len };
    for i in 0..lim {
        if a[i] != b[i] { return if a[i] < b[i] { -1 } else { 1 }; }
    }
    if a.len < b.len { return -1; }
    if a.len > b.len { return 1; }
    return 0;
}

fn tuple_idx_lb(idx: const TupleRangeIdx&, key: const u8[:]) -> i64 {
    var lo: i64 = 0;
    var hi = idx.offs.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let mk = idx.buf[idx.offs[mid]..idx.offs[mid] + idx.lens[mid]];
        if tuple_bytes_cmp(mk, key) < 0 { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

fn tuple_idx_insert(idx: TupleRangeIdx&, tuple_key: const u8[:], row_idx: i32) {
    var pos = tuple_idx_lb(idx, tuple_key);
    while pos < idx.offs.len {
        let mk = idx.buf[idx.offs[pos]..idx.offs[pos] + idx.lens[pos]];
        if tuple_bytes_cmp(mk, tuple_key) != 0 { break; }
        if idx.rows[pos] == row_idx { return; }
        if idx.rows[pos] > row_idx { break; }
        pos += 1;
    }
    let ko = idx.buf.len;
    idx.buf.append(tuple_key);
    idx.offs.push(0);
    idx.lens.push(0);
    idx.rows.push(0);
    var i = idx.offs.len - 1;
    while i > pos {
        idx.offs[i] = idx.offs[i - 1];
        idx.lens[i] = idx.lens[i - 1];
        idx.rows[i] = idx.rows[i - 1];
        i -= 1;
    }
    idx.offs[pos] = ko;
    idx.lens[pos] = tuple_key.len;
    idx.rows[pos] = row_idx;
}

fn tuple_idx_delete(idx: TupleRangeIdx&, tuple_key: const u8[:], row_idx: i32) -> bool {
    var pos = tuple_idx_lb(idx, tuple_key);
    while pos < idx.offs.len {
        let mk = idx.buf[idx.offs[pos]..idx.offs[pos] + idx.lens[pos]];
        if tuple_bytes_cmp(mk, tuple_key) != 0 { return false; }
        if idx.rows[pos] == row_idx {
            let n = idx.offs.len;
            for j in pos..(n - 1) {
                idx.offs[j] = idx.offs[j + 1];
                idx.lens[j] = idx.lens[j + 1];
                idx.rows[j] = idx.rows[j + 1];
            }
            let _ = idx.offs.pop();
            let _ = idx.lens.pop();
            let _ = idx.rows.pop();
            // Compact `idx.buf` when dead bytes exceed half the buffer (`>= 4 KiB` threshold).
            if idx.buf.len >= 4096 {
                var live_b: i64 = 0;
                for l in idx.lens { live_b += l; }
                if live_b * 2 <= idx.buf.len {
                    var nb: u8[>..] = [];
                    for i in 0..idx.offs.len {
                        let o = idx.offs[i];
                        let l = idx.lens[i];
                        idx.offs[i] = nb.len;
                        if l > 0 { nb.append(idx.buf[o..o + l]); }
                    }
                    idx.buf.clear();
                    idx.buf.append(nb[..]);
                }
            }
            return true;
        }
        pos += 1;
    }
    return false;
}

// Scans `[lo_key, hi_key)` (empty `hi_key` = unbounded), forward or reverse.
fn tuple_idx_scan(idx: const TupleRangeIdx&, lo_key: const u8[:], hi_key: const u8[:],
                  limit: i64, reverse: bool, out_rows: i32[>..]&) {
    out_rows.clear();
    if limit <= 0 || idx.offs.len == 0 { return; }
    if !reverse {
        var pos = if lo_key.len > 0 { tuple_idx_lb(idx, lo_key) } else { 0 };
        while pos < idx.offs.len && out_rows.len < limit {
            let mk = idx.buf[idx.offs[pos]..idx.offs[pos] + idx.lens[pos]];
            if hi_key.len > 0 && tuple_bytes_cmp(mk, hi_key) >= 0 { break; }
            out_rows.push(idx.rows[pos]);
            pos += 1;
        }
    } else {
        var pos = if hi_key.len > 0 { tuple_idx_lb(idx, hi_key) - 1 } else { idx.offs.len - 1 };
        while pos >= 0 && out_rows.len < limit {
            let mk = idx.buf[idx.offs[pos]..idx.offs[pos] + idx.lens[pos]];
            if lo_key.len > 0 && tuple_bytes_cmp(mk, lo_key) < 0 { break; }
            out_rows.push(idx.rows[pos]);
            pos -= 1;
        }
    }
}

// ============================================================================
// 6. `GforkCore` Crash-Atomic WAL & `version_fence` Schema Migration Adapter
// ============================================================================

const MAX_WAL_REC_VAL:  i64 = 3800;
const WAL_REC_INLINE:   u8  = 0;
const WAL_REC_CHUNKED:  u8  = 1;
const WAL_REC_MIGRATED: u8  = 2; // Online disk `#migrate` envelope: `[2][ver:u16le][payload]`
const MAX_WAL_CHUNKS:   i64 = 60; // Fits with manifest inside 1 atomic `WORKER_RING_CAP` (64) batch!

fn wal_ensure_space<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&, needed_bytes: i64) -> bool {
    let wal_cap = gfork_core::effective_wal_cap(core);
    if needed_bytes <= 0 || needed_bytes > wal_cap { return false; }
    if (core.wal_tail_off as i64) + needed_bytes <= wal_cap { return true; }
    // Freeze hot_log -> warm_log before flushing cold segments so `bounds.flushed == bounds.tail`!
    gfork_core::freeze_warm(core);
    if !gfork_core::flush_cold(core, dev, s) { return false; }
    if !gfork_core::rotate_wal(core, dev, s) { return false; }
    return (core.wal_tail_off as i64) + needed_bytes <= wal_cap;
}

// Durably logs a typed record `(table_id, pk, payload)` in a SINGLE crash-atomic `commit_batch`.
//   - Small records (`<= 3799 B`): 8 B key `pk`, value `[0][payload]`.
//   - Large records (`> 3799 B`): generation-tagged 20 B chunk keys `(pk, gen, ci)` + 8 B manifest key
//     `pk` `[1][total_len:4][n_chunks:4][gen:8]` (`gen = core.bounds.tail + 1`), all queued together in
//     ONE `commit_batch`. Because WAL pages are CRC32C hash-chained, a mid-write crash before the
//     manifest page leaves any previous generation's manifest and chunks 100% intact!
fn wal_put_record<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     table_id: u8, pk: i64, payload: const u8[:], ts_ms: u64) -> u64, bool {
    if table_id >= 63 || core.n_workers <= 0 || core.w_heads.len < core.n_workers || core.w_tails.len < core.n_workers {
        return 0, false;
    }
    let pending0 = core.w_tails[0].val - core.w_heads[0].val;
    var total_pending: i64 = 0;
    for w in 0..core.n_workers {
        let pw = core.w_tails[w].val - core.w_heads[w].val;
        if pw > 0 { total_pending += pw; }
    }
    var kb: u8[8] = [0; 8];
    binary::put_u64le(kb[..], 0, pk as! u64);

    if payload.len + 1 <= MAX_WAL_REC_VAL {
        if pending0 + 1 > gfork_core::WORKER_RING_CAP { return 0, false; }
        if !wal_ensure_space(core, dev, s, (total_pending + 1) * 4096) { return 0, false; }
        var val: u8[>..] = [];
        val.push(WAL_REC_INLINE);
        if payload.len > 0 { val.append(payload); }
        if !gfork_core::enqueue_put(core, 0, table_id, kb[..], val[..], ts_ms) { return 0, false; }
        let res = gfork_core::commit_batch(core, dev, s);
        return res.last_lsn, res.ok;
    }

    let n_chunks = (payload.len + MAX_WAL_REC_VAL - 1) / MAX_WAL_REC_VAL;
    if n_chunks > MAX_WAL_CHUNKS { return 0, false; }
    if pending0 + n_chunks + 1 > gfork_core::WORKER_RING_CAP { return 0, false; }
    // Exact worst-case WAL space: every pending op + chunk + manifest consumes at most 1 page (4096 B).
    let needed = (total_pending + n_chunks + 1) * 4096;
    if !wal_ensure_space(core, dev, s, needed) { return 0, false; }

    let gen: u64 = core.bounds.tail + 1;
    for ci in 0..n_chunks {
        let start = ci * MAX_WAL_REC_VAL;
        let end = min(start + MAX_WAL_REC_VAL, payload.len);
        var ck: u8[20] = [0; 20];
        binary::put_u64le(ck[..], 0, pk as! u64);
        binary::put_u64le(ck[..], 8, gen);
        binary::put_u32le(ck[..], 16, ci as! u32);
        if !gfork_core::enqueue_put(core, 0, table_id, ck[..], payload[start..end], ts_ms) { return 0, false; }
    }
    var mf: u8[17] = [0; 17];
    mf[0] = WAL_REC_CHUNKED;
    binary::put_u32le(mf[..], 1, payload.len as! u32);
    binary::put_u32le(mf[..], 5, n_chunks as! u32);
    binary::put_u64le(mf[..], 9, gen);
    if !gfork_core::enqueue_put(core, 0, table_id, kb[..], mf[..], ts_ms) { return 0, false; }
    let res = gfork_core::commit_batch(core, dev, s);
    return res.last_lsn, res.ok;
}

// Reads back a record written by `wal_put_record` (handling both inline and generation-tagged chunked records).
fn wal_get_record<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     table_id: u8, pk: i64, out: u8[>..]&) -> bool, bool {
    out.clear();
    if table_id >= 63 { return false, false; }
    var kb: u8[8] = [0; 8];
    binary::put_u64le(kb[..], 0, pk as! u64);
    var raw: u8[>..] = [];
    let found, ok = gfork_core::get(core, dev, s, table_id, kb[..], raw);
    if !ok || !found { return false, ok; }
    if raw.len == 0 { return false, false; }
    if raw[0] == WAL_REC_INLINE {
        if raw.len > 1 { out.append(raw[1..]); }
        return true, true;
    }
    if raw[0] != WAL_REC_CHUNKED || raw.len != 17 { return false, false; }
    let total_len = (load_le32(raw[..], 1) as! u32) as i64;
    let n_chunks = (load_le32(raw[..], 5) as! u32) as i64;
    let gen: u64 = load_le64(raw[..], 9) as! u64;
    if n_chunks <= 0 || n_chunks > MAX_WAL_CHUNKS { return false, false; }
    var chunk: u8[>..] = [];
    for ci in 0..n_chunks {
        var ck: u8[20] = [0; 20];
        binary::put_u64le(ck[..], 0, pk as! u64);
        binary::put_u64le(ck[..], 8, gen);
        binary::put_u32le(ck[..], 16, ci as! u32);
        chunk.clear();
        let cf, cok = gfork_core::get(core, dev, s, table_id, ck[..], chunk);
        if !cok || !cf { out.clear(); return false, false; }
        out.append(chunk[..]);
    }
    if out.len != total_len { out.clear(); return false, false; }
    return true, true;
}

// Crash-atomic WAL delete for a `#record` by `i64` primary key (tombstones the 8 B LE PK key in `GforkCore`).
fn wal_del_record<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     table_id: u8, pk: i64, ts_ms: u64) -> u64, bool {
    if table_id >= 63 || core.n_workers <= 0 || core.w_heads.len < core.n_workers || core.w_tails.len < core.n_workers {
        return 0, false;
    }
    var kb: u8[8] = [0; 8];
    binary::put_u64le(kb[..], 0, pk as! u64);
    var total_pending: i64 = 0;
    for w in 0..core.n_workers {
        let pw = core.w_tails[w].val - core.w_heads[w].val;
        if pw > 0 { total_pending += pw; }
    }
    let need = (total_pending + 1) * gfork_core::PAGE_SIZE;
    if !wal_ensure_space(core, dev, s, need) { return 0, false; }
    return gfork_core::del(core, dev, s, table_id, kb[..], ts_ms);
}

// Stage 43C: Online disk `#migrate` envelope `[2][ver:u16le][payload]` + auto-WAL CRUD helpers!
fn wal_put_versioned<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        table_id: u8, pk: i64, schema_ver: u16, payload: const u8[:], ts_ms: u64) -> u64, bool {
    var env: u8[>..] = [];
    env.resize(3 + payload.len, 0);
    env[0] = WAL_REC_MIGRATED;
    binary::put_u16le(env[..], 1, schema_ver);
    if payload.len > 0 { env[3..3 + payload.len].copy_from(payload); }
    return wal_put_record(core, dev, s, table_id, pk, env[..], ts_ms);
}

fn wal_get_versioned<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                        table_id: u8, pk: i64, ver_out: u16&, payload_out: u8[>..]&) -> bool, bool {
    ver_out = 0;
    payload_out.clear();
    var raw: u8[>..] = [];
    let found, ok = wal_get_record(core, dev, s, table_id, pk, raw);
    if !ok || !found { return false, ok; }
    if raw.len >= 3 && raw[0] == WAL_REC_MIGRATED {
        ver_out = binary::u16le(raw[..], 1);
        if raw.len > 3 { payload_out.append(raw[3..]); }
        return true, true;
    }
    // Legacy unversioned record -> schema version 1
    ver_out = 1;
    payload_out.append(raw[..]);
    return true, true;
}

// Stage 43C: `Last-Event-ID`/`NeedResync` auth-bound `#policy` subscriptions + `snap_as_of` time-travel queries!
enum SubPollStatus {
    Ok,
    Empty,
    NeedResync,
    Unauthorized,
}

struct RecordSub {
    table_id:       u8   = 0,
    last_event_lsn: u64  = 0,
    max_gap:        u64  = 10000,
    policy_ok:      bool = false,
}

fn rec_sub_open(table_id: u8, last_event_lsn: u64, policy_allowed: bool,
                max_gap: u64 = 10000) -> RecordSub {
    return RecordSub {
        table_id:       table_id,
        last_event_lsn: last_event_lsn,
        max_gap:        max_gap,
        policy_ok:      policy_allowed,
    };
}

fn rec_sub_poll_with<F: fn(u8, u64, const u8[:], const u8[:]) -> bool>(sub: RecordSub&,
                                                                       core: const gfork_core::GforkCore&) -> SubPollStatus, i64 {
    if !sub.policy_ok { return SubPollStatus.Unauthorized, 0; }
    let tail = core.bounds.tail;
    if tail <= sub.last_event_lsn { return SubPollStatus.Empty, 0; }
    if sub.max_gap > 0 && (tail - sub.last_event_lsn) > sub.max_gap {
        return SubPollStatus.NeedResync, 0;
    }
    if (core.min_retained_lsn > 1 && sub.last_event_lsn + 1 < core.min_retained_lsn) ||
       (core.bounds.flushed > 0 && sub.last_event_lsn < core.bounds.flushed) {
        return SubPollStatus.NeedResync, 0;
    }
    var delivered: i64 = 0;
    for rec in core.warm_log {
        if rec.lsn <= sub.last_event_lsn { continue; }
        if rec.table_id == sub.table_id {
            let op: u8 = if rec.deleted { 2 } else { 1 };
            let k = core.kv_arena[rec.k_off..rec.k_off + rec.k_len];
            let v = core.kv_arena[rec.v_off..rec.v_off + rec.v_len];
            if !F(op, rec.lsn, k, v) { return if delivered > 0 { SubPollStatus.Ok } else { SubPollStatus.Empty }, delivered; }
            delivered += 1;
        }
        sub.last_event_lsn = rec.lsn;
    }
    for rec in core.hot_log {
        if rec.lsn <= sub.last_event_lsn { continue; }
        if rec.table_id == sub.table_id {
            let op: u8 = if rec.deleted { 2 } else { 1 };
            let k = core.kv_arena[rec.k_off..rec.k_off + rec.k_len];
            let v = core.kv_arena[rec.v_off..rec.v_off + rec.v_len];
            if !F(op, rec.lsn, k, v) { return if delivered > 0 { SubPollStatus.Ok } else { SubPollStatus.Empty }, delivered; }
            delivered += 1;
        }
        sub.last_event_lsn = rec.lsn;
    }
    return if delivered > 0 { SubPollStatus.Ok } else { SubPollStatus.Empty }, delivered;
}

// Point-in-time `snap_as_of` query reconstructing exact `#record` state as of historical `as_of_lsn`!
fn rec_snap_as_of<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                     table_id: u8, pk: i64, as_of_lsn: u64,
                     ver_out: u16&, payload_out: u8[>..]&) -> bool, bool {
    ver_out = 0;
    payload_out.clear();
    if table_id >= 63 || as_of_lsn == 0 { return false, false; }
    var snap = gfork_core::TempSnap {};
    if !gfork_core::snap_as_of(core, dev, s, as_of_lsn, snap) { return false, false; }
    var kb: u8[8] = [0; 8];
    binary::put_u64le(kb[..], 0, pk as! u64);
    var raw: u8[>..] = [];
    if !gfork_core::temp_snap_get(snap, table_id, kb[..], raw) { return false, true; }
    if raw.len == 0 { return false, false; }
    var body: u8[>..] = [];
    if raw[0] == WAL_REC_INLINE {
        if raw.len > 1 { body.append(raw[1..]); }
    } else if raw[0] == WAL_REC_CHUNKED && raw.len == 17 {
        let total_len = (load_le32(raw[..], 1) as! u32) as i64;
        let n_chunks = (load_le32(raw[..], 5) as! u32) as i64;
        let gen: u64 = load_le64(raw[..], 9) as! u64;
        if n_chunks <= 0 || n_chunks > MAX_WAL_CHUNKS { return false, false; }
        var chunk: u8[>..] = [];
        for ci in 0..n_chunks {
            var ck: u8[20] = [0; 20];
            binary::put_u64le(ck[..], 0, pk as! u64);
            binary::put_u64le(ck[..], 8, gen);
            binary::put_u32le(ck[..], 16, ci as! u32);
            chunk.clear();
            if !gfork_core::temp_snap_get(snap, table_id, ck[..], chunk) { return false, false; }
            body.append(chunk[..]);
        }
        if body.len != total_len { return false, false; }
    } else {
        return false, false;
    }
    if body.len >= 3 && body[0] == WAL_REC_MIGRATED {
        ver_out = binary::u16le(body[..], 1);
        if body.len > 3 { payload_out.append(body[3..]); }
    } else {
        ver_out = 1;
        payload_out.append(body[..]);
    }
    return true, true;
}

// Compact binary row codec primitives used by generated `<Rec>_encode_wal` / `<Rec>_decode_wal_apply`
// (zero extra imports required in user modules!).
fn wal_enc_i64(out: u8[>..]&, v: i64) {
    let base = out.len;
    out.resize(base + 8, 0);
    binary::put_u64le(out[..], base, v as! u64);
}
fn wal_enc_u64(out: u8[>..]&, v: u64) {
    let base = out.len;
    out.resize(base + 8, 0);
    binary::put_u64le(out[..], base, v);
}
fn wal_enc_i32(out: u8[>..]&, v: i32) {
    let base = out.len;
    out.resize(base + 4, 0);
    binary::put_u32le(out[..], base, v as! u32);
}
fn wal_enc_u32(out: u8[>..]&, v: u32) {
    let base = out.len;
    out.resize(base + 4, 0);
    binary::put_u32le(out[..], base, v);
}
fn wal_enc_u8(out: u8[>..]&, v: u8) { out.push(v); }
fn wal_enc_bool(out: u8[>..]&, v: bool) { out.push(if v { 1 } else { 0 }); }
fn wal_enc_bytes(out: u8[>..]&, b: const u8[:]) {
    wal_enc_u32(out, b.len as! u32);
    out.append(b);
}
fn wal_dec_i64(raw: const u8[:], pos: i64&) -> i64, bool {
    if pos < 0 || pos + 8 > raw.len { return 0, false; }
    let v = (load_le64(raw, pos) as! i64);
    pos += 8;
    return v, true;
}
fn wal_dec_u64(raw: const u8[:], pos: i64&) -> u64, bool {
    if pos < 0 || pos + 8 > raw.len { return 0, false; }
    let v = load_le64(raw, pos);
    pos += 8;
    return v, true;
}
fn wal_dec_i32(raw: const u8[:], pos: i64&) -> i32, bool {
    if pos < 0 || pos + 4 > raw.len { return 0, false; }
    let v = (load_le32(raw, pos) as! i32);
    pos += 4;
    return v, true;
}
fn wal_dec_u32(raw: const u8[:], pos: i64&) -> u32, bool {
    if pos < 0 || pos + 4 > raw.len { return 0, false; }
    let v = (load_le32(raw, pos) as! u32);
    pos += 4;
    return v, true;
}
fn wal_dec_u8(raw: const u8[:], pos: i64&) -> u8, bool {
    if pos < 0 || pos + 1 > raw.len { return 0, false; }
    let v = raw[pos];
    pos += 1;
    return v, true;
}
fn wal_dec_bool(raw: const u8[:], pos: i64&) -> bool, bool {
    if pos < 0 || pos + 1 > raw.len { return false, false; }
    let v = raw[pos] != 0;
    pos += 1;
    return v, true;
}
fn wal_dec_bytes(raw: const u8[:], pos: i64&) -> const u8[:], bool {
    let n_u, ok = wal_dec_u32(raw, pos);
    let n = n_u as i64;
    if !ok || n < 0 || n > raw.len - pos { return raw[0..0], false; }
    let s = raw[pos..pos + n];
    pos += n;
    return s, true;
}
// Unwraps inline WAL payload `[0][row_bytes...]` and decodes 8 B LE PK key cleanly.
pure fn wal_unwrap_inline(val: const u8[:]) -> const u8[:], bool {
    if val.len < 1 || val[0] != WAL_REC_INLINE { return val[0..0], false; }
    return val[1..], true;
}
pure fn wal_decode_pk_key(key: const u8[:]) -> i64, bool {
    if key.len != 8 { return 0, false; }
    return (load_le64(key, 0) as! i64), true;
}

// Deterministic `#record` -> `TABLE_ID` (`1..59`, shared across `41B` auto-WAL & `42B` `#query(tables = ...)`!).
// Reserves `60` for `GforkKV`, `61` for `STREAM`, `62` for `TX`, `63` for `CURSOR`.
pure fn ct_record_table_id_base(name: const u8[:]) -> u8 {
    return ((fnv1a_64(name) % 59) + 1) as! u8;
}

// Advances `GforkCore` superblock `schema_ver` atomically (`version_fence`, rejects downgrades,
// freezes & flushes hot records in ONE atomic superblock flip, rolling back `schema_ver` on failure!).
fn apply_version_fence<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          new_schema_ver: u32) -> bool {
    if new_schema_ver <= core.cfg.schema_ver { return false; }
    gfork_core::freeze_warm(core);
    let old_ver = core.cfg.schema_ver;
    core.cfg.schema_ver = new_schema_ver;
    if !gfork_core::flush_cold(core, dev, s) {
        core.cfg.schema_ver = old_ver;
        return false;
    }
    return true;
}

// `53C-WEB-PE-HYGIENE-V2`: Real VOPR mixed-version WAL + corrupt-frame + version-fence + crash-recovery verifier
// invoked by every auto-synthesized `@spec::scenario("migrate_<fn>_mixed_wal")`!
fn wal_verify_mixed_migrate(target_ver: u32, seed: u64) -> bool {
    if target_ver < 2 || target_ver > 65535 { return false; }
    var core = gfork_core::GforkCore { .. };
    var dev = storage_sim::SimBlockDev { .. };
    var env = sim::Sim { .. };
    sim::init_seed(env, seed, 1000);
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes: 32768,
        disk_cap_bytes: 262144,
        n_workers:      1,
        schema_ver:     1, ..
    };
    if !gfork_core::open_sim(core, dev, env, cfg, storage_sim::FaultConfig { .. }) { return false; }
    if core.cfg.schema_ver != 1 { return false; }

    // 1. Write mixed-version WAL records: legacy v1 (`wal_put_record`) + migrated vN (`wal_put_versioned`).
    let v1_pay: const u8[:] = "v1_row_payload";
    let v2_pay: const u8[:] = "vN_row_payload";
    let l1, ok1 = wal_put_record(core, dev, env, 1, 101, v1_pay, 100);
    if !ok1 || l1 == 0 { return false; }
    let l2, ok2 = wal_put_versioned(core, dev, env, 1, 202, target_ver as! u16, v2_pay, 200);
    if !ok2 || l2 <= l1 { return false; }

    var got_v1: u16 = 0; var out_v1: u8[>..] = [];
    let f1, r1 = wal_get_versioned(core, dev, env, 1, 101, got_v1, out_v1);
    if !r1 || !f1 || got_v1 != 1 || out_v1[..] != v1_pay { return false; }
    var got_v2: u16 = 0; var out_v2: u8[>..] = [];
    let f2, r2 = wal_get_versioned(core, dev, env, 1, 202, got_v2, out_v2);
    if !r2 || !f2 || got_v2 != target_ver || out_v2[..] != v2_pay { return false; }

    // 2. Corrupt WAL frame & malformed inline/PK rejection (fail-closed!).
    let _, bad_in0 = wal_unwrap_inline("");
    let bad_tag: u8[2] = [0x7F, 0x01];
    let _, bad_in1 = wal_unwrap_inline(bad_tag[..]);
    let _, bad_pk  = wal_decode_pk_key("short");
    if bad_in0 || bad_in1 || bad_pk { return false; }
    var bad_pg: u8[>..] = [];
    bad_pg.resize(64, 0xAB);
    var cur = GwalCursor {};
    let bad_gwal, _ = wal_apply_gwal_bytes(bad_pg[..], cur) { _op, _tid, _k, _v, _lsn => true };
    if bad_gwal { return false; }

    // 3. Apply atomic `apply_version_fence` upgrade, reject downgrade & same-version, verify I/O rollback!
    if !apply_version_fence(core, dev, env, target_ver) { return false; }
    if core.cfg.schema_ver != target_ver { return false; }
    if apply_version_fence(core, dev, env, target_ver - 1) { return false; }
    if apply_version_fence(core, dev, env, target_ver) { return false; }
    dev.open = false;
    let io_ok = apply_version_fence(core, dev, env, target_ver + 1);
    dev.open = true;
    if io_ok || core.cfg.schema_ver != target_ver { return false; }

    // 4. Crash & recover on a fresh `GforkCore`: `schema_ver` AND both mixed-version rows survive!
    storage_sim::sim_dev_crash(dev, env);
    var core2 = gfork_core::GforkCore { .. };
    if !gfork_core::recover(core2, dev, env) { return false; }
    if core2.cfg.schema_ver != target_ver { return false; }
    let rf1, ro1 = wal_get_versioned(core2, dev, env, 1, 101, got_v1, out_v1);
    let rf2, ro2 = wal_get_versioned(core2, dev, env, 1, 202, got_v2, out_v2);
    if !ro1 || !rf1 || got_v1 != 1 || out_v1[..] != v1_pay { return false; }
    if !ro2 || !rf2 || got_v2 != target_ver || out_v2[..] != v2_pay { return false; }
    return true;
}

// ============================================================================
// 7. Comptime 6-Variable Exact ROBDD `#policy` Partial Evaluator (`u64` Truth Table)
// ============================================================================

const POLICY_ALWAYS_ALLOW: i64 = 0; // 0 ns runtime overhead; `shared_view = true` allowed
const POLICY_ALWAYS_DENY:  i64 = 1; // short-circuits before storage; `shared_view = true` allowed
const POLICY_ROW_PRED:     i64 = 2; // BDD-specialized residual predicate; `shared_view = true` FORBIDDEN
const POLICY_UNKNOWN:      i64 = -1;

// Exact 6-variable ROBDD truth-table constants (64 rows in one `u64`!).
const BDD_SUPER_ADMIN: u64 = 0xAAAAAAAAAAAAAAAA; // v0: super_admin (`(roles & 1) != 0` / `is_admin`)
const BDD_ORG_ADMIN:   u64 = 0xCCCCCCCCCCCCCCCC; // v1: org_admin (`(roles & 32) != 0 && same_tenant`)
const BDD_OWNER:       u64 = 0xF0F0F0F0F0F0F0F0; // v2: same tenant / row owner
const BDD_AUTH:        u64 = 0xFF00FF00FF00FF00; // v3: authenticated (`sub_len > 0` / `viewer_uid > 0`)
const BDD_ROLE_OK:     u64 = 0xFFFF0000FFFF0000; // v4: `(roles & req_role) != 0`
const BDD_ACR_OK:      u64 = 0xFFFFFFFF00000000; // v5: `acr >= min_acr`
const BDD_TRUE:        u64 = 0xFFFFFFFFFFFFFFFF;
const BDD_FALSE:       u64 = 0;

struct PolicyBdd {
    tt:       u64  = 0,
    cls:      i64  = POLICY_UNKNOWN,
    req_role: u64  = 0,
    min_acr:  u8   = 0,
    has_role: bool = false,
    has_acr:  bool = false,
    ok:       bool = false,
}

pure fn bdd_cofactor(tt: u64, v: i64, val: bool) -> u64 {
    if v == 0 {
        let m: u64 = if val { 0xAAAAAAAAAAAAAAAA } else { 0x5555555555555555 };
        let x = tt & m;
        return if val { x | (x >> 1) } else { x | (x << 1) };
    }
    if v == 1 {
        let m: u64 = if val { 0xCCCCCCCCCCCCCCCC } else { 0x3333333333333333 };
        let x = tt & m;
        return if val { x | (x >> 2) } else { x | (x << 2) };
    }
    if v == 2 {
        let m: u64 = if val { 0xF0F0F0F0F0F0F0F0 } else { 0x0F0F0F0F0F0F0F0F };
        let x = tt & m;
        return if val { x | (x >> 4) } else { x | (x << 4) };
    }
    if v == 3 {
        let m: u64 = if val { 0xFF00FF00FF00FF00 } else { 0x00FF00FF00FF00FF };
        let x = tt & m;
        return if val { x | (x >> 8) } else { x | (x << 8) };
    }
    if v == 4 {
        let m: u64 = if val { 0xFFFF0000FFFF0000 } else { 0x0000FFFF0000FFFF };
        let x = tt & m;
        return if val { x | (x >> 16) } else { x | (x << 16) };
    }
    let m: u64 = if val { 0xFFFFFFFF00000000 } else { 0x00000000FFFFFFFF };
    let x = tt & m;
    return if val { x | (x >> 32) } else { x | (x << 32) };
}

pure fn bdd_is_monotone_in(tt: u64, v: i64) -> bool {
    let lo = bdd_cofactor(tt, v, false);
    let hi = bdd_cofactor(tt, v, true);
    return (lo & ~hi) == 0;
}

// Universal quantification (`forall v. tt`): fail-closed projection when variable `v` is absent from a helper signature.
pure fn bdd_forall(tt: u64, v: i64) -> u64 {
    return bdd_cofactor(tt, v, false) & bdd_cofactor(tt, v, true);
}

pure fn bdd_rejects_anon_and_cross_tenant(tt: u64) -> bool {
    // When unauthenticated (`v3 = 0`), result must be false; when non-super-admin & non-owner (`v0=0,v1=0,v2=0`), false.
    return (tt & ~BDD_AUTH) == 0 && (tt & ~BDD_SUPER_ADMIN & ~BDD_ORG_ADMIN & ~BDD_OWNER) == 0;
}

pure fn parse_policy_role_mask(tok: const u8[:]) -> u64, bool {
    if tok == "super_admin" || tok == "admin" { return 1, true; }
    if tok == "editor" { return 2, true; }
    if tok == "viewer" { return 4, true; }
    if tok == "auditor" { return 8, true; }
    if tok == "operator" { return 16, true; }
    if tok == "org_admin" { return 32, true; }
    if tok.len == 0 || tok.len > 18 { return 0, false; }
    var v: u64 = 0;
    for b in tok {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
    }
    return v, v != 0;
}

fn bdd_skip_ws(s: const u8[:], pos: i64&) {
    while pos < s.len && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r') { pos += 1; }
}

pure fn bdd_is_ident_ch(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

recursive fn bdd_parse_or(s: const u8[:], pos: i64&, st: PolicyBdd&) -> u64 {
    var lhs = bdd_parse_and(s, pos, st);
    while st.ok {
        bdd_skip_ws(s, pos);
        if pos + 1 < s.len && s[pos] == '|' && s[pos + 1] == '|' {
            pos += 2;
            let rhs = bdd_parse_and(s, pos, st);
            lhs |= rhs;
        } else {
            break;
        }
    }
    return lhs;
}

recursive fn bdd_parse_and(s: const u8[:], pos: i64&, st: PolicyBdd&) -> u64 {
    var lhs = bdd_parse_not(s, pos, st);
    while st.ok {
        bdd_skip_ws(s, pos);
        if pos + 1 < s.len && s[pos] == '&' && s[pos + 1] == '&' {
            pos += 2;
            let rhs = bdd_parse_not(s, pos, st);
            lhs &= rhs;
        } else {
            break;
        }
    }
    return lhs;
}

recursive fn bdd_parse_not(s: const u8[:], pos: i64&, st: PolicyBdd&) -> u64 {
    bdd_skip_ws(s, pos);
    if pos >= s.len { st.ok = false; return 0; }
    if s[pos] == '!' {
        pos += 1;
        return ~bdd_parse_not(s, pos, st);
    }
    if s[pos] == '(' {
        pos += 1;
        let v = bdd_parse_or(s, pos, st);
        bdd_skip_ws(s, pos);
        if pos >= s.len || s[pos] != ')' { st.ok = false; return 0; }
        pos += 1;
        return v;
    }
    let start = pos;
    while pos < s.len && bdd_is_ident_ch(s[pos]) { pos += 1; }
    if pos == start { st.ok = false; return 0; }
    let tok = s[start..pos];
    if tok == "allow" || tok == "public" || tok == "true" { return BDD_TRUE; }
    if tok == "deny" || tok == "none" || tok == "false" { return BDD_FALSE; }
    if tok == "owner" || tok == "owner_or_admin" || tok == "tenant" {
        return BDD_AUTH & (BDD_SUPER_ADMIN | BDD_OWNER);
    }
    if tok == "self_only" || tok == "strict_owner" { return BDD_AUTH & BDD_OWNER; }
    if tok == "super_admin" || tok == "admin" { return BDD_AUTH & BDD_SUPER_ADMIN; }
    if tok == "org_admin" { return BDD_AUTH & BDD_ORG_ADMIN; }
    if tok == "authenticated" || tok == "viewer" { return BDD_AUTH; }
    if tok == "role" {
        bdd_skip_ws(s, pos);
        if pos >= s.len || s[pos] != '(' { st.ok = false; return 0; }
        pos += 1;
        bdd_skip_ws(s, pos);
        let rs = pos;
        while pos < s.len && bdd_is_ident_ch(s[pos]) { pos += 1; }
        let rtok = s[rs..pos];
        bdd_skip_ws(s, pos);
        if pos >= s.len || s[pos] != ')' { st.ok = false; return 0; }
        pos += 1;
        let rm, ok_r = parse_policy_role_mask(rtok);
        if !ok_r || (st.has_role && st.req_role != rm) { st.ok = false; return 0; }
        st.has_role = true;
        st.req_role = rm;
        return BDD_AUTH & BDD_ROLE_OK;
    }
    if tok == "acr" {
        bdd_skip_ws(s, pos);
        if pos + 1 >= s.len || s[pos] != '>' || s[pos + 1] != '=' { st.ok = false; return 0; }
        pos += 2;
        bdd_skip_ws(s, pos);
        let ns = pos;
        var av: i64 = 0;
        while pos < s.len && s[pos] >= '0' && s[pos] <= '9' {
            av = av * 10 + (s[pos] - '0');
            if av > 255 { st.ok = false; return 0; }
            pos += 1;
        }
        if pos == ns { st.ok = false; return 0; }
        let au = av as! u8;
        if st.has_acr && st.min_acr != au { st.ok = false; return 0; }
        st.has_acr = true;
        st.min_acr = au;
        return BDD_AUTH & BDD_ACR_OK;
    }
    st.ok = false;
    return 0;
}

fn parse_policy_bdd(expr: const u8[:]) -> PolicyBdd {
    var st = PolicyBdd { ok: true, .. };
    var pos: i64 = 0;
    let tt = bdd_parse_or(expr, pos, st);
    bdd_skip_ws(expr, pos);
    if !st.ok || pos != expr.len {
        return PolicyBdd { tt: 0, cls: POLICY_UNKNOWN, ok: false, .. };
    }
    st.tt = tt;
    if tt == BDD_TRUE { st.cls = POLICY_ALWAYS_ALLOW; }
    else if tt == BDD_FALSE { st.cls = POLICY_ALWAYS_DENY; }
    else { st.cls = POLICY_ROW_PRED; }
    return st;
}

// Stage-1 symbolic BDD evaluator mapping policy rules to <= 3 canonical residual classes (fail-closed!).
fn classify_policy_expr(expr: const u8[:]) -> i64 {
    return parse_policy_bdd(expr).cls;
}

pure fn policy_is_shared_safe(cls: i64) -> bool {
    return cls == POLICY_ALWAYS_ALLOW || cls == POLICY_ALWAYS_DENY;
}

// ---- `54A-POLICY-BDD-DIFF`: 2-Instruction Exhaustive 64-Bit ROBDD `#policy` Diff & Witness Decode ----
// Raw 64-cube ops (`bdd_eval_cube`, `bdd_decode_witness`, `policy_bdd_diff`) are also directly reusable
// by `54B-DECISION-META-LAWS` (`<=6`-condition Decision Table gap/overlap/shadowing proofs).
struct PolicyWitness {
    cube_idx:    i64  = -1, // 0..63 when found, -1 when empty
    found:       bool = false,
    super_admin: bool = false,
    org_admin:   bool = false,
    owner:       bool = false,
    auth:        bool = false,
    role_ok:     bool = false,
    acr_ok:      bool = false,
}

struct PolicyBddDiff {
    escalations:  u64           = 0, // `new_tt & ~old_tt` (newly allowed assignments)
    regressions:  u64           = 0, // `old_tt & ~new_tt` (newly denied assignments)
    escalation_n: i64           = 0, // exact count in 0..64
    regression_n: i64           = 0, // exact count in 0..64
    esc_witness:  PolicyWitness = PolicyWitness {},
    reg_witness:  PolicyWitness = PolicyWitness {},
    unchanged:    bool          = false, // fail-closed default (`true` only on proved zero-diff)
}

pure abortfree fn bdd_eval_cube(tt: u64, cube_idx: i64) -> bool {
    if cube_idx < 0 || cube_idx >= 64 { return false; }
    return ((tt >> (cube_idx as! u64)) & 1) != 0;
}

// Decodes the minimal-index satisfying assignment (0..63) of a 6-variable `u64` truth table via `ctz()`.
pure abortfree fn bdd_decode_witness(tt: u64) -> PolicyWitness {
    if tt == 0 { return PolicyWitness {}; }
    let idx = ctz(tt);
    return PolicyWitness {
        cube_idx:    idx,
        found:       true,
        super_admin: (idx & 1) != 0,
        org_admin:   (idx & 2) != 0,
        owner:       (idx & 4) != 0,
        auth:        (idx & 8) != 0,
        role_ok:     (idx & 16) != 0,
        acr_ok:      (idx & 32) != 0,
    };
}

// 2-instruction exhaustive 64/64 policy evolution diff (`escalations = new & ~old`, `regressions = old & ~new`).
pure abortfree fn policy_bdd_diff(old_tt: u64, new_tt: u64) -> PolicyBddDiff {
    let esc = new_tt & ~old_tt;
    let reg = old_tt & ~new_tt;
    return PolicyBddDiff {
        escalations:  esc,
        regressions:  reg,
        escalation_n: popcount(esc),
        regression_n: popcount(reg),
        esc_witness:  bdd_decode_witness(esc),
        reg_witness:  bdd_decode_witness(reg),
        unchanged:    esc == 0 && reg == 0,
    };
}

// Exact universally-sound reachable runtime domain mask across all `#policy` emitters (scalar & ReBAC):
//   - `org_admin => owner` (`(roles & 32) != 0 && same_tenant` implies `same_tenant`, hence `owner`)
//   - `req_role == 1 => (role_ok <=> super_admin)`; `(req_role & 1) != 0 => (super_admin => role_ok)`;
//     `(req_role & 32) != 0 => (org_admin => role_ok)` (intentionally does NOT force `role_ok && owner => org_admin`,
//     because ReBAC widens `owner` to `same_tenant || rebac_allows`!)
//   - `min_acr == 0 => acr_ok == true` (`acr: u8` is always `>= 0`)
pure abortfree fn policy_domain_mask(has_role: bool, req_role: u64, has_acr: bool, min_acr: u8) -> u64 {
    var dom = ~(BDD_ORG_ADMIN & ~BDD_OWNER);
    if has_role {
        if req_role == 1 { dom &= ~(BDD_ROLE_OK ^ BDD_SUPER_ADMIN); }
        else if (req_role & 1) != 0 { dom &= ~(BDD_SUPER_ADMIN & ~BDD_ROLE_OK); }
        if (req_role & 32) != 0 { dom &= ~(BDD_ORG_ADMIN & ~BDD_ROLE_OK); }
    }
    if has_acr && min_acr == 0 { dom &= BDD_ACR_OK; }
    return dom;
}

// Parses & diffs two `#policy` expressions over the exact reachable runtime domain
// (fail-closed on invalid syntax OR incompatible `role(...)`/`acr >= N` bindings!).
fn policy_expr_diff(old_expr: const u8[:], new_expr: const u8[:]) -> PolicyBddDiff, bool {
    let ob = parse_policy_bdd(old_expr);
    let nb = parse_policy_bdd(new_expr);
    if !ob.ok || !nb.ok { return PolicyBddDiff {}, false; }
    if ob.has_role && nb.has_role && ob.req_role != nb.req_role { return PolicyBddDiff {}, false; }
    if ob.has_acr && nb.has_acr && ob.min_acr != nb.min_acr { return PolicyBddDiff {}, false; }
    let has_role = ob.has_role || nb.has_role;
    let req_role = if ob.has_role { ob.req_role } else { nb.req_role };
    let has_acr = ob.has_acr || nb.has_acr;
    let min_acr = if ob.has_acr { ob.min_acr } else { nb.min_acr };
    let dom = policy_domain_mask(has_role, req_role, has_acr, min_acr);
    return policy_bdd_diff(ob.tt & dom, nb.tt & dom), true;
}

fn format_policy_witness(out: u8[>..]&, w: PolicyWitness) {
    if !w.found { out.append("none"); return; }
    format(out, "cube=", w.cube_idx,
           "(super_admin=", if w.super_admin { 1 } else { 0 },
           ",org_admin=", if w.org_admin { 1 } else { 0 },
           ",owner=", if w.owner { 1 } else { 0 },
           ",auth=", if w.auth { 1 } else { 0 },
           ",role=", if w.role_ok { 1 } else { 0 },
           ",acr=", if w.acr_ok { 1 } else { 0 }, ")");
}

// ---- `54B-DECISION-META-LAWS`: Verified <=6-Var Decision Table & Branchless `u8[64]` LUT Compiler ----
// Directly reuses 6-var `u64` ROBDD `PolicyBdd.tt`, `bdd_cofactor`, and `bdd_decode_witness`.
const DT_MAX_VARS:  i64 = 6;
const DT_MAX_RULES: i64 = 64;
const DT_UNMATCHED: u8  = 255;

struct DecisionRule {
    cond_tt: u64 = 0, // 6-variable `u64` truth table (`dt_var(0..5)` / `PolicyBdd.tt`)
    action:  u8  = 0, // user action code in `0..254` (`255` reserved for `DT_UNMATCHED`)
}

struct DecisionTableReport {
    ok:                 bool          = false, // fail-closed (`false` if `n_vars > 6`, bad rule count, or `DT_UNMATCHED` action)
    n_vars:             i64           = 0,
    domain_mask:        u64           = 0,
    gap_mask:           u64           = 0,
    gap_count:          i64           = 0,
    gap_witness:        PolicyWitness = PolicyWitness {},
    overlap_mask:       u64           = 0,
    conflict_mask:      u64           = 0,
    conflict_count:     i64           = 0,
    conflict_witness:   PolicyWitness = PolicyWitness {},
    shadowed_rule_mask: u64           = 0,
    redundant_var_mask: u8            = 0,
    complete:           bool          = false,
    deterministic:      bool          = false,
    well_formed:        bool          = false,
    lut:                u8[64]        = [255; 64],
}

// Canonical variable truth table for condition column `v` in `0..5` (fail-closed `0` for out-of-range).
pure abortfree fn dt_var(v: i64) -> u64 {
    return match v {
        0 => BDD_SUPER_ADMIN,
        1 => BDD_ORG_ADMIN,
        2 => BDD_OWNER,
        3 => BDD_AUTH,
        4 => BDD_ROLE_OK,
        5 => BDD_ACR_OK,
        _ => 0,
    };
}

// Exact cube domain mask for `0 <= n_vars <= 6` (strictly fail-closed for `n_vars < 0 || n_vars > 6` — zero u64 shift wrap!).
pure abortfree fn dt_domain_mask(n_vars: i64) -> u64, bool {
    if n_vars < 0 || n_vars > DT_MAX_VARS { return 0, false; }
    if n_vars == 6 { return BDD_TRUE, true; }
    let n_cells = (1 as u64) << (n_vars as! u64);
    return ((1 as u64) << n_cells) - 1, true;
}

// Verifies completeness (gaps), pairwise conflicts/overlaps, shadowed/dead rules, and redundant condition columns,
// and compiles a branchless L1 `u8[64]` LUT in one pass over `<=64` rules (`O(R + 2^K)`, fail-closed for `>6` vars).
pure abortfree fn dt_verify_and_compile(n_vars: i64, rules: const DecisionRule[:],
                                        domain_restrict: u64 = BDD_TRUE) -> DecisionTableReport {
    let raw_dom, ok_dom = dt_domain_mask(n_vars);
    if !ok_dom || rules.len == 0 || rules.len > DT_MAX_RULES { return DecisionTableReport {}; }
    let dom = raw_dom & domain_restrict;
    var rep = DecisionTableReport { ok: true, n_vars, domain_mask: dom, .. };
    var covered: u64 = 0;
    for ri in 0..rules.len {
        let act = rules[ri].action;
        if act == DT_UNMATCHED { return DecisionTableReport {}; }
        let g = rules[ri].cond_tt & dom;
        let fresh = g & ~covered;
        if fresh == 0 {
            rep.shadowed_rule_mask |= (1 as u64) << (ri as! u64);
        }
        var ov = g & covered;
        rep.overlap_mask |= ov;
        while ov != 0 {
            let c = ctz(ov);
            ov &= ov - 1;
            if rep.lut[c] != act {
                rep.conflict_mask |= (1 as u64) << (c as! u64);
            }
        }
        var fm = fresh;
        while fm != 0 {
            let c = ctz(fm);
            fm &= fm - 1;
            rep.lut[c] = act;
        }
        covered |= g;
    }
    rep.gap_mask = dom & ~covered;
    rep.gap_count = popcount(rep.gap_mask);
    rep.gap_witness = bdd_decode_witness(rep.gap_mask);
    rep.conflict_count = popcount(rep.conflict_mask);
    rep.conflict_witness = bdd_decode_witness(rep.conflict_mask);
    // Redundant condition column check: `v` is redundant iff no two reachable cells differing only in bit `v` differ in LUT action.
    if dom != 0 && n_vars > 0 {
        let n_cells: i64 = 1 << n_vars;
        for v in 0..n_vars {
            let bit: i64 = 1 << v;
            var red = true;
            for c in 0..n_cells {
                if (c & bit) != 0 { continue; }
                let hi = c | bit;
                let has_lo = ((dom >> (c as! u64)) & 1) != 0;
                let has_hi = ((dom >> (hi as! u64)) & 1) != 0;
                if has_lo && has_hi && rep.lut[c] != rep.lut[hi] {
                    red = false;
                    break;
                }
            }
            if red { rep.redundant_var_mask |= ((1 as u8) << (v as! u8)); }
        }
    }
    rep.complete = rep.gap_mask == 0;
    rep.deterministic = rep.conflict_mask == 0;
    rep.well_formed = rep.complete && rep.deterministic && rep.shadowed_rule_mask == 0;
    return rep;
}

// Branchless L1 `u8[64]` decision-table LUT evaluation (`DT_UNMATCHED` if invalid report or out-of-domain index).
pure abortfree inline fn dt_eval_lut(rep: const DecisionTableReport&, cond_bits: u64) -> u8 {
    if !rep.ok || rep.n_vars < 0 || rep.n_vars > DT_MAX_VARS { return DT_UNMATCHED; }
    let limit = (1 as u64) << (rep.n_vars as! u64);
    if cond_bits >= limit { return DT_UNMATCHED; }
    return rep.lut[cond_bits as i64];
}

// 10-line `#policy` -> verified 6-var branchless `u8[64]` LUT compiler (reuses `PolicyBdd.tt` + `policy_domain_mask`).
fn dt_policy_lut(expr: const u8[:]) -> DecisionTableReport {
    let bdd = parse_policy_bdd(expr);
    if !bdd.ok { return DecisionTableReport {}; }
    let dom = policy_domain_mask(bdd.has_role, bdd.req_role, bdd.has_acr, bdd.min_acr);
    let allow_m = bdd.tt & dom;
    let deny_m = (~bdd.tt) & dom;
    if allow_m == 0 {
        let r1: DecisionRule[1] = [DecisionRule { cond_tt: dom, action: 0 }];
        return dt_verify_and_compile(DT_MAX_VARS, r1[..], dom);
    }
    if deny_m == 0 {
        let r1: DecisionRule[1] = [DecisionRule { cond_tt: dom, action: 1 }];
        return dt_verify_and_compile(DT_MAX_VARS, r1[..], dom);
    }
    let rules: DecisionRule[2] = [
        DecisionRule { cond_tt: bdd.tt, action: 1 },
        DecisionRule { cond_tt: ~bdd.tt, action: 0 },
    ];
    return dt_verify_and_compile(DT_MAX_VARS, rules[..], dom);
}

// Minimal Shannon-expanded boolean AST emitter from a canonical 6-variable `u64` ROBDD
// (automatic dead-variable elimination; 100% pure boolean `&&`/`||`/`!` for instant Z3 proof!).
recursive fn emit_bdd_expr(out: u8[>..]&, tt: u64, depth: i64,
                         v0: const u8[:], v1: const u8[:], v2: const u8[:],
                         v3: const u8[:], v4: const u8[:], v5: const u8[:]) {
    if tt == BDD_TRUE { out.append("true"); return; }
    if tt == BDD_FALSE { out.append("false"); return; }
    if depth >= 6 { out.append("false"); return; }
    // Order: `v3` (auth), `v0` (super_admin), `v2` (owner), `v1` (org_admin), `v4` (role), `v5` (acr).
    let order: i64[6] = [3, 0, 2, 1, 4, 5];
    let vk = order[depth];
    let lo = bdd_cofactor(tt, vk, false);
    let hi = bdd_cofactor(tt, vk, true);
    if lo == hi {
        emit_bdd_expr(out, lo, depth + 1, v0, v1, v2, v3, v4, v5);
        return;
    }
    let vn = if vk == 0 { v0 } else if vk == 1 { v1 } else if vk == 2 { v2 }
             else if vk == 3 { v3 } else if vk == 4 { v4 } else { v5 };
    if lo == BDD_FALSE && hi == BDD_TRUE { out.append(vn); return; }
    if lo == BDD_TRUE && hi == BDD_FALSE { out.append("(!("); out.append(vn); out.append("))"); return; }
    if lo == BDD_FALSE {
        out.append("("); out.append(vn); out.append(" && ");
        emit_bdd_expr(out, hi, depth + 1, v0, v1, v2, v3, v4, v5);
        out.push(')');
        return;
    }
    if hi == BDD_TRUE {
        out.append("("); out.append(vn); out.append(" || ");
        emit_bdd_expr(out, lo, depth + 1, v0, v1, v2, v3, v4, v5);
        out.push(')');
        return;
    }
    if hi == BDD_FALSE {
        out.append("((!("); out.append(vn); out.append(")) && ");
        emit_bdd_expr(out, lo, depth + 1, v0, v1, v2, v3, v4, v5);
        out.push(')');
        return;
    }
    if lo == BDD_TRUE {
        out.append("((!("); out.append(vn); out.append(")) || ");
        emit_bdd_expr(out, hi, depth + 1, v0, v1, v2, v3, v4, v5);
        out.push(')');
        return;
    }
    out.append("(if "); out.append(vn); out.append(" { ");
    emit_bdd_expr(out, hi, depth + 1, v0, v1, v2, v3, v4, v5);
    out.append(" } else { ");
    emit_bdd_expr(out, lo, depth + 1, v0, v1, v2, v3, v4, v5);
    out.append(" })");
}

// ============================================================================
// 8. Pure-Stdlib Stage-1.5 Comptime Generator (`app::wire` Level-1 Plugin)
// ============================================================================

pure fn p() -> app::Plugin {
    return app::Plugin {
        name:          "gfork_records",
        import_mod:    "gfork_records",
        produce_call:  "gfork_records::emit_records()",
        assemble_call: "gfork_records::emit_policies_and_migrations()",
        check_call:    "gfork_records::check_records()",
        ..
    };
}

// Delegates to canonical fail-closed helpers in `stdlib/comptime.goose` (`53C-COMPTIME-DX-SINGULARITY`).
pure fn ct_note_arg_found(args: const u8[:], key: const u8[:]) -> const u8[:], bool {
    return ct_note_arg(args, key);
}

fn ct_note_bad_key(args: const u8[:], k0: const u8[:], k1: const u8[:], k2: const u8[:],
                   k3: const u8[:] = "") -> const u8[:] {
    if k3.len > 0 {
        let ks: (const u8[:])[4] = [k0, k1, k2, k3];
        return ct_note_check_keys(args, ks[..]);
    }
    let ks: (const u8[:])[3] = [k0, k1, k2];
    return ct_note_check_keys(args, ks[..]);
}

// Strict decimal u16 parser (`2..65535`, matching `wal_put_versioned` u16 header) for `#migrate(..., ver = N)`.
pure fn ct_parse_schema_ver(s: const u8[:]) -> u64, bool {
    if s.len == 0 || s.len > 5 { return 0, false; }
    var v: u64 = 0;
    for i in 0..s.len {
        let b = s[i];
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
        if v > 65535 { return 0, false; }
    }
    return v, v >= 2;
}

// Shared validator locating a pure `(v_to) -> v_from` rollback function for `#migrate(..., rollback = fn)`.
// Returns `(fn_idx, found_pure_fn, sig_ok)`.
fn ct_find_valid_rollback(pool: const u8[:], fns: const DeclFn[:], params: const DeclParam[:],
                          rets: const DeclRet[:], owner: const u8[:], rb_s: const u8[:],
                          v_from: const u8[:], v_to: const u8[:]) -> i64, bool, bool {
    if rb_s.len == 0 { return -1, false, false; }
    let owner_ns = ct_ns_prefix(owner);
    var rb_idx: i64 = -1;
    for i in 0..fns.len {
        let fn_q = decl_str(pool, fns[i].name);
        if fn_q == rb_s || (find_bytes(rb_s, "::") < 0 && ct_ns_prefix(fn_q) == owner_ns && ct_short_name(fn_q) == rb_s) {
            rb_idx = i;
            break;
        }
    }
    if rb_idx < 0 || (fns[rb_idx].flags & DECL_PURE) == 0 ||
       (fns[rb_idx].flags & (DECL_GENERIC | DECL_EXTERN)) != 0 {
        return rb_idx, false, false;
    }
    var rpcnt: i64 = 0; var rp0_ty: const u8[:] = pool[0..0]; var rp0_var: i64 = 0;
    for pr in params {
        if pr.fn_ == rb_idx {
            if rpcnt == 0 { rp0_ty = decl_str(pool, pr.ty); rp0_var = pr.isvar & 1; }
            rpcnt += 1;
        }
    }
    var rrcnt: i64 = 0; var rret_ty: const u8[:] = pool[0..0];
    for rt in rets {
        if rt.fn_ == rb_idx {
            if rrcnt == 0 { rret_ty = decl_str(pool, rt.ty); }
            rrcnt += 1;
        }
    }
    let sig_ok = rpcnt == 1 && rrcnt == 1 && rp0_var == 0 &&
                 ct_ty_matches(owner, rp0_ty, v_to) && ct_ty_matches(owner, rret_ty, v_from);
    return rb_idx, true, sig_ok;
}

pure fn ct_short_name(qname: const u8[:]) -> const u8[:] {
    var last: i64 = 0;
    for i in 0..qname.len {
        if i + 1 < qname.len && qname[i] == ':' && qname[i + 1] == ':' { last = i + 2; }
    }
    return qname[last..];
}

pure fn ct_ns_prefix(qname: const u8[:]) -> const u8[:] {
    var last: i64 = 0;
    for i in 0..qname.len {
        if i + 1 < qname.len && qname[i] == ':' && qname[i + 1] == ':' { last = i + 2; }
    }
    return qname[..last];
}

pure fn ct_is_valid_ident(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for i in 0..s.len {
        let b = s[i];
        let alpha = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_';
        let digit = b >= '0' && b <= '9';
        if i == 0 && !alpha { return false; }
        if !alpha && !digit { return false; }
    }
    return true;
}

pure fn ct_is_str_ty(ty: const u8[:]) -> bool {
    return ty == "u8[]" || ty == "const u8[:]" || ty == "u8[>..]" || ty == "u8[:]";
}

pure fn ct_has_field_note(pool: const u8[:], notes: const DeclNote[:], owner: const u8[:], field: const u8[:]) -> bool {
    for nt in notes {
        let ow = decl_str(pool, nt.owner);
        if ow.len == owner.len + 1 + field.len &&
           ow[..owner.len] == owner && ow[owner.len] == '.' && ow[owner.len + 1..] == field {
            return true;
        }
    }
    return false;
}

// Resolves enum types without cross-namespace short-name collisions.
pure fn ct_is_enum_ty(pool: const u8[:], enums: const DeclEnum[:], owner: const u8[:], ty: const u8[:]) -> bool {
    let base = if ty.len >= 2 && ty[ty.len - 2..] == ".." { ty[..ty.len - 2] } else { ty };
    let has_ns = find_bytes(base, "::") >= 0;
    let owner_ns = ct_ns_prefix(owner);
    for e in enums {
        let en = decl_str(pool, e.name);
        if en == base { return true; }
        if !has_ns && ct_ns_prefix(en) == owner_ns && ct_short_name(en) == base { return true; }
    }
    return false;
}

pure fn ct_struct_exists(pool: const u8[:], sts: const DeclStruct[:], owner: const u8[:], name: const u8[:]) -> bool {
    let has_ns = find_bytes(name, "::") >= 0;
    let owner_ns = ct_ns_prefix(owner);
    for st in sts {
        let sn = decl_str(pool, st.name);
        if sn == name { return true; }
        if !has_ns && ct_ns_prefix(sn) == owner_ns && ct_short_name(sn) == name { return true; }
    }
    return false;
}

pure fn ct_ty_matches(owner: const u8[:], got: const u8[:], want: const u8[:]) -> bool {
    if got == want { return true; }
    if find_bytes(want, "::") >= 0 { return false; }
    return ct_ns_prefix(got) == ct_ns_prefix(owner) && ct_short_name(got) == want;
}

// Phase 0 (`produce`): emits Hot/Cold `soa struct <R>HotRow`, `root struct <R>Table`,
// SwissTable unique indexes, native `enum` ADT tag columns, and zero-copy accessors.
fn emit_records() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let enums = decl_enums();
    let rec_notes = decl_notes_by(pool, "record");
    let pk_notes = decl_notes_by(pool, "pk");
    let uniq_notes = decl_notes_by(pool, "unique");
    let cold_notes = decl_notes_by(pool, "cold");
    let idx_notes = decl_notes_by(pool, "index");
    let sec_notes = decl_notes_by(pool, "secret");

    var out: u8[>..] = [];
    var emitted_names: (const u8[:])[>..] = [];
    var used_tids: bool[60] = [false; 60];
    for rn in rec_notes {
        let owner = decl_str(pool, rn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 { continue; }
        let sname = ct_short_name(owner);
        if !ct_is_valid_ident(sname) { continue; }
        var dup = false;
        for en in emitted_names { if en == sname { dup = true; break; } }
        if dup { continue; }

        var st_file: const u8[:] = pool[0..0];
        var st_line: i64 = 1;
        var st_found = false;
        for st in sts {
            if decl_str(pool, st.name) == owner {
                st_file = decl_str(pool, st.file);
                st_line = st.line;
                st_found = true;
                break;
            }
        }
        if !st_found { continue; }

        // Validate PK (`i64`, exactly 1), `#unique` (hot string), `#index` (hot string, at most 1).
        var pk_name: const u8[:] = pool[0..0];
        var pk_cnt: i64 = 0;
        var ord_name: const u8[:] = pool[0..0];
        var ord_cnt: i64 = 0;
        var bad_schema = false;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            let is_cold = ct_has_field_note(pool, cold_notes[..], owner, fnm);
            let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
            if ct_has_field_note(pool, pk_notes[..], owner, fnm) {
                pk_cnt += 1;
                if fty != "i64" || is_cold || is_sec { bad_schema = true; }
                pk_name = fnm;
            }
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) {
                if !ct_is_str_ty(fty) || is_cold || is_sec { bad_schema = true; }
            }
            if ct_has_field_note(pool, idx_notes[..], owner, fnm) {
                ord_cnt += 1;
                if !ct_is_str_ty(fty) || is_cold || is_sec { bad_schema = true; }
                ord_name = fnm;
            }
            if is_sec && ct_is_enum_ty(pool, enums[..], owner, fty) {
                bad_schema = true;
            }
        }
        if pk_cnt != 1 || ord_cnt > 1 || bad_schema { continue; } // Diagnosed by `check_records()`!
        emitted_names.push(sname);
        var rec_tid = ct_record_table_id_base(sname);
        for _ in 0..59 {
            if !used_tids[rec_tid as i64] { break; }
            rec_tid = (((rec_tid as i64) % 59) + 1) as! u8;
        }
        used_tids[rec_tid as i64] = true;

        emit_line_dir(out, st_file, st_line);
        // 0. Deterministic canonical `TABLE_ID` (`1..59`, shared across `41B` auto-WAL & `42B` `#query`).
        format(out, "const ", sname, "_TABLE_ID: u8 = ", rec_tid as i64, ";\n");
        // 1. Hot 128 B-aligned `soa struct` (CP-122b: `#cold` fields live exclusively in `<S>ColdRow`!).
        var has_cold_fields = false;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            if ct_has_field_note(pool, cold_notes[..], owner, decl_str(pool, fd.name)) {
                has_cold_fields = true;
                break;
            }
        }
        format(out, "soa struct ", sname, "HotRow {\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            if ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
            let fty = decl_str(pool, fd.ty);
            let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
            if ct_is_str_ty(fty) {
                format(out, "    ", fnm, "_h: gfork_records::StrHandle,\n");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "    ", fnm, "_tag: u8,\n");
            } else {
                format(out, if is_sec { "    #secret " } else { "    " }, fnm, ": ", fty, ",\n");
            }
        }
        out.append("}\n");
        if has_cold_fields {
            format(out, "soa struct ", sname, "ColdRow {\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                if !ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
                let fty = decl_str(pool, fd.ty);
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                if ct_is_str_ty(fty) {
                    format(out, "    ", fnm, "_h: gfork_records::StrHandle,\n");
                } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, "    ", fnm, "_tag: u8,\n");
                } else {
                    format(out, if is_sec { "    #secret " } else { "    " }, fnm, ": ", fty, ",\n");
                }
            }
            out.append("}\n");
        }

        // 2. `root struct <S>Table` combining Hot `soa`, optional Cold `soa`, Hot/Cold/Secret `VarArena`, PK/Unique/Order indexes & ADT columns.
        var has_secret_str = false;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            if ct_is_str_ty(decl_str(pool, fd.ty)) &&
               ct_has_field_note(pool, sec_notes[..], owner, decl_str(pool, fd.name)) {
                has_secret_str = true;
                break;
            }
        }
        format(out, "root struct ", sname, "Table {\n");
        format(out, "    hot:        ", sname, "HotRow[>..] = [],\n");
        if has_cold_fields {
            format(out, "    cold:       ", sname, "ColdRow[>..] = [],\n");
        }
        out.append("    hot_arena:  gfork_records::VarArena = gfork_records::VarArena {},\n");
        out.append("    cold_arena: gfork_records::VarArena = gfork_records::VarArena {},\n");
        if has_secret_str {
            out.append("    #secret secret_arena: gfork_records::VarArena = gfork_records::VarArena {},\n");
        }
        out.append("    pk_idx:     gfork_records::I64Idx = gfork_records::I64Idx {},\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "    uniq_", fnm, ": gfork_records::StrIdx = gfork_records::StrIdx {},\n");
            }
            if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "    adt_", fnm, ": gfork_records::AdtCol = gfork_records::AdtCol {},\n");
            }
        }
        if ord_name.len > 0 {
            out.append("    ord_desc:   gfork_records::DescOrderIdx = gfork_records::DescOrderIdx {},\n");
        }
        out.append("}\n");

        // 3. O(1) PK, Unique & Hot/Cold view helpers.
        format(out, "pure fn ", sname, "_by_pk(t: const ", sname, "Table&, id: i64) -> i32 { return gfork_records::i64_idx_get(t.pk_idx, id); }\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "pure fn ", sname, "_by_", fnm, "(t: const ", sname,
                       "Table&, key: const u8[:]) -> i32 { return gfork_records::str_idx_get(t.uniq_",
                       fnm, ", t.hot_arena, key); }\n");
            }
            if ct_is_str_ty(fty) {
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                let is_cold = ct_has_field_note(pool, cold_notes[..], owner, fnm);
                let ar = if is_sec { "secret_arena" } else if is_cold { "cold_arena" } else { "hot_arena" };
                let slab = if is_cold { "cold" } else { "hot" };
                format(out, "pure fn ", sname, "_view_", fnm, "(t: const ", sname,
                       "Table&, row: i64) -> const u8[:] { return gfork_records::arena_view(t.",
                       ar, ", t.", slab, "[row].", fnm, "_h); }\n");
            }
        }

        // 4. Typed insert helper enforcing PK/`#unique` uniqueness + i32 row bounds before mutating slabs!
        format(out, "fn ", sname, "_insert(t: ", sname, "Table&");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                format(out, ", ", fnm, ": const u8[:]");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, ", ", fnm, "_tag: u8, ", fnm, "_pay: const u8[:]");
            } else {
                format(out, ", ", fnm, ": ", fty);
            }
        }
        out.append(") -> i32 {\n");
        out.append("    if t.hot.len >= gfork_records::I32_MAX { return gfork_records::IDX_EMPTY; }\n");
        format(out, "    if gfork_records::i64_idx_get(t.pk_idx, ", pk_name, ") >= 0 { return gfork_records::IDX_EMPTY; }\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "    if gfork_records::str_idx_get(t.uniq_", fnm, ", t.hot_arena, ", fnm, ") >= 0 { return gfork_records::IDX_EMPTY; }\n");
            }
        }
        out.append("    let row = t.hot.len as! i32;\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                let ar = if is_sec { "secret_arena" } else if ct_has_field_note(pool, cold_notes[..], owner, fnm) { "cold_arena" } else { "hot_arena" };
                format(out, "    let h_", fnm, " = gfork_records::arena_put(t.", ar, ", ", fnm, ");\n");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "    if ", fnm, "_pay.len <= gfork_records::ADT_INLINE_CAP { let _ = gfork_records::adt_push_inline(t.adt_",
                       fnm, ", ", fnm, "_tag, ", fnm, "_pay); } else { let _ = gfork_records::adt_push_varlen(t.adt_",
                       fnm, ", t.cold_arena, ", fnm, "_tag, ", fnm, "_pay); }\n");
            }
        }
        format(out, "    t.hot.push(", sname, "HotRow {\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            if ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                format(out, "        ", fnm, "_h: h_", fnm, ",\n");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "        ", fnm, "_tag: ", fnm, "_tag,\n");
            } else {
                format(out, "        ", fnm, ": ", fnm, ",\n");
            }
        }
        out.append("    });\n");
        if has_cold_fields {
            format(out, "    t.cold.push(", sname, "ColdRow {\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                if !ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
                let fty = decl_str(pool, fd.ty);
                if ct_is_str_ty(fty) {
                    format(out, "        ", fnm, "_h: h_", fnm, ",\n");
                } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, "        ", fnm, "_tag: ", fnm, "_tag,\n");
                } else {
                    format(out, "        ", fnm, ": ", fnm, ",\n");
                }
            }
            out.append("    });\n");
        }
        format(out, "    gfork_records::i64_idx_put(t.pk_idx, ", pk_name, ", row);\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "    gfork_records::str_idx_put(t.uniq_", fnm, ", t.hot_arena, h_", fnm, ", row);\n");
            }
        }
        if ord_name.len > 0 {
            format(out, "    gfork_records::order_insert(t.ord_desc, t.hot_arena, h_", ord_name, ", ", pk_name, ", row);\n");
        }
        out.append("    return row;\n}\n");

        // 4B. `<S>_delete(t, pk) -> bool`: tombstones PK + removes `#unique` & `#index` entries cleanly!
        format(out, "fn ", sname, "_delete(t: ", sname, "Table&, id: i64) -> bool {\n");
        out.append("    let row = gfork_records::i64_idx_get(t.pk_idx, id);\n");
        out.append("    if row < 0 { return false; }\n");
        out.append("    let ri = row as i64;\n");
        out.append("    let _ = gfork_records::i64_idx_del(t.pk_idx, id);\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "    let _ = gfork_records::str_idx_del(t.uniq_", fnm,
                       ", t.hot_arena, gfork_records::arena_view(t.hot_arena, t.hot[ri].", fnm, "_h));\n");
            }
        }
        if ord_name.len > 0 {
            out.append("    gfork_records::order_del(t.ord_desc, row);\n");
        }
        out.append("    return true;\n}\n");

        // 4C. `<S>_update(t, fields...) -> i32`: in-place row update preserving `row: i32` + `#unique`/`#index` invariants!
        // Guards unchanged string fields so scalar-only updates skip redundant `#unique`, `#index`, & hot/cold arena rewrites!
        format(out, "fn ", sname, "_update(t: ", sname, "Table&");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                format(out, ", ", fnm, ": const u8[:]");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, ", ", fnm, "_tag: u8, ", fnm, "_pay: const u8[:]");
            } else {
                format(out, ", ", fnm, ": ", fty);
            }
        }
        out.append(") -> i32 {\n");
        format(out, "    let row = gfork_records::i64_idx_get(t.pk_idx, ", pk_name, ");\n");
        out.append("    if row < 0 { return gfork_records::IDX_EMPTY; }\n");
        out.append("    let ri = row as i64;\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                let is_cold = ct_has_field_note(pool, cold_notes[..], owner, fnm);
                let ar = if is_sec { "secret_arena" } else if is_cold { "cold_arena" } else { "hot_arena" };
                let slab = if is_cold { "cold" } else { "hot" };
                if !is_sec {
                    format(out, "    let old_h_", fnm, " = t.", slab, "[ri].", fnm, "_h;\n");
                    format(out, "    let same_", fnm, " = gfork_records::arena_view(t.", ar, ", old_h_", fnm, ") == ", fnm, ";\n");
                    if ct_has_field_note(pool, uniq_notes[..], owner, fnm) {
                        format(out, "    if !same_", fnm, " {\n");
                        format(out, "        let cu_", fnm, " = gfork_records::str_idx_get(t.uniq_", fnm, ", t.hot_arena, ", fnm, ");\n");
                        format(out, "        if cu_", fnm, " >= 0 && cu_", fnm, " != row { return gfork_records::IDX_EMPTY; }\n");
                        out.append("    }\n");
                    }
                }
            }
        }
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) && !ct_has_field_note(pool, sec_notes[..], owner, fnm) {
                format(out, "    if !same_", fnm, " { let _ = gfork_records::str_idx_del(t.uniq_", fnm,
                       ", t.hot_arena, gfork_records::arena_view(t.hot_arena, old_h_", fnm, ")); }\n");
            }
        }
        if ord_name.len > 0 {
            format(out, "    if !same_", ord_name, " { gfork_records::order_del(t.ord_desc, row); }\n");
        }
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                let ar = if is_sec { "secret_arena" } else if ct_has_field_note(pool, cold_notes[..], owner, fnm) { "cold_arena" } else { "hot_arena" };
                if is_sec {
                    format(out, "    let h_", fnm, " = gfork_records::arena_put(t.secret_arena, ", fnm, ");\n");
                } else {
                    format(out, "    let h_", fnm, " = if same_", fnm, " { old_h_", fnm,
                           " } else { gfork_records::arena_put(t.", ar, ", ", fnm, ") };\n");
                }
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "    gfork_records::adt_set_row(t.adt_", fnm, ", t.cold_arena, ri, ", fnm, "_tag, ", fnm, "_pay);\n");
            }
        }
        format(out, "    t.hot[ri] = ", sname, "HotRow {\n");
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            if ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
            let fty = decl_str(pool, fd.ty);
            if ct_is_str_ty(fty) {
                format(out, "        ", fnm, "_h: h_", fnm, ",\n");
            } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                format(out, "        ", fnm, "_tag: ", fnm, "_tag,\n");
            } else {
                format(out, "        ", fnm, ": ", fnm, ",\n");
            }
        }
        out.append("    };\n");
        if has_cold_fields {
            format(out, "    t.cold[ri] = ", sname, "ColdRow {\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                if !ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
                let fty = decl_str(pool, fd.ty);
                if ct_is_str_ty(fty) {
                    format(out, "        ", fnm, "_h: h_", fnm, ",\n");
                } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, "        ", fnm, "_tag: ", fnm, "_tag,\n");
                } else {
                    format(out, "        ", fnm, ": ", fnm, ",\n");
                }
            }
            out.append("    };\n");
        }
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) && ct_is_str_ty(fty) {
                format(out, "    if !same_", fnm, " { gfork_records::str_idx_put(t.uniq_", fnm, ", t.hot_arena, h_", fnm, ", row); }\n");
            }
        }
        if ord_name.len > 0 {
            format(out, "    if !same_", ord_name, " { gfork_records::order_insert(t.ord_desc, t.hot_arena, h_", ord_name, ", ", pk_name, ", row); }\n");
        }
        out.append("    return row;\n}\n");

        // 4D. Compact WAL row codec (`<S>_encode_wal` / `<S>_decode_wal_apply`) for zero-import WAL replay!
        var codec_ok = true;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fty = decl_str(pool, fd.ty);
            if !ct_is_str_ty(fty) && !ct_is_enum_ty(pool, enums[..], owner, fty) &&
               fty != "i64" && fty != "u64" && fty != "i32" && fty != "u32" && fty != "u8" && fty != "bool" {
                codec_ok = false;
                break;
            }
        }
        if codec_ok {
            format(out, "fn ", sname, "_encode_wal(t: const ", sname, "Table&, row: i64, out: u8[>..]&) -> bool {\n");
            out.append("    out.clear();\n    if row < 0 || row >= t.hot.len { return false; }\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let fty = decl_str(pool, fd.ty);
                let is_cold = ct_has_field_note(pool, cold_notes[..], owner, fnm);
                let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
                let slab = if is_cold { "cold" } else { "hot" };
                if ct_is_str_ty(fty) {
                    let ar = if is_sec { "secret_arena" } else if is_cold { "cold_arena" } else { "hot_arena" };
                    format(out, "    gfork_records::wal_enc_bytes(out, gfork_records::arena_view(t.", ar, ", t.", slab, "[row].", fnm, "_h));\n");
                } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, "    gfork_records::wal_enc_u8(out, t.", slab, "[row].", fnm, "_tag);\n");
                    format(out, "    gfork_records::wal_enc_bytes(out, gfork_records::adt_payload(t.adt_", fnm, ", t.cold_arena, row));\n");
                } else if fty == "i64" {
                    format(out, "    gfork_records::wal_enc_i64(out, t.", slab, "[row].", fnm, ");\n");
                } else if fty == "u64" {
                    format(out, "    gfork_records::wal_enc_u64(out, t.", slab, "[row].", fnm, ");\n");
                } else if fty == "i32" {
                    format(out, "    gfork_records::wal_enc_i32(out, t.", slab, "[row].", fnm, ");\n");
                } else if fty == "u32" {
                    format(out, "    gfork_records::wal_enc_u32(out, t.", slab, "[row].", fnm, ");\n");
                } else if fty == "u8" {
                    format(out, "    gfork_records::wal_enc_u8(out, t.", slab, "[row].", fnm, ");\n");
                } else if fty == "bool" {
                    format(out, "    gfork_records::wal_enc_bool(out, t.", slab, "[row].", fnm, ");\n");
                }
            }
            out.append("    return true;\n}\n");

            format(out, "fn ", sname, "_decode_wal_apply(t: ", sname, "Table&, raw: const u8[:], check_pk: bool = false, expected_pk: i64 = 0) -> i32, bool {\n");
            out.append("    var pos: i64 = 0;\n");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let fty = decl_str(pool, fd.ty);
                if ct_is_str_ty(fty) {
                    format(out, "    let d_", fnm, ", ok_", fnm, " = gfork_records::wal_dec_bytes(raw, pos);\n");
                    format(out, "    if !ok_", fnm, " { return gfork_records::IDX_EMPTY, false; }\n");
                } else if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, "    let d_", fnm, "_tag, ok_", fnm, "_t = gfork_records::wal_dec_u8(raw, pos);\n");
                    format(out, "    let d_", fnm, "_pay, ok_", fnm, "_p = gfork_records::wal_dec_bytes(raw, pos);\n");
                    format(out, "    if !ok_", fnm, "_t || !ok_", fnm, "_p { return gfork_records::IDX_EMPTY, false; }\n");
                } else {
                    format(out, "    let d_", fnm, ", ok_", fnm, " = gfork_records::wal_dec_", fty, "(raw, pos);\n");
                    format(out, "    if !ok_", fnm, " { return gfork_records::IDX_EMPTY, false; }\n");
                }
            }
            out.append("    if pos != raw.len { return gfork_records::IDX_EMPTY, false; }\n");
            format(out, "    if check_pk && d_", pk_name, " != expected_pk { return gfork_records::IDX_EMPTY, false; }\n");
            format(out, "    let ex = gfork_records::i64_idx_get(t.pk_idx, d_", pk_name, ");\n");
            out.append("    if ex >= 0 {\n");
            format(out, "        let ur = ", sname, "_update(t");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let fty = decl_str(pool, fd.ty);
                if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, ", d_", fnm, "_tag, d_", fnm, "_pay");
                } else {
                    format(out, ", d_", fnm);
                }
            }
            out.append(");\n        return ur, ur >= 0;\n    }\n");
            format(out, "    let ir = ", sname, "_insert(t");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let fty = decl_str(pool, fd.ty);
                if ct_is_enum_ty(pool, enums[..], owner, fty) {
                    format(out, ", d_", fnm, "_tag, d_", fnm, "_pay");
                } else {
                    format(out, ", d_", fnm);
                }
            }
            out.append(");\n    return ir, ir >= 0;\n}\n");

            // 4E. `53B-FOURNEAU-GFORK-CABI`: `<S>_apply_wal(t, op, key, val) -> bool` for lock-free `soa` CQRS replicas!
            // Applies `gfork_core::OP_PUT` (1) and `gfork_core::OP_DEL` (2) frames directly from `"GWAL"` `SharedPage<u8>`.
            format(out, "fn ", sname, "_apply_wal(t: ", sname, "Table&, op: u8, key: const u8[:], val: const u8[:]) -> bool {\n");
            out.append("    if op == 1 {\n");
            out.append("        if key.len == 8 {\n");
            out.append("            var kp: i64 = 0;\n");
            out.append("            let pk, ok_k = gfork_records::wal_dec_i64(key, kp);\n");
            out.append("            if !ok_k { return false; }\n");
            format(out, "            let _, ok_p = ", sname, "_decode_wal_apply(t, val, true, pk);\n");
            out.append("            return ok_p;\n");
            out.append("        }\n");
            format(out, "        let _, ok_p2 = ", sname, "_decode_wal_apply(t, val, false, 0);\n");
            out.append("        return ok_p2;\n");
            out.append("    }\n");
            out.append("    if op == 2 {\n");
            out.append("        if key.len != 8 { return false; }\n");
            out.append("        var kp: i64 = 0;\n");
            out.append("        let pk, ok_k = gfork_records::wal_dec_i64(key, kp);\n");
            out.append("        if !ok_k { return false; }\n");
            format(out, "        let _ = ", sname, "_delete(t, pk);\n");
            out.append("        return true;\n");
            out.append("    }\n");
            out.append("    return false;\n}\n");
        }

        // 5. 95/5 zero-config helpers: scoped `<S>_open<F>()` + struct-value `<S>_put(t, r)` (when no payload enum fields).
        format(out, "fn ", sname, "_open<F>() { var t = ", sname, "Table {}; F(t); }\n");
        var has_enum = false;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            if ct_is_enum_ty(pool, enums[..], owner, decl_str(pool, fd.ty)) { has_enum = true; break; }
        }
        if !has_enum {
            format(out, "fn ", sname, "_put(t: ", sname, "Table&, r: ", sname, ") -> i32 {\n");
            format(out, "    return ", sname, "_insert(t");
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                let fty = decl_str(pool, fd.ty);
                if ct_is_str_ty(fty) {
                    format(out, ", r.", fnm, "[..]");
                } else {
                    format(out, ", r.", fnm);
                }
            }
            out.append(");\n}\n");
        }
        emit_line_reset(out);
    }

    // Emit thin `@spec::scenario` wrappers for `#policy` & `#migrate` in Phase 0 (`produce`) when
    // `spec` is imported so `spec::wire_models()` in Phase 1 (`assemble`) sees them regardless of plugin order!
    var has_spec_p0 = false;
    for st in sts {
        let sn = decl_str(pool, st.name);
        if sn == "spec::ScenarioNote" || sn == "ScenarioNote" { has_spec_p0 = true; break; }
    }
    if has_spec_p0 {
        let pol_n0 = decl_notes_by(pool, "policy");
        var sp0: (const u8[:])[>..] = [];
        for pn in pol_n0 {
            let owner = decl_str(pool, pn.owner);
            if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_struct_exists(pool, sts[..], owner, owner) { continue; }
            let sname = ct_short_name(owner);
            if !ct_is_valid_ident(sname) { continue; }
            var dup = false;
            for x in sp0 { if x == sname { dup = true; break; } }
            if dup { continue; }
            let args = decl_str(pool, pn.args);
            if ct_note_bad_key(args, "read", "write", "shared_view").len > 0 { continue; }
            let rs, hr = ct_note_arg_found(args, "read");
            let ws, hw = ct_note_arg_found(args, "write");
            let ss, hs = ct_note_arg_found(args, "shared_view");
            if hs && ss != "true" && ss != "false" { continue; }
            if hr && (rs.len == 0 || classify_policy_expr(rs) < 0) { continue; }
            if hw && (ws.len == 0 || classify_policy_expr(ws) < 0) { continue; }
            if ss == "true" && !hr { continue; }
            sp0.push(sname);
            format(out, "#if !BUILD_RELEASE {\n@spec::scenario(\"", sname, "_authz_matrix\", \"sim\", 1)\n");
            format(out, "fn __scenario_", sname, "_authz_matrix(ctx: spec::ScenarioCtx&) { let _ = spec::scenario_then(ctx, \"", sname, "_authz_matrix\", ", sname, "_verify_authz_matrix()); }\n}\n");
        }
        let mig_n0 = decl_notes_by(pool, "migrate");
        var sm0: (const u8[:])[>..] = [];
        for mn in mig_n0 {
            let owner = decl_str(pool, mn.owner);
            if owner.len == 0 || find_byte(owner, '.') >= 0 { continue; }
            let fname = ct_short_name(owner);
            if !ct_is_valid_ident(fname) { continue; }
            var dup = false;
            for x in sm0 { if x == fname { dup = true; break; } }
            if dup { continue; }
            let args = decl_str(pool, mn.args);
            if ct_note_bad_key(args, "from", "to", "ver", "rollback").len > 0 { continue; }
            let vf, hf = ct_note_arg_found(args, "from");
            let vt, ht = ct_note_arg_found(args, "to");
            let vs, hv = ct_note_arg_found(args, "ver");
            if !hf || !ht || vf.len == 0 || vt.len == 0 { continue; }
            if hv {
                let _, ok_v = ct_parse_schema_ver(vs);
                if !ok_v { continue; }
            }
            sm0.push(fname);
            format(out, "#if !BUILD_RELEASE {\n@spec::scenario(\"migrate_", fname, "_mixed_wal\", \"sim\", 1)\n");
            format(out, "fn __scenario_migrate_", fname, "_mixed_wal(ctx: spec::ScenarioCtx&) { let _ = spec::scenario_then(ctx, \"migrate_", fname, "_mixed_wal\", migrate_", fname, "_verify_mixed_wal(ctx.seed)); }\n}\n");
        }
        if sp0.len > 0 || sm0.len > 0 {
            out.append("fn __gfork_rec_p0_scens() {}\n");
        }
    }

    if out.len > 0 { emit(out); }
}

// Replaces whole-identifier `self` (excluding string/char literals and `.self`/`::self` member accesses) with `repl`.
fn ct_subst_self(ctxt: const u8[:], repl: const u8[:], out: u8[>..]&) {
    var ci: i64 = 0;
    while ci < ctxt.len {
        let ch = ctxt[ci];
        if ch == '"' || ch == '\'' {
            let q = ch;
            out.push(ch);
            ci += 1;
            while ci < ctxt.len {
                let c2 = ctxt[ci];
                out.push(c2);
                ci += 1;
                if c2 == '\\' && ci < ctxt.len {
                    out.push(ctxt[ci]);
                    ci += 1;
                    continue;
                }
                if c2 == q { break; }
            }
            continue;
        }
        if ci + 4 <= ctxt.len && ctxt[ci..ci + 4] == "self" {
            let prev = if ci > 0 { ctxt[ci - 1] } else { 0 as u8 };
            let is_member_dot = prev == '.' && !(ci >= 2 && ctxt[ci - 2] == '.');
            let is_path_colon = prev == ':' && ci >= 2 && ctxt[ci - 2] == ':';
            let prev_ok = ci == 0 || !((prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
                                       (prev >= '0' && prev <= '9') || prev == '_' || is_member_dot || is_path_colon);
            let next = if ci + 4 < ctxt.len { ctxt[ci + 4] } else { 0 as u8 };
            let next_ok = ci + 4 == ctxt.len || !((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') ||
                                                  (next >= '0' && next <= '9') || next == '_');
            if prev_ok && next_ok {
                out.append(repl);
                ci += 4;
                continue;
            }
        }
        out.push(ch);
        ci += 1;
    }
}

pure fn bdd_eval_row(b: const PolicyBdd&, super_admin: bool, org_admin: bool,
                     owner: bool, auth: bool, roles: u64, acr: u8) -> bool {
    let r_ok = !b.has_role || (roles & b.req_role) != 0;
    let a_ok = !b.has_acr || acr >= b.min_acr;
    var idx: u64 = 0;
    if super_admin { idx |= 1; }
    if org_admin { idx |= 2; }
    if owner { idx |= 4; }
    if auth { idx |= 8; }
    if r_ok { idx |= 16; }
    if a_ok { idx |= 32; }
    return ((b.tt >> idx) & 1) != 0;
}

// Shared emitter for `<Struct>_can_{read,write}_rebac` (`53C-PERF-ON-FLOOR`): substitutes `owner` in
// the compiled BDD with `(same_tenant || (sub_len > 0 && prop_graph_rebac_allow(...)))` so
// `ALWAYS_DENY`, `super_admin`, `auth`, `role(...)`, and `acr >= N` invariants stay strictly enforced.
fn emit_rebac_policy_fn(out: u8[>..]&, sname: const u8[:], op: const u8[:], cls: i64, tt: u64,
                        role_expr: const u8[:], acr_expr: const u8[:]) {
    let rebac_owner_expr = "((tenant_id != 0 && row_tenant == tenant_id) || (sub_len > 0 && gfork_mem::prop_graph_rebac_allow(pg, subject, row_obj, member_label, perm_label)))";
    format(out, "inline fn ", sname, "_can_", op, "_rebac(row_tenant: u64, row_obj: u32, subject: u32, pg: const gfork_mem::PropGraph&, member_label: u16, perm_label: u16, sub_len: i32, tenant_id: u64, roles_mask: u64, acr: u8, req_roles: u64 = 0, min_acr: u8 = 0) -> bool {\n");
    out.append("    let _ = row_tenant; let _ = row_obj; let _ = subject; let _ = pg.n_nodes; let _ = member_label; let _ = perm_label; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = acr;\n");
    out.append("    let __base = ");
    if cls == POLICY_ALWAYS_ALLOW {
        out.append("true");
    } else if cls == POLICY_ALWAYS_DENY {
        out.append("false");
    } else {
        emit_bdd_expr(out, tt, 0,
                      "((roles_mask & 1) != 0)",
                      "((roles_mask & 32) != 0 && tenant_id != 0 && row_tenant == tenant_id)",
                      rebac_owner_expr,
                      "(sub_len > 0)",
                      role_expr, acr_expr);
    }
    out.append(";\n    return __base && (req_roles == 0 || (roles_mask & req_roles) != 0) && acr >= min_acr;\n}\n");
}

// Phase 1 (`assemble`): emits compile-time `#policy` BDD residual classifiers, `shared_view` compile-time
// gate, Z3 tenant/owner/confused-deputy non-interference proof functions, auto-wired `@spec::scenario`s,
// and Z3-verified `#migrate` wrappers!
fn emit_policies_and_migrations() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fns_m = decl_fns();
    let params_m = decl_params();
    let rets_m = decl_rets();
    let clauses_m = decl_clauses();
    let pol_notes = decl_notes_by(pool, "policy");
    let mig_notes = decl_notes_by(pool, "migrate");

    var out: u8[>..] = [];
    var seen_pol: (const u8[:])[>..] = [];

    // Zero-coupling detection of `oidc::VerifiedViewer`, `oidc::DelegatedViewer`, `gfork_mem::PropGraph`, and `spec::ScenarioNote`.
    var has_verified_viewer = false;
    var has_delegated_viewer = false;
    var has_prop_graph = false;
    var has_spec = false;
    for st in sts {
        let sn = decl_str(pool, st.name);
        if sn == "oidc::VerifiedViewer" { has_verified_viewer = true; }
        else if sn == "oidc::DelegatedViewer" { has_delegated_viewer = true; }
        else if sn == "gfork_mem::PropGraph" { has_prop_graph = true; }
        else if sn == "spec::ScenarioNote" || sn == "ScenarioNote" { has_spec = true; }
    }
    var p0_scens_emitted = false;
    for f in fns_m {
        if ct_short_name(decl_str(pool, f.name)) == "__gfork_rec_p0_scens" { p0_scens_emitted = true; break; }
    }
    if has_verified_viewer && pol_notes.len > 0 {
        out.append("import oidc, time;\n");
    }
    if has_prop_graph && pol_notes.len > 0 {
        out.append("import gfork_mem.ppr_graph;\n");
    }

    // 1. `#policy(read = "...", write = "...", shared_view = true|false)`
    for pn in pol_notes {
        let owner = decl_str(pool, pn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_struct_exists(pool, sts[..], owner, owner) { continue; }
        let sname = ct_short_name(owner);
        if !ct_is_valid_ident(sname) { continue; }
        var dup = false;
        for sp in seen_pol { if sp == sname { dup = true; break; } }
        if dup { continue; }

        let args = decl_str(pool, pn.args);
        if ct_note_bad_key(args, "read", "write", "shared_view").len > 0 { continue; }
        let read_s, has_read = ct_note_arg_found(args, "read");
        let write_s, has_write = ct_note_arg_found(args, "write");
        let shared_s, has_shared = ct_note_arg_found(args, "shared_view");
        if has_shared && shared_s != "true" && shared_s != "false" { continue; }
        if has_read && read_s.len == 0 { continue; }
        if has_write && write_s.len == 0 { continue; }
        let read_bdd = if has_read { parse_policy_bdd(read_s) } else { PolicyBdd { tt: BDD_FALSE, cls: POLICY_ALWAYS_DENY, ok: true, .. } };
        let write_bdd = if has_write { parse_policy_bdd(write_s) } else { PolicyBdd { tt: BDD_FALSE, cls: POLICY_ALWAYS_DENY, ok: true, .. } };
        let read_cls = read_bdd.cls;
        let write_cls = write_bdd.cls;
        if read_cls < 0 || write_cls < 0 { continue; }
        if shared_s == "true" && !has_read { continue; } // Diagnosed fail-closed in `check_records()`!
        seen_pol.push(sname);

        emit_line_dir(out, decl_str(pool, pn.file), pn.line);
        let shared_safe = policy_is_shared_safe(read_cls);
        format(out, "const ", sname, "_READ_POLICY_CLASS: i64 = ", read_cls, ";\n");
        format(out, "const ", sname, "_WRITE_POLICY_CLASS: i64 = ", write_cls, ";\n");
        format(out, "const ", sname, "_SHARED_VIEW_SAFE: bool = ", if shared_safe { "true" } else { "false" }, ";\n");
        if shared_s == "true" && !shared_safe {
            format(out, "#assert false, \"gfork_records: shared_view = true forbidden on viewer-dependent #policy for ", sname, "\";\n");
        }

        // Emit zero-overhead BDD-specialized residual read/write policy checks (0 ns when AlwaysAllow / AlwaysDeny!).
        // Variables absent from legacy 3-arg signatures (`v4=role`, `v5=acr`) are universally quantified (`bdd_forall`)
        // so negated expressions like `!role(...)` or `!(acr >= 2)` ALWAYS fail closed!
        let std_owner_tt = BDD_AUTH & (BDD_SUPER_ADMIN | BDD_OWNER);
        let read_tt3  = bdd_forall(bdd_forall(read_bdd.tt, 4), 5);
        let write_tt3 = bdd_forall(bdd_forall(write_bdd.tt, 4), 5);
        format(out, "pure inline fn ", sname, "_can_read(row_owner: i64, viewer_uid: i64, is_admin: bool) -> bool {\n");
        if read_tt3 == BDD_TRUE {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return true;\n}\n");
        } else if read_tt3 == BDD_FALSE {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return false;\n}\n");
        } else if read_tt3 == std_owner_tt {
            out.append("    return is_admin || (viewer_uid > 0 && row_owner == viewer_uid);\n}\n");
        } else {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return ");
            emit_bdd_expr(out, read_tt3, 0,
                          "is_admin", "(is_admin && viewer_uid > 0 && row_owner == viewer_uid)",
                          "(viewer_uid > 0 && row_owner == viewer_uid)", "(is_admin || viewer_uid > 0)",
                          "false", "false");
            out.append(";\n}\n");
        }

        format(out, "pure inline fn ", sname, "_can_write(row_owner: i64, viewer_uid: i64, is_admin: bool) -> bool {\n");
        if write_tt3 == BDD_TRUE {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return true;\n}\n");
        } else if write_tt3 == BDD_FALSE {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return false;\n}\n");
        } else if write_tt3 == std_owner_tt {
            out.append("    return is_admin || (viewer_uid > 0 && row_owner == viewer_uid);\n}\n");
        } else {
            out.append("    let _ = row_owner; let _ = viewer_uid; let _ = is_admin;\n    return ");
            emit_bdd_expr(out, write_tt3, 0,
                          "is_admin", "(is_admin && viewer_uid > 0 && row_owner == viewer_uid)",
                          "(viewer_uid > 0 && row_owner == viewer_uid)", "(is_admin || viewer_uid > 0)",
                          "false", "false");
            out.append(";\n}\n");
        }

        // Emit Z3-provable non-interference obligation whenever BDD proves anon + cross-user rejection!
        if bdd_rejects_anon_and_cross_tenant(write_bdd.tt) {
            format(out, "pure fn __z3_policy_", sname, "_write_noninterference(row_owner: i64, actor_uid: i64, is_admin: bool) -> bool\n");
            out.append("    requires !is_admin && (actor_uid <= 0 || actor_uid != row_owner)\n");
            out.append("    ensures result == false\n{\n");
            format(out, "    return ", sname, "_can_write(row_owner, actor_uid, is_admin);\n}\n");
        }
        if bdd_rejects_anon_and_cross_tenant(read_bdd.tt) {
            format(out, "pure fn __z3_policy_", sname, "_read_noninterference(row_owner: i64, actor_uid: i64, is_admin: bool) -> bool\n");
            out.append("    requires !is_admin && (actor_uid <= 0 || actor_uid != row_owner)\n");
            out.append("    ensures result == false\n{\n");
            format(out, "    return ", sname, "_can_read(row_owner, actor_uid, is_admin);\n}\n");
        }

        // Stage 42B Seam 3 + `53A-SEC-P0`/`53A-SEC-WEB-POL` (`POL-02` + `POL-04`) + `53C-WEB-PE-HYGIENE-V2` (BDD):
        // Split `ROLE_SUPER_ADMIN` (`1`) vs tenant-scoped `ROLE_ORG_ADMIN` (`32`): `org_admin` MUST STILL
        // satisfy `row_tenant == tenant_id`!
        let r_role_expr = if read_bdd.has_role { str("((roles_mask & ", read_bdd.req_role, ") != 0)") } else { str("true") };
        let r_acr_expr  = if read_bdd.has_acr  { str("(acr >= ", read_bdd.min_acr as i64, ")") } else { str("true") };
        let w_role_expr = if write_bdd.has_role { str("((roles_mask & ", write_bdd.req_role, ") != 0)") } else { str("true") };
        let w_acr_expr  = if write_bdd.has_acr  { str("(acr >= ", write_bdd.min_acr as i64, ")") } else { str("true") };

        format(out, "pure inline fn ", sname, "_can_read_v2_scalars(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64, acr: u8, req_roles: u64, min_acr: u8) -> bool {\n");
        out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = acr;\n");
        out.append("    let __base = ");
        if read_cls == POLICY_ALWAYS_ALLOW {
            out.append("true");
        } else if read_cls == POLICY_ALWAYS_DENY {
            out.append("false");
        } else {
            emit_bdd_expr(out, read_bdd.tt, 0,
                          "((roles_mask & 1) != 0)",
                          "((roles_mask & 32) != 0 && tenant_id != 0 && row_tenant == tenant_id)",
                          "(tenant_id != 0 && row_tenant == tenant_id)",
                          "(sub_len > 0)",
                          r_role_expr[..], r_acr_expr[..]);
        }
        out.append(";\n    return __base && (req_roles == 0 || (roles_mask & req_roles) != 0) && acr >= min_acr;\n}\n");

        format(out, "pure inline fn ", sname, "_can_write_v2_scalars(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64, acr: u8, req_roles: u64, min_acr: u8) -> bool {\n");
        out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = acr;\n");
        out.append("    let __base = ");
        if write_cls == POLICY_ALWAYS_ALLOW {
            out.append("true");
        } else if write_cls == POLICY_ALWAYS_DENY {
            out.append("false");
        } else {
            emit_bdd_expr(out, write_bdd.tt, 0,
                          "((roles_mask & 1) != 0)",
                          "((roles_mask & 32) != 0 && tenant_id != 0 && row_tenant == tenant_id)",
                          "(tenant_id != 0 && row_tenant == tenant_id)",
                          "(sub_len > 0)",
                          w_role_expr[..], w_acr_expr[..]);
        }
        out.append(";\n    return __base && (req_roles == 0 || (roles_mask & req_roles) != 0) && acr >= min_acr;\n}\n");

        // Legacy 5-arg scalars lack `acr` (`v5`): universally quantify `v5` via `bdd_forall` so `!(acr >= N)` fails closed!
        let read_tt5  = bdd_forall(read_bdd.tt, 5);
        let write_tt5 = bdd_forall(write_bdd.tt, 5);
        format(out, "pure inline fn ", sname, "_can_read_scalars(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64, super_admin_bit: u64) -> bool {\n");
        if read_tt5 == BDD_TRUE {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return true;\n}\n");
        } else if read_tt5 == BDD_FALSE {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return false;\n}\n");
        } else if read_tt5 == std_owner_tt {
            out.append("    return sub_len > 0 && (((roles_mask & super_admin_bit) != 0) || (tenant_id != 0 && row_tenant == tenant_id));\n}\n");
        } else {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return ");
            emit_bdd_expr(out, read_tt5, 0,
                          "((roles_mask & super_admin_bit) != 0)",
                          "((roles_mask & 32) != 0 && tenant_id != 0 && row_tenant == tenant_id)",
                          "(tenant_id != 0 && row_tenant == tenant_id)",
                          "(sub_len > 0)",
                          r_role_expr[..], "false");
            out.append(";\n}\n");
        }
        format(out, "pure inline fn ", sname, "_can_write_scalars(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64, super_admin_bit: u64) -> bool {\n");
        if write_tt5 == BDD_TRUE {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return true;\n}\n");
        } else if write_tt5 == BDD_FALSE {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return false;\n}\n");
        } else if write_tt5 == std_owner_tt {
            out.append("    return sub_len > 0 && (((roles_mask & super_admin_bit) != 0) || (tenant_id != 0 && row_tenant == tenant_id));\n}\n");
        } else {
            out.append("    let _ = row_tenant; let _ = sub_len; let _ = tenant_id; let _ = roles_mask; let _ = super_admin_bit;\n    return ");
            emit_bdd_expr(out, write_tt5, 0,
                          "((roles_mask & super_admin_bit) != 0)",
                          "((roles_mask & 32) != 0 && tenant_id != 0 && row_tenant == tenant_id)",
                          "(tenant_id != 0 && row_tenant == tenant_id)",
                          "(sub_len > 0)",
                          w_role_expr[..], "false");
            out.append(";\n}\n");
        }
        // Acadia-Superset `#policy` v2 (`POL-04`): Role bitmask + `min_acr` + immutable `pk`/`tenant_id`/`owner_id` mass-assignment guard!
        format(out, "pure inline fn ", sname, "_can_update_immutable(old_pk: u64, new_pk: u64, old_tenant: u64, new_tenant: u64, old_owner: u64, new_owner: u64, roles_mask: u64) -> bool {\n");
        out.append("    if (roles_mask & 1) != 0 { return true; }\n");
        out.append("    return old_pk == new_pk && old_tenant == new_tenant && old_owner == new_owner;\n}\n");
        format(out, "pure fn __z3_policy_", sname, "_immutable_fields(old_pk: u64, new_pk: u64, old_tenant: u64, new_tenant: u64, old_owner: u64, new_owner: u64, roles_mask: u64) -> bool\n");
        out.append("    requires (roles_mask & 1) == 0 && (old_pk != new_pk || old_tenant != new_tenant || old_owner != new_owner)\n");
        out.append("    ensures result == false\n{\n");
        format(out, "    return ", sname, "_can_update_immutable(old_pk, new_pk, old_tenant, new_tenant, old_owner, new_owner, roles_mask);\n}\n");

        // Unconditional Confused-Deputy Z3 proof: for monotone policies, `eff_ok => root_ok` holds directly;
        // for non-monotone policies (e.g. `owner && !super_admin`), delegated checks intersect `root_ok && eff_ok`
        // so attenuation can NEVER escalate privileges under ANY boolean `#policy` expression!
        let r_mono = bdd_is_monotone_in(read_bdd.tt, 0) && bdd_is_monotone_in(read_bdd.tt, 1) &&
                     bdd_is_monotone_in(read_bdd.tt, 4) && bdd_is_monotone_in(read_bdd.tt, 5);
        let w_mono = bdd_is_monotone_in(write_bdd.tt, 0) && bdd_is_monotone_in(write_bdd.tt, 1) &&
                     bdd_is_monotone_in(write_bdd.tt, 4) && bdd_is_monotone_in(write_bdd.tt, 5);
        format(out, "pure fn __z3_policy_", sname, "_no_confused_deputy(row_tenant: u64, sub_len: i32, tenant_id: u64, root_roles: u64, eff_roles: u64, req_roles: u64, root_acr: u8, eff_acr: u8, min_acr: u8) -> bool\n");
        out.append("    requires (eff_roles & ~root_roles) == 0 && eff_acr <= root_acr\n");
        out.append("    ensures result == true\n{\n");
        format(out, "    let rr = ", sname, "_can_read_v2_scalars(row_tenant, sub_len, tenant_id, root_roles, root_acr, req_roles, min_acr);\n");
        format(out, "    let er = ", sname, "_can_read_v2_scalars(row_tenant, sub_len, tenant_id, eff_roles, eff_acr, req_roles, min_acr);\n");
        format(out, "    let dr = ", if r_mono { "er" } else { "(rr && er)" }, ";\n");
        format(out, "    let rw = ", sname, "_can_write_v2_scalars(row_tenant, sub_len, tenant_id, root_roles, root_acr, req_roles, min_acr);\n");
        format(out, "    let ew = ", sname, "_can_write_v2_scalars(row_tenant, sub_len, tenant_id, eff_roles, eff_acr, req_roles, min_acr);\n");
        format(out, "    let dw = ", if w_mono { "ew" } else { "(rw && ew)" }, ";\n");
        out.append("    return (!dr || rr) && (!dw || rw);\n}\n");

        if has_verified_viewer {
            format(out, "pure inline fn ", sname, "_can_read(row_tenant: u64, v: const oidc::VerifiedViewer&) -> bool {\n");
            format(out, "    return ", sname, "_can_read_v2_scalars(row_tenant, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), 0, 0);\n}\n");
            format(out, "pure inline fn ", sname, "_can_write(row_tenant: u64, v: const oidc::VerifiedViewer&) -> bool {\n");
            format(out, "    return ", sname, "_can_write_v2_scalars(row_tenant, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), 0, 0);\n}\n");
            format(out, "pure inline fn ", sname, "_can_read_v2(row_tenant: u64, v: const oidc::VerifiedViewer&, req_roles: u64, min_acr: u8) -> bool {\n");
            format(out, "    return ", sname, "_can_read_v2_scalars(row_tenant, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), req_roles, min_acr);\n}\n");
            format(out, "pure inline fn ", sname, "_can_write_v2(row_tenant: u64, v: const oidc::VerifiedViewer&, req_roles: u64, min_acr: u8) -> bool {\n");
            format(out, "    return ", sname, "_can_write_v2_scalars(row_tenant, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), req_roles, min_acr);\n}\n");
            if has_delegated_viewer {
                format(out, "pure inline fn ", sname, "_can_read_delegated(row_tenant: u64, dv: const oidc::DelegatedViewer&, req_roles: u64 = 0, min_acr: u8 = 0) -> bool {\n");
                out.append("    if oidc::delegated_hop_depth(dv) < 1 || oidc::delegated_hop_depth(dv) > oidc::DELEGATED_MAX_HOPS { return false; }\n");
                if r_mono {
                    format(out, "    return ", sname, "_can_read_v2_scalars(row_tenant, oidc::delegated_sub(dv).len as! i32, oidc::delegated_tenant_id(dv), oidc::delegated_roles_mask(dv), oidc::delegated_acr(dv), req_roles, min_acr);\n}\n");
                } else {
                    format(out, "    let sl = oidc::delegated_sub(dv).len as! i32; let tid = oidc::delegated_tenant_id(dv);\n");
                    format(out, "    return ", sname, "_can_read_v2_scalars(row_tenant, sl, tid, oidc::delegated_root_roles(dv), oidc::delegated_root_acr(dv), req_roles, min_acr) && ", sname, "_can_read_v2_scalars(row_tenant, sl, tid, oidc::delegated_roles_mask(dv), oidc::delegated_acr(dv), req_roles, min_acr);\n}\n");
                }
                format(out, "pure inline fn ", sname, "_can_write_delegated(row_tenant: u64, dv: const oidc::DelegatedViewer&, req_roles: u64 = 0, min_acr: u8 = 0) -> bool {\n");
                out.append("    if oidc::delegated_hop_depth(dv) < 1 || oidc::delegated_hop_depth(dv) > oidc::DELEGATED_MAX_HOPS { return false; }\n");
                if w_mono {
                    format(out, "    return ", sname, "_can_write_v2_scalars(row_tenant, oidc::delegated_sub(dv).len as! i32, oidc::delegated_tenant_id(dv), oidc::delegated_roles_mask(dv), oidc::delegated_acr(dv), req_roles, min_acr);\n}\n");
                } else {
                    format(out, "    let sl = oidc::delegated_sub(dv).len as! i32; let tid = oidc::delegated_tenant_id(dv);\n");
                    format(out, "    return ", sname, "_can_write_v2_scalars(row_tenant, sl, tid, oidc::delegated_root_roles(dv), oidc::delegated_root_acr(dv), req_roles, min_acr) && ", sname, "_can_write_v2_scalars(row_tenant, sl, tid, oidc::delegated_roles_mask(dv), oidc::delegated_acr(dv), req_roles, min_acr);\n}\n");
                }
            }
            if bdd_rejects_anon_and_cross_tenant(write_bdd.tt) {
                format(out, "pure fn __z3_policy_", sname, "_viewer_write_noninterference(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64) -> bool\n");
                out.append("    requires (roles_mask & 1) == 0 && (sub_len <= 0 || tenant_id == 0 || tenant_id != row_tenant)\n");
                out.append("    ensures result == false\n{\n");
                format(out, "    return ", sname, "_can_write_scalars(row_tenant, sub_len, tenant_id, roles_mask, 1);\n}\n");
            }
            if bdd_rejects_anon_and_cross_tenant(read_bdd.tt) {
                format(out, "pure fn __z3_policy_", sname, "_viewer_read_noninterference(row_tenant: u64, sub_len: i32, tenant_id: u64, roles_mask: u64) -> bool\n");
                out.append("    requires (roles_mask & 1) == 0 && (sub_len <= 0 || tenant_id == 0 || tenant_id != row_tenant)\n");
                out.append("    ensures result == false\n{\n");
                format(out, "    return ", sname, "_can_read_scalars(row_tenant, sub_len, tenant_id, roles_mask, 1);\n}\n");
            }
        }

        if has_prop_graph {
            emit_rebac_policy_fn(out, sname, "read",  read_cls,  read_bdd.tt,  r_role_expr[..], r_acr_expr[..]);
            emit_rebac_policy_fn(out, sname, "write", write_cls, write_bdd.tt, w_role_expr[..], w_acr_expr[..]);
            if has_verified_viewer {
                format(out, "inline fn ", sname, "_can_read_rebac_viewer(row_tenant: u64, row_obj: u32, subject: u32, pg: const gfork_mem::PropGraph&, member_label: u16, perm_label: u16, v: const oidc::VerifiedViewer&, req_roles: u64 = 0, min_acr: u8 = 0) -> bool {\n");
                format(out, "    return ", sname, "_can_read_rebac(row_tenant, row_obj, subject, pg, member_label, perm_label, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), req_roles, min_acr);\n}\n");
                format(out, "inline fn ", sname, "_can_write_rebac_viewer(row_tenant: u64, row_obj: u32, subject: u32, pg: const gfork_mem::PropGraph&, member_label: u16, perm_label: u16, v: const oidc::VerifiedViewer&, req_roles: u64 = 0, min_acr: u8 = 0) -> bool {\n");
                format(out, "    return ", sname, "_can_write_rebac(row_tenant, row_obj, subject, pg, member_label, perm_label, oidc::viewer_sub(v).len as! i32, oidc::viewer_tenant_id(v), oidc::viewer_roles_mask(v), oidc::viewer_acr(v), req_roles, min_acr);\n}\n");
            }
        }

        // Auto-synthesized 7-vector AuthZ Matrix verifier (anon, same-tenant, cross-tenant,
        // org-admin same/cross-tenant, super-admin, confused-deputy, pk/tenant/owner tamper)!
        let r_anon  = bdd_eval_row(read_bdd,  false, false, false, false, 0,  0);
        let w_anon  = bdd_eval_row(write_bdd, false, false, false, false, 0,  0);
        let r_same  = bdd_eval_row(read_bdd,  false, false, true,  true,  4,  1);
        let w_same  = bdd_eval_row(write_bdd, false, false, true,  true,  4,  1);
        let r_cross = bdd_eval_row(read_bdd,  false, false, false, true,  4,  1);
        let w_cross = bdd_eval_row(write_bdd, false, false, false, true,  4,  1);
        let r_oas   = bdd_eval_row(read_bdd,  false, true,  true,  true,  32, 2);
        let w_oas   = bdd_eval_row(write_bdd, false, true,  true,  true,  32, 2);
        let r_oac   = bdd_eval_row(read_bdd,  false, false, false, true,  32, 2);
        let w_oac   = bdd_eval_row(write_bdd, false, false, false, true,  32, 2);
        let r_sa    = bdd_eval_row(read_bdd,  true,  false, false, true,  1,  3);
        let w_sa    = bdd_eval_row(write_bdd, true,  false, false, true,  1,  3);
        format(out, "fn ", sname, "_verify_authz_matrix() -> bool {\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 0, 0, 0, 0, 0, 0) != ", if r_anon { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 0, 0, 0, 0, 0, 0) != ", if w_anon { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 5, 42, 4, 1, 0, 0) != ", if r_same { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 5, 42, 4, 1, 0, 0) != ", if w_same { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 5, 99, 4, 1, 0, 0) != ", if r_cross { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 5, 99, 4, 1, 0, 0) != ", if w_cross { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 5, 42, 32, 2, 0, 0) != ", if r_oas { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 5, 42, 32, 2, 0, 0) != ", if w_oas { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 5, 99, 32, 2, 0, 0) != ", if r_oac { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 5, 99, 32, 2, 0, 0) != ", if w_oac { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_read_v2_scalars(42, 5, 99, 1, 3, 0, 0) != ", if r_sa { "true" } else { "false" }, " { return false; }\n");
        format(out, "    if ", sname, "_can_write_v2_scalars(42, 5, 99, 1, 3, 0, 0) != ", if w_sa { "true" } else { "false" }, " { return false; }\n");
        if has_verified_viewer && has_delegated_viewer {
            let r_rv = bdd_eval_row(read_bdd,  true, false, false, true, 5, 3);
            let w_rv = bdd_eval_row(write_bdd, true, false, false, true, 5, 3);
            let r_del_exp = if r_mono { r_cross } else { r_rv && r_cross };
            let w_del_exp = if w_mono { w_cross } else { w_rv && w_cross };
            out.append("    let __rv, __rok = oidc::viewer_from_mtls_spiffe(\"spiffe://acme.test/ns/prod/sa/root\", \"acme.test\", oidc::ROLE_SUPER_ADMIN | oidc::ROLE_VIEWER, time::wall_from_sec(2000));\n");
            out.append("    if !__rok { return false; }\n");
            out.append("    let __dv, __dok = oidc::delegate_viewer(__rv, \"spiffe://acme.test/ns/prod/sa/agent\", oidc::ROLE_VIEWER, 1, time::wall_from_sec(1000), 300);\n");
            out.append("    if !__dok { return false; }\n");
            out.append("    let __other_t = oidc::viewer_tenant_id(__rv) + 1;\n");
            format(out, "    if ", sname, "_can_read_delegated(__other_t, __dv) != ", if r_del_exp { "true" } else { "false" }, " { return false; }\n");
            format(out, "    if ", sname, "_can_write_delegated(__other_t, __dv) != ", if w_del_exp { "true" } else { "false" }, " { return false; }\n");
        }
        format(out, "    if ", sname, "_can_update_immutable(1, 2, 42, 42, 7, 7, 32) { return false; }\n");
        format(out, "    if ", sname, "_can_update_immutable(1, 1, 42, 99, 7, 7, 32) { return false; }\n");
        format(out, "    if ", sname, "_can_update_immutable(1, 1, 42, 42, 7, 8, 32) { return false; }\n");
        format(out, "    if !", sname, "_can_update_immutable(1, 1, 42, 42, 7, 7, 4) { return false; }\n");
        format(out, "    if !", sname, "_can_update_immutable(1, 2, 42, 99, 7, 8, 1) { return false; }\n");
        out.append("    return true;\n}\n");
        if has_spec && !p0_scens_emitted {
            let scen_fn = str("__scenario_", sname, "_authz_matrix");
            format(out, "#if !BUILD_RELEASE {\n@spec::scenario(\"", sname, "_authz_matrix\", \"sim\", 1)\n");
            format(out, "fn ", scen_fn[..], "(ctx: spec::ScenarioCtx&) { let _ = spec::scenario_then(ctx, \"", sname, "_authz_matrix\", ", sname, "_verify_authz_matrix()); }\n}\n");
        }
        emit_line_reset(out);
    }

    // 2. `#migrate(from = V1, to = V2, ver = N[, rollback = fn])` -> validated `GforkCore` `version_fence` helper,
    //    Stage 42D Static Z3 `#migrate` Invariant Proof, & auto-synthesized `@spec::scenario("migrate_<fn>_mixed_wal")`!
    var seen_mig: (const u8[:])[>..] = [];
    for mn in mig_notes {
        let owner = decl_str(pool, mn.owner);
        if owner.len == 0 || find_byte(owner, '.') >= 0 { continue; }
        let fname = ct_short_name(owner);
        if !ct_is_valid_ident(fname) { continue; }
        var dup = false;
        for sm in seen_mig { if sm == fname { dup = true; break; } }
        if dup { continue; }

        let args = decl_str(pool, mn.args);
        if ct_note_bad_key(args, "from", "to", "ver", "rollback").len > 0 { continue; }
        let v_from, has_from = ct_note_arg_found(args, "from");
        let v_to, has_to = ct_note_arg_found(args, "to");
        let ver_s, has_ver = ct_note_arg_found(args, "ver");
        let rb_s, has_rb = ct_note_arg_found(args, "rollback");
        if !has_from || !has_to || v_from.len == 0 || v_to.len == 0 { continue; }
        var ver_val: u64 = 2;
        if has_ver {
            let pv, ok_v = ct_parse_schema_ver(ver_s);
            if !ok_v { continue; } // Diagnosed fail-closed in `check_records()`!
            ver_val = pv;
        }
        seen_mig.push(fname);

        emit_line_dir(out, decl_str(pool, mn.file), mn.line);
        format(out, "const ", fname, "_TARGET_SCHEMA_VER: u32 = ", ver_val, ";\n");
        format(out, "fn ", fname, "_apply_fence<D>(core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {\n");
        format(out, "    return gfork_records::apply_version_fence(core, dev, s, ", fname, "_TARGET_SCHEMA_VER);\n}\n");

        // Auto-emit Static Z3 `#migrate` Invariant Proof when migration is a valid pure non-generic/non-extern
        // `(V1) -> V2` fn matching `from`/`to` types and `V2` has `invariant`s!
        var m_fi: i64 = -1;
        var m_match_cnt: i64 = 0;
        for fi in 0..fns_m.len {
            if decl_str(pool, fns_m[fi].name) == owner {
                m_fi = fi;
                m_match_cnt += 1;
            }
        }
        var from_si: i64 = -1;
        var to_si:   i64 = -1;
        let owner_ns = ct_ns_prefix(owner);
        for si in 0..sts.len {
            let sn = decl_str(pool, sts[si].name);
            if from_si < 0 && (sn == v_from || (find_bytes(v_from, "::") < 0 && ct_ns_prefix(sn) == owner_ns && ct_short_name(sn) == v_from)) {
                from_si = si;
            }
            if to_si < 0 && (sn == v_to || (find_bytes(v_to, "::") < 0 && ct_ns_prefix(sn) == owner_ns && ct_short_name(sn) == v_to)) {
                to_si = si;
            }
        }
        var from_has_inv = false;
        if m_match_cnt == 1 && m_fi >= 0 &&
           (fns_m[m_fi].flags & DECL_PURE) != 0 &&
           (fns_m[m_fi].flags & (DECL_GENERIC | DECL_EXTERN)) == 0 &&
           from_si >= 0 && to_si >= 0 {
            var pcnt: i64 = 0;
            var p0_ty: const u8[:] = pool[0..0];
            var p0_var: i64 = 0;
            for p in params_m {
                if p.fn_ == m_fi {
                    if pcnt == 0 { p0_ty = decl_str(pool, p.ty); p0_var = p.isvar & 1; }
                    pcnt += 1;
                }
            }
            var rcnt: i64 = 0;
            var ret_ty: const u8[:] = pool[0..0];
            for r in rets_m {
                if r.fn_ == m_fi {
                    if rcnt == 0 { ret_ty = decl_str(pool, r.ty); }
                    rcnt += 1;
                }
            }
            if pcnt == 1 && rcnt == 1 && p0_var == 0 &&
               ct_ty_matches(owner, p0_ty, v_from) && ct_ty_matches(owner, ret_ty, v_to) {
                let from_q = decl_str(pool, sts[from_si].name);
                let to_q   = decl_str(pool, sts[to_si].name);
                let from_key = -(from_si + 1);
                let to_key   = -(to_si + 1);
                var has_to_inv = false;
                for cl in clauses_m {
                    if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == from_key { from_has_inv = true; }
                    if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == to_key { has_to_inv = true; }
                }
                if has_to_inv {
                    format(out, "pure fn __z3_migrate_", fname, "(__mig_old: ", from_q, ") -> ", to_q, "\n");
                    for cl in clauses_m {
                        if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == from_key {
                            out.append("    requires ");
                            ct_subst_self(decl_str(pool, cl.text), "__mig_old", out);
                            out.push('\n');
                        }
                    }
                    for cl in clauses_m {
                        if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == to_key {
                            out.append("    ensures ");
                            ct_subst_self(decl_str(pool, cl.text), "result", out);
                            out.push('\n');
                        }
                    }
                    format(out, "{\n    return ", owner, "(__mig_old);\n}\n");
                }
                if has_rb && rb_s.len > 0 {
                    let rb_fi, rb_pure, rb_sig = ct_find_valid_rollback(pool, fns_m[..], params_m[..], rets_m[..], owner, rb_s, v_from, v_to);
                    if rb_fi >= 0 && rb_pure && rb_sig {
                        let rb_q = decl_str(pool, fns_m[rb_fi].name);
                        if from_has_inv {
                            format(out, "pure fn __z3_migrate_", fname, "_rollback(__mig_v2: ", to_q, ") -> ", from_q, "\n");
                            for cl in clauses_m {
                                if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == to_key {
                                    out.append("    requires ");
                                    ct_subst_self(decl_str(pool, cl.text), "__mig_v2", out);
                                    out.push('\n');
                                }
                            }
                            for cl in clauses_m {
                                if cl.ensures == CLAUSE_INVARIANT && cl.fn_ == from_key {
                                    out.append("    ensures ");
                                    ct_subst_self(decl_str(pool, cl.text), "result", out);
                                    out.push('\n');
                                }
                            }
                            format(out, "{\n    return ", rb_q, "(__mig_v2);\n}\n");
                        }
                    }
                }
            }
        }
        format(out, "fn migrate_", fname, "_verify_mixed_wal(seed: u64 = 1) -> bool {\n");
        format(out, "    return gfork_records::wal_verify_mixed_migrate(", fname, "_TARGET_SCHEMA_VER, seed);\n}\n");
        if has_spec && !p0_scens_emitted {
            let mscen = str("__scenario_migrate_", fname, "_mixed_wal");
            format(out, "#if !BUILD_RELEASE {\n@spec::scenario(\"migrate_", fname, "_mixed_wal\", \"sim\", 1)\n");
            format(out, "fn ", mscen[..], "(ctx: spec::ScenarioCtx&) { let _ = spec::scenario_then(ctx, \"migrate_", fname, "_mixed_wal\", migrate_", fname, "_verify_mixed_wal(ctx.seed)); }\n}\n");
        }
        emit_line_reset(out);
    }

    if out.len > 0 { emit(out); }
}

// Stage 2 (`#check #run`): fail-closed validation of `#record`, `#policy`, `#migrate` + LSP badges.
fn check_records() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fds = decl_fields();
    let fns = decl_fns();
    let enums = decl_enums();
    let params = decl_params();
    let rets = decl_rets();
    let rec_notes = decl_notes_by(pool, "record");
    let pk_notes = decl_notes_by(pool, "pk");
    let uniq_notes = decl_notes_by(pool, "unique");
    let cold_notes = decl_notes_by(pool, "cold");
    let idx_notes = decl_notes_by(pool, "index");
    let sec_notes = decl_notes_by(pool, "secret");
    let pol_notes = decl_notes_by(pool, "policy");
    let mig_notes = decl_notes_by(pool, "migrate");

    var seen_rec: (const u8[:])[>..] = [];
    for rn in rec_notes {
        let owner = decl_str(pool, rn.owner);
        let file = decl_str(pool, rn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_struct_exists(pool, sts[..], owner, owner) {
            check_error(file, rn.line, "gfork_records: #record must annotate a struct declaration");
            continue;
        }
        let sname = ct_short_name(owner);
        var dup = false;
        for sr in seen_rec { if sr == sname { dup = true; break; } }
        if dup {
            check_error(file, rn.line, str("gfork_records: duplicate #record short name `", sname, "`")[..]);
            continue;
        }
        seen_rec.push(sname);
        if seen_rec.len > 59 {
            check_error(file, rn.line, "gfork_records: at most 59 #record structs supported (TABLE_IDs 1..59)");
            continue;
        }

        var pk_cnt: i64 = 0;
        var ord_cnt: i64 = 0;
        var ok_rec = true;
        for fd in fds {
            if decl_str(pool, fd.owner) != owner { continue; }
            let fnm = decl_str(pool, fd.name);
            let fty = decl_str(pool, fd.ty);
            let is_cold = ct_has_field_note(pool, cold_notes[..], owner, fnm);
            let is_sec = ct_has_field_note(pool, sec_notes[..], owner, fnm);
            if ct_has_field_note(pool, pk_notes[..], owner, fnm) {
                pk_cnt += 1;
                if fty != "i64" {
                    check_error(file, rn.line, str("gfork_records: #pk field `", owner, ".", fnm, "` must have type `i64`")[..]);
                    ok_rec = false;
                }
                if is_cold || is_sec {
                    check_error(file, rn.line, str("gfork_records: #pk field `", owner, ".", fnm, "` cannot be #cold or #secret")[..]);
                    ok_rec = false;
                }
            }
            if ct_has_field_note(pool, uniq_notes[..], owner, fnm) {
                if !ct_is_str_ty(fty) || is_cold || is_sec {
                    check_error(file, rn.line, str("gfork_records: #unique field `", owner, ".", fnm, "` must be a non-#cold non-#secret string")[..]);
                    ok_rec = false;
                }
            }
            if ct_has_field_note(pool, idx_notes[..], owner, fnm) {
                ord_cnt += 1;
                if !ct_is_str_ty(fty) || is_cold || is_sec {
                    check_error(file, rn.line, str("gfork_records: #index field `", owner, ".", fnm, "` must be a non-#cold non-#secret string")[..]);
                    ok_rec = false;
                }
            }
            if is_sec && ct_is_enum_ty(pool, enums[..], owner, fty) {
                check_error(file, rn.line, str("gfork_records: #secret enum field `", owner, ".", fnm, "` is unsupported")[..]);
                ok_rec = false;
            }
        }
        if pk_cnt == 0 {
            check_error(file, rn.line, str("gfork_records: #record struct `", owner, "` requires a `#pk` field")[..]);
        } else if pk_cnt > 1 {
            check_error(file, rn.line, str("gfork_records: #record struct `", owner, "` has multiple `#pk` fields")[..]);
        } else if ord_cnt > 1 {
            check_error(file, rn.line, str("gfork_records: #record struct `", owner, "` supports at most one `#index` field")[..]);
        } else if ok_rec {
            // Stage 43D (`CP-122b`): Stage-2 `DT_FIELD_ACCESS` hot/cold field read utilization audit
            // (matches `<owner>`, `<owner>HotRow`, `<owner>ColdRow`, plus `_h`/`_tag` SoA field names!).
            let facc = decl_field_accesses();
            let hot_owner = str(owner, "HotRow");
            let cold_owner = str(owner, "ColdRow");
            var total_hot: i64 = 0;
            var read_hot: i64 = 0;
            var hot_read_mask: u64 = 0;
            var fi_bit: i64 = 0;
            for fd in fds {
                if decl_str(pool, fd.owner) != owner { continue; }
                let fnm = decl_str(pool, fd.name);
                if ct_has_field_note(pool, cold_notes[..], owner, fnm) { continue; }
                let fnm_h = str(fnm, "_h");
                let fnm_t = str(fnm, "_tag");
                total_hot += 1;
                var was_read = false;
                for fa in facc {
                    if (fa.access & FIELD_READ) == 0 { continue; }
                    let fa_o = decl_str(pool, fa.owner);
                    let fa_f = decl_str(pool, fa.field);
                    if (fa_o == owner || fa_o == hot_owner[..] || fa_o == cold_owner[..]) &&
                       (fa_f == fnm || fa_f == fnm_h[..] || fa_f == fnm_t[..]) {
                        was_read = true;
                        break;
                    }
                }
                if was_read {
                    read_hot += 1;
                    if fi_bit < 64 { hot_read_mask |= (1 as u64) << (fi_bit as u64); }
                }
                fi_bit += 1;
            }
            ct_badge_sym(owner, str("@records Hot/Cold SoA (read=", read_hot, "/", total_hot, ", mask=", hot_read_mask, ")")[..]);
        }
    }

    var seen_pol: (const u8[:])[>..] = [];
    for pn in pol_notes {
        let owner = decl_str(pool, pn.owner);
        let file = decl_str(pool, pn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 || !ct_struct_exists(pool, sts[..], owner, owner) {
            check_error(file, pn.line, "gfork_records: #policy must annotate a struct declaration");
            continue;
        }
        let sname = ct_short_name(owner);
        var dup = false;
        for sp in seen_pol { if sp == sname { dup = true; break; } }
        if dup {
            check_error(file, pn.line, str("gfork_records: duplicate #policy for `", sname, "`")[..]);
            continue;
        }
        seen_pol.push(sname);

        let args = decl_str(pool, pn.args);
        let bad_k = ct_note_bad_key(args, "read", "write", "shared_view");
        if bad_k.len > 0 {
            check_error(file, pn.line, str("gfork_records: unknown #policy key `", bad_k, "` (fail-closed)")[..]);
            continue;
        }
        let read_s, has_read = ct_note_arg_found(args, "read");
        let write_s, has_write = ct_note_arg_found(args, "write");
        let shared_s, has_shared = ct_note_arg_found(args, "shared_view");
        if has_read && (read_s.len == 0 || classify_policy_expr(read_s) < 0) {
            check_error(file, pn.line, str("gfork_records: unknown #policy read rule `", read_s, "` (fail-closed)")[..]);
        }
        if has_write && (write_s.len == 0 || classify_policy_expr(write_s) < 0) {
            check_error(file, pn.line, str("gfork_records: unknown #policy write rule `", write_s, "` (fail-closed)")[..]);
        }
        if has_shared && shared_s != "true" && shared_s != "false" {
            check_error(file, pn.line, str("gfork_records: #policy shared_view must be true or false, got `", shared_s, "` (fail-closed)")[..]);
        }
        if shared_s == "true" && !has_read {
            check_error(file, pn.line, str("gfork_records: #policy shared_view = true on `", owner, "` requires an explicit read rule (fail-closed)")[..]);
        }
    }

    var seen_mig: (const u8[:])[>..] = [];
    for mn in mig_notes {
        let owner = decl_str(pool, mn.owner);
        let file = decl_str(pool, mn.file);
        if owner.len == 0 || find_byte(owner, '.') >= 0 {
            check_error(file, mn.line, "gfork_records: #migrate must annotate a function");
            continue;
        }
        let fname = ct_short_name(owner);
        var dup = false;
        for sm in seen_mig { if sm == fname { dup = true; break; } }
        if dup {
            check_error(file, mn.line, str("gfork_records: duplicate #migrate for `", fname, "`")[..]);
            continue;
        }
        seen_mig.push(fname);

        let args = decl_str(pool, mn.args);
        let bad_k = ct_note_bad_key(args, "from", "to", "ver", "rollback");
        if bad_k.len > 0 {
            check_error(file, mn.line, str("gfork_records: unknown #migrate key `", bad_k, "` (fail-closed)")[..]);
            continue;
        }
        let v_from, has_from = ct_note_arg_found(args, "from");
        let v_to, has_to = ct_note_arg_found(args, "to");
        let ver_s, has_ver = ct_note_arg_found(args, "ver");
        let rb_s, has_rb = ct_note_arg_found(args, "rollback");
        if !has_from || !has_to || v_from.len == 0 || v_to.len == 0 {
            check_error(file, mn.line, str("gfork_records: #migrate on `", owner, "` requires `from = ..., to = ...`")[..]);
            continue;
        }
        if has_ver {
            let _, ok_v = ct_parse_schema_ver(ver_s);
            if !ok_v {
                check_error(file, mn.line, str("gfork_records: #migrate ver `", ver_s, "` must be an integer >= 2 (fail-closed)")[..]);
                continue;
            }
        }
        if !ct_struct_exists(pool, sts[..], owner, v_from) {
            check_error(file, mn.line, str("gfork_records: #migrate `from` type `", v_from, "` is not a known struct")[..]);
            continue;
        }
        if !ct_struct_exists(pool, sts[..], owner, v_to) {
            check_error(file, mn.line, str("gfork_records: #migrate `to` type `", v_to, "` is not a known struct")[..]);
            continue;
        }
        var fn_idx: i64 = -1;
        for i in 0..fns.len {
            if decl_str(pool, fns[i].name) == owner { fn_idx = i; break; }
        }
        if fn_idx < 0 {
            check_error(file, mn.line, str("gfork_records: #migrate must annotate a function (`", owner, "`)")[..]);
            continue;
        }
        if (fns[fn_idx].flags & DECL_PURE) == 0 {
            check_error(file, mn.line, str("gfork_records: #migrate fn `", owner, "` must be `pure` for Z3 proof")[..]);
            continue;
        }
        var pcnt: i64 = 0;
        var p0_ty: const u8[:] = pool[0..0];
        for pr in params {
            if pr.fn_ == fn_idx {
                if pcnt == 0 { p0_ty = decl_str(pool, pr.ty); }
                pcnt += 1;
            }
        }
        var rcnt: i64 = 0;
        var ret_ty: const u8[:] = pool[0..0];
        for rt in rets {
            if rt.fn_ == fn_idx {
                if rcnt == 0 { ret_ty = decl_str(pool, rt.ty); }
                rcnt += 1;
            }
        }
        if pcnt != 1 || rcnt != 1 || !ct_ty_matches(owner, p0_ty, v_from) || !ct_ty_matches(owner, ret_ty, v_to) {
            check_error(file, mn.line, str("gfork_records: #migrate fn `", owner, "` signature must be (", v_from, ") -> ", v_to)[..]);
            continue;
        }
        if has_rb {
            if rb_s.len == 0 {
                check_error(file, mn.line, str("gfork_records: #migrate `rollback` on `", owner, "` must name a pure (", v_to, ") -> ", v_from, " function")[..]);
                continue;
            }
            let _, rb_pure, rb_sig = ct_find_valid_rollback(pool, fns[..], params[..], rets[..], owner, rb_s, v_from, v_to);
            if !rb_pure {
                check_error(file, mn.line, str("gfork_records: #migrate rollback fn `", rb_s, "` must be a known pure function")[..]);
                continue;
            }
            if !rb_sig {
                check_error(file, mn.line, str("gfork_records: #migrate rollback fn `", rb_s, "` signature must be (", v_to, ") -> ", v_from)[..]);
                continue;
            }
        }
        ct_badge_sym(owner, str("@migrate ", v_from, " -> ", v_to)[..]);
    }
}

// ============================================================================
// Stage 40C: Shared 4-Bit AVX2 FastScan SoA Scoring Kernel (Reused from `vsimd`)
// ============================================================================
// Scores `n` SoA rows in 32-row transposed FastScan blocks with tag filtering (`tags[i] == want_tag`),
// writing quantized scores for matching rows and `-1.0e30` sentinel for filtered-out rows.
// Preconditions: `lut32[i] <= 60` (`4*60 <= 255`), `0 <= cbytes <= 16_777_216` even, finite `scale`/`bias`.
// Returns the count of matching rows.
simd fn filter_score_fastscan4_soa(tags: const u8[:], want_tag: u8, lut32: const u8[:],
                                   packed_blks: const u8[:], cbytes: i64, scale: f32, bias: f32,
                                   scores_out: f32[:]) -> i64 {
    let n = tags.len;
    assert(scores_out.len >= n && cbytes >= 0 && cbytes <= 16777216 && (cbytes & 1) == 0);
    assert(scale == scale && scale >= -1.0e30 && scale <= 1.0e30);
    assert(bias == bias && bias >= -1.0e30 && bias <= 1.0e30);
    if n == 0 { return 0; }
    let blk_stride = cbytes * 32;
    let n_blks = (n + 31) / 32;
    assert(lut32.len / 64 >= cbytes && (cbytes == 0 || packed_blks.len / blk_stride >= n_blks));
    if cbytes > 0 {
        for li in 0..(cbytes * 64) { assert(lut32[li] <= 60); }
    }

    var totals: u32[32] = [0; 32];
    var hits: i64 = 0;
    for bi in 0..n_blks {
        let base = bi * 32;
        var cnt = n - base;
        if cnt > 32 { cnt = 32; }
        let b_off = bi * blk_stride;
        vsimd::fastscan32_lut4_acc(lut32, packed_blks[b_off..b_off + blk_stride], cbytes, totals[..]);
        for k in 0..cnt {
            if tags[base + k] == want_tag {
                scores_out[base + k] = totals[k] * scale + bias;
                hits += 1;
            } else {
                scores_out[base + k] = -1.0e30;
            }
        }
    }
    return hits;
}
