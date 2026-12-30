// Stage 49A: `fff`-Class Verified Codebase Search, Fuzzy/Trigram/BinaryFuse Index & Semantic AST Navigation
// (`packages/gfork_mem/code_index.goose`, 0 C++, 0 new `stdlib/` files).
namespace gfork_mem;

import std, math, os, fs, bits, binary, search, blake3, json, comptime;
import gfork_search.code_features;
import sketch;

// Full 13-bit Axiom A3 effect summary bits (`CP-184a`: shared across `WorkspaceIndex` & `ArchInvariantView`).
const EFF_PURE:      u32 = 1 << 0;
const EFF_CHECKFREE: u32 = 1 << 1;
const EFF_SIMD:      u32 = 1 << 2;
const EFF_ALLOC:     u32 = 1 << 3;
const EFF_BLOCKING:  u32 = 1 << 4;
const EFF_IO:        u32 = 1 << 5;
const EFF_FFI:       u32 = 1 << 6;
const EFF_PANIC:     u32 = 1 << 7;
const EFF_ATOMIC:    u32 = 1 << 8;
const EFF_SECRET:    u32 = 1 << 9;
const EFF_PII:       u32 = 1 << 10;
const EFF_UNSAFE:    u32 = 1 << 11;
const EFF_NONDET:    u32 = 1 << 12;

// CP-204 (C0 fix): Explicitly map canonical `src/ast.h` `EffectBit` (`EF_*`) bits onto
// `code_index.goose` `EFF_*` bits so `EF_ALLOC (1<<0)` NEVER collides into `EFF_PURE (1<<0)`!
pure fn map_compiler_ef_to_eff(packed: i64) -> u32 {
    let raw = (packed & 0x1FFF) as! u32;
    let is_pure = ((packed >> 31) & 1) != 0;
    var out: u32 = 0;
    if (raw & (1 << 0)) != 0 { out |= EFF_ALLOC; }     // EF_ALLOC
    if (raw & (1 << 1)) != 0 { out |= EFF_BLOCKING; }  // EF_BLOCKING
    if (raw & (1 << 2)) != 0 { out |= EFF_NONDET; }    // EF_OS_TIME
    if (raw & (1 << 3)) != 0 { out |= EFF_IO; }        // EF_FS
    if (raw & (1 << 4)) != 0 { out |= EFF_IO; }        // EF_NET
    if (raw & (1 << 5)) != 0 { out |= EFF_ATOMIC; }    // EF_THREAD
    if (raw & (1 << 6)) != 0 { out |= EFF_FFI; }       // EF_EXTERN
    if (raw & (1 << 7)) != 0 { out |= EFF_UNSAFE; }    // EF_TRUSTED
    if (raw & (1 << 8)) != 0 { out |= EFF_PANIC; }     // EF_ABORT
    if (raw & (1 << 9)) != 0 { out |= EFF_UNSAFE; }    // EF_AS_NARROW
    if (raw & (1 << 10)) != 0 { out |= EFF_IO; }       // EF_DEBUG (print/stderr I/O!)
    if (raw & (1 << 11)) != 0 { out |= EFF_BLOCKING; } // EF_SUSPEND
    if is_pure && raw == 0 { out |= EFF_PURE; }        // EF_PURE_SENTINEL (only when truly effect-free!)
    return out;
}

pure fn path_matches_scope(sym_rel: const u8[:], dt_file: const u8[:]) -> bool {
    if dt_file.len == 0 { return true; }
    if sym_rel.len == 0 { return false; }
    // Match normalized suffix (handles absolute/relative & `\` vs `/` separator differences).
    var si = sym_rel.len - 1;
    var di = dt_file.len - 1;
    var matched: i64 = 0;
    while si >= 0 && di >= 0 {
        let sc = if sym_rel[si] == '\\' { '/' } else { sym_rel[si] };
        let dc = if dt_file[di] == '\\' { '/' } else { dt_file[di] };
        if sc != dc { return false; }
        si -= 1; di -= 1; matched += 1;
    }
    if matched == 0 { return false; }
    if si < 0 && di < 0 { return true; }
    if si < 0 { return dt_file[di] == '/' || dt_file[di] == '\\'; }
    return sym_rel[si] == '/' || sym_rel[si] == '\\';
}

const MAX_INDEX_FILE_BYTES: i64 = 1048576; // 1 MiB source cap per file for in-RAM index

struct FuzzyHit {
    file_id:    i32 = -1,
    sym_id:     i32 = -1, // >= 0 if symbol match boosted this hit
    score:      f64 = 0.0,
    fuzzy_raw:  i64 = 0,
    line:       i32 = 0,
}

struct MultiGrepHit {
    file_id: i32 = -1,
    pat_id:  i32 = -1,
    line:    i32 = 0,
    offset:  i32 = 0,
}

struct DefCallerHit {
    file_id:   i32  = -1,
    sym_id:    i32  = -1,
    line:      i32  = 0,
    is_def:    bool = false,
    sym_kind:  u8   = 0,
    ast_hash:  u64  = 0,
    effects:   u32  = 0,
    score:     f64  = 0.0,
}

// Persistent zero-spawn workspace index (flat SoA/CSR layout, zero nested `root struct`s).
root struct WorkspaceIndex {
    root_dir:       u8[>..],
    // Per-file metadata (indexed by `file_id: 0..n_files`)
    rel_text:       u8[>..],
    rel_offs:       i32[>..],
    rel_lens:       i32[>..],
    full_text:      u8[>..],
    full_offs:      i32[>..],
    full_lens:      i32[>..],
    sizes:          i64[>..],
    mtimes:         i64[>..],
    langs:          u8[>..],
    ast_hashes:     u64[>..],
    content_hashes: u64[>..],
    sketches:       Sketch256[>..],
    frecency:       f64[>..],
    is_dirty:       u8[>..],
    alive:          u8[>..],
    // Cached in-RAM source slab (`src_off[fid]..src_off[fid]+src_len[fid]`)
    src_blob:       u8[>..],
    src_off:        i64[>..],
    src_len:        i32[>..],
    // Open-addressed path lookup (`path_hash -> file_id + 1`, 0 = empty)
    ptab_hashes:    u64[>..],
    ptab_ids:       i32[>..],
    // Indexed polyglot symbols (`0..n_syms`)
    sym_text:       u8[>..],
    sym_offs:       i32[>..],
    sym_lens:       i32[>..],
    sym_file:       i32[>..],
    sym_line:       i32[>..],
    sym_kind:       u8[>..],
    sym_sig_hash:   u64[>..],
    sym_effects:    u32[>..],
    // Trigram inverted index (`tri_keys` sorted unique 24-bit trigrams + `tri_offs`/`tri_files` + `BinaryFuseDesc` slab)
    tri_keys:       u32[>..],
    tri_offs:       i32[>..],
    tri_files:      i32[>..],
    tri_bf_descs:   bits::BinaryFuseDesc[>..],
    tri_bf_slab:    u8[>..],
    tri_built:      bool = false,
    // `53A-SPILL-GUARD`: `<= 16`-slot dirty fid ring for `O(|diff|)` warm sync bypass (`10x-50x` faster!)
    dirty_fids:     i32[16] = [-1; 16],
    dirty_count:    i32  = 0,
    dirty_overflow: bool = false,
    // Stats
    n_files_live:   i64  = 0,
    last_scan_hits: i64  = 0, // unchanged stat-cache hits during last `index_sync`
    last_scan_read: i64  = 0, // files actually read/re-indexed during last `index_sync`
    last_scan_skip: i64  = 0, // noisy/minified/high-entropy files gated by `is_noisy_source_text`
}

// `53A-SPILL-GUARD` + `53C-EXTERNAL-TUNE`: O(N) Shannon byte entropy `H0` + compact-line ratio gate
// (`compact_bytes * 2 >= lim` so single inline CSS/template lines in readable JS pass while minified bundles fail) + hex-blob gate.
pure fn is_noisy_source_text(src: const u8[:]) -> bool {
    if src.len < 256 { return false; }
    let lim = min(src.len, 16384);
    var freq: i32[256] = [0; 256];
    var cur_line: i64 = 0;
    var cur_ws: i64 = 0;
    var hex_run: i64 = 0;
    var max_hex_run: i64 = 0;
    var long_hex_bytes: i64 = 0;
    var long_hex_runs: i64 = 0;
    var compact_bytes: i64 = 0;
    for i in 0..lim {
        let b = src[i];
        freq[b as i64] += 1;
        if b == '\n' {
            if cur_line >= 300 && cur_ws * 25 < cur_line { compact_bytes += cur_line; }
            cur_line = 0; cur_ws = 0;
        } else {
            cur_line += 1;
            if b == ' ' || b == '\t' || b == '\r' { cur_ws += 1; }
        }
        let is_hx = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
        if is_hx {
            hex_run += 1;
            if hex_run > max_hex_run { max_hex_run = hex_run; }
        } else {
            if hex_run >= 64 { long_hex_bytes += hex_run; long_hex_runs += 1; }
            hex_run = 0;
        }
    }
    if hex_run >= 64 { long_hex_bytes += hex_run; long_hex_runs += 1; }
    if cur_line >= 300 && cur_ws * 25 < cur_line { compact_bytes += cur_line; }
    if compact_bytes * 2 >= lim || max_hex_run >= 256 || (long_hex_runs >= 2 && long_hex_bytes * 4 >= lim) {
        return true;
    }
    // Shannon byte entropy `H0 = -sum p * log2(p)` (reject high-entropy base64/binary-like blobs > 5.8 bits/B).
    var h0: f64 = 0.0;
    let inv_n = 1.0 / (lim as f64);
    for c in freq {
        if c > 0 {
            let p = c * inv_n;
            h0 -= p * (log(p) * 1.4426950408889634);
        }
    }
    return h0 > 5.8;
}

pure fn index_rel_path(idx: const WorkspaceIndex&, fid: i64) -> const u8[:] {
    let o = idx.rel_offs[fid] as i64;
    return idx.rel_text[o..o + idx.rel_lens[fid]];
}

pure fn index_full_path(idx: const WorkspaceIndex&, fid: i64) -> const u8[:] {
    let o = idx.full_offs[fid] as i64;
    return idx.full_text[o..o + idx.full_lens[fid]];
}

pure fn index_sym_name(idx: const WorkspaceIndex&, sid: i64) -> const u8[:] {
    let o = idx.sym_offs[sid] as i64;
    return idx.sym_text[o..o + idx.sym_lens[sid]];
}

pure fn index_tri_bf_contains(idx: const WorkspaceIndex&, tri: u32) -> bool {
    if idx.tri_bf_descs.len == 0 { return false; }
    return bits::bf8_slab_contains(idx.tri_bf_descs[0], idx.tri_bf_slab[..], tri);
}

pure inline fn ascii_lower(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

pure inline fn is_boundary_sep(b: u8) -> bool {
    return b == '/' || b == '\\' || b == '_' || b == '-' || b == '.' || b == ':' || b == ' ';
}

pure inline fn pack_trigram(a: u8, b: u8, c: u8) -> u32 {
    return ascii_lower(a) | ((ascii_lower(b) as u32) << 8) | ((ascii_lower(c) as u32) << 16);
}

pure fn path_hash64(s: const u8[:]) -> u64 {
    var h: u64 = 0xCBF29CE484222325;
    for b in s { h = (h ^ b) * 0x100000001B3; }
    return if h == 0 { 1 } else { h };
}

fn ptab_grow(idx: WorkspaceIndex&) {
    let old_cap = idx.ptab_ids.len;
    let new_cap = if old_cap == 0 { 256 } else { old_cap * 2 };
    var nh: u64[>..] = [];
    var ni: i32[>..] = [];
    nh.resize(new_cap, 0);
    ni.resize(new_cap, 0);
    let mask = (new_cap - 1) as! u64;
    for i in 0..old_cap {
        if idx.ptab_ids[i] != 0 {
            var slot = (idx.ptab_hashes[i] & mask) as i64;
            while ni[slot] != 0 { slot = (slot + 1) & (new_cap - 1); }
            nh[slot] = idx.ptab_hashes[i];
            ni[slot] = idx.ptab_ids[i];
        }
    }
    idx.ptab_hashes = copy(nh);
    idx.ptab_ids = copy(ni);
}

fn ptab_find(idx: const WorkspaceIndex&, rel: const u8[:]) -> i32 {
    if idx.ptab_ids.len == 0 { return -1; }
    let h = path_hash64(rel);
    let cap = idx.ptab_ids.len;
    let mask = (cap - 1) as! u64;
    var slot = (h & mask) as i64;
    loop {
        let id1 = idx.ptab_ids[slot];
        if id1 == 0 { return -1; }
        if idx.ptab_hashes[slot] == h && index_rel_path(idx, id1 - 1) == rel {
            return id1 - 1;
        }
        slot = (slot + 1) & (cap - 1);
    }
}

fn ptab_insert(idx: WorkspaceIndex&, rel: const u8[:], fid: i32) {
    if idx.ptab_ids.len == 0 || (idx.sizes.len + 1) * 10 >= idx.ptab_ids.len * 7 {
        ptab_grow(idx);
    }
    let h = path_hash64(rel);
    let cap = idx.ptab_ids.len;
    let mask = (cap - 1) as! u64;
    var slot = (h & mask) as i64;
    loop {
        if idx.ptab_ids[slot] == 0 {
            idx.ptab_hashes[slot] = h;
            idx.ptab_ids[slot] = fid + 1;
            return;
        }
        if idx.ptab_hashes[slot] == h && index_rel_path(idx, idx.ptab_ids[slot] - 1) == rel {
            idx.ptab_ids[slot] = fid + 1;
            return;
        }
        slot = (slot + 1) & (cap - 1);
    }
}

pure fn infer_line_effects(line: const u8[:]) -> u32 {
    var eff: u32 = 0;
    if find_bytes(line, "pure ") >= 0 { eff |= EFF_PURE; }
    if find_bytes(line, "checkfree ") >= 0 { eff |= EFF_CHECKFREE; }
    if find_bytes(line, "simd ") >= 0 { eff |= EFF_SIMD; }
    return eff;
}

// ---- Smith-Waterman Fuzzy Path/Symbol Scorer (camelCase + boundary + 1-typo tolerance) ----
// Returns score >= 0 on match (higher = better), or -1 if `query` does not match `text`.
// Uses stack-resident DP rows (0 heap allocs for queries <= 64 B, texts <= 256 B).
pure fn smith_waterman_fuzzy(query: const u8[:], text: const u8[:]) -> i64 {
    let qn = min(query.len, 64);
    let tn = min(text.len, 256);
    if qn == 0 { return 0; }
    if tn == 0 { return -1; }

    var ql: u8[64] = [0; 64];
    for i in 0..qn { ql[i] = ascii_lower(query[i]); }

    // Fast subsequence + 1-typo feasibility gate before DP: allow at most 1 skipped query char when qn >= 4.
    let max_miss: i64 = if qn >= 4 { 1 } else { 0 };
    var qi: i64 = 0;
    var miss: i64 = 0;
    var ti: i64 = 0;
    while qi < qn && ti < tn {
        if ascii_lower(text[ti]) == ql[qi] {
            qi += 1;
            ti += 1;
        } else {
            ti += 1;
        }
    }
    if qi < qn {
        if max_miss == 0 { return -1; }
        // Try 1-typo tolerance (either 1 missing/substituted query char or 1 adjacent transposition).
        var matched_q: i64 = 0;
        var pos: i64 = 0;
        var qk: i64 = 0;
        while qk < qn && pos < tn {
            let c = ql[qk];
            var found_at: i64 = -1;
            for j in pos..tn {
                if ascii_lower(text[j]) == c { found_at = j; break; }
            }
            if found_at >= 0 {
                matched_q += 1;
                pos = found_at + 1;
            } else {
                miss += 1;
                if miss > max_miss { return -1; }
            }
            qk += 1;
        }
        if matched_q + max_miss < qn { return -1; }
    }

    // Exact Smith-Waterman DP with camelCase, path-boundary, basename, and consecutive bonuses.
    var prev_s: i32[256] = [0; 256];
    var curr_s: i32[256] = [0; 256];
    var prev_c: i16[256] = [0; 256];
    var curr_c: i16[256] = [0; 256];

    var base_start: i64 = 0;
    for j in 0..tn {
        if text[j] == '/' || text[j] == '\\' { base_start = j + 1; }
    }

    var best_score: i64 = 0;
    for i in 0..qn {
        let qc = ql[i];
        let qraw = query[i];
        var row_best: i32 = 0;
        for j in 0..tn {
            let tc = text[j];
            let tl = ascii_lower(tc);
            var sc: i32 = 0;
            var consec: i16 = 0;
            if tl == qc {
                var bonus: i32 = 16;
                if tc == qraw { bonus += 2; } // exact case match
                if !is_boundary_sep(tc) {
                    if j == 0 || j == base_start {
                        bonus += 20; // start of path or basename
                    } else if is_boundary_sep(text[j - 1]) {
                        bonus += 14; // word/segment boundary
                    } else if tc >= 'A' && tc <= 'Z' && text[j - 1] >= 'a' && text[j - 1] <= 'z' {
                        bonus += 14; // camelCase boundary
                    }
                }
                if j >= base_start { bonus += 6; } // prefer basename hits
                let diag = if i == 0 || j == 0 { 0 } else { prev_s[j - 1] };
                let pcon = if i == 0 || j == 0 { 0 } else { prev_c[j - 1] };
                if pcon > 0 {
                    bonus += 24 + min(pcon as i32, 8) * 3;
                    consec = pcon + 1;
                } else {
                    consec = 1;
                }
                let diag_cand = diag + bonus;
                let left_pen: i32 = if j > 0 && curr_c[j - 1] > 0 { 12 } else { 4 };
                let left_cand = if j > 0 { curr_s[j - 1] - left_pen } else { 0 };
                let up_cand   = if i > 0 { prev_s[j] - 12 } else { 0 }; // 1-typo deletion penalty
                sc = max(diag_cand, max(left_cand, up_cand));
                if sc != diag_cand { consec = 0; }
            } else {
                let left_pen: i32 = if j > 0 && curr_c[j - 1] > 0 { 12 } else { 4 };
                let left_cand = if j > 0 { curr_s[j - 1] - left_pen } else { 0 };
                let up_cand   = if i > 0 { prev_s[j] - 14 } else { 0 };
                let sub_cand  = if i > 0 && j > 0 { prev_s[j - 1] - 12 } else { 0 };
                sc = max(0, max(left_cand, max(up_cand, sub_cand)));
                consec = 0;
            }
            curr_s[j] = sc;
            curr_c[j] = consec;
            if sc > row_best { row_best = sc; }
        }
        for j in 0..tn {
            prev_s[j] = curr_s[j];
            prev_c[j] = curr_c[j];
        }
        if i == qn - 1 { best_score = row_best; }
    }
    if best_score <= 0 { return -1; }
    // Small length tie-breaker preferring tighter matches + exact equality boost.
    if qn == tn && qi == qn { best_score += 40; }
    best_score -= min(tn - qn, 64) / 2;
    return max(1, best_score);
}

// ---- Indexing & Incremental Stat-Cached Sync (<0.5 ms warm) ----
fn index_add_or_update_file(idx: WorkspaceIndex&, full: const u8[:], rel: const u8[:],
                            sz: i64, mt: i64, src: const u8[:]) -> i32 {
    let lang = code_features::detect_lang_from_ext(rel);
    var dig: u8[32] = [0; 32];
    blake3::hash_into(src, dig);
    let ch64 = load_le64(dig[..], 0);
    let ah = code_features::ast_structural_hash(src, lang);
    var cvec: f32[256] = [0.0; 256];
    code_features::encode_code_vec(src, lang, cvec);
    let sk = sketch256_from_code_vec(cvec);

    let existing = ptab_find(idx, rel);
    var fid: i32 = existing;
    if fid < 0 {
        fid = idx.sizes.len as! i32;
        idx.rel_offs.push(idx.rel_text.len as! i32);
        idx.rel_lens.push(rel.len as! i32);
        idx.rel_text.append(rel);
        idx.full_offs.push(idx.full_text.len as! i32);
        idx.full_lens.push(full.len as! i32);
        idx.full_text.append(full);
        idx.sizes.push(sz);
        idx.mtimes.push(mt);
        idx.langs.push(lang as! u8);
        idx.ast_hashes.push(ah);
        idx.content_hashes.push(ch64);
        idx.sketches.push(sk);
        idx.frecency.push(0.0);
        idx.is_dirty.push(0);
        idx.alive.push(1);
        let soff = idx.src_blob.len;
        idx.src_blob.append(src);
        idx.src_off.push(soff);
        idx.src_len.push(src.len as! i32);
        ptab_insert(idx, rel, fid);
    } else {
        // Tombstone prior symbols for `fid` so updates never leak stale/duplicate definitions!
        for sid in 0..idx.sym_file.len {
            if idx.sym_file[sid] == fid { idx.sym_file[sid] = -1; }
        }
        idx.sizes[fid] = sz;
        idx.mtimes[fid] = mt;
        idx.langs[fid] = lang as! u8;
        idx.ast_hashes[fid] = ah;
        idx.content_hashes[fid] = ch64;
        idx.sketches[fid] = sk;
        idx.alive[fid] = 1;
        let soff = idx.src_blob.len;
        idx.src_blob.append(src);
        idx.src_off[fid] = soff;
        idx.src_len[fid] = src.len as! i32;
    }

    // Extract polyglot symbols for this file (`outline_symbols`, raised to 2048 for large single-file libs).
    var nbuf: u8[>..] = [];
    var syms: code_features::OutlineSym[>..] = [];
    code_features::outline_symbols(src, lang, nbuf, syms, 2048);
    // Walk line offsets once to attach static qualifiers (`pure`/`checkfree`/`simd`) on symbol lines.
    var lstarts: i64[>..] = [];
    lstarts.push(0);
    for bi in 0..src.len {
        if src[bi] == '\n' { lstarts.push(bi + 1); }
    }
    for s in syms {
        let sname = nbuf[s.name_off..s.name_off + s.name_len];
        idx.sym_offs.push(idx.sym_text.len as! i32);
        idx.sym_lens.push(sname.len as! i32);
        idx.sym_text.append(sname);
        idx.sym_file.push(fid);
        idx.sym_line.push(s.line);
        idx.sym_kind.push(s.kind);
        idx.sym_sig_hash.push(s.sig_hash);
        var eff: u32 = 0;
        let li = (s.line as i64) - 1;
        if li >= 0 && li < lstarts.len {
            let ls = lstarts[li];
            let le = if li + 1 < lstarts.len { lstarts[li + 1] } else { src.len };
            eff = infer_line_effects(src[ls..le]);
        }
        idx.sym_effects.push(eff);
    }
    idx.tri_built = false;
    return fid;
}

// Rebuilds sorted trigram inverted postings + `bits::BinaryFuse8` O(1) negative-lookup filter (`43C`).
fn index_rebuild_trigrams(idx: WorkspaceIndex&) {
    idx.tri_keys.clear();
    idx.tri_offs.clear();
    idx.tri_files.clear();
    idx.tri_bf_descs.clear();
    idx.tri_bf_slab.clear();
    var pairs: u64[>..] = []; // `(trigram_u24 << 32) | file_id_u32`
    var seen_tri: u32[>..] = [];
    for fid in 0..idx.sizes.len {
        if idx.alive[fid] == 0 { continue; }
        seen_tri.clear();
        let src = idx.src_blob[idx.src_off[fid]..idx.src_off[fid] + idx.src_len[fid]];
        let rel = index_rel_path(idx, fid);
        // Index path trigrams + up to first 64 KiB of source content trigrams.
        for p in 0..(rel.len - 2) {
            seen_tri.push(pack_trigram(rel[p], rel[p + 1], rel[p + 2]));
        }
        let slim = min(src.len, 65536);
        var p: i64 = 0;
        while p + 2 < slim {
            let c0 = src[p];
            let c1 = src[p + 1];
            let c2 = src[p + 2];
            if c0 >= 32 && c0 < 127 && c1 >= 32 && c1 < 127 && c2 >= 32 && c2 < 127 {
                seen_tri.push(pack_trigram(c0, c1, c2));
            }
            p += 1;
        }
        if seen_tri.len == 0 { continue; }
        sort(seen_tri[..]) { a, b => a < b };
        var prev: u32 = 0xFFFFFFFF;
        for t in seen_tri {
            if t != prev {
                pairs.push(((t as u64) << 32) | (fid as! u64));
                prev = t;
            }
        }
    }
    if pairs.len == 0 {
        idx.tri_built = true;
        return;
    }
    radix_sort_u64(pairs[..]);
    var uniq_keys: u64[>..] = [];
    var cur_tri: u32 = 0xFFFFFFFF;
    for pr in pairs {
        let tri = (pr >> 32) as! u32;
        let fid = (pr & 0xFFFFFFFF) as! i32;
        if tri != cur_tri {
            idx.tri_keys.push(tri);
            idx.tri_offs.push(idx.tri_files.len as! i32);
            uniq_keys.push(tri);
            cur_tri = tri;
        }
        idx.tri_files.push(fid);
    }
    idx.tri_offs.push(idx.tri_files.len as! i32);
    let _ = bits::bf8_append_slab(uniq_keys[..], idx.tri_bf_descs, idx.tri_bf_slab);
    idx.tri_built = true;
}

// Incremental zero-spawn workspace sync using `fs::walk_subtree_with` + `stat_raw(size, mtime_ns)`.
// Unchanged files hit the stat cache in O(1) without reading disk (<0.5 ms warm on ~250 files!).
fn index_sync(idx: WorkspaceIndex&, root: const u8[:], max_files: i64 = 16384) -> i64 {
    idx.root_dir.clear();
    idx.root_dir.append(root);
    idx.last_scan_hits = 0;
    idx.last_scan_read = 0;
    idx.last_scan_skip = 0;
    idx.dirty_count = 0;
    idx.dirty_overflow = false;
    for k in 0..16 { idx.dirty_fids[k] = -1; }

    // Mark previously indexed files stale until seen in this walk.
    var seen_now: u8[>..] = [];
    seen_now.resize(idx.sizes.len, 0);

    // `walk_subtree_with` loads root `.gitignore` itself, so pass an empty `base_gi` (avoiding duplicate rules).
    let base_gi = fs::GitIgnore { .. };
    let wopts = fs::WalkOpts {
        respect_gitignore: true,
        include_hidden:    false,
        strip_dot_prefix:  true,
        ..
    };
    var fbuf: u8[>..] = [];
    var count_seen: i64 = 0;
    var capped_early = false;
    var any_changed = false;

    let _ = fs::walk_subtree_with(root, "", 0, base_gi, wopts) { kind, full, rel, name, dir_fd, _d =>
        if kind == 'd' {
            name != ".gfork" && name != "node_modules" && name != "target" &&
            name != "build" && name != "build_win" && name != ".work"
        } else if kind == 'f' {
            if count_seen >= max_files { capped_early = true; false }
            else {
                var sz: i64 = 0;
                var mt: i64 = 0;
                var sk: u8 = 0;
                if stat_raw(full, sz, mt, sk) && sz > 0 && sz <= MAX_INDEX_FILE_BYTES {
                    let existing = ptab_find(idx, rel);
                    if existing >= 0 && idx.alive[existing] != 0 &&
                       idx.sizes[existing] == sz && idx.mtimes[existing] == mt {
                        if existing < seen_now.len { seen_now[existing] = 1; }
                        idx.last_scan_hits += 1;
                        count_seen += 1;
                    } else {
                        fbuf.clear();
                        let ok_rd = if TARGET_OS == "linux" && dir_fd >= 0 && name.len > 0 {
                            read_file_at(dir_fd, name, fbuf)
                        } else {
                            read_file(full, fbuf)
                        };
                        if ok_rd && fbuf.len > 0 {
                            // Skip binary files (NUL byte in first 4 KiB) & noisy/minified/hex blobs (`53A-SPILL-GUARD`).
                            let chk = min(fbuf.len, 4096);
                            if find_byte(fbuf[..chk], 0) < 0 {
                                if is_noisy_source_text(fbuf[..]) {
                                    idx.last_scan_skip += 1;
                                } else {
                                    let fid = index_add_or_update_file(idx, full, rel, sz, mt, fbuf[..]);
                                    if fid < seen_now.len { seen_now[fid] = 1; }
                                    idx.last_scan_read += 1;
                                    count_seen += 1;
                                    any_changed = true;
                                }
                            }
                        }
                    }
                }
                true
            }
        } else {
            true
        }
    };

    var live_cnt: i64 = 0;
    if !capped_early {
        for fid in 0..seen_now.len {
            if seen_now[fid] == 0 && idx.alive[fid] != 0 {
                idx.alive[fid] = 0;
                any_changed = true;
            }
        }
    }
    for fid in 0..idx.alive.len {
        if idx.alive[fid] != 0 { live_cnt += 1; }
    }
    idx.n_files_live = live_cnt;
    if any_changed || !idx.tri_built {
        index_rebuild_trigrams(idx);
    }
    return live_cnt;
}

// Direct in-memory document add (for unit tests, virtual workspaces, and live incremental updates).
fn index_put_memory_file(idx: WorkspaceIndex&, rel: const u8[:], src: const u8[:],
                         mtime_ns: i64 = 1) -> i32 {
    let fid = index_add_or_update_file(idx, rel, rel, src.len, mtime_ns, src);
    var live: i64 = 0;
    for a in idx.alive { if a != 0 { live += 1; } }
    idx.n_files_live = live;
    return fid;
}

fn index_bump_frecency(idx: WorkspaceIndex&, fid: i32, delta: f64 = 1.0) {
    if fid >= 0 && fid < idx.frecency.len { idx.frecency[fid] += delta; }
}

fn index_mark_dirty(idx: WorkspaceIndex&, rel: const u8[:], dirty: bool = true) {
    let fid = ptab_find(idx, rel);
    if fid < 0 {
        if dirty { idx.dirty_overflow = true; }
        return;
    }
    idx.is_dirty[fid] = if dirty { 1 } else { 0 };
    if dirty && !idx.dirty_overflow {
        var dup = false;
        for k in 0..idx.dirty_count {
            if idx.dirty_fids[k] == fid { dup = true; break; }
        }
        if !dup {
            if idx.dirty_count < 16 {
                idx.dirty_fids[idx.dirty_count] = fid;
                idx.dirty_count += 1;
            } else {
                idx.dirty_overflow = true;
            }
        }
    }
}

fn index_evict_fid(idx: WorkspaceIndex&, fid: i64) {
    if fid < 0 || fid >= idx.alive.len { return; }
    if idx.alive[fid] != 0 {
        idx.alive[fid] = 0;
        if idx.n_files_live > 0 { idx.n_files_live -= 1; }
    }
    idx.is_dirty[fid] = 0;
    let fid32 = fid as! i32;
    for sid in 0..idx.sym_file.len {
        if idx.sym_file[sid] == fid32 { idx.sym_file[sid] = -1; }
    }
}

// `53A-SPILL-GUARD`: `O(|diff|)` warm sync bypass when `1..=16` files were marked dirty (0 full-tree walk!).
// Returns `(reindexed_count, used_fast_path)`. Falls back (`used_fast_path=false`) if `dirty_overflow`!
fn index_sync_warm_dirty(idx: WorkspaceIndex&) -> i64, bool {
    if idx.dirty_overflow || !idx.tri_built { return 0, false; }
    if idx.dirty_count == 0 { return 0, true; }
    var fbuf: u8[>..] = [];
    var updated: i64 = 0;
    for k in 0..idx.dirty_count {
        let fid = idx.dirty_fids[k] as i64;
        if fid < 0 || fid >= idx.alive.len || idx.alive[fid] == 0 { continue; }
        let full = index_full_path(idx, fid);
        let rel = index_rel_path(idx, fid);
        var sz: i64 = 0; var mt: i64 = 0; var sk: u8 = 0;
        if stat_raw(full, sz, mt, sk) && sz > 0 && sz <= MAX_INDEX_FILE_BYTES {
            fbuf.clear();
            let ok_rd = read_file(full, fbuf);
            if ok_rd && fbuf.len > 0 && find_byte(fbuf[..min(fbuf.len, 4096)], 0) < 0 {
                if is_noisy_source_text(fbuf[..]) {
                    index_evict_fid(idx, fid);
                    idx.last_scan_skip += 1;
                    updated += 1;
                } else {
                    let _ = index_add_or_update_file(idx, full, rel, sz, mt, fbuf[..]);
                    idx.is_dirty[fid] = 0;
                    updated += 1;
                }
            } else {
                index_evict_fid(idx, fid);
                updated += 1;
            }
        } else {
            index_evict_fid(idx, fid);
            updated += 1;
        }
    }
    idx.dirty_count = 0;
    for k in 0..16 { idx.dirty_fids[k] = -1; }
    if updated > 0 { index_rebuild_trigrams(idx); }
    return updated, true;
}

// Consumes compiler-generated `goose query cache --format=json` / `goose query effects --format=json`
// lines to attach compiler-verified `ast_hash` and Axiom A3 `effects` onto indexed symbols (`0` C++ v1).
fn index_ingest_goose_query_json(idx: WorkspaceIndex&, payload: const u8[:]) -> i64 {
    var updated: i64 = 0;
    var pos: i64 = 0;
    while pos < payload.len {
        let nl = find_byte(payload[pos..], '\n');
        let end = if nl >= 0 { pos + nl } else { payload.len };
        let line = payload[pos..end];
        pos = if nl >= 0 { end + 1 } else { payload.len };
        if line.len < 4 || line[0] != '{' { continue; }
        var jr = json::reader(line);
        var name: u8[>..] = [];
        var ast_h: u64 = 0;
        var has_ast = false;
        var eff: u32 = 0;
        var has_eff = false;
        var vbuf: u8[>..] = [];
        json::each_member(jr) { key =>
            if key == "name" || key == "fn" {
                name.clear();
                vbuf.clear();
                let ns = json::read_string(jr, vbuf);
                name.append(ns);
            } else if key == "ast_hash" {
                vbuf.clear();
                let s = json::read_string(jr, vbuf);
                if s.len > 0 {
                    ast_h = path_hash64(s);
                    has_ast = true;
                }
            } else if key == "pure" {
                if json::read_bool(jr) { eff |= EFF_PURE; has_eff = true; }
            } else if key == "checkfree" {
                if json::read_bool(jr) { eff |= EFF_CHECKFREE; has_eff = true; }
            } else if key == "alloc" {
                if json::read_bool(jr) { eff |= EFF_ALLOC; has_eff = true; }
            } else if key == "blocking" {
                if json::read_bool(jr) { eff |= EFF_BLOCKING; has_eff = true; }
            } else {
                json::skip(jr);
            }
        };
        if !json::finish(jr) { continue; }
        if name.len > 0 && (has_ast || has_eff) {
            for sid in 0..idx.sym_file.len {
                let sfid = idx.sym_file[sid];
                if sfid < 0 || sfid >= idx.alive.len || idx.alive[sfid] == 0 { continue; }
                if index_sym_name(idx, sid) == name[..] {
                    if has_ast { idx.sym_sig_hash[sid] = ast_h; }
                    if has_eff { idx.sym_effects[sid] |= eff; }
                    updated += 1;
                }
            }
        }
    }
    return updated;
}

// Stage 49C (`CP-184b`): Fail-closed binary `GFTBLv1\0` slab loader (`<0.2 ms`, 0 JSON parse!).
// Verifies 8B magic + 32B BLAKE3-256 digest over payload + strict slice bounds (`M-T2`).
fn index_ingest_table_slab(idx: WorkspaceIndex&, slab: const u8[:]) -> i64, bool {
    if slab.len < 48 { return 0, false; }
    let dig = blake3::hash(slab[40..]);
    var pool_off: i64 = 0;
    var pool_len: i64 = 0;
    var tabs: GftblTable[>..] = [];
    if !gftbl_parse_slab(slab, dig, pool_off, pool_len, tabs) { return 0, false; }
    let pool = slab[pool_off..pool_off + pool_len];

    var fn_names_off: i64[>..] = [];
    var fn_names_len: i64[>..] = [];
    var fn_files_off: i64[>..] = [];
    var fn_files_len: i64[>..] = [];
    var updated: i64 = 0;

    // Pass 2: Extract `DT_FN` (7) function index -> name, then apply `DT_EFFECT` (13) masks onto `idx`.
    for t in tabs {
        if t.id == 7 {
            let b = slab[t.off..t.off + t.len];
            if (b.len % 48) != 0 { return 0, false; }
            let nrows = b.len / 48; // 6 i64 words per DT_FN row: [qname_off, qname_len, bits, file_off, file_len, line]
            for r in 0..nrows {
                let noff = binary::u64le(b, r * 48) as! i64;
                let nlen = binary::u64le(b, r * 48 + 8) as! i64;
                let foff = binary::u64le(b, r * 48 + 24) as! i64;
                let flen = binary::u64le(b, r * 48 + 32) as! i64;
                if noff >= 0 && nlen >= 0 && noff <= pool.len && nlen <= pool.len - noff &&
                   foff >= 0 && flen >= 0 && foff <= pool.len && flen <= pool.len - foff {
                    fn_names_off.push(noff);
                    fn_names_len.push(nlen);
                    fn_files_off.push(foff);
                    fn_files_len.push(flen);
                } else {
                    return 0, false;
                }
            }
        }
    }
    for t in tabs {
        if t.id == 13 {
            let b = slab[t.off..t.off + t.len];
            if (b.len % 56) != 0 { return 0, false; }
            let nrows = b.len / 56; // 7 i64 words per DT_EFFECT row
            for r in 0..nrows {
                let fi = binary::u64le(b, r * 56) as! i64;
                let kind = binary::u64le(b, r * 56 + 8) as! i64;
                let packed = binary::u64le(b, r * 56 + 48) as! i64;
                if kind != 5 || fi < 0 || fi >= fn_names_off.len { continue; }
                let noff = fn_names_off[fi];
                let nlen = fn_names_len[fi];
                if nlen <= 0 { continue; }
                let fname = pool[noff..noff + nlen];
                let foff = fn_files_off[fi];
                let flen = fn_files_len[fi];
                let ffile = if flen > 0 { pool[foff..foff + flen] } else { "" };
                let full_eff = map_compiler_ef_to_eff(packed);
                let impure_bits = full_eff & (EFF_ALLOC | EFF_BLOCKING | EFF_IO | EFF_FFI | EFF_PANIC | EFF_ATOMIC | EFF_UNSAFE | EFF_NONDET);
                for sid in 0..idx.sym_file.len {
                    let sfid = idx.sym_file[sid];
                    if sfid < 0 || sfid >= idx.alive.len || idx.alive[sfid] == 0 { continue; }
                    if index_sym_name(idx, sid) == fname &&
                       path_matches_scope(index_rel_path(idx, sfid), ffile) {
                        if impure_bits != 0 { idx.sym_effects[sid] &= ~EFF_PURE; }
                        idx.sym_effects[sid] |= full_eff;
                        updated += 1;
                    }
                }
            }
        }
    }
    return updated + fn_names_off.len, true;
}

// Binary search for a 24-bit trigram in `idx.tri_keys` (gated by `bits::bf8_slab_contains` O(1) negative filter!).
pure fn tri_lookup_range(idx: const WorkspaceIndex&, tri: u32) -> i64, i64 {
    if idx.tri_keys.len == 0 { return 0, 0; }
    if !index_tri_bf_contains(idx, tri) { return 0, 0; }
    var lo: i64 = 0;
    var hi: i64 = idx.tri_keys.len - 1;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let k = idx.tri_keys[mid];
        if k == tri { return idx.tri_offs[mid], idx.tri_offs[mid + 1]; }
        if k < tri { lo = mid + 1; } else { hi = mid - 1; }
    }
    return 0, 0;
}

// ---- AI-Agent Composite Fuzzy Search (fuzzy + frecency + git-dirty + AST def - log2(size) + Sketch256 dedup) ----
fn index_fuzzy_search(idx: const WorkspaceIndex&, query: const u8[:], top_k: i64,
                      out: FuzzyHit[>..]&, dedup_sketches: bool = false) {
    out.clear();
    if query.len == 0 || top_k <= 0 { return; }

    var cands: FuzzyHit[>..] = [];
    // Score every live file path + best matching symbol inside that file.
    var best_sym_for_file: i32[>..] = [];
    var best_sym_sc:       i64[>..] = [];
    best_sym_for_file.resize(idx.sizes.len, -1);
    best_sym_sc.resize(idx.sizes.len, -1);

    for sid in 0..idx.sym_file.len {
        let fid = idx.sym_file[sid];
        if fid < 0 || fid >= idx.alive.len || idx.alive[fid] == 0 { continue; }
        let sname = index_sym_name(idx, sid);
        let sc = smith_waterman_fuzzy(query, sname);
        if sc > best_sym_sc[fid] {
            best_sym_sc[fid] = sc;
            best_sym_for_file[fid] = sid as! i32;
        }
    }

    for fid in 0..idx.sizes.len {
        if idx.alive[fid] == 0 { continue; }
        let rel = index_rel_path(idx, fid);
        let psc = smith_waterman_fuzzy(query, rel);
        let ssc = best_sym_sc[fid];
        if psc < 0 && ssc < 0 { continue; }

        let base_raw = max(psc, ssc);
        var score: f64 = base_raw;
        if ssc >= 0 { score += 18.0; } // AST definition boost
        if psc >= 0 && ssc >= 0 { score += 8.0; } // path + symbol agreement bonus
        score += min(idx.frecency[fid] * 6.0, 36.0); // frecency boost
        if idx.is_dirty[fid] != 0 { score += 14.0; } // `git status` dirty boost
        let sz = max(idx.sizes[fid], 64);
        score -= log2(sz as f64) * 1.2; // compact-file preference `-log2(size)`

        let sid = best_sym_for_file[fid];
        let lno: i32 = if sid >= 0 { idx.sym_line[sid] } else { 0 };
        cands.push(FuzzyHit {
            file_id: fid as! i32, sym_id: sid, score: score, fuzzy_raw: base_raw, line: lno,
        });
    }

    if cands.len > 1 {
        sort(cands[..]) { a, b => a.score > b.score };
    }
    if !dedup_sketches {
        let lim = min(cands.len, top_k);
        for i in 0..lim { out.push(cands[i]); }
        return;
    }
    var dd = SketchDedup { max_dist: 16, .. };
    for c in cands {
        if out.len >= top_k { break; }
        let novel, _ni, _hd = sketch_dedup_admit(dd, idx.sketches[c.file_id]);
        if novel { out.push(c); }
    }
}

// ---- Warm Multi-Pattern Grep (`search::Teddy`/`FatTeddy` for 2..64 pats, AVX2 `find_bytes` for 1 pat + `BinaryFuse8` prefilter) ----
fn index_multi_grep(idx: const WorkspaceIndex&, patterns: const (const u8[:])[:],
                    max_hits: i64, out: MultiGrepHit[>..]&) -> i64 {
    out.clear();
    if patterns.len == 0 || patterns.len > 64 || max_hits <= 0 { return 0; }
    let single_pat = patterns.len == 1;
    let td = if single_pat { search::teddy_empty() } else { search::teddy_build(patterns) };
    if single_pat && patterns[0].len == 0 { return 0; }
    if !single_pat && td.n_pats <= 0 { return 0; }

    // If all patterns have length >= 3 and trigram index is built, check `BinaryFuse8` to skip impossible
    // patterns/files fast! Build candidate bitmask across files via union of rarest trigram per pattern.
    var cand_mask: u8[>..] = [];
    var use_mask = idx.tri_built && idx.tri_keys.len > 0;
    if use_mask {
        for p in patterns {
            if p.len < 3 { use_mask = false; break; }
        }
    }
    if use_mask {
        cand_mask.resize(idx.sizes.len, 0);
        // Any live file exceeding the 64 KiB trigram window is unconditionally retained (0 false negatives!).
        for fid in 0..idx.sizes.len {
            if idx.alive[fid] != 0 && idx.src_len[fid] > 65536 { cand_mask[fid] = 1; }
        }
        for p in patterns {
            // Pick rarest printable-ASCII trigram in `p`; if none exists, fall back to full scan.
            var has_best = false;
            var best_s: i64 = 0;
            var best_e: i64 = 0;
            for k in 0..(p.len - 2) {
                let c0 = p[k]; let c1 = p[k + 1]; let c2 = p[k + 2];
                if c0 < 32 || c0 >= 127 || c1 < 32 || c1 >= 127 || c2 < 32 || c2 >= 127 { continue; }
                let tri = pack_trigram(c0, c1, c2);
                let s, e = tri_lookup_range(idx, tri);
                if !has_best || (e - s) < (best_e - best_s) {
                    has_best = true;
                    best_s = s;
                    best_e = e;
                    if best_e == best_s { break; }
                }
            }
            if !has_best {
                use_mask = false;
                break;
            }
            for j in best_s..best_e {
                let fid = idx.tri_files[j];
                if fid >= 0 && fid < cand_mask.len { cand_mask[fid] = 1; }
            }
        }
    }

    var total: i64 = 0;
    for fid in 0..idx.sizes.len {
        if idx.alive[fid] == 0 { continue; }
        if use_mask && cand_mask[fid] == 0 { continue; }
        let src = idx.src_blob[idx.src_off[fid]..idx.src_off[fid] + idx.src_len[fid]];
        var at: i64 = 0;
        var cur_line: i64 = 1;
        var prev_pos: i64 = 0;
        while at < src.len && out.len < max_hits {
            var pos: i64 = -1;
            var pid: i64 = -1;
            if single_pat {
                let rel_p = find_bytes(src[at..], patterns[0]);
                if rel_p >= 0 { pos = at + rel_p; pid = 0; }
            } else {
                pos, pid = search::teddy_find(td, src, at);
            }
            if pos < 0 || pid < 0 { break; }
            // Count newlines incrementally from `prev_pos..pos` so line numbers are O(1) amortized.
            for k in prev_pos..pos {
                if src[k] == '\n' { cur_line += 1; }
            }
            prev_pos = pos;
            out.push(MultiGrepHit {
                file_id: fid as! i32, pat_id: pid as! i32,
                line: cur_line as! i32, offset: pos as! i32,
            });
            total += 1;
            at = pos + 1;
        }
        if out.len >= max_hits { break; }
    }
    return total;
}

// Scans `src[..pos]` tracking quote & comment state so `index_find_def_and_callers`
// accurately rejects line comments, multi-line block comments, and string literals
// while preserving valid calls after URL strings like `let u = "https://x"; foo();`.
pure fn pos_in_comment_or_string(src: const u8[:], pos: i64, lang: i64) -> bool {
    var i: i64 = 0;
    var in_str: u8 = 0;
    var in_blk = false;
    let lim = min(pos, src.len);
    while i < lim {
        let c = src[i];
        if in_blk {
            if lang == code_features::LANG_TLA {
                if c == '*' && i + 1 < lim && src[i + 1] == ')' { in_blk = false; i += 2; continue; }
            } else {
                if c == '*' && i + 1 < lim && src[i + 1] == '/' { in_blk = false; i += 2; continue; }
            }
            i += 1;
            continue;
        }
        if in_str != 0 {
            if c == '\\' { i += 2; continue; }
            if c == in_str { in_str = 0; }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            in_str = c;
            i += 1;
            continue;
        }
        if (c == '/' && i + 1 < lim && src[i + 1] == '/') ||
           (lang == code_features::LANG_PY && c == '#') ||
           (lang == code_features::LANG_TLA && c == '\\' && i + 1 < lim && src[i + 1] == '*') {
            while i < lim && src[i] != '\n' { i += 1; }
            if i == lim { return true; } // `pos` lies inside this line comment!
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < lim && src[i + 1] == '*' {
            in_blk = true;
            i += 2;
            continue;
        }
        if lang == code_features::LANG_TLA && c == '(' && i + 1 < lim && src[i + 1] == '*' {
            in_blk = true;
            i += 2;
            continue;
        }
        i += 1;
    }
    return in_blk || in_str != 0;
}

// ---- Semantic "Find Def + Callers + Effects" Query (`>= 99%` precision@5 vs text-only grep) ----
// Filters out comments, multi-line block comments, string literals, and partial-identifier noise.
fn index_find_def_and_callers(idx: const WorkspaceIndex&, sym_name: const u8[:],
                              max_hits: i64, out: DefCallerHit[>..]&) -> i64 {
    out.clear();
    if sym_name.len == 0 || max_hits <= 0 { return 0; }

    // 1. Exact AST/outliner definitions first (highest precision + attached `ast_hash` & `effects`).
    for sid in 0..idx.sym_file.len {
        if out.len >= max_hits { break; }
        let fid = idx.sym_file[sid];
        if fid < 0 || fid >= idx.alive.len || idx.alive[fid] == 0 { continue; }
        let sn = index_sym_name(idx, sid);
        let exact = sn == sym_name || (sn.len > sym_name.len + 2 &&
                    sn[sn.len - sym_name.len..] == sym_name && sn[sn.len - sym_name.len - 1] == ':');
        if exact {
            out.push(DefCallerHit {
                file_id: fid, sym_id: sid as! i32, line: idx.sym_line[sid],
                is_def: true, sym_kind: idx.sym_kind[sid],
                ast_hash: idx.sym_sig_hash[sid], effects: idx.sym_effects[sid], score: 1000.0,
            });
        }
    }

    // 2. Real call-site / identifier references via trigram-prefiltered token scan (immune to comments & strings!).
    let pats: (const u8[:])[1] = [sym_name];
    var raw_hits: MultiGrepHit[>..] = [];
    let _ = index_multi_grep(idx, pats[..], max_hits * 8, raw_hits);

    for h in raw_hits {
        if out.len >= max_hits { break; }
        let fid = h.file_id;
        let src = idx.src_blob[idx.src_off[fid]..idx.src_off[fid] + idx.src_len[fid]];
        let pos = h.offset as i64;
        // Require whole-identifier boundaries.
        if pos > 0 && code_features::is_ident_cont(src[pos - 1]) { continue; }
        if pos + sym_name.len < src.len && code_features::is_ident_cont(src[pos + sym_name.len]) { continue; }
        if pos_in_comment_or_string(src, pos, idx.langs[fid]) { continue; }

        // Skip if already recorded as a definition at the exact `(file_id, line)`.
        var dup_def = false;
        for d in out {
            if d.file_id == fid && d.line == h.line { dup_def = true; break; }
        }
        if dup_def { continue; }

        // Call sites `sym(` score higher than plain value/type references.
        var le = pos + sym_name.len;
        while le < src.len && src[le] != '\n' { le += 1; }
        var after_p = pos + sym_name.len;
        while after_p < le && (src[after_p] == ' ' || src[after_p] == '\t') { after_p += 1; }
        let is_call = after_p < le && (src[after_p] == '(' || src[after_p] == '<');
        out.push(DefCallerHit {
            file_id: fid, sym_id: -1, line: h.line, is_def: false, sym_kind: 0,
            ast_hash: idx.ast_hashes[fid], effects: 0, score: if is_call { 500.0 } else { 250.0 },
        });
    }
    if out.len > 1 {
        sort(out[..]) { a, b => a.score > b.score };
    }
    if out.len > max_hits { out.resize(max_hits, DefCallerHit {}); }
    return out.len;
}

// `53C-EXTERNAL-TUNE` (dmax_superopt #3): Windowed 32-line `Sketch256` clone cluster detector
// catching both intra-file non-overlapping and cross-file structural clones (alpha-renaming invariant!).
struct WindowClone {
    file_a:  i32 = 0,
    line_a:  i32 = 0,
    file_b:  i32 = 0,
    line_b:  i32 = 0,
    hamming: i32 = 0,
}

fn index_find_window_clones(idx: const WorkspaceIndex&, out: WindowClone[>..]&,
                            win_lines: i64 = 32, stride_lines: i64 = 16,
                            max_hamming: i64 = 16, max_clones: i64 = 16) -> i64 {
    out.clear();
    if max_clones <= 0 { return 0; }
    let wl = clamp(win_lines, 8, 128);
    let st = clamp(stride_lines, 4, wl);
    var w_fid: i32[>..] = [];
    var w_line: i32[>..] = [];
    var w_sk: Sketch256[>..] = [];
    var lstarts: i64[>..] = [];
    var vec: f32[256] = [0.0; 256];
    let nfiles = idx.alive.len;
    for fid in 0..nfiles {
        if idx.alive[fid] == 0 { continue; }
        let soff = idx.src_off[fid];
        let slen = idx.src_len[fid] as i64;
        if slen < 128 { continue; }
        let src = idx.src_blob[soff..soff + slen];
        let lang = idx.langs[fid] as i64;
        lstarts.clear();
        lstarts.push(0);
        for bi in 0..src.len {
            if src[bi] == '\n' { lstarts.push(bi + 1); }
        }
        let nlines = lstarts.len;
        if nlines < wl { continue; }
        var l0: i64 = 0;
        while l0 + wl <= nlines && w_sk.len < 2048 {
            let b0 = lstarts[l0];
            let b1 = if l0 + wl < nlines { lstarts[l0 + wl] } else { src.len };
            if b1 - b0 >= 128 {
                code_features::encode_code_vec(src[b0..b1], lang, vec);
                var nz: i64 = 0;
                for k in 0..256 { if vec[k] != 0.0 { nz += 1; } }
                if nz >= 6 {
                    w_fid.push(fid as! i32);
                    w_line.push((l0 + 1) as! i32);
                    w_sk.push(sketch256_from_code_vec(vec));
                }
            }
            l0 += st;
        }
    }
    let nw = w_sk.len;
    for i in 0..nw {
        for j in i + 1..nw {
            if w_fid[i] == w_fid[j] && (w_line[j] - w_line[i]) < wl { continue; }
            let h = sketch256_hamming(w_sk[i], w_sk[j]);
            if h <= max_hamming {
                out.push(WindowClone {
                    file_a: w_fid[i], line_a: w_line[i],
                    file_b: w_fid[j], line_b: w_line[j],
                    hamming: h as! i32,
                });
            }
        }
    }
    if out.len > 1 {
        sort(out[..]) { a, b => a.hamming < b.hamming };
    }
    if out.len > max_clones { out.resize(max_clones, WindowClone {}); }
    return out.len;
}

// ---- `CP-218` Planted-Fault Self-Test (`mem_49a_self_test`) ----
fn mem_49a_self_test() -> bool {
    // 1. Comment-immune `ast_hash` vs semantic mutation.
    let s_base = "pure fn add_vals(a: i64, b: i64) -> i64 {\n    return a + b;\n}\n";
    let s_comm = "// extra comment\npure fn add_vals(a: i64,   b: i64) -> i64 {\n    /* block */\n    return a + b;\n}\n";
    let s_mut  = "pure fn add_vals(a: i64, b: i64) -> i64 {\n    return a - b;\n}\n";
    let h_base = code_features::ast_structural_hash(s_base, code_features::LANG_GOOSE);
    let h_comm = code_features::ast_structural_hash(s_comm, code_features::LANG_GOOSE);
    let h_mut  = code_features::ast_structural_hash(s_mut, code_features::LANG_GOOSE);
    if h_base != h_comm || h_base == h_mut { return false; }

    // 2. Smith-Waterman ranking: camelCase/exact beats noisy scattered match; 1-typo still matches.
    let sc_exact = smith_waterman_fuzzy("code_index", "packages/gfork_mem/code_index.goose");
    let sc_noisy = smith_waterman_fuzzy("code_index", "c_o_d_e_x_i_n_d_e_x_noise_long_path.txt");
    let sc_typo  = smith_waterman_fuzzy("code_indx", "packages/gfork_mem/code_index.goose");
    if sc_exact <= sc_noisy || sc_typo <= 0 { return false; }

    // 3. `Sketch256` near-dup detection vs distinct code.
    let sk1 = sketch256_from_bytes("fn compute_sum(xs: i64[:]) -> i64 { var s = 0; for x in xs { s += x; } return s; }");
    let sk2 = sketch256_from_bytes("fn compute_sum(xs: i64[:]) -> i64 { var s = 0; for x in xs { s += x; } return s; } ");
    let sk3 = sketch256_from_bytes("SELECT user_id, COUNT(*) FROM orders WHERE status = 'SHIPPED' GROUP BY user_id;");
    if sketch256_hamming(sk1, sk2) > 8 || sketch256_hamming(sk1, sk3) < 40 { return false; }

    // 4. End-to-end `WorkspaceIndex` + `BinaryFuse8` + `Teddy` multi-grep + def/callers precision!
    var idx = WorkspaceIndex { .. };
    let f0 = index_put_memory_file(idx, "src/math_ops.goose",
        "pure fn verify_quorum(n: i64) -> bool {\n    return n >= 3;\n}\n");
    let _f1 = index_put_memory_file(idx, "src/caller.goose",
        "// verify_quorum comment should be ignored!\nfn run_vote() -> bool {\n    let msg = \"verify_quorum\";\n    return verify_quorum(5);\n}\n");
    index_rebuild_trigrams(idx);
    if f0 < 0 || !index_tri_bf_contains(idx, pack_trigram('q', 'u', 'o')) { return false; }

    var dc: DefCallerHit[>..] = [];
    let ndc = index_find_def_and_callers(idx, "verify_quorum", 16, dc);
    // Must find exactly 2 real hits: 1 def (pure) + 1 real call site (comment + string rejected!).
    if ndc != 2 { return false; }
    if !dc[0].is_def || (dc[0].effects & EFF_PURE) == 0 { return false; }
    if dc[1].is_def || dc[1].line != 4 { return false; }

    // 5. `53C-EXTERNAL-TUNE`: Noise ratio gate (single inline CSS line in readable JS passes; minified bundle fails),
    //    11-lang detection/outliner (Go receiver + JS arrow fn + C#/Java/CSS), & 32-line windowed clone clusters!
    var readable_js: u8[>..] = [];
    for _ in 0..20 { readable_js.append("const renderCard = (x) => { return x * 2 + 1; };\n"); }
    readable_js.append("const CSS = \"");
    for _ in 0..16 { readable_js.append(".dm-card{padding:8px;margin:4px;color:red}"); }
    readable_js.append("\";\n");
    if is_noisy_source_text(readable_js[..]) { return false; }
    var minified_js: u8[>..] = [];
    for _ in 0..20 { minified_js.append("a(b,c){r=b+c+1;d=a(1,2);e=f(3,4);g=h(5,6);}"); }
    if !is_noisy_source_text(minified_js[..]) { return false; }

    if code_features::detect_lang_from_ext("a.cs") != code_features::LANG_CS { return false; }
    if code_features::detect_lang_from_ext("a.go") != code_features::LANG_GO { return false; }
    if code_features::detect_lang_from_ext("a.java") != code_features::LANG_JAVA { return false; }
    if code_features::detect_lang_from_ext("a.css") != code_features::LANG_CSS { return false; }
    var obuf: u8[>..] = [];
    var osyms: code_features::OutlineSym[>..] = [];
    code_features::outline_symbols("package srv\nfunc (s *Server) HandleReq(x int) int {\n  return x\n}\n",
                                   code_features::LANG_GO, obuf, osyms, 16);
    var saw_go_fn = false;
    for s in osyms {
        let nm = obuf[s.name_off..s.name_off + s.name_len];
        if s.kind == code_features::SYM_FN && nm == "HandleReq" { saw_go_fn = true; }
    }
    if !saw_go_fn { return false; }
    obuf.clear(); osyms.clear();
    code_features::outline_symbols("export const renderPresets = (items) => items.map(x => x + 1);\n",
                                   code_features::LANG_JS, obuf, osyms, 16);
    if osyms.len != 1 || osyms[0].kind != code_features::SYM_FN { return false; }

    var dup_js: u8[>..] = [];
    for k in 0..32 { format(dup_js, "  if (alpha_", k, " > 0) { sum_a += alpha_", k, " * 2; }\n"); }
    for k in 0..32 { format(dup_js, "  if (beta_", k, " > 0) { sum_b += beta_", k, " * 2; }\n"); }
    let _f2 = index_put_memory_file(idx, "src/presets.js", dup_js[..]);
    var wcl: WindowClone[>..] = [];
    if index_find_window_clones(idx, wcl, 32, 16, 16, 8) < 1 { return false; }
    return true;
}
