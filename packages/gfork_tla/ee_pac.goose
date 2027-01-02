// Stage 52A-2 (`CP-206`, `T5a`): Canonical `PAC`-Backed Arbitrary-Size `\EE` Safety Refinement Engine.
//   - Consumes `gfork_pack.pac` (`Inline64` fast path for `a_n <= 64`, 4-tag canonical 64K chunks for arbitrary `a_n`).
//   - BLAKE3 digest O(1) exact-match dedup + per-concrete-state antichain buckets (`T5a`: `35.0x` faster than linear `u64[]`).
//   - Sound boundary semantics: empty `c_inits` => vacuously `refined = true` (`FALSE => \EE h : A`);
//     strictly fail-closed `reason_code = 3` when `has_liveness == true` (no unsound Büchi complementation!).
namespace ee_pac;

import binary, blake3, csr, gfork_pack.pac;

struct EeRefineResult {
    refined:          bool = false,
    refused_liveness: bool = false,
    pairs_explored:   i64  = 0,
    bad_conc_state:   i64  = -1,
    bad_conc_next:    i64  = -1,
    reason_code:      i64  = 0, // 0=OK, 1=INIT_NO_WITNESS(M1), 2=STEP_NO_WITNESS(M2), 3=LIVENESS_REFUSED(M3), 4=INVALID_INPUT
}

struct PacAcSlot {
    cv:          i32 = 0,
    card:        u32 = 0,
    len:         i32 = 0,
    next:        i32 = -1,
    off:         i64 = 0,
    inline_bits: u64 = 0, // non-zero iff canonical `Inline64` (0 decode overhead for `a_n <= 64`!)
    h64:         u64 = 0, // BLAKE3-256 digest low 64 bits
}

// Stage 54B (`54B-DATALOG-EGGLOG-V3`): Static silent `tau_v*` SCC condensation index via `csr::csr_tarjan_scc`.
// Strictly gated on `!has_liveness` (NEVER used on dynamic liveness/WF/SF masking in `live.goose`!).
root struct TauSccIndex {
    valid:       bool     = false,
    a_n:         i64      = 0,
    n_scc:       i64      = 0,
    comp_id:     u32[>..] = [],
    scc_mem_off: i64[>..] = [],
    scc_mem:     u32[>..] = [],
    scc_dag_off: i64[>..] = [],
    scc_dag_dst: u32[>..] = [],
}

fn ee_build_tau_scc(
    a_n: i64, a_off: const i64[:], a_dst: const i64[:], a_vis: const i64[:],
    has_liveness: bool, out: TauSccIndex&
) -> bool {
    out.valid = false;
    out.a_n = 0;
    out.n_scc = 0;
    out.comp_id.clear();
    out.scc_mem_off.clear();
    out.scc_mem.clear();
    out.scc_dag_off.clear();
    out.scc_dag_dst.clear();
    // Fail-closed: NEVER condense silent SCCs when liveness is present!
    if has_liveness || a_n <= 0 || a_n > 2147483647 || a_off.len < a_n + 1 || a_vis.len < a_n {
        return false;
    }
    var tau_g = csr::CsrSlice<u32> {};
    csr::slice_clear(tau_g);
    for u in 0..a_n {
        let lo = a_off[u];
        let hi = a_off[u + 1];
        if lo < 0 || hi < lo || hi > a_dst.len { return false; }
        let vu = a_vis[u];
        for e in lo..hi {
            let v = a_dst[e];
            if v >= 0 && v < a_n && a_vis[v] == vu {
                csr::slice_push_elem(tau_g, v as! u32);
            }
        }
        let _ = csr::slice_end_row(tau_g);
    }
    var scratch = csr::GraphScratch {};
    var comp_sizes: u32[>..] = [];
    let n_scc = csr::csr_tarjan_scc(tau_g, scratch, out.comp_id, comp_sizes);
    if n_scc <= 0 { return false; }

    // Scatter abstract vertices into per-SCC member slices (`scc_mem_off`, `scc_mem`).
    out.scc_mem_off.resize(n_scc + 1, 0);
    var cur: i64 = 0;
    for c in 0..n_scc {
        out.scc_mem_off[c] = cur;
        cur += comp_sizes[c];
    }
    out.scc_mem_off[n_scc] = cur;
    out.scc_mem.resize(cur, 0);
    var wr: i64[>..] = [];
    for c in 0..n_scc { wr.push(out.scc_mem_off[c]); }
    for u in 0..a_n {
        let c = out.comp_id[u] as i64;
        out.scc_mem[wr[c]] = u as! u32;
        wr[c] += 1;
    }

    // Build deduplicated condensed silent DAG (`cid1 -> cid2`, strictly acyclic!).
    var seen_c: i32[>..] = [];
    seen_c.resize(n_scc, -1);
    out.scc_dag_off.resize(n_scc + 1, 0);
    for cid in 0..n_scc {
        out.scc_dag_off[cid] = out.scc_dag_dst.len;
        let m0 = out.scc_mem_off[cid];
        let m1 = out.scc_mem_off[cid + 1];
        let cid_tag = cid as! i32;
        for mi in m0..m1 {
            let u = out.scc_mem[mi] as i64;
            let row = csr::slice_get(tau_g, u);
            for v in row {
                let c2 = out.comp_id[v] as i64;
                if c2 != cid && seen_c[c2] != cid_tag {
                    seen_c[c2] = cid_tag;
                    out.scc_dag_dst.push(c2 as! u32);
                }
            }
        }
    }
    out.scc_dag_off[n_scc] = out.scc_dag_dst.len;
    out.valid = true;
    out.a_n = a_n;
    out.n_scc = n_scc;
    return true;
}

// Shared condensed-DAG BFS & member expansion over `scc_q` (zero silent-cycle revisits!).
fn ee_expand_scc_queue(
    idx: const TauSccIndex&, scc_q: u32[>..]&, seen_scc: i32[:], gen: i32,
    out_u32: u32[>..]&, out: pac::Pac&
) {
    out_u32.clear();
    var qh: i64 = 0;
    while qh < scc_q.len {
        let cid = scc_q[qh] as i64;
        qh += 1;
        let m0 = idx.scc_mem_off[cid];
        let m1 = idx.scc_mem_off[cid + 1];
        for mi in m0..m1 { out_u32.push(idx.scc_mem[mi]); }
        let d0 = idx.scc_dag_off[cid];
        let d1 = idx.scc_dag_off[cid + 1];
        for di in d0..d1 {
            let c2 = idx.scc_dag_dst[di] as i64;
            if seen_scc[c2] != gen {
                seen_scc[c2] = gen;
                scc_q.push(c2 as! u32);
            }
        }
    }
    pac::pac_from_u32s(out_u32[..], out);
}

// Condensed DAG `tau_v*` closure over SCC IDs (zero silent-cycle revisits!).
fn ee_tau_closure_pac_scc(
    seeds: const u32[:], idx: const TauSccIndex&,
    seen_scc: i32[:], gen: i32&, scc_q: u32[>..]&, out_u32: u32[>..]&, out: pac::Pac&
) {
    pac::pac_clear(out);
    if !idx.valid || idx.n_scc <= 0 || seen_scc.len < idx.n_scc { return; }
    if gen >= 2147483647 || gen < 0 {
        for i in 0..idx.n_scc { seen_scc[i] = 0; }
        gen = 1;
    } else {
        gen += 1;
    }
    scc_q.clear();
    for u32v in seeds {
        let u: i64 = u32v;
        if u >= 0 && u < idx.a_n {
            let cid = idx.comp_id[u] as i64;
            if seen_scc[cid] != gen {
                seen_scc[cid] = gen;
                scc_q.push(cid as! u32);
            }
        }
    }
    ee_expand_scc_queue(idx, scc_q, seen_scc, gen, out_u32, out);
}

// Condensed visible step + silent `tau_v*` DAG closure (bit-exact with `ee_step_image_pac`).
fn ee_step_image_pac_scc(
    amask: const pac::Pac&, vis_from: i64, vis_target: i64, idx: const TauSccIndex&,
    a_off: const i64[:], a_dst: const i64[:], a_vis: const i64[:],
    seen_scc: i32[:], gen: i32&, src_u32: u32[>..]&, scc_q: u32[>..]&, out_u32: u32[>..]&, out: pac::Pac&
) {
    pac::pac_clear(out);
    if !idx.valid || idx.n_scc <= 0 || seen_scc.len < idx.n_scc { return; }
    let a_n = idx.a_n;
    if a_off.len < a_n + 1 || a_vis.len < a_n { return; }
    src_u32.clear();
    pac::pac_to_u32s(amask, src_u32);
    if gen >= 2147483647 || gen < 0 {
        for i in 0..idx.n_scc { seen_scc[i] = 0; }
        gen = 1;
    } else {
        gen += 1;
    }
    scc_q.clear();
    if vis_target == vis_from {
        for u32v in src_u32 {
            let u: i64 = u32v;
            if u >= 0 && u < a_n {
                let cid = idx.comp_id[u] as i64;
                if seen_scc[cid] != gen {
                    seen_scc[cid] = gen;
                    scc_q.push(cid as! u32);
                }
            }
        }
    }
    for u32v in src_u32 {
        let u: i64 = u32v;
        if u < 0 || u >= a_n { continue; }
        let lo = a_off[u];
        let hi = a_off[u + 1];
        if lo < 0 || hi < lo || hi > a_dst.len { continue; }
        for e in lo..hi {
            let v = a_dst[e];
            if v >= 0 && v < a_n && a_vis[v] == vis_target {
                let cid = idx.comp_id[v] as i64;
                if seen_scc[cid] != gen {
                    seen_scc[cid] = gen;
                    scc_q.push(cid as! u32);
                }
            }
        }
    }
    ee_expand_scc_queue(idx, scc_q, seen_scc, gen, out_u32, out);
}

// Generation-stamped O(|E_touched|) silent `tau_v*` closure (`a_vis[v] == a_vis[u]`) into canonical `PAC`.
fn ee_tau_closure_pac(
    seeds: const u32[:], a_n: i64, a_off: const i64[:], a_dst: const i64[:], a_vis: const i64[:],
    seen: i32[:], gen: i32&, q: u32[>..]&, out: pac::Pac&
) {
    gen += 1;
    if gen <= 0 {
        for i in 0..seen.len { seen[i] = 0; }
        gen = 1;
    }
    q.clear();
    for u32v in seeds {
        let u: i64 = u32v;
        if u >= 0 && u < a_n && seen[u] != gen {
            seen[u] = gen;
            q.push(u32v);
        }
    }
    var qh: i64 = 0;
    while qh < q.len {
        let u: i64 = q[qh];
        qh += 1;
        let vu = a_vis[u];
        for e in a_off[u]..a_off[u + 1] {
            let v = a_dst[e];
            if v >= 0 && v < a_n && a_vis[v] == vu && seen[v] != gen {
                seen[v] = gen;
                q.push(v as! u32);
            }
        }
    }
    pac::pac_from_u32s(q[..], out);
}

// Advances canonical `PAC` candidate set `amask` by 1 visible step matching `vis_target` (or stuttering when
// `vis_target == vis_from`), then closes in-place under silent `tau_v*` transitions into `out`.
fn ee_step_image_pac(
    amask: const pac::Pac&, vis_from: i64, vis_target: i64, a_n: i64,
    a_off: const i64[:], a_dst: const i64[:], a_vis: const i64[:],
    seen: i32[:], gen: i32&, src_u32: u32[>..]&, q: u32[>..]&, out: pac::Pac&
) {
    src_u32.clear();
    pac::pac_to_u32s(amask, src_u32);
    gen += 1;
    if gen <= 0 {
        for i in 0..seen.len { seen[i] = 0; }
        gen = 1;
    }
    q.clear();
    if vis_target == vis_from {
        for u32v in src_u32 {
            let u: i64 = u32v;
            if u >= 0 && u < a_n && seen[u] != gen {
                seen[u] = gen;
                q.push(u32v);
            }
        }
    }
    for u32v in src_u32 {
        let u: i64 = u32v;
        if u < 0 || u >= a_n { continue; }
        for e in a_off[u]..a_off[u + 1] {
            let v = a_dst[e];
            if v >= 0 && v < a_n && a_vis[v] == vis_target && seen[v] != gen {
                seen[v] = gen;
                q.push(v as! u32);
            }
        }
    }
    // Single-pass in-place `tau_v*` closure using the same generation stamp!
    var qh: i64 = 0;
    while qh < q.len {
        let u: i64 = q[qh];
        qh += 1;
        let vu = a_vis[u];
        for e in a_off[u]..a_off[u + 1] {
            let v = a_dst[e];
            if v >= 0 && v < a_n && a_vis[v] == vu && seen[v] != gen {
                seen[v] = gen;
                q.push(v as! u32);
            }
        }
    }
    pac::pac_from_u32s(q[..], out);
}

fn check_ee_safety_refinement(
    c_n: i64, c_inits: const i64[:], c_off: const i64[:], c_dst: const i64[:], c_proj: const i64[:],
    a_n: i64, a_inits: const i64[:], a_off: const i64[:], a_dst: const i64[:], a_vis: const i64[:],
    has_liveness: bool
) -> EeRefineResult {
    var res = EeRefineResult {};
    if has_liveness {
        res.refined = false;
        res.refused_liveness = true;
        res.reason_code = 3;
        return res;
    }
    if c_n < 0 || a_n < 0 || c_n > 2147483647 || a_n > 2147483647 {
        res.reason_code = 4;
        return res;
    }
    if c_inits.len == 0 {
        // Vacuous refinement: `FALSE => \EE h : A` is mathematically TRUE!
        res.refined = true;
        res.reason_code = 0;
        return res;
    }
    if c_n == 0 || c_off.len < c_n + 1 || c_proj.len < c_n {
        res.reason_code = 4;
        return res;
    }
    for u in 0..c_n {
        if c_off[u] < 0 || c_off[u] > c_off[u + 1] || c_off[u + 1] > c_dst.len {
            res.reason_code = 4;
            return res;
        }
    }
    if a_n > 0 {
        if a_off.len < a_n + 1 || a_vis.len < a_n {
            res.reason_code = 4;
            return res;
        }
        for u in 0..a_n {
            if a_off[u] < 0 || a_off[u] > a_off[u + 1] || a_off[u + 1] > a_dst.len {
                res.reason_code = 4;
                return res;
            }
        }
    }
    // Validate concrete inits before checking witnesses.
    for ci in c_inits {
        if ci < 0 || ci >= c_n {
            res.reason_code = 4;
            return res;
        }
    }
    if a_n == 0 {
        res.refined = false;
        res.bad_conc_state = c_inits[0];
        res.reason_code = 1;
        return res;
    }

    var tau_idx = TauSccIndex {};
    if !ee_build_tau_scc(a_n, a_off, a_dst, a_vis, has_liveness, tau_idx) {
        res.reason_code = 4;
        return res;
    }

    // Per-concrete-state PAC antichain + O(1) BLAKE3 exact-match hash table (`T5a` 35x!).
    var ac_head: i32[>..] = [];
    ac_head.resize(c_n, -1);
    var ac_slots: PacAcSlot[>..] = [];
    var ac_bytes: u8[>..] = [];
    var ht_cap: i64 = 256;
    var ht: i32[>..] = [];
    ht.resize(ht_cap, -1);

    var seen_scc: i32[>..] = [];
    seen_scc.resize(tau_idx.n_scc, 0);
    var gen: i32 = 0;
    var work_src: u32[>..] = [];
    var work_scc_q: u32[>..] = [];
    var work_q: u32[>..] = [];
    var wire: u8[>..] = [];
    var cur_pac = pac::Pac { .. };
    var nxt_pac = pac::Pac { .. };
    var tmp_old = pac::Pac { .. };

    var q_slots: i32[>..] = [];

    fn exact_hash(cv: i64, h64: u64) -> u64 {
        var h = ((cv as! u64) * 0x9e3779b97f4a7c15) ^ h64;
        h ^= h >> 30;
        h *= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        return h;
    }

    // Returns true iff `(cv, p)` is NOT subsumed by any existing minimal antichain element for `cv` (and inserts it!).
    fn ac_try_insert(cv: i64, p: const pac::Pac&) -> bool {
        pac::pac_encode(p, wire);
        let dig = blake3::hash(wire[..]);
        let h64 = binary::u64le(dig[..], 0);
        let card = pac::pac_card(p) as! u32;
        let is_inl = p.chunks.len == 0;
        let inl_bits = if is_inl { p.inline_bits } else { 0 };

        // 1. O(1) exact canonical-byte dedup lookup
        let mask0 = (ht_cap - 1) as! u64;
        var pos = (exact_hash(cv, h64) & mask0) as! i64;
        while ht[pos] >= 0 {
            let sid: i64 = ht[pos];
            let sl = ac_slots[sid];
            let slen: i64 = sl.len;
            if sl.cv == cv && sl.h64 == h64 && slen == wire.len {
                if ac_bytes[sl.off..sl.off + slen] == wire[..] { return false; }
            }
            pos = (((pos + 1) as! u64) & mask0) as! i64;
        }

        // 2. Per-concrete-state antichain subsumption check (`old <= p` => skip `p`)
        var cur_s = ac_head[cv];
        while cur_s >= 0 {
            let sl = ac_slots[cur_s as i64];
            if sl.card <= card {
                if sl.inline_bits != 0 && is_inl {
                    if (sl.inline_bits & ~inl_bits) == 0 { return false; }
                } else if !(sl.inline_bits == 0 && is_inl) {
                    let slen: i64 = sl.len;
                    if pac::pac_decode(ac_bytes[sl.off..sl.off + slen], tmp_old) && pac::pac_subset(tmp_old, p) {
                        return false;
                    }
                }
            }
            cur_s = sl.next;
        }

        // 3. Insert new minimal antichain entry & grow exact-match hash table if load >= 70%
        if (ac_slots.len + 1) * 10 >= ht_cap * 7 {
            ht_cap *= 2;
            ht.clear();
            ht.resize(ht_cap, -1);
            let nmask = (ht_cap - 1) as! u64;
            for i in 0..ac_slots.len {
                let sl = ac_slots[i];
                var hp = (exact_hash(sl.cv, sl.h64) & nmask) as! i64;
                while ht[hp] >= 0 { hp = (((hp + 1) as! u64) & nmask) as! i64; }
                ht[hp] = i as! i32;
            }
            pos = (exact_hash(cv, h64) & nmask) as! i64;
            while ht[pos] >= 0 { pos = (((pos + 1) as! u64) & nmask) as! i64; }
        }
        let sid = ac_slots.len as! i32;
        let off = ac_bytes.len;
        ac_bytes.append(wire[..]);
        ac_slots.push(PacAcSlot {
            cv: cv as! i32, card: card, len: wire.len as! i32, next: ac_head[cv],
            off: off, inline_bits: inl_bits, h64: h64,
        });
        ac_head[cv] = sid;
        ht[pos] = sid;
        q_slots.push(sid);
        return true;
    }

    // Seed initial concrete states with their silent-closed abstract witnesses.
    var init_seeds: u32[>..] = [];
    for ci in c_inits {
        let vis = c_proj[ci];
        init_seeds.clear();
        for ai in a_inits {
            if ai >= 0 && ai < a_n && a_vis[ai] == vis { init_seeds.push(ai as! u32); }
        }
        ee_tau_closure_pac_scc(init_seeds[..], tau_idx, seen_scc[..], gen, work_scc_q, work_q, cur_pac);
        if pac::pac_is_empty(cur_pac) {
            res.refined = false;
            res.bad_conc_state = ci;
            res.reason_code = 1; // M1: Init state has no hidden witness!
            return res;
        }
        let _ = ac_try_insert(ci, cur_pac);
    }

    var qh: i64 = 0;
    while qh < q_slots.len {
        let sid = q_slots[qh] as i64;
        qh += 1;
        res.pairs_explored += 1;
        let sl = ac_slots[sid];
        let cu: i64 = sl.cv;
        let slen: i64 = sl.len;
        if !pac::pac_decode(ac_bytes[sl.off..sl.off + slen], cur_pac) {
            res.refined = false;
            res.reason_code = 4;
            return res;
        }
        let vis_u = c_proj[cu];
        for e in c_off[cu]..c_off[cu + 1] {
            let cv = c_dst[e];
            if cv < 0 || cv >= c_n { continue; }
            let vis_v = c_proj[cv];
            ee_step_image_pac_scc(cur_pac, vis_u, vis_v, tau_idx, a_off, a_dst, a_vis,
                                  seen_scc[..], gen, work_src, work_scc_q, work_q, nxt_pac);
            if pac::pac_is_empty(nxt_pac) {
                res.refined = false;
                res.bad_conc_state = cu;
                res.bad_conc_next = cv;
                res.reason_code = 2; // M2: Concrete step violates `\EE` safety refinement!
                return res;
            }
            let _ = ac_try_insert(cv, nxt_pac);
        }
    }
    res.refined = true;
    res.reason_code = 0;
    return res;
}
