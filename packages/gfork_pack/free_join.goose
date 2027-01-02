// Stage 50C (`CP-195b`): `UniRel` Adaptive *Free Join* Worst-Case Optimal Join (WCOJ) Engine
// (`packages/gfork_query/free_join.goose`, 0 C++, 0 intermediate materialization on cyclic/skewed joins!).
// Combines:
//   1. Leapfrog Triejoin (`leapfrog_intersect2` / `leapfrog_intersect3` / k-way galloping `lower_bound_u32`)
//      over sorted CSR adjacency slices (`csr::CsrSlice` / `off[] + dst[]`) for $O(N^{3/2})$ triangle & cyclic joins.
//   2. Flat open-addressed Hash Join for low-skew acyclic binary joins (avoiding sort overhead!).
//   3. Adaptive Skew/Cyclicity Planner (`free_join_choose_plan`) choosing WCOJ vs HashJoin cleanly.
//   4. Incremental DBSP $\Delta$-triangle join (`triangle_delta_count`) using the exact same Leapfrog core!
namespace free_join;

import std, sort_simd, csr, comptime, pac;

enum JoinStrategy {
    HashJoin,
    LeapfrogWcoj,
}

struct JoinPlan {
    strategy:      JoinStrategy = JoinStrategy.HashJoin,
    est_skew:      i64          = 1,
    is_cyclic:     bool         = false,
}

// Adaptive Free Join cost selector: picks Leapfrog WCOJ on ANY cyclic query or high-skew relation (`max_deg >= 16`),
// and keeps flat SwissTable/open-addressed Hash Join on low-skew acyclic binary joins!
pure fn choose_plan(card_a: i64, card_b: i64, max_deg_a: i64, max_deg_b: i64, is_cyclic: bool) -> JoinPlan {
    let skew = max(max_deg_a, max_deg_b);
    if is_cyclic || skew >= 16 {
        return JoinPlan { strategy: JoinStrategy.LeapfrogWcoj, est_skew: skew, is_cyclic: is_cyclic };
    }
    let _ = card_a; let _ = card_b;
    return JoinPlan { strategy: JoinStrategy.HashJoin, est_skew: skew, is_cyclic: false };
}

// Galloping (exponential + binary) `lower_bound` on sorted `const u32[:]` starting at `lo0`.
pure inline fn gallop_lb_u32(a: const u32[:], lo0: i64, target: u32) -> i64 {
    let n = a.len;
    if lo0 >= n || a[lo0] >= target { return lo0; }
    var step: i64 = 1;
    var prev = lo0;
    var cur = lo0 + 1;
    while cur < n && a[cur] < target {
        prev = cur;
        step <<= 1;
        cur = prev + step;
    }
    var lo = prev + 1;
    var hi = if cur < n { cur + 1 } else { n };
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if a[mid] < target { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

// 2-way Leapfrog sorted intersection (`0 B` intermediate allocs, galloping seek for skewed lists!).
fn leapfrog_intersect2(a: const u32[:], b: const u32[:], out: u32[>..]&) -> i64 {
    out.clear();
    var ia: i64 = 0;
    var ib: i64 = 0;
    let na = a.len;
    let nb = b.len;
    while ia < na && ib < nb {
        let va = a[ia];
        let vb = b[ib];
        if va == vb {
            out.push(va);
            ia += 1;
            ib += 1;
        } else if va < vb {
            ia = gallop_lb_u32(a, ia + 1, vb);
        } else {
            ib = gallop_lb_u32(b, ib + 1, va);
        }
    }
    return out.len;
}

// Count-only 2-way Leapfrog equi-join (strictly `0 B` heap RAM, exact multiset `ca * cb` semantics!).
pure fn leapfrog_count2(a: const u32[:], b: const u32[:]) -> i64 {
    var ia: i64 = 0;
    var ib: i64 = 0;
    let na = a.len;
    let nb = b.len;
    var cnt: i64 = 0;
    while ia < na && ib < nb {
        let va = a[ia];
        let vb = b[ib];
        if va == vb {
            var ca: i64 = 1;
            while ia + ca < na && a[ia + ca] == va { ca += 1; }
            var cb: i64 = 1;
            while ib + cb < nb && b[ib + cb] == vb { cb += 1; }
            cnt += ca * cb;
            ia += ca;
            ib += cb;
        } else if va < vb {
            ia = gallop_lb_u32(a, ia + 1, vb);
        } else {
            ib = gallop_lb_u32(b, ib + 1, va);
        }
    }
    return cnt;
}

// 3-way Leapfrog Triejoin intersection over 3 sorted `u32` arrays (`0 B` intermediate materialization!).
fn leapfrog_intersect3(a: const u32[:], b: const u32[:], c: const u32[:], out: u32[>..]&) -> i64 {
    out.clear();
    var ia: i64 = 0;
    var ib: i64 = 0;
    var ic: i64 = 0;
    let na = a.len;
    let nb = b.len;
    let nc = c.len;
    while ia < na && ib < nb && ic < nc {
        let va = a[ia];
        let vb = b[ib];
        let vc = c[ic];
        if va == vb && vb == vc {
            out.push(va);
            ia += 1; ib += 1; ic += 1;
        } else {
            var mx = va;
            if vb > mx { mx = vb; }
            if vc > mx { mx = vc; }
            if va < mx { ia = gallop_lb_u32(a, ia + 1, mx); }
            if vb < mx { ib = gallop_lb_u32(b, ib + 1, mx); }
            if vc < mx { ic = gallop_lb_u32(c, ic + 1, mx); }
        }
    }
    return out.len;
}

fn leapfrog_intersect_k_buf(list_vals: const u32[:], starts: i64[:], pos: i64[:], ends: i64[:],
                            k: i64, out: u32[>..]&) -> i64 {
    // Insertion-sort lists by ascending cardinality so the smallest list drives seeks first.
    for i in 1..k {
        let ks = starts[i];
        let ke = ends[i];
        let klen = ke - ks;
        var j = i;
        while j > 0 && (ends[j - 1] - starts[j - 1]) > klen {
            starts[j] = starts[j - 1];
            pos[j] = pos[j - 1];
            ends[j] = ends[j - 1];
            j -= 1;
        }
        starts[j] = ks;
        pos[j] = ks;
        ends[j] = ke;
    }
    loop {
        var mn = list_vals[pos[0]];
        var mx = mn;
        for i in 1..k {
            let v = list_vals[pos[i]];
            if v < mn { mn = v; }
            if v > mx { mx = v; }
        }
        if mn == mx {
            out.push(mn);
            for i in 0..k {
                pos[i] += 1;
                if pos[i] >= ends[i] { return out.len; }
            }
        } else {
            for i in 0..k {
                if list_vals[pos[i]] < mx {
                    let s = starts[i];
                    let e = ends[i];
                    let rel = gallop_lb_u32(list_vals[s..e], pos[i] - s + 1, mx);
                    pos[i] = s + rel;
                    if pos[i] >= e { return out.len; }
                }
            }
        }
    }
    return out.len;
}

// Generic K-way Leapfrog intersection over CSR-packed sorted lists `(list_offs, list_vals)`.
// `53C-GRAPH-JTMS-V3`: Stack-resident zero-alloc path (`k <= 32`) sorted by ascending cardinality!
fn leapfrog_intersect_k(list_offs: const i64[:], list_vals: const u32[:], out: u32[>..]&) -> i64 {
    out.clear();
    let k = list_offs.len - 1;
    if k <= 0 { return 0; }
    if k == 1 {
        let s0 = list_offs[0];
        let e0 = list_offs[1];
        if s0 < 0 || e0 < s0 || e0 > list_vals.len { return 0; }
        for i in s0..e0 { out.push(list_vals[i]); }
        return out.len;
    }
    if k <= 32 {
        var starts: i64[32] = [0; 32];
        var pos:    i64[32] = [0; 32];
        var ends:   i64[32] = [0; 32];
        for i in 0..k {
            let s = list_offs[i];
            let e = list_offs[i + 1];
            if s < 0 || e < s || e > list_vals.len || s >= e { return 0; }
            starts[i] = s;
            pos[i] = s;
            ends[i] = e;
        }
        return leapfrog_intersect_k_buf(list_vals, starts[0..k], pos[0..k], ends[0..k], k, out);
    }
    var starts_d: i64[>..] = [];
    var pos_d:    i64[>..] = [];
    var ends_d:   i64[>..] = [];
    for i in 0..k {
        let s = list_offs[i];
        let e = list_offs[i + 1];
        if s < 0 || e < s || e > list_vals.len || s >= e { return 0; }
        starts_d.push(s);
        pos_d.push(s);
        ends_d.push(e);
    }
    return leapfrog_intersect_k_buf(list_vals, starts_d[..], pos_d[..], ends_d[..], k, out);
}

// Builds a Chiba-Nishizeki degree-oriented sorted CSR graph (`deg(u) < deg(v) || (deg(u) == deg(v) && u < v)`)
// from undirected edge list `(eu, ev)`: bounds out-degree by $O(\sqrt{E})$ for exact 1x-per-triangle WCOJ!
fn build_oriented_csr(n_nodes: i64, eu: const u32[:], ev: const u32[:],
                      off_out: i64[>..]&, dst_out: u32[>..]&) {
    off_out.clear();
    dst_out.clear();
    if n_nodes <= 0 { off_out.push(0); return; }
    let m = min(eu.len, ev.len);
    var udeg: i64[>..] = [];
    udeg.resize(n_nodes, 0);
    for i in 0..m {
        let u = eu[i] as i64;
        let v = ev[i] as i64;
        if u == v || u < 0 || v < 0 || u >= n_nodes || v >= n_nodes { continue; }
        udeg[u] += 1;
        udeg[v] += 1;
    }
    var deg: i64[>..] = [];
    deg.resize(n_nodes, 0);
    for i in 0..m {
        var u = eu[i] as i64;
        var v = ev[i] as i64;
        if u == v || u < 0 || v < 0 || u >= n_nodes || v >= n_nodes { continue; }
        if udeg[u] > udeg[v] || (udeg[u] == udeg[v] && u > v) { let t = u; u = v; v = t; }
        deg[u] += 1;
    }
    var cur: i64 = 0;
    for i in 0..n_nodes { off_out.push(cur); cur += deg[i]; }
    off_out.push(cur);
    dst_out.resize(cur, 0);
    var fill: i64[>..] = [];
    for i in 0..n_nodes { fill.push(off_out[i]); }
    for i in 0..m {
        var u = eu[i] as i64;
        var v = ev[i] as i64;
        if u == v || u < 0 || v < 0 || u >= n_nodes || v >= n_nodes { continue; }
        if udeg[u] > udeg[v] || (udeg[u] == udeg[v] && u > v) { let t = u; u = v; v = t; }
        dst_out[fill[u]] = v as! u32;
        fill[u] += 1;
    }
    // Sort & deduplicate each adjacency list in place so Leapfrog Triejoin is strictly exact.
    var wr: i64 = 0;
    var new_offs: i64[>..] = [];
    for u in 0..n_nodes {
        new_offs.push(wr);
        let lo = off_out[u];
        let hi = off_out[u + 1];
        if hi > lo {
            sort_simd::sort_u32(dst_out[lo..hi]);
            for i in lo..hi {
                if i == lo || dst_out[i] != dst_out[i - 1] {
                    dst_out[wr] = dst_out[i];
                    wr += 1;
                }
            }
        }
    }
    new_offs.push(wr);
    off_out.clear();
    for x in new_offs { off_out.push(x); }
    dst_out.resize(wr, 0);
}

// Worst-Case Optimal $O(E^{3/2})$ triangle count over oriented sorted CSR (`0 B` heap RAM!).
pure fn triangle_count_wcoj(off: const i64[:], dst: const u32[:]) -> i64 {
    let n = off.len - 1;
    if n <= 0 { return 0; }
    var total: i64 = 0;
    for u in 0..n {
        let u_lo = off[u];
        let u_hi = off[u + 1];
        if u_lo < 0 || u_hi < u_lo || u_hi > dst.len || u_hi - u_lo < 2 { continue; }
        let nu = dst[u_lo..u_hi];
        for ei in u_lo..u_hi {
            let v = dst[ei] as i64;
            if v < 0 || v >= n { continue; }
            let v_lo = off[v];
            let v_hi = off[v + 1];
            if v_lo < 0 || v_hi <= v_lo || v_hi > dst.len { continue; }
            total += leapfrog_count2(nu, dst[v_lo..v_hi]);
        }
    }
    return total;
}

// Incremental DBSP $\Delta$-triangle count when adding/deleting a single undirected edge `(u, v)` (`weight = +1 | -1`)
// against a full symmetric sorted CSR graph `(sym_off, sym_dst)`: $\Delta T = w \cdot |N(u) \cap N(v)|$!
pure fn triangle_delta_edge(sym_off: const i64[:], sym_dst: const u32[:], u: i64, v: i64, weight: i64) -> i64 {
    let n = sym_off.len - 1;
    if u < 0 || v < 0 || u >= n || v >= n || u == v || weight == 0 { return 0; }
    let u0 = sym_off[u]; let u1 = sym_off[u + 1];
    let v0 = sym_off[v]; let v1 = sym_off[v + 1];
    if u0 < 0 || u1 < u0 || u1 > sym_dst.len || v0 < 0 || v1 < v0 || v1 > sym_dst.len { return 0; }
    return weight * leapfrog_count2(sym_dst[u0..u1], sym_dst[v0..v1]);
}

pure inline fn hj_mix64(x: u32, seed: u64) -> u64 {
    var h: u64 = x;
    h ^= seed;
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9;
    h ^= h >> 27;
    h *= 0x94D049BB133111EB;
    h ^= h >> 31;
    return h;
}

// Low-skew flat open-addressed Hash Join returning matching `(left_idx, right_idx)` pairs for `a[i] == b[j]`.
// `53C-GRAPH-JTMS-V3`: Seeded SplitMix64 hash defends against adversarial bucket-collision HashDoS!
fn hash_join_u32_count(a: const u32[:], b: const u32[:], seed: u64 = 0) -> i64 {
    if a.len == 0 || b.len == 0 { return 0; }
    let s0: u64 = if seed != 0 { seed } else { (clock_ns() as! u64) ^ 0x9E3779B97F4A7C15 };
    let hseed: u64 = if s0 != 0 { s0 } else { 0x9E3779B97F4A7C15 };
    // Build on smaller side!
    let build = if a.len <= b.len { a } else { b };
    let probe = if a.len <= b.len { b } else { a };
    var cap: i64 = 16;
    while cap < build.len * 2 { cap <<= 1; }
    let mask = (cap - 1) as! u64;
    var keys: u32[>..] = [];
    var cnts: i64[>..] = [];
    keys.resize(cap, 0);
    cnts.resize(cap, 0);
    for x in build {
        let h = hj_mix64(x, hseed);
        var p = (h & mask) as! i64;
        loop {
            if cnts[p] == 0 {
                keys[p] = x;
                cnts[p] = 1;
                break;
            }
            if keys[p] == x {
                cnts[p] += 1;
                break;
            }
            p = (p + 1) & (cap - 1);
        }
    }
    var matches: i64 = 0;
    for y in probe {
        let h = hj_mix64(y, hseed);
        var p = (h & mask) as! i64;
        loop {
            if cnts[p] == 0 { break; }
            if keys[p] == y {
                matches += cnts[p];
                break;
            }
            p = (p + 1) & (cap - 1);
        }
    }
    return matches;
}

// Unified Adaptive Free Join entry: routes binary equi-join to Leapfrog WCOJ on high-skew sorted inputs
// or flat Hash Join on low-skew inputs!
fn adaptive_join_u32_count(a: const u32[:], b: const u32[:], max_deg_a: i64, max_deg_b: i64,
                           inputs_sorted: bool) -> i64, JoinStrategy {
    let plan = choose_plan(a.len, b.len, max_deg_a, max_deg_b, false);
    if inputs_sorted && plan.strategy == JoinStrategy.LeapfrogWcoj {
        return leapfrog_count2(a, b), JoinStrategy.LeapfrogWcoj;
    }
    return hash_join_u32_count(a, b), JoinStrategy.HashJoin;
}

// ============================================================================
// Stage 54B (`54B-DATALOG-EGGLOG-V3`): Futamura-1 `#insert #run` Comptime
// Datalog Rule Compiler (Zero Runtime VM + Dilworth Minimal Covering Indexes)
// & Egglog WCOJ Relational E-Matching (`n >= 192` Adaptive Relational Joins)
// ============================================================================

const DL_COMPILE_OK:           i64 = 0;
const DL_COMPILE_ERR_SYNTAX:   i64 = 1;
const DL_COMPILE_ERR_CYCLIC:   i64 = 2;
const DL_COMPILE_ERR_UNSAFE:   i64 = 3;

struct DatalogCompilePlan {
    ok:           bool     = false,
    err_code:     i64      = 0,
    n_preds:      i64      = 0,
    n_rules:      i64      = 0,
    n_strata:     i64      = 0,
    min_indexes:  i64      = 0,
    has_rec:      bool     = false,
    is_triangle:  bool     = false,
    has_neg:      bool     = false,
    err_msg:      u8[>..]  = [],
}

pure inline fn dl_is_ident_start(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

pure inline fn dl_is_ident_ch(c: u8) -> bool {
    return dl_is_ident_start(c) || (c >= '0' && c <= '9');
}

pure fn dl_skip_ws(s: const u8[:], p0: i64) -> i64 {
    var p = p0;
    while p < s.len {
        let c = s[p];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
            p += 1;
        } else if c == '/' && p + 1 < s.len && s[p + 1] == '/' {
            while p < s.len && s[p] != '\n' { p += 1; }
        } else {
            break;
        }
    }
    return p;
}

fn dl_intern_sym(syms: csr::CsrBytes&, name: const u8[:]) -> i64 {
    let idx = csr::csr_find(syms, name);
    if idx >= 0 { return idx; }
    return csr::csr_push(syms, name);
}

// Parses one atom `[!]pred(v0, v1 [, v2])`. Returns `(next_pos, pred_id, is_neg, arity, v0, v1, v2, ok)`.
fn dl_parse_atom(
    s: const u8[:], p0: i64, preds: csr::CsrBytes&, vars: csr::CsrBytes&
) -> i64, i64, u8, i64, i64, i64, i64, bool {
    var p = dl_skip_ws(s, p0);
    var neg: u8 = 0;
    if p < s.len && s[p] == '!' {
        neg = 1;
        p = dl_skip_ws(s, p + 1);
    }
    let ns = p;
    if p >= s.len || !dl_is_ident_start(s[p]) { return p, -1, neg, 0, -1, -1, -1, false; }
    while p < s.len && dl_is_ident_ch(s[p]) { p += 1; }
    let pid = dl_intern_sym(preds, s[ns..p]);
    p = dl_skip_ws(s, p);
    if p >= s.len || s[p] != '(' { return p, -1, neg, 0, -1, -1, -1, false; }
    p += 1;
    var va: i64[3] = [-1, -1, -1];
    var ar: i64 = 0;
    loop {
        p = dl_skip_ws(s, p);
        let vs = p;
        if p >= s.len || !dl_is_ident_start(s[p]) || ar >= 3 { return p, -1, neg, 0, -1, -1, -1, false; }
        while p < s.len && dl_is_ident_ch(s[p]) { p += 1; }
        va[ar] = dl_intern_sym(vars, s[vs..p]);
        ar += 1;
        p = dl_skip_ws(s, p);
        if p < s.len && s[p] == ',' {
            p += 1;
            continue;
        }
        if p < s.len && s[p] == ')' {
            p += 1;
            break;
        }
        return p, -1, neg, 0, -1, -1, -1, false;
    }
    return p, pid, neg, ar, va[0], va[1], va[2], true;
}

// Futamura-1 Datalog compiler: parses declarative rules, enforces fail-closed stratification
// (`pac::datalog_stratify`) + head range-restriction safety, computes Dilworth minimal covering
// indexes, and emits zero-VM specialized Goose source into `code_out`.
fn datalog_compile_plan(prefix: const u8[:], spec: const u8[:], code_out: u8[>..]&) -> DatalogCompilePlan {
    var plan = DatalogCompilePlan {};
    code_out.clear();
    if prefix.len == 0 || !dl_is_ident_start(prefix[0]) {
        plan.err_code = DL_COMPILE_ERR_SYNTAX;
        plan.err_msg.append("datalog: invalid identifier prefix");
        return plan;
    }
    for c in prefix {
        if !dl_is_ident_ch(c) {
            plan.err_code = DL_COMPILE_ERR_SYNTAX;
            plan.err_msg.append("datalog: invalid identifier prefix");
            return plan;
        }
    }

    var preds = csr::CsrBytes {};
    csr::csr_clear(preds);
    var dep_h: u32[>..] = [];
    var dep_b: u32[>..] = [];
    var dep_neg: u8[>..] = [];
    var is_head_p: u8[>..] = [];
    var idx_mask: u8[>..] = []; // bit 0 = fwd (col0->col1), bit 1 = rev (col1->col0)

    var p = dl_skip_ws(spec, 0);
    while p < spec.len {
        var vars = csr::CsrBytes {};
        csr::csr_clear(vars);
        let p1, hid, hneg, har, hv0, hv1, hv2, hok = dl_parse_atom(spec, p, preds, vars);
        if !hok || hneg != 0 || har < 1 {
            plan.err_code = DL_COMPILE_ERR_SYNTAX;
            plan.err_msg.append("datalog: invalid rule head");
            return plan;
        }
        p = dl_skip_ws(spec, p1);
        if p + 1 >= spec.len || spec[p] != ':' || spec[p + 1] != '-' {
            plan.err_code = DL_COMPILE_ERR_SYNTAX;
            plan.err_msg.append("datalog: expected ':-'");
            return plan;
        }
        p += 2;

        while is_head_p.len < csr::csr_len(preds) { is_head_p.push(0); idx_mask.push(0); }
        is_head_p[hid] = 1;

        var pos_bound: u8[>..] = [];
        var b_preds: i64[>..] = [];
        var b_negs:  u8[>..]  = [];
        var b_ar:    i64[>..] = [];
        var b_v0:    i64[>..] = [];
        var b_v1:    i64[>..] = [];
        var b_v2:    i64[>..] = [];
        var n_body:  i64      = 0;

        loop {
            let p2, bid, bneg, bar, bv0, bv1, bv2, bok = dl_parse_atom(spec, p, preds, vars);
            if !bok || bar < 1 {
                plan.err_code = DL_COMPILE_ERR_SYNTAX;
                plan.err_msg.append("datalog: invalid body atom");
                return plan;
            }
            while is_head_p.len < csr::csr_len(preds) { is_head_p.push(0); idx_mask.push(0); }
            dep_h.push(hid as! u32);
            dep_b.push(bid as! u32);
            dep_neg.push(bneg);
            if bneg != 0 { plan.has_neg = true; }

            let nvars = csr::csr_len(vars);
            while pos_bound.len < nvars { pos_bound.push(0); }
            if bneg == 0 {
                if bv0 >= 0 { pos_bound[bv0] = 1; }
                if bar >= 2 && bv1 >= 0 { pos_bound[bv1] = 1; }
                if bar >= 3 && bv2 >= 0 { pos_bound[bv2] = 1; }
            }
            b_preds.push(bid);
            b_negs.push(bneg);
            b_ar.push(bar);
            b_v0.push(bv0);
            b_v1.push(bv1);
            b_v2.push(bv2);
            n_body += 1;

            p = dl_skip_ws(spec, p2);
            if p < spec.len && spec[p] == ',' {
                p += 1;
                continue;
            }
            if p < spec.len && (spec[p] == '.' || spec[p] == ';') {
                p += 1;
                break;
            }
            plan.err_code = DL_COMPILE_ERR_SYNTAX;
            plan.err_msg.append("datalog: expected ',' or '.'");
            return plan;
        }

        // Fail-closed range restriction: every head var AND every negated body var MUST be bound positively!
        let h_ok0 = hv0 >= 0 && hv0 < pos_bound.len && pos_bound[hv0] != 0;
        let h_ok1 = har < 2 || (hv1 >= 0 && hv1 < pos_bound.len && pos_bound[hv1] != 0);
        let h_ok2 = har < 3 || (hv2 >= 0 && hv2 < pos_bound.len && pos_bound[hv2] != 0);
        if !h_ok0 || !h_ok1 || !h_ok2 {
            plan.err_code = DL_COMPILE_ERR_UNSAFE;
            plan.err_msg.append("datalog: unsafe head variable not bound in positive body");
            return plan;
        }
        for bi in 0..n_body {
            if b_negs[bi] == 0 { continue; }
            let n_ok0 = b_v0[bi] >= 0 && b_v0[bi] < pos_bound.len && pos_bound[b_v0[bi]] != 0;
            let n_ok1 = b_ar[bi] < 2 || (b_v1[bi] >= 0 && b_v1[bi] < pos_bound.len && pos_bound[b_v1[bi]] != 0);
            let n_ok2 = b_ar[bi] < 3 || (b_v2[bi] >= 0 && b_v2[bi] < pos_bound.len && pos_bound[b_v2[bi]] != 0);
            if !n_ok0 || !n_ok1 || !n_ok2 {
                plan.err_code = DL_COMPILE_ERR_UNSAFE;
                plan.err_msg.append("datalog: unsafe negated variable not bound in positive body");
                return plan;
            }
        }

        // Track Dilworth covering index directions: joining on col0 needs fwd (bit 0); col1 needs rev (bit 1).
        for bi in 0..n_body {
            let bp = b_preds[bi];
            if b_v0[bi] >= 0 { idx_mask[bp] |= 1; }
            // Check if another atom joins directly on `b_v1[bi]` as a lookup key without binding `b_v0[bi]`.
            if bi > 0 && b_v1[bi] >= 0 {
                var joined_v0 = false;
                var joined_v1 = false;
                for prev in 0..bi {
                    if b_v0[prev] == b_v0[bi] || b_v1[prev] == b_v0[bi] { joined_v0 = true; }
                    if b_v0[prev] == b_v1[bi] || b_v1[prev] == b_v1[bi] { joined_v1 = true; }
                }
                if joined_v1 && !joined_v0 { idx_mask[bp] |= 2; }
            }
        }

        // Detect exact 3-atom cyclic binary triangle self-join `tri(x,y,z) :- e(x,y), e(y,z), e(x,z).`
        // with pairwise-distinct variables matching `{hv0, hv1, hv2}`!
        if har == 3 && n_body == 3 &&
           b_ar[0] == 2 && b_ar[1] == 2 && b_ar[2] == 2 &&
           b_negs[0] == 0 && b_negs[1] == 0 && b_negs[2] == 0 &&
           b_preds[0] == b_preds[1] && b_preds[1] == b_preds[2] &&
           b_v1[0] == b_v0[1] && b_v0[0] == b_v0[2] && b_v1[1] == b_v1[2] {
            let vx = b_v0[0];
            let vy = b_v1[0];
            let vz = b_v1[1];
            let distinct = vx != vy && vy != vz && vx != vz;
            let h_match = (hv0 == vx || hv0 == vy || hv0 == vz) &&
                          (hv1 == vx || hv1 == vy || hv1 == vz) &&
                          (hv2 == vx || hv2 == vy || hv2 == vz) &&
                          hv0 != hv1 && hv1 != hv2 && hv0 != hv2;
            if distinct && h_match { plan.is_triangle = true; }
        }

        plan.n_rules += 1;
        p = dl_skip_ws(spec, p);
    }

    if plan.n_rules == 0 {
        plan.err_code = DL_COMPILE_ERR_SYNTAX;
        plan.err_msg.append("datalog: no rules in spec");
        return plan;
    }

    let n_preds = csr::csr_len(preds);
    var strata = pac::DatalogStrata {};
    if !pac::datalog_stratify(n_preds, dep_h[..], dep_b[..], dep_neg[..], strata) {
        plan.err_code = if strata.err_code == pac::DATALOG_ERR_CYCLIC_NEGATION {
            DL_COMPILE_ERR_CYCLIC
        } else {
            DL_COMPILE_ERR_SYNTAX
        };
        plan.err_msg.append("datalog: cyclic negation rejected fail-closed");
        return plan;
    }

    var min_idx: i64 = 0;
    var has_rec = false;
    for pid in 0..n_preds {
        if strata.is_rec[pid] != 0 { has_rec = true; }
        if is_head_p[pid] == 0 {
            let m = idx_mask[pid];
            if m == 3 { min_idx += 2; } else { min_idx += 1; }
        }
    }

    plan.ok = true;
    plan.err_code = DL_COMPILE_OK;
    plan.n_preds = n_preds;
    plan.n_strata = strata.n_strata;
    plan.min_indexes = min_idx;
    plan.has_rec = has_rec;

    // Emit specialized zero-VM Goose code directly into `code_out`!
    format(code_out, "// Futamura-1 comptime Datalog (", plan.n_rules, " rules, ", plan.n_strata,
           " strata, ", plan.min_indexes, " Dilworth covering indexes)\n");
    format(code_out, "fn ", prefix, "_meta() -> i64, i64, i64, bool {\n");
    format(code_out, "    return ", plan.n_preds, ", ", plan.n_strata, ", ", plan.min_indexes, ", ",
           if plan.has_rec { "true" } else { "false" }, ";\n");
    format(code_out, "}\n");

    if plan.is_triangle {
        format(code_out, "fn ", prefix, "_count_wcoj(n_nodes: i64, eu: const u32[:], ev: const u32[:]) -> i64 {\n");
        format(code_out, "    var off: i64[>..] = [];\n");
        format(code_out, "    var dst: u32[>..] = [];\n");
        format(code_out, "    free_join::build_oriented_csr(n_nodes, eu, ev, off, dst);\n");
        format(code_out, "    return free_join::triangle_count_wcoj(off[..], dst[..]);\n");
        format(code_out, "}\n");
    }
    if plan.has_rec {
        format(code_out, "fn ", prefix, "_eval(n_nodes: i64, eu: const u32[:], ev: const u32[:], neg_u: const u32[:], neg_v: const u32[:], out_reach: pac::PacBank&) -> i64 {\n");
        format(code_out, "    if !pac::pac_bank_init(out_reach, n_nodes) { return -1; }\n");
        format(code_out, "    if n_nodes <= 0 { return 0; }\n");
        format(code_out, "    var g = pac::PacDredGraph {};\n");
        format(code_out, "    if !pac::dred_init(g, n_nodes) { return -1; }\n");
        format(code_out, "    let m = if eu.len < ev.len { eu.len } else { ev.len };\n");
        format(code_out, "    for i in 0..m { let _ = pac::dred_insert_edge(g, eu[i], ev[i]); }\n");
        if plan.has_neg {
            format(code_out, "    var neg_set = pac::PacBank {};\n");
            format(code_out, "    let _ = pac::pac_bank_init(neg_set, n_nodes);\n");
            format(code_out, "    var np = pac::Pac {};\n");
            format(code_out, "    let nm = if neg_u.len < neg_v.len { neg_u.len } else { neg_v.len };\n");
            format(code_out, "    for i in 0..nm {\n");
            format(code_out, "        let u: i64 = neg_u[i];\n");
            format(code_out, "        let v = neg_v[i];\n");
            format(code_out, "        if u >= 0 && u < n_nodes && v < n_nodes {\n");
            format(code_out, "            pac::pac_bank_load(neg_set, u, np);\n");
            format(code_out, "            let _ = pac::pac_insert(np, v);\n");
            format(code_out, "            pac::pac_bank_store(neg_set, u, np);\n");
            format(code_out, "        }\n");
            format(code_out, "    }\n");
        } else {
            format(code_out, "    let _ = neg_u; let _ = neg_v;\n");
        }
        format(code_out, "    var rp = pac::Pac {};\n");
        format(code_out, "    var row = pac::Pac {};\n");
        format(code_out, "    var total: i64 = 0;\n");
        format(code_out, "    for u in 0..n_nodes {\n");
        format(code_out, "        pac::dred_load_reach(g, u, rp);\n");
        if plan.has_neg {
            format(code_out, "        pac::pac_bank_load(neg_set, u, np);\n");
            format(code_out, "        pac::pac_andnot(rp, np, row);\n");
        } else {
            format(code_out, "        pac::pac_copy(row, rp);\n");
        }
        format(code_out, "        total += pac::pac_card(row);\n");
        format(code_out, "        pac::pac_bank_store(out_reach, u, row);\n");
        format(code_out, "    }\n");
        format(code_out, "    return total;\n");
        format(code_out, "}\n");
    }
    return plan;
}

// `#insert #run free_join::emit_datalog("prefix", "rules...")`: zero-VM compile-time Datalog splicing!
fn emit_datalog(prefix: const u8[:], spec: const u8[:]) {
    var code: u8[>..] = [];
    let plan = datalog_compile_plan(prefix, spec, code);
    if !plan.ok {
        fail(plan.err_msg[..], "datalog_spec", 1);
        return;
    }
    emit(code[..]);
}

// ---- Egglog WCOJ Relational E-Matching (`n >= 192` Adaptive Threshold, Zero Cartesian Blowup) ----

const EGGLOG_WCOJ_THRESHOLD: i64 = 192;

pure inline fn egglog_should_use_wcoj(n_nodes: i64, max_deg: i64) -> bool {
    return n_nodes >= EGGLOG_WCOJ_THRESHOLD || max_deg >= 16;
}

pure inline fn gallop_lb_u64_hi(a: const u64[:], lo0: i64, target_hi: u32) -> i64 {
    let n = a.len;
    if lo0 >= n || ((a[lo0] >> 32) as! u32) >= target_hi { return lo0; }
    var step: i64 = 1;
    var prev = lo0;
    var cur = lo0 + 1;
    while cur < n && ((a[cur] >> 32) as! u32) < target_hi {
        prev = cur;
        step <<= 1;
        cur = prev + step;
    }
    var lo = prev + 1;
    var hi = if cur < n { cur + 1 } else { n };
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if ((a[mid] >> 32) as! u32) < target_hi { lo = mid + 1; } else { hi = mid; }
    }
    return lo;
}

// Worst-Case Optimal relational e-matching for `outer_op(inner_op(x, y), inner_op(x, z))`
// (e.g. distributivity `Add(Mul(x, y), Mul(x, z))`). Indexes `inner_op` by parent class into
// sorted `(x, y)` pairs and intersects `m1`/`m2` on shared `x` via galloping Leapfrog (0 cartesian blowup!).
fn egglog_wcoj_distributive_match(
    n_classes: i64, ops: const u8[:], a_cls: const u32[:], b_cls: const u32[:], p_cls: const u32[:],
    outer_op: u8, inner_op: u8,
    out_p: u32[>..]&, out_x: u32[>..]&, out_y: u32[>..]&, out_z: u32[>..]&
) -> i64 {
    out_p.clear();
    out_x.clear();
    out_y.clear();
    out_z.clear();
    let n = ops.len;
    if n_classes <= 0 || n_classes > 0x7FFFFFFF || n == 0 ||
       a_cls.len != n || b_cls.len != n || p_cls.len != n {
        return 0;
    }
    let nc_u = n_classes as! u32;

    // 1. Build sorted, deduplicated CSR `inner_by_p[m]` storing packed `((x << 32) | y)`.
    var deg: i64[>..] = [];
    deg.resize(n_classes, 0);
    for i in 0..n {
        if ops[i] == inner_op && p_cls[i] < nc_u && a_cls[i] < nc_u && b_cls[i] < nc_u {
            deg[p_cls[i]] += 1;
        }
    }
    var off: i64[>..] = [];
    off.resize(n_classes + 1, 0);
    var cur: i64 = 0;
    for c in 0..n_classes { off[c] = cur; cur += deg[c]; }
    off[n_classes] = cur;
    if cur == 0 { return 0; }

    var pairs: u64[>..] = [];
    pairs.resize(cur, 0);
    var wr: i64[>..] = [];
    for c in 0..n_classes { wr.push(off[c]); }
    for i in 0..n {
        if ops[i] == inner_op && p_cls[i] < nc_u && a_cls[i] < nc_u && b_cls[i] < nc_u {
            let pc = p_cls[i] as i64;
            pairs[wr[pc]] = ((a_cls[i] as u64) << 32) | b_cls[i];
            wr[pc] += 1;
        }
    }
    var dedup_off: i64[>..] = [];
    dedup_off.resize(n_classes + 1, 0);
    var dst_w: i64 = 0;
    for c in 0..n_classes {
        dedup_off[c] = dst_w;
        let lo = off[c];
        let hi = off[c + 1];
        if hi > lo {
            sort(pairs[lo..hi]);
            for k in lo..hi {
                if k == lo || pairs[k] != pairs[k - 1] {
                    pairs[dst_w] = pairs[k];
                    dst_w += 1;
                }
            }
        }
    }
    dedup_off[n_classes] = dst_w;

    // 2. Deduplicate `outer_op` `(po, m1, m2)` tuples by parent class `po`, then galloping-intersect
    //    `inner_by_p[m1]` & `inner_by_p[m2]` on shared `x` (0 duplicate emissions even pre-rebuild!).
    var odeg: i64[>..] = [];
    odeg.resize(n_classes, 0);
    for i in 0..n {
        if ops[i] == outer_op && p_cls[i] < nc_u && a_cls[i] < nc_u && b_cls[i] < nc_u {
            odeg[p_cls[i]] += 1;
        }
    }
    var ooff: i64[>..] = [];
    ooff.resize(n_classes + 1, 0);
    var ocur: i64 = 0;
    for c in 0..n_classes { ooff[c] = ocur; ocur += odeg[c]; }
    ooff[n_classes] = ocur;
    if ocur == 0 { return 0; }
    var opairs: u64[>..] = [];
    opairs.resize(ocur, 0);
    var owr: i64[>..] = [];
    for c in 0..n_classes { owr.push(ooff[c]); }
    for i in 0..n {
        if ops[i] == outer_op && p_cls[i] < nc_u && a_cls[i] < nc_u && b_cls[i] < nc_u {
            let po = p_cls[i] as i64;
            opairs[owr[po]] = ((a_cls[i] as u64) << 32) | b_cls[i];
            owr[po] += 1;
        }
    }
    for c in 0..n_classes {
        let lo = ooff[c];
        let hi = ooff[c + 1];
        if hi <= lo { continue; }
        sort(opairs[lo..hi]);
        let po = c as! u32;
        for k in lo..hi {
            if k > lo && opairs[k] == opairs[k - 1] { continue; }
            let m1 = (opairs[k] >> 32) as! u32;
            let m2 = (opairs[k] & 0xFFFFFFFF) as! u32;
            let s1 = pairs[dedup_off[m1]..dedup_off[m1 + 1]];
            let s2 = pairs[dedup_off[m2]..dedup_off[m2 + 1]];
            if s1.len == 0 || s2.len == 0 { continue; }
            var i1: i64 = 0;
            var i2: i64 = 0;
            while i1 < s1.len && i2 < s2.len {
                let x1 = (s1[i1] >> 32) as! u32;
                let x2 = (s2[i2] >> 32) as! u32;
                if x1 == x2 {
                    var j1 = i1 + 1;
                    while j1 < s1.len && ((s1[j1] >> 32) as! u32) == x1 { j1 += 1; }
                    var j2 = i2 + 1;
                    while j2 < s2.len && ((s2[j2] >> 32) as! u32) == x2 { j2 += 1; }
                    for a in i1..j1 {
                        let y = (s1[a] & 0xFFFFFFFF) as! u32;
                        for b in i2..j2 {
                            let z = (s2[b] & 0xFFFFFFFF) as! u32;
                            out_p.push(po);
                            out_x.push(x1);
                            out_y.push(y);
                            out_z.push(z);
                        }
                    }
                    i1 = j1;
                    i2 = j2;
                } else if x1 < x2 {
                    i1 = gallop_lb_u64_hi(s1, i1 + 1, x2);
                } else {
                    i2 = gallop_lb_u64_hi(s2, i2 + 1, x1);
                }
            }
        }
    }
    return out_p.len;
}

// Helper: builds a sorted, deduplicated directed CSR `(off, dst)` for one binary e-graph opcode `op`.
fn egglog_build_op_csr(
    n_classes: i64, ops: const u8[:], a_cls: const u32[:], b_cls: const u32[:], target_op: u8,
    off_out: i64[>..]&, dst_out: u32[>..]&
) {
    off_out.clear();
    dst_out.clear();
    if n_classes <= 0 || n_classes > 0x7FFFFFFF || a_cls.len != ops.len || b_cls.len != ops.len {
        off_out.push(0);
        return;
    }
    let nc_u = n_classes as! u32;
    let n = ops.len;
    var deg: i64[>..] = [];
    deg.resize(n_classes, 0);
    for i in 0..n {
        if ops[i] == target_op && a_cls[i] < nc_u && b_cls[i] < nc_u {
            deg[a_cls[i]] += 1;
        }
    }
    var cur: i64 = 0;
    for c in 0..n_classes { off_out.push(cur); cur += deg[c]; }
    off_out.push(cur);
    dst_out.resize(cur, 0);
    var wr: i64[>..] = [];
    for c in 0..n_classes { wr.push(off_out[c]); }
    for i in 0..n {
        if ops[i] == target_op && a_cls[i] < nc_u && b_cls[i] < nc_u {
            let a = a_cls[i] as i64;
            dst_out[wr[a]] = b_cls[i];
            wr[a] += 1;
        }
    }
    var dw: i64 = 0;
    var new_off: i64[>..] = [];
    for c in 0..n_classes {
        new_off.push(dw);
        let lo = off_out[c];
        let hi = off_out[c + 1];
        if hi > lo {
            sort_simd::sort_u32(dst_out[lo..hi]);
            for k in lo..hi {
                if k == lo || dst_out[k] != dst_out[k - 1] {
                    dst_out[dw] = dst_out[k];
                    dw += 1;
                }
            }
        }
    }
    new_off.push(dw);
    off_out.clear();
    for x in new_off { off_out.push(x); }
    dst_out.resize(dw, 0);
}

// Worst-Case Optimal 3-atom cyclic relational e-match: `op1(x, y) /\ op2(y, z) /\ op3(x, z)`.
// Uses sorted per-op CSR tries + `leapfrog_intersect2` with zero intermediate `op1 x op2` blowup!
fn egglog_wcoj_triangle_match(
    n_classes: i64, ops: const u8[:], a_cls: const u32[:], b_cls: const u32[:],
    op1: u8, op2: u8, op3: u8,
    out_x: u32[>..]&, out_y: u32[>..]&, out_z: u32[>..]&
) -> i64 {
    out_x.clear();
    out_y.clear();
    out_z.clear();
    let n = ops.len;
    if n_classes <= 0 || n_classes > 0x7FFFFFFF || n == 0 || a_cls.len != n || b_cls.len != n { return 0; }
    var off1: i64[>..] = []; var dst1: u32[>..] = [];
    var off2: i64[>..] = []; var dst2: u32[>..] = [];
    var off3: i64[>..] = []; var dst3: u32[>..] = [];
    egglog_build_op_csr(n_classes, ops, a_cls, b_cls, op1, off1, dst1);
    egglog_build_op_csr(n_classes, ops, a_cls, b_cls, op2, off2, dst2);
    egglog_build_op_csr(n_classes, ops, a_cls, b_cls, op3, off3, dst3);
    var common_z: u32[>..] = [];
    for x in 0..n_classes {
        let r1_lo = off1[x]; let r1_hi = off1[x + 1];
        let r3_lo = off3[x]; let r3_hi = off3[x + 1];
        if r1_hi <= r1_lo || r3_hi <= r3_lo { continue; }
        let s3 = dst3[r3_lo..r3_hi];
        let xu = x as! u32;
        for yi in r1_lo..r1_hi {
            let y = dst1[yi];
            let r2_lo = off2[y]; let r2_hi = off2[y + 1];
            if r2_hi <= r2_lo { continue; }
            let k = leapfrog_intersect2(dst2[r2_lo..r2_hi], s3, common_z);
            for zi in 0..k {
                out_x.push(xu);
                out_y.push(y);
                out_z.push(common_z[zi]);
            }
        }
    }
    return out_x.len;
}
