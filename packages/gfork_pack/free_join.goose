// Stage 50C (`CP-195b`): `UniRel` Adaptive *Free Join* Worst-Case Optimal Join (WCOJ) Engine
// (`packages/gfork_query/free_join.goose`, 0 C++, 0 intermediate materialization on cyclic/skewed joins!).
// Combines:
//   1. Leapfrog Triejoin (`leapfrog_intersect2` / `leapfrog_intersect3` / k-way galloping `lower_bound_u32`)
//      over sorted CSR adjacency slices (`csr::CsrSlice` / `off[] + dst[]`) for $O(N^{3/2})$ triangle & cyclic joins.
//   2. Flat open-addressed Hash Join for low-skew acyclic binary joins (avoiding sort overhead!).
//   3. Adaptive Skew/Cyclicity Planner (`free_join_choose_plan`) choosing WCOJ vs HashJoin cleanly.
//   4. Incremental DBSP $\Delta$-triangle join (`triangle_delta_count`) using the exact same Leapfrog core!
namespace free_join;

import std, sort_simd;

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
