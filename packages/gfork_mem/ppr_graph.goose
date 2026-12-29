// Stage 49B: CSR Sparse PPR with One-Way OWASP ASI06 Trust Firewall, `BwkRouter` + `CRC` + Submodular
// Token-Budgeted Zoom Packer, AND `CP-184a` Program-as-Typed-Tables `O(Δ)` DBSP `#view` Architectural Invariants!
// (`packages/gfork_mem/ppr_graph.goose`, 0 C++, 0 new `stdlib/` files).
namespace gfork_mem;

import std, binary, sim, vsimd, gfork_core, gfork_views, gfork_opt, gfork_pack.pac, gfork_pack.free_join;
import sketch;
import code_index;
import mem_store;

// Typed graph edge kinds (shared by Zettelkasten KG + `CP-184a` Program-as-Typed-Tables!).
const EDGE_LINK:   u8 = 1; // bi-temporal KG / memory link
const EDGE_CALL:   u8 = 2; // function call edge (`caller -> callee`)
const EDGE_FIELD:  u8 = 3; // field access edge
const EDGE_IMPORT: u8 = 4; // module import edge

struct RawGraphEdge {
    src:    u32 = 0,
    dst:    u32 = 0,
    weight: f32 = 1.0,
    kind:   u8  = EDGE_LINK,
}

// Flat CSR graph (zero nested `root struct`s) backing BOTH 10-iter Sparse PPR AND `<50 us` `CP-184a` queries!
root struct MemGraph {
    n_nodes:     i32 = 0,
    node_trust:  u8[>..] = [],
    node_cone:   u16[>..] = [], // module/package cone ID (`0=stdlib`, `1..N=packages`, `CP-184a`)
    node_eff:    u32[>..] = [], // full 13-bit Axiom A3 effect mask (`CP-184a`)
    raw_edges:   RawGraphEdge[>..] = [],
    // CSR adjacency (`offs[u]..offs[u+1]`) + Reverse CSR (`rev_offs[v]..rev_offs[v+1]`)
    offs:        i32[>..] = [],
    nbrs:        u32[>..] = [],
    weights:     f32[>..] = [],
    edge_kinds:  u8[>..] = [],
    rev_offs:    i32[>..] = [],
    rev_kinds:   u8[>..] = [],
    built:       bool = false,
    firewall_blocked: i64 = 0, // count of UntrustedTool -> Trusted edges zeroed by trust firewall
}

fn graph_init(g: MemGraph&, n_nodes: i64) {
    g.n_nodes = n_nodes as! i32;
    g.node_trust.clear(); g.node_trust.resize(n_nodes, 2); // default UserAuthored
    g.node_cone.clear();  g.node_cone.resize(n_nodes, 0);
    g.node_eff.clear();   g.node_eff.resize(n_nodes, 0);
    g.raw_edges.clear();
    g.offs.clear(); g.nbrs.clear(); g.weights.clear(); g.edge_kinds.clear();
    g.rev_offs.clear(); g.rev_kinds.clear();
    g.built = false;
    g.firewall_blocked = 0;
}

fn graph_set_node_meta(g: MemGraph&, u: u32, trust: TrustTier, cone_id: u16 = 0, eff_mask: u32 = 0) {
    let ui = u as i64;
    if ui < 0 { return; }
    if ui >= g.n_nodes {
        let nn = ui + 1;
        g.n_nodes = nn as! i32;
        g.node_trust.resize(nn, 2);
        g.node_cone.resize(nn, 0);
        g.node_eff.resize(nn, 0);
    }
    g.node_trust[ui] = trust_rank(trust) as! u8;
    g.node_cone[ui] = cone_id;
    g.node_eff[ui] = eff_mask;
}

pure inline fn is_finite_f32(x: f32) -> bool { return x == x && (x * 0.0 == 0.0); }
pure inline fn is_finite_f64(x: f64) -> bool { return x == x && (x * 0.0 == 0.0); }

fn graph_add_edge(g: MemGraph&, src: u32, dst: u32, weight: f32 = 1.0, kind: u8 = EDGE_LINK) {
    if !is_finite_f32(weight) || weight <= 0.0 { return; }
    let mx = max(src as i64, dst) + 1;
    if mx > g.n_nodes {
        g.n_nodes = mx as! i32;
        g.node_trust.resize(mx, 2);
        g.node_cone.resize(mx, 0);
        g.node_eff.resize(mx, 0);
    }
    g.raw_edges.push(RawGraphEdge { src: src, dst: dst, weight: weight, kind: kind });
    g.built = false;
}

// Compiles CSR adjacency with **OWASP ASI06 One-Way CSR PPR Trust Firewall**:
// Any outgoing edge from an `UntrustedTool` (`trust == 0`) node to a trusted (`trust > 0`) node
// is forced to strictly `0.0` weight (eliminating hub-injection PageRank hijacks!).
fn graph_build_csr(g: MemGraph&) {
    let n = g.n_nodes as i64;
    g.offs.clear();
    g.offs.resize(n + 1, 0);
    g.firewall_blocked = 0;
    for e in g.raw_edges {
        if e.src < n && e.dst < n {
            g.offs[(e.src as i64) + 1] += 1;
        }
    }
    for i in 0..n { g.offs[i + 1] += g.offs[i]; }
    let m = g.offs[n] as i64;
    g.nbrs.clear(); g.nbrs.resize(m, 0);
    g.weights.clear(); g.weights.resize(m, 0.0);
    g.edge_kinds.clear(); g.edge_kinds.resize(m, 0);
    var cur: i32[>..] = [];
    cur.resize(n, 0);
    for i in 0..n { cur[i] = g.offs[i]; }
    for e in g.raw_edges {
        let u = e.src as i64;
        let v = e.dst as i64;
        if u >= n || v >= n { continue; }
        let pos = cur[u] as i64;
        cur[u] += 1;
        g.nbrs[pos] = e.dst;
        g.edge_kinds[pos] = e.kind;
        // ONE-WAY TRUST FIREWALL: `UntrustedTool` (`0`) -> trusted (`> 0`) has strictly `0.0` outgoing weight!
        if g.node_trust[u] == 0 && g.node_trust[v] > 0 {
            g.weights[pos] = 0.0;
            g.firewall_blocked += 1;
        } else {
            g.weights[pos] = e.weight;
        }
    }
    // Build Reverse CSR for O(in_deg) stale-delta fan-out!
    g.rev_offs.clear();
    g.rev_offs.resize(n + 1, 0);
    for e in g.raw_edges {
        if e.src < n && e.dst < n { g.rev_offs[(e.dst as i64) + 1] += 1; }
    }
    for i in 0..n { g.rev_offs[i + 1] += g.rev_offs[i]; }
    let rm = g.rev_offs[n] as i64;
    g.rev_kinds.clear(); g.rev_kinds.resize(rm, 0);
    for i in 0..n { cur[i] = g.rev_offs[i]; }
    for e in g.raw_edges {
        let u = e.src as i64;
        let v = e.dst as i64;
        if u >= n || v >= n { continue; }
        let pos = cur[v] as i64;
        cur[v] += 1;
        g.rev_kinds[pos] = e.kind;
    }
    g.built = true;
}

// 10-iteration CSR Sparse Personalized PageRank (`<0.15 ms`, alpha = 0.15) respecting the
// One-Way Trust Firewall (`UntrustedTool` seeds/edges CANNOT push rank into trusted subgraphs!).
fn ppr_run(g: const MemGraph&, seeds: const u32[:], seed_weights: const f32[:],
           out_scores: f32[>..]&, iters: i64 = 10, alpha: f32 = 0.15) {
    let n = g.n_nodes as i64;
    out_scores.clear();
    if n <= 0 || !g.built || iters <= 0 || !is_finite_f32(alpha) || alpha <= 0.0 || alpha > 1.0 { return; }
    out_scores.resize(n, 0.0);

    var tele: f32[>..] = [];
    tele.resize(n, 0.0);
    var ssum: f64 = 0.0;
    let ns = min(seeds.len, seed_weights.len);
    for i in 0..ns {
        let u = seeds[i] as i64;
        let w = seed_weights[i];
        if u >= 0 && u < n && is_finite_f32(w) && w > 0.0 {
            tele[u] += w;
            ssum += w;
        }
    }
    if ssum <= 0.0 { return; }
    let inv_s = (1.0 / ssum) as f32;
    for i in 0..n {
        tele[i] *= inv_s;
        out_scores[i] = tele[i];
    }

    // Precompute outgoing normalized weight sum per node (firewalled edges contribute 0.0!).
    var deg_w: f32[>..] = [];
    deg_w.resize(n, 0.0);
    for u in 0..n {
        let s0 = g.offs[u] as i64;
        let s1 = g.offs[u + 1] as i64;
        var sum_w: f32 = 0.0;
        for ei in s0..s1 { sum_w += g.weights[ei]; }
        deg_w[u] = sum_w;
    }

    var next_s: f32[>..] = [];
    next_s.resize(n, 0.0);
    let one_minus_a: f32 = 1.0 - alpha;

    for _ in 0..iters {
        for i in 0..n { next_s[i] = alpha * tele[i]; }
        for u in 0..n {
            let ru = out_scores[u];
            if ru <= 1e-9 { continue; }
            let dw = deg_w[u];
            if dw <= 0.0 {
                // Dangling node mass stays on self/teleport
                next_s[u] += one_minus_a * ru;
                continue;
            }
            let scale = (one_minus_a * ru) / dw;
            let s0 = g.offs[u] as i64;
            let s1 = g.offs[u + 1] as i64;
            let u_untrusted = g.node_trust[u] == 0;
            for ei in s0..s1 {
                let w = g.weights[ei];
                if w <= 0.0 { continue; }
                let v = g.nbrs[ei] as i64;
                // Belt-and-suspenders runtime enforcement of One-Way Trust Firewall!
                if u_untrusted && g.node_trust[v] > 0 { continue; }
                next_s[v] += scale * w;
            }
        }
        for i in 0..n { out_scores[i] = next_s[i]; }
    }
}

// ---- Minimum-Entropy Budgeted Retrieval (`BwkRouter` + `CrcCalibrator` + Submodular Token Packer) ----
struct ZoomPick {
    node_id:    u32 = 0,
    zoom_level: u8  = ZOOM_L1_SUMMARY,
    tok_est:    u16 = 0,
    score:      f64 = 0.0,
}

// Greedy submodular token-budgeted zoom packer:
//   - Strictly enforces `sum(tok_est) <= budget_tok`
//   - Strictly verifies Layer-3a grounding & tenant ACL (`mem_verify_grounded`) -> `0%` fabrication!
//   - Applies submodular diversity discount against already-picked `Sketch256` sidecars
//   - Escalates highest-scoring items to `ZOOM_L2_DETAIL` when residual token budget allows!
fn pack_zoom_budget(st: const MemStore&, caller_tenant: u32,
                    ranked_ids: const u32[:], ranked_scores: const f64[:],
                    budget_tok: i64, min_trust: TrustTier,
                    out_picks: ZoomPick[>..]&) -> i64 {
    out_picks.clear();
    if budget_tok <= 0 { return 0; }
    let min_t = trust_rank(min_trust);
    let m = min(ranked_ids.len, ranked_scores.len);
    var used_tok: i64 = 0;
    var picked_sk: Sketch256[>..] = [];
    var picked_nids: u32[>..] = [];
    var picked_mask: u8[>..] = [];
    picked_mask.resize(m, 0);

    // Greedy submodular selection loop
    for _ in 0..m {
        var best_idx: i64 = -1;
        var best_gain: f64 = 0.0;
        var best_level: u8 = ZOOM_L1_SUMMARY;
        var best_tok: i64 = 0;

        for i in 0..m {
            if picked_mask[i] != 0 { continue; }
            let sc_in = ranked_scores[i];
            if !is_finite_f64(sc_in) || sc_in <= 0.0 { continue; }
            let nid = ranked_ids[i];
            let nidx = nid as i64;
            if nidx < 0 || nidx >= st.spans.len { continue; }
            var dup_nid = false;
            for pn in picked_nids { if pn == nid { dup_nid = true; break; } }
            if dup_nid { continue; }
            let sp = st.spans[nidx];
            if sp.trust < min_t || (sp.flags & MEM_FLAG_STALE_AST) != 0 || sp.valid_to_lsn != 0 { continue; }
            // Layer-3a deterministic grounding + tenant ACL check!
            if !mem_verify_grounded(st, caller_tenant, nid, 0, max(1, st.chunk_lens[nidx])) {
                continue;
            }
            let l1_tok = max(1, sp.tok_est as i64);
            let l0_tok = max(1, mem_estimate_tokens(st.l0_lens[nidx]) as i64);
            var lvl: u8 = ZOOM_L1_SUMMARY;
            var need_tok = l1_tok;
            if used_tok + l1_tok > budget_tok {
                if used_tok + l0_tok <= budget_tok {
                    lvl = ZOOM_L0_TITLE;
                    need_tok = l0_tok;
                } else {
                    continue;
                }
            }
            // Submodular redundancy discount via 4-op `Sketch256` Hamming distance!
            var min_hd: i64 = 256;
            for psk in picked_sk {
                let hd = sketch256_hamming(psk, st.sketches[nidx]);
                if hd < min_hd { min_hd = hd; }
            }
            let div_factor: f64 = if picked_sk.len == 0 { 1.0 }
                                  else if min_hd <= 16 { 0.15 }
                                  else if min_hd <= 40 { 0.55 }
                                  else { 1.0 };
            let lvl_mult: f64 = if lvl == ZOOM_L1_SUMMARY { 1.0 } else { 0.65 };
            let gain = (sc_in * div_factor * lvl_mult) / need_tok;
            if gain > best_gain {
                best_gain = gain;
                best_idx = i;
                best_level = lvl;
                best_tok = need_tok;
            }
        }
        if best_idx < 0 { break; }
        picked_mask[best_idx] = 1;
        let nid = ranked_ids[best_idx];
        used_tok += best_tok;
        picked_nids.push(nid);
        picked_sk.push(st.sketches[nid]);
        out_picks.push(ZoomPick {
            node_id: nid, zoom_level: best_level, tok_est: best_tok as! u16, score: ranked_scores[best_idx],
        });
    }
    // Escalate highest-scoring L1 picks to `ZOOM_L2_DETAIL` when residual token budget allows!
    for i in 0..out_picks.len {
        if out_picks[i].zoom_level == ZOOM_L1_SUMMARY {
            let nidx = out_picks[i].node_id as i64;
            let l2_tok = max(1, mem_estimate_tokens(st.chunk_lens[nidx]) as i64);
            let cur_tok = out_picks[i].tok_est as i64;
            if l2_tok > cur_tok && used_tok + (l2_tok - cur_tok) <= budget_tok {
                used_tok += l2_tok - cur_tok;
                out_picks[i].zoom_level = ZOOM_L2_DETAIL;
                out_picks[i].tok_est = l2_tok as! u16;
            }
        }
    }
    return used_tok;
}

// `53A-SPILL-GUARD`: Exact evicted-ID (`gfork_pack::Pac`, 0% FPR) + 144 B `SymbolSpillBloom` report.
struct PackSpillReport {
    evicted_total:     i64              = 0,
    evicted_essential: i64              = 0,
    spill_bloom:       SymbolSpillBloom = SymbolSpillBloom {},
}

fn pack_zoom_budget_checked(st: const MemStore&, caller_tenant: u32,
                            ranked_ids: const u32[:], ranked_scores: const f64[:],
                            budget_tok: i64, min_trust: TrustTier,
                            out_picks: ZoomPick[>..]&, evicted_ids: pac::Pac&,
                            spill: PackSpillReport&) -> i64 {
    spill.evicted_total = 0;
    spill.evicted_essential = 0;
    pac::pac_clear(evicted_ids);
    spill.spill_bloom = SymbolSpillBloom {};
    let used_tok = pack_zoom_budget(st, caller_tenant, ranked_ids, ranked_scores, budget_tok, min_trust, out_picks);
    let min_t = trust_rank(min_trust);
    let m = min(ranked_ids.len, ranked_scores.len);
    for i in 0..m {
        let sc = ranked_scores[i];
        if !is_finite_f64(sc) || sc <= 0.0 { continue; }
        let nid = ranked_ids[i];
        let nidx = nid as i64;
        if nidx < 0 || nidx >= st.spans.len { continue; }
        let sp = st.spans[nidx];
        if sp.trust < min_t || (sp.flags & MEM_FLAG_STALE_AST) != 0 || sp.valid_to_lsn != 0 { continue; }
        if !mem_verify_grounded(st, caller_tenant, nid, 0, max(1, st.chunk_lens[nidx])) { continue; }
        var picked = false;
        for pk in out_picks { if pk.node_id == nid { picked = true; break; } }
        if !picked {
            if pac::pac_insert(evicted_ids, nid) {
                spill.evicted_total += 1;
                if (sp.flags & MEM_FLAG_ESSENTIAL) != 0 { spill.evicted_essential += 1; }
                spill_bloom_insert(spill.spill_bloom, mem_node_l0(st, nid));
            }
        }
    }
    return used_tok;
}

// 4-arm retrieval router wrapping `gfork_opt::BwkRouter` (`<1 us`) + `gfork_opt::CrcCalibrator`!
const ARM_LEXICAL:      i64 = 0;
const ARM_LEX_1HOP:     i64 = 1;
const ARM_PPR_10:       i64 = 2;
const ARM_PPR_ZOOM_RAW: i64 = 3;

fn mem_router_init(r: gfork_opt::BwkRouter&, cal: gfork_opt::CrcCalibrator&, token_budget: f64 = 4096.0) -> bool {
    let budgets: f64[1] = [token_budget];
    gfork_opt::bwk_init(r, 4, 1, ARM_LEXICAL, budgets[..], 100, 0.1);
    let grid: f64[5] = [0.1, 0.25, 0.4, 0.6, 0.8];
    return gfork_opt::crc_init(cal, 0.10, 1.0, grid[..]);
}

// ---- `CP-184a`: Program-as-Typed-Tables & `O(Δ)` DBSP `#view` Architectural Invariants ----
// Maintains reactive `O(Δ)` counts over `gfork_views::ScalarViewState` + `GroupViewState`:
//   1. `cross_cone_edges`: forbidden `stdlib (cone 0) -> packages (cone > 0)` or cross-cone edges
//   2. `effect_leak_edges`: `pure`/`checkfree` calling `Alloc | Blocking`, or non-scrubbed reaching `#secret | #pii`
//   3. `stale_ast_fanout`: transitive caller/memory fan-out on `ast_hash` flip
root struct ArchInvariantView {
    cross_cone:     gfork_views::ScalarViewState = gfork_views::ScalarViewState {},
    effect_leaks:   gfork_views::ScalarViewState = gfork_views::ScalarViewState {},
    stale_fanout:   gfork_views::ScalarViewState = gfork_views::ScalarViewState {},
    cone_deg:       gfork_views::GroupViewState  = gfork_views::GroupViewState {},
}

fn arch_view_reset(v: ArchInvariantView&) {
    gfork_views::scalar_reset(v.cross_cone);
    gfork_views::scalar_reset(v.effect_leaks);
    gfork_views::scalar_reset(v.stale_fanout);
    gfork_views::group_reset(v.cone_deg);
}

pure fn edge_is_cross_cone_violation(src_cone: u16, dst_cone: u16, kind: u8) -> bool {
    if kind != EDGE_IMPORT && kind != EDGE_CALL { return false; }
    // `stdlib` (cone 0) MUST NEVER depend on `packages` (cone > 0)!
    return src_cone == 0 && dst_cone > 0;
}

pure fn edge_is_effect_leak(src_eff: u32, dst_eff: u32, kind: u8) -> bool {
    if kind != EDGE_CALL && kind != EDGE_FIELD { return false; }
    let pure_leak = ((src_eff & (EFF_PURE | EFF_CHECKFREE)) != 0) &&
                    ((dst_eff & (EFF_ALLOC | EFF_BLOCKING | EFF_PANIC)) != 0);
    let sec_leak  = ((src_eff & EFF_IO) != 0) && ((dst_eff & (EFF_SECRET | EFF_PII)) != 0);
    return pure_leak || sec_leak;
}

// `O(1)` Abelian DBSP delta (`sign = +1` on edge insert, `-1` on edge retract — exact delete inverse!).
fn arch_view_apply_edge_delta(v: ArchInvariantView&, g: const MemGraph&,
                              src: u32, dst: u32, kind: u8, sign: i64, lsn: u64 = 0) {
    let u = src as i64;
    let w = dst as i64;
    if u < 0 || u >= g.n_nodes || w < 0 || w >= g.n_nodes { return; }
    if edge_is_cross_cone_violation(g.node_cone[u], g.node_cone[w], kind) {
        gfork_views::scalar_apply_delta(v.cross_cone, sign, sign, lsn);
    }
    if edge_is_effect_leak(g.node_eff[u], g.node_eff[w], kind) {
        gfork_views::scalar_apply_delta(v.effect_leaks, sign, sign, lsn);
    }
    gfork_views::group_apply_delta(v.cone_deg, g.node_cone[u], sign, 1 * sign, lsn);
}

// `O(Δ)` stale-AST fan-out update (`sign = +1` when node `u` flips stale, `-1` when re-verified clean).
// `53C-GRAPH-JTMS-V3`: Uses Reverse CSR (`O(in_deg)`) whenever `g.built == true`!
fn arch_view_apply_stale_delta(v: ArchInvariantView&, g: const MemGraph&,
                               mutated_node: u32, sign: i64, lsn: u64 = 0) -> i64 {
    let target = mutated_node as i64;
    if target < 0 || target >= g.n_nodes { return 0; }
    var impacted: i64 = 0;
    if g.built && target + 1 < g.rev_offs.len {
        let s0 = g.rev_offs[target] as i64;
        let s1 = g.rev_offs[target + 1] as i64;
        for ei in s0..s1 {
            let k = g.rev_kinds[ei];
            if k == EDGE_CALL || k == EDGE_LINK { impacted += 1; }
        }
    } else {
        for e in g.raw_edges {
            if e.dst == target && (e.kind == EDGE_CALL || e.kind == EDGE_LINK) {
                impacted += 1;
            }
        }
    }
    if impacted > 0 {
        gfork_views::scalar_apply_delta(v.stale_fanout, sign * impacted, sign * impacted, lsn);
    }
    return impacted;
}

// Full rebuild oracle (for verifying 1:1 DBSP incremental == full rebuild equivalence!).
fn arch_view_rebuild(v: ArchInvariantView&, g: const MemGraph&) {
    arch_view_reset(v);
    for e in g.raw_edges {
        arch_view_apply_edge_delta(v, g, e.src, e.dst, e.kind, 1, 0);
    }
}

// `<50 us` multi-hop CodeQL-class CSR reachability query (`CP-184a`, 0 SQL/BQL DSL!):
// Finds all source nodes matching `src_eff_req` that can reach any sink matching `sink_eff_req`
// within `max_hops` edges over `g`'s CSR (e.g., transitive `pure -> ... -> Alloc` or `IO -> ... -> #secret`).
fn arch_query_transitive_leaks(g: const MemGraph&, src_eff_req: u32, sink_eff_req: u32,
                               max_hops: i64, out_pairs: u64[>..]&) -> i64 {
    out_pairs.clear();
    let n = g.n_nodes as i64;
    if n <= 0 || !g.built || max_hops <= 0 { return 0; }
    var vis: i32[>..] = [];
    vis.resize(n, -1);
    var q_node: i32[>..] = [];
    var q_hop:  i32[>..] = [];

    for s in 0..n {
        if (g.node_eff[s] & src_eff_req) == 0 { continue; }
        q_node.clear(); q_hop.clear();
        q_node.push(s as! i32);
        q_hop.push(0);
        vis[s] = s as! i32;
        var qi: i64 = 0;
        while qi < q_node.len {
            let u = q_node[qi] as i64;
            let h = q_hop[qi] as i64;
            qi += 1;
            if h >= max_hops { continue; }
            let e0 = g.offs[u] as i64;
            let e1 = g.offs[u + 1] as i64;
            for ei in e0..e1 {
                let ek = g.edge_kinds[ei];
                if ek != EDGE_CALL && ek != EDGE_FIELD && ek != EDGE_IMPORT { continue; }
                let v = g.nbrs[ei] as i64;
                if vis[v] == (s as! i32) { continue; }
                vis[v] = s as! i32;
                if (g.node_eff[v] & sink_eff_req) != 0 {
                    out_pairs.push(((s as! u64) << 32) | (v as! u64));
                }
                if h + 1 < max_hops {
                    q_node.push(v as! i32);
                    q_hop.push((h + 1) as! i32);
                }
            }
        }
    }
    return out_pairs.len;
}

// ============================================================================
// Stage 52B (`CP-207a`, `C2`): Durable `PropGraph` over `GforkCore` (`MEM_TBL_EDGES=2`),
// Cold Label-Sorted Dual-CSR + Hot Delta + `AtomicSnap` MVCC + AVX2 Bit-Matrix +
// Live `Dual-CSR ⊕ Hot Delta` WCOJ (`free_join`) + `graph_khop_pac` GraphRAG!
// ============================================================================

struct PropEdge {
    src:   u32 = 0,
    dst:   u32 = 0,
    label: u16 = 0,
    del:   bool = false,
}

struct PropGraphSnap {
    gen:      u64 = 0,
    n_nodes:  i64 = 0,
    n_edges:  i64 = 0,
    read_lsn: u64 = 0,
}

root struct PropGraph {
    n_nodes:      i64                       = 0,
    // Cold Immutable Label-Sorted Dual-CSR (Forward & Reverse adjacency)
    fwd_offs:     i64[>..]                  = [],
    fwd_dsts:     u32[>..]                  = [],
    fwd_labels:   u16[>..]                  = [],
    rev_offs:     i64[>..]                  = [],
    rev_srcs:     u32[>..]                  = [],
    rev_labels:   u16[>..]                  = [],
    // Hot Delta buffer (`del == true` tombstones Cold edges; folded on `prop_graph_compact_cold`)
    hot_edges:    PropEdge[>..]             = [],
    // `53C-GRAPH-JTMS-V3`: SWI-JITI demand hot-delta index (chronological per-vertex linked chains built at >=16 hot edges!)
    hot_fwd_head: i32[>..]                  = [],
    hot_fwd_tail: i32[>..]                  = [],
    hot_fwd_next: i32[>..]                  = [],
    hot_rev_head: i32[>..]                  = [],
    hot_rev_tail: i32[>..]                  = [],
    hot_rev_next: i32[>..]                  = [],
    hot_idx_built: bool                     = false,
    snap:         AtomicSnap<PropGraphSnap> = AtomicSnap<PropGraphSnap> { .. },
}

fn prop_graph_clear_hot_idx(pg: PropGraph&) {
    pg.hot_fwd_head.clear(); pg.hot_fwd_tail.clear(); pg.hot_fwd_next.clear();
    pg.hot_rev_head.clear(); pg.hot_rev_tail.clear(); pg.hot_rev_next.clear();
    pg.hot_idx_built = false;
}

fn prop_graph_init(pg: PropGraph&, n_nodes: i64) {
    pg.n_nodes = max(0, n_nodes);
    pg.fwd_offs.clear(); pg.fwd_offs.resize(pg.n_nodes + 1, 0);
    pg.fwd_dsts.clear(); pg.fwd_labels.clear();
    pg.rev_offs.clear(); pg.rev_offs.resize(pg.n_nodes + 1, 0);
    pg.rev_srcs.clear(); pg.rev_labels.clear();
    pg.hot_edges.clear();
    prop_graph_clear_hot_idx(pg);
    pg.snap = atomic_snap_init(PropGraphSnap { gen: 1, n_nodes: pg.n_nodes, n_edges: 0, read_lsn: 0 });
}

fn prop_graph_hot_idx_append(pg: PropGraph&, eidx: i64, src: u32, dst: u32) {
    let ui = src as i64;
    let vi = dst as i64;
    let ei32 = eidx as! i32;
    pg.hot_fwd_next.push(-1);
    if pg.hot_fwd_tail[ui] < 0 {
        pg.hot_fwd_head[ui] = ei32;
    } else {
        pg.hot_fwd_next[pg.hot_fwd_tail[ui] as i64] = ei32;
    }
    pg.hot_fwd_tail[ui] = ei32;
    pg.hot_rev_next.push(-1);
    if pg.hot_rev_tail[vi] < 0 {
        pg.hot_rev_head[vi] = ei32;
    } else {
        pg.hot_rev_next[pg.hot_rev_tail[vi] as i64] = ei32;
    }
    pg.hot_rev_tail[vi] = ei32;
}

fn prop_edge_key(src: u32, label: u16, dst: u32, out: u8[>..]&) {
    out.clear();
    out.append("pe:");
    binary::write_u32be(out, src);
    binary::write_u16be(out, label);
    binary::write_u32be(out, dst);
}

fn prop_graph_apply_mem(pg: PropGraph&, src: u32, dst: u32, label: u16, is_del: bool, lsn: u64) {
    let mx = max(src as i64, dst) + 1;
    if mx > pg.n_nodes {
        let last_f = if pg.fwd_offs.len > 0 { pg.fwd_offs[pg.fwd_offs.len - 1] } else { 0 };
        let last_r = if pg.rev_offs.len > 0 { pg.rev_offs[pg.rev_offs.len - 1] } else { 0 };
        pg.n_nodes = mx;
        pg.fwd_offs.resize(mx + 1, last_f);
        pg.rev_offs.resize(mx + 1, last_r);
        if pg.hot_idx_built {
            pg.hot_fwd_head.resize(mx, -1);
            pg.hot_fwd_tail.resize(mx, -1);
            pg.hot_rev_head.resize(mx, -1);
            pg.hot_rev_tail.resize(mx, -1);
        }
    }
    let eidx = pg.hot_edges.len;
    pg.hot_edges.push(PropEdge { src: src, dst: dst, label: label, del: is_del });
    if pg.hot_idx_built {
        prop_graph_hot_idx_append(pg, eidx, src, dst);
    } else if pg.hot_edges.len >= 16 {
        pg.hot_fwd_head.clear(); pg.hot_fwd_head.resize(pg.n_nodes, -1);
        pg.hot_fwd_tail.clear(); pg.hot_fwd_tail.resize(pg.n_nodes, -1);
        pg.hot_rev_head.clear(); pg.hot_rev_head.resize(pg.n_nodes, -1);
        pg.hot_rev_tail.clear(); pg.hot_rev_tail.resize(pg.n_nodes, -1);
        pg.hot_fwd_next.clear();
        pg.hot_rev_next.clear();
        for hi in 0..pg.hot_edges.len {
            let he = pg.hot_edges[hi];
            prop_graph_hot_idx_append(pg, hi, he.src, he.dst);
        }
        pg.hot_idx_built = true;
    }
    let cur = atomic_snap_read(pg.snap);
    let _ = atomic_snap_publish(pg.snap, PropGraphSnap {
        gen:      cur.gen + 1,
        n_nodes:  pg.n_nodes,
        n_edges:  pg.fwd_dsts.len + pg.hot_edges.len,
        read_lsn: max(cur.read_lsn, lsn),
    });
}

// Durable WAL edge insert/delete into `GforkCore` `MEM_TBL_EDGES = 2` + Hot Delta!
fn prop_graph_put_edge<D>(pg: PropGraph&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          src: u32, dst: u32, label: u16 = 0) -> u64, bool {
    var k: u8[>..] = [];
    prop_edge_key(src, label, dst, k);
    let v: u8[1] = [1];
    let lsn, ok = gfork_core::put(core, dev, s, gfork_core::MEM_TBL_EDGES, k[..], v[..]);
    if !ok { return 0, false; }
    prop_graph_apply_mem(pg, src, dst, label, false, lsn);
    return lsn, true;
}

fn prop_graph_del_edge<D>(pg: PropGraph&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                          src: u32, dst: u32, label: u16 = 0) -> u64, bool {
    var k: u8[>..] = [];
    prop_edge_key(src, label, dst, k);
    let lsn, ok = gfork_core::del(core, dev, s, gfork_core::MEM_TBL_EDGES, k[..]);
    if !ok { return 0, false; }
    prop_graph_apply_mem(pg, src, dst, label, true, lsn);
    return lsn, true;
}

// Binary-search exact `[r0, r1)` range for `lbl` inside a label-sorted Cold CSR row `[s0, s1)`.
pure fn cold_label_range(labels: const u16[:], s0: i64, s1: i64, lbl: u16) -> i64, i64 {
    if s0 >= s1 || s0 < 0 || s1 > labels.len { return s0, s0; }
    var lo = s0;
    var hi = s1;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if labels[mid] < lbl { lo = mid + 1; } else { hi = mid; }
    }
    let r0 = lo;
    hi = s1;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if labels[mid] <= lbl { lo = mid + 1; } else { hi = mid; }
    }
    return r0, lo;
}

pure fn sorted_u32_contains(xs: const u32[:], target: u32) -> bool {
    var lo: i64 = 0;
    var hi: i64 = xs.len - 1;
    while lo <= hi {
        let mid = lo + ((hi - lo) >> 1);
        let v = xs[mid];
        if v == target { return true; }
        if v < target { lo = mid + 1; } else { hi = mid - 1; }
    }
    return false;
}

// Live `Dual-CSR ⊕ Hot Delta` forward neighbor list for `(u, label_filter)` (`label_filter < 0` = all labels).
// `53C-GRAPH-JTMS-V3`: Cold-CSR zero-sort fast path (`hot_edges.len == 0`) + SWI-JITI demand hot-index walk!
fn prop_graph_live_fwd(pg: const PropGraph&, u: u32, label_filter: i64, out_dsts: u32[>..]&) {
    out_dsts.clear();
    let ui = u as i64;
    if ui < 0 || ui >= pg.n_nodes || label_filter > 65535 { return; }
    // Cold-CSR zero-sort fast path: Cold CSR is already sorted & deduplicated by `(label, dst)`!
    if pg.hot_edges.len == 0 && label_filter >= 0 && ui + 1 < pg.fwd_offs.len {
        let r0, r1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[ui], pg.fwd_offs[ui + 1], label_filter as! u16);
        if r1 > r0 { out_dsts.append(pg.fwd_dsts[r0..r1]); }
        return;
    }
    var p_nbr: u32[>..] = [];
    var p_lbl: u16[>..] = [];
    if ui + 1 < pg.fwd_offs.len {
        let s0 = pg.fwd_offs[ui];
        let s1 = pg.fwd_offs[ui + 1];
        if label_filter >= 0 {
            let r0, r1 = cold_label_range(pg.fwd_labels[..], s0, s1, label_filter as! u16);
            for ei in r0..r1 {
                p_nbr.push(pg.fwd_dsts[ei]);
                p_lbl.push(pg.fwd_labels[ei]);
            }
        } else {
            for ei in s0..s1 {
                p_nbr.push(pg.fwd_dsts[ei]);
                p_lbl.push(pg.fwd_labels[ei]);
            }
        }
    }
    fn apply_hot_fwd(he: PropEdge, label_filter: i64, p_nbr: u32[>..]&, p_lbl: u16[>..]&) {
        if label_filter >= 0 && he.label != label_filter { return; }
        if !he.del {
            var dup = false;
            for i in 0..p_nbr.len {
                if p_nbr[i] == he.dst && p_lbl[i] == he.label { dup = true; break; }
            }
            if !dup { p_nbr.push(he.dst); p_lbl.push(he.label); }
        } else {
            var w: i64 = 0;
            for i in 0..p_nbr.len {
                if !(p_nbr[i] == he.dst && p_lbl[i] == he.label) {
                    p_nbr[w] = p_nbr[i];
                    p_lbl[w] = p_lbl[i];
                    w += 1;
                }
            }
            p_nbr.resize(w, 0);
            p_lbl.resize(w, 0);
        }
    }
    if pg.hot_idx_built && ui < pg.hot_fwd_head.len {
        var hi: i64 = pg.hot_fwd_head[ui];
        while hi >= 0 {
            apply_hot_fwd(pg.hot_edges[hi], label_filter, p_nbr, p_lbl);
            hi = pg.hot_fwd_next[hi];
        }
    } else {
        for he in pg.hot_edges {
            if he.src != u { continue; }
            apply_hot_fwd(he, label_filter, p_nbr, p_lbl);
        }
    }
    for x in p_nbr { out_dsts.push(x); }
    if out_dsts.len > 1 {
        sort(out_dsts[..]) { a, b => a < b };
        var w: i64 = 1;
        for i in 1..out_dsts.len {
            if out_dsts[i] != out_dsts[w - 1] { out_dsts[w] = out_dsts[i]; w += 1; }
        }
        out_dsts.resize(w, 0);
    }
}

// Live `Dual-CSR ⊕ Hot Delta` reverse neighbor list for `(v, label_filter)`.
fn prop_graph_live_rev(pg: const PropGraph&, v: u32, label_filter: i64, out_srcs: u32[>..]&) {
    out_srcs.clear();
    let vi = v as i64;
    if vi < 0 || vi >= pg.n_nodes || label_filter > 65535 { return; }
    if pg.hot_edges.len == 0 && label_filter >= 0 && vi + 1 < pg.rev_offs.len {
        let r0, r1 = cold_label_range(pg.rev_labels[..], pg.rev_offs[vi], pg.rev_offs[vi + 1], label_filter as! u16);
        if r1 > r0 { out_srcs.append(pg.rev_srcs[r0..r1]); }
        return;
    }
    var p_nbr: u32[>..] = [];
    var p_lbl: u16[>..] = [];
    if vi + 1 < pg.rev_offs.len {
        let s0 = pg.rev_offs[vi];
        let s1 = pg.rev_offs[vi + 1];
        if label_filter >= 0 {
            let r0, r1 = cold_label_range(pg.rev_labels[..], s0, s1, label_filter as! u16);
            for ei in r0..r1 {
                p_nbr.push(pg.rev_srcs[ei]);
                p_lbl.push(pg.rev_labels[ei]);
            }
        } else {
            for ei in s0..s1 {
                p_nbr.push(pg.rev_srcs[ei]);
                p_lbl.push(pg.rev_labels[ei]);
            }
        }
    }
    fn apply_hot_rev(he: PropEdge, label_filter: i64, p_nbr: u32[>..]&, p_lbl: u16[>..]&) {
        if label_filter >= 0 && he.label != label_filter { return; }
        if !he.del {
            var dup = false;
            for i in 0..p_nbr.len {
                if p_nbr[i] == he.src && p_lbl[i] == he.label { dup = true; break; }
            }
            if !dup { p_nbr.push(he.src); p_lbl.push(he.label); }
        } else {
            var w: i64 = 0;
            for i in 0..p_nbr.len {
                if !(p_nbr[i] == he.src && p_lbl[i] == he.label) {
                    p_nbr[w] = p_nbr[i];
                    p_lbl[w] = p_lbl[i];
                    w += 1;
                }
            }
            p_nbr.resize(w, 0);
            p_lbl.resize(w, 0);
        }
    }
    if pg.hot_idx_built && vi < pg.hot_rev_head.len {
        var hi: i64 = pg.hot_rev_head[vi];
        while hi >= 0 {
            apply_hot_rev(pg.hot_edges[hi], label_filter, p_nbr, p_lbl);
            hi = pg.hot_rev_next[hi];
        }
    } else {
        for he in pg.hot_edges {
            if he.dst != v { continue; }
            apply_hot_rev(he, label_filter, p_nbr, p_lbl);
        }
    }
    for x in p_nbr { out_srcs.push(x); }
    if out_srcs.len > 1 {
        sort(out_srcs[..]) { a, b => a < b };
        var w: i64 = 1;
        for i in 1..out_srcs.len {
            if out_srcs[i] != out_srcs[w - 1] { out_srcs[w] = out_srcs[i]; w += 1; }
        }
        out_srcs.resize(w, 0);
    }
}

pure inline fn prop_edge_hash64(src: u32, dst: u32, label: u16) -> u64 {
    var x = ((src as u64) << 32) | dst;
    x ^= (label as u64) * 0x9E3779B97F4A7C15;
    x ^= x >> 33;
    x *= 0xFF51AFD7ED558CCD;
    x ^= x >> 33;
    return x;
}

// Folds Hot Delta into immutable label-sorted Cold Dual-CSR (Fwd + Rev) in O(E log d) and flips `AtomicSnap` MVCC!
fn prop_graph_compact_cold(pg: PropGraph&) {
    let n = pg.n_nodes;
    var live: PropEdge[>..] = [];
    var live_next: i32[>..] = [];
    var edge_map = dictionary<u64, i32> {};
    for u in 0..n {
        if u + 1 >= pg.fwd_offs.len { break; }
        for ei in pg.fwd_offs[u]..pg.fwd_offs[u + 1] {
            let e = PropEdge { src: u as! u32, dst: pg.fwd_dsts[ei], label: pg.fwd_labels[ei], del: false };
            let h = prop_edge_hash64(e.src, e.dst, e.label);
            let prev = ::get(edge_map, h);
            let idx = live.len as! i32;
            live.push(e);
            live_next.push(if prev != null { prev } else { -1 });
            let _ = edge_map.insert(h, idx);
        }
    }
    for he in pg.hot_edges {
        let h = prop_edge_hash64(he.src, he.dst, he.label);
        let head = ::get(edge_map, h);
        var found: i64 = -1;
        if head != null {
            var cur: i32 = head;
            while cur >= 0 {
                let ci = cur as i64;
                if live[ci].src == he.src && live[ci].dst == he.dst && live[ci].label == he.label {
                    found = ci; break;
                }
                cur = live_next[ci];
            }
        }
        if he.del {
            if found >= 0 { live[found].del = true; }
        } else if found >= 0 {
            live[found].del = false;
        } else {
            let idx = live.len as! i32;
            live.push(he);
            live_next.push(if head != null { head } else { -1 });
            let _ = edge_map.insert(h, idx);
        }
    }
    // Compact surviving live edges into sorted Fwd & Rev CSRs (sorted by `(label, nbr)` in O(d log d)!).
    var surv: PropEdge[>..] = [];
    for e in live { if !e.del { surv.push(e); } }

    // Forward CSR
    var fdeg: i64[>..] = []; fdeg.resize(n, 0);
    for e in surv { fdeg[e.src as i64] += 1; }
    pg.fwd_offs.clear();
    var acc: i64 = 0;
    for u in 0..n { pg.fwd_offs.push(acc); acc += fdeg[u]; }
    pg.fwd_offs.push(acc);
    var fpacked: u64[>..] = []; fpacked.resize(acc, 0);
    var fill: i64[>..] = [];
    for u in 0..n { fill.push(pg.fwd_offs[u]); }
    for e in surv {
        let u = e.src as i64;
        fpacked[fill[u]] = ((e.label as u64) << 32) | e.dst;
        fill[u] += 1;
    }
    pg.fwd_dsts.clear(); pg.fwd_dsts.resize(acc, 0);
    pg.fwd_labels.clear(); pg.fwd_labels.resize(acc, 0);
    for u in 0..n {
        let s0 = pg.fwd_offs[u];
        let s1 = pg.fwd_offs[u + 1];
        if s1 - s0 > 1 { sort(fpacked[s0..s1]) { a, b => a < b }; }
        for i in s0..s1 {
            pg.fwd_labels[i] = (fpacked[i] >> 32) as! u16;
            pg.fwd_dsts[i] = (fpacked[i] & 0xFFFFFFFF) as! u32;
        }
    }

    // Reverse CSR
    var rdeg: i64[>..] = []; rdeg.resize(n, 0);
    for e in surv { rdeg[e.dst as i64] += 1; }
    pg.rev_offs.clear();
    acc = 0;
    for v in 0..n { pg.rev_offs.push(acc); acc += rdeg[v]; }
    pg.rev_offs.push(acc);
    var rpacked: u64[>..] = []; rpacked.resize(acc, 0);
    fill.clear();
    for v in 0..n { fill.push(pg.rev_offs[v]); }
    for e in surv {
        let v = e.dst as i64;
        rpacked[fill[v]] = ((e.label as u64) << 32) | e.src;
        fill[v] += 1;
    }
    pg.rev_srcs.clear(); pg.rev_srcs.resize(acc, 0);
    pg.rev_labels.clear(); pg.rev_labels.resize(acc, 0);
    for v in 0..n {
        let s0 = pg.rev_offs[v];
        let s1 = pg.rev_offs[v + 1];
        if s1 - s0 > 1 { sort(rpacked[s0..s1]) { a, b => a < b }; }
        for i in s0..s1 {
            pg.rev_labels[i] = (rpacked[i] >> 32) as! u16;
            pg.rev_srcs[i] = (rpacked[i] & 0xFFFFFFFF) as! u32;
        }
    }

    pg.hot_edges.clear();
    prop_graph_clear_hot_idx(pg);
    let cur = atomic_snap_read(pg.snap);
    let _ = atomic_snap_publish(pg.snap, PropGraphSnap {
        gen:      cur.gen + 1,
        n_nodes:  pg.n_nodes,
        n_edges:  surv.len,
        read_lsn: cur.read_lsn,
    });
}

// Reconstructs durable `PropGraph` from `GforkCore` `MEM_TBL_EDGES = 2` (Cold -> Warm -> Hot + `OP_RANGE_DEL`)!
fn prop_graph_recover<D>(pg: PropGraph&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&) -> bool {
    prop_graph_init(pg, 0);
    var seg_raw: u8[>..] = [];
    var recs: gfork_core::KvRec[>..] = [];
    var seg_arena: u8[>..] = [];
    for seg in core.cold_segs {
        seg_raw.clear();
        let r = gfork_core::bio_read(dev, s, seg.disk_off as! i64, seg.disk_len, seg_raw);
        if r.status != storage_sim::IoStatus.Ok { return false; }
        if !gfork_core::decode_cold_segment(seg_raw[..], seg.digest, recs, seg_arena) { return false; }
        for rec in recs {
            if rec.table_id != gfork_core::MEM_TBL_EDGES || rec.k_len != 13 { continue; }
            let k = seg_arena[rec.k_off..rec.k_off + rec.k_len];
            if k[0..3] != "pe:" { continue; }
            let eff_del = rec.deleted || gfork_core::is_range_deleted(core, gfork_core::MEM_TBL_EDGES, k, rec.lsn);
            prop_graph_apply_mem(pg, binary::u32be(k, 3), binary::u32be(k, 9), binary::u16be(k, 7), eff_del, rec.lsn);
        }
    }
    for w in core.warm_log {
        if w.table_id != gfork_core::MEM_TBL_EDGES || w.k_len != 13 { continue; }
        let k = core.kv_arena[w.k_off..w.k_off + w.k_len];
        if k[0..3] != "pe:" { continue; }
        let eff_del = w.deleted || gfork_core::is_range_deleted(core, gfork_core::MEM_TBL_EDGES, k, w.lsn);
        prop_graph_apply_mem(pg, binary::u32be(k, 3), binary::u32be(k, 9), binary::u16be(k, 7), eff_del, w.lsn);
    }
    for n in core.hot_nodes {
        if !n.active || n.table_id != gfork_core::MEM_TBL_EDGES || n.k_len != 13 { continue; }
        let k = core.kv_arena[n.k_off..n.k_off + n.k_len];
        if k[0..3] != "pe:" { continue; }
        let eff_del = n.deleted || gfork_core::is_range_deleted(core, gfork_core::MEM_TBL_EDGES, k, n.lsn);
        prop_graph_apply_mem(pg, binary::u32be(k, 3), binary::u32be(k, 9), binary::u16be(k, 7), eff_del, n.lsn);
    }
    prop_graph_compact_cold(pg);
    return true;
}

// Live `Dual-CSR ⊕ Hot Delta` WCOJ Triangle Count feeding `gfork_pack.free_join::leapfrog_count2`!
// `53C-GRAPH-JTMS-V3`: Zero-alloc Cold-CSR direct slice fast path when `hot_edges.len == 0 && label_filter >= 0`!
fn prop_graph_triangle_count_wcoj(pg: const PropGraph&, label_filter: i64 = -1) -> i64 {
    let n = pg.n_nodes;
    if n < 3 || label_filter > 65535 { return 0; }
    if pg.hot_edges.len == 0 && label_filter >= 0 && pg.fwd_offs.len > n {
        let lbl = label_filter as! u16;
        var total_c: i64 = 0;
        for u in 0..n {
            if u >= 0xFFFFFFFF { continue; }
            let u0, u1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[u], pg.fwd_offs[u + 1], lbl);
            if u1 - u0 < 2 { continue; }
            let u_rel = free_join::gallop_lb_u32(pg.fwd_dsts[u0..u1], 0, (u + 1) as! u32);
            let u_hi = u0 + u_rel;
            if u1 - u_hi < 2 { continue; }
            let nu_s = pg.fwd_dsts[u_hi..u1];
            for ei in u_hi..u1 {
                let v = pg.fwd_dsts[ei] as i64;
                if v < 0 || v >= n || v >= 0xFFFFFFFF { continue; }
                let v0, v1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[v], pg.fwd_offs[v + 1], lbl);
                if v1 <= v0 { continue; }
                let v_rel = free_join::gallop_lb_u32(pg.fwd_dsts[v0..v1], 0, (v + 1) as! u32);
                let v_hi = v0 + v_rel;
                if v1 <= v_hi { continue; }
                total_c += free_join::leapfrog_count2(nu_s, pg.fwd_dsts[v_hi..v1]);
            }
        }
        return total_c;
    }
    var nu: u32[>..] = [];
    var nv: u32[>..] = [];
    var nu_hi: u32[>..] = [];
    var nv_hi: u32[>..] = [];
    var total: i64 = 0;
    for u in 0..n {
        prop_graph_live_fwd(pg, u as! u32, label_filter, nu);
        nu_hi.clear();
        for x in nu { if x > u { nu_hi.push(x); } }
        if nu_hi.len < 2 { continue; }
        for v in nu_hi {
            prop_graph_live_fwd(pg, v, label_filter, nv);
            nv_hi.clear();
            for y in nv { if y > v { nv_hi.push(y); } }
            if nv_hi.len == 0 { continue; }
            total += free_join::leapfrog_count2(nu_hi[..], nv_hi[..]);
        }
    }
    return total;
}

// `53C-GRAPH-JTMS-V3`: Real AVX2 `u64x4` Bit-Matrix boolean row-OR & frontier step (`EXP-DL3`: 7.76x > CSR!).
simd fn bitmat_or_row_u64x4(dst: u64[:], src: const u64[:], src_off: i64, stride: i64) {
    assert(stride >= 0 && (stride & 3) == 0 && dst.len >= stride && src_off >= 0 && src_off <= src.len - stride);
    var k: i64 = 0;
    while k < stride {
        vsimd::store_u64x4(dst, k, vsimd::load_u64x4(dst, k) | vsimd::load_u64x4(src, src_off + k));
        k += 4;
    }
}

simd fn bitmat_step_vis_u64x4(vis: u64[:], nxt: u64[:], cur: u64[:], stride: i64) -> bool {
    assert(stride >= 0 && (stride & 3) == 0 && vis.len >= stride && nxt.len >= stride && cur.len >= stride);
    let zero = vsimd::splat_u64x4(0);
    var any_v = zero;
    var k: i64 = 0;
    while k < stride {
        let vv = vsimd::load_u64x4(vis, k);
        let nv = vsimd::load_u64x4(nxt, k);
        let delta = nv & ~vv;
        vsimd::store_u64x4(vis, k, vv | delta);
        vsimd::store_u64x4(cur, k, delta);
        vsimd::store_u64x4(nxt, k, zero);
        any_v = any_v | delta;
        k += 4;
    }
    return (any_v.v[0] | any_v.v[1] | any_v.v[2] | any_v.v[3]) != 0;
}

// Reusable 32-byte-stride-aligned row-packed bit-matrix (`N <= 8192`, guarded against OOM!).
root struct PropGraphBitMat {
    n:      i64      = 0,
    stride: i64      = 0, // u64 words per row, padded to multiple of 4 for `vsimd::u64x4`
    rows:   u64[>..] = [],
}

fn prop_graph_build_bitmat(pg: const PropGraph&, label_filter: i64, bm: PropGraphBitMat&) -> bool {
    bm.n = 0; bm.stride = 0; bm.rows.clear();
    let n = pg.n_nodes;
    if n <= 0 || n > 8192 { return false; }
    let nw = (n + 63) >> 6;
    let stride = (nw + 3) & ~3;
    bm.n = n;
    bm.stride = stride;
    bm.rows.resize(n * stride, 0);
    if label_filter > 65535 { return true; }
    if pg.hot_edges.len == 0 && pg.fwd_offs.len > n {
        if label_filter >= 0 {
            let lbl = label_filter as! u16;
            for u in 0..n {
                let r0, r1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[u], pg.fwd_offs[u + 1], lbl);
                let roff = u * stride;
                for ei in r0..r1 {
                    let vi = pg.fwd_dsts[ei] as i64;
                    if vi >= 0 && vi < n { bm.rows[roff + (vi >> 6)] |= (1 as u64) << ((vi & 63) as! u64); }
                }
            }
        } else {
            for u in 0..n {
                let roff = u * stride;
                for ei in pg.fwd_offs[u]..pg.fwd_offs[u + 1] {
                    let vi = pg.fwd_dsts[ei] as i64;
                    if vi >= 0 && vi < n { bm.rows[roff + (vi >> 6)] |= (1 as u64) << ((vi & 63) as! u64); }
                }
            }
        }
        return true;
    }
    var nbrs: u32[>..] = [];
    for u in 0..n {
        prop_graph_live_fwd(pg, u as! u32, label_filter, nbrs);
        let roff = u * stride;
        for v in nbrs {
            let vi = v as i64;
            if vi >= 0 && vi < n { bm.rows[roff + (vi >> 6)] |= (1 as u64) << ((vi & 63) as! u64); }
        }
    }
    return true;
}

fn prop_graph_bitmat_khop_cached(bm: const PropGraphBitMat&, seeds: const u32[:],
                                 max_hops: i64, out_pac: pac::Pac&) {
    pac::pac_clear(out_pac);
    let n = bm.n;
    let stride = bm.stride;
    let nw = (n + 63) >> 6;
    if n <= 0 || stride <= 0 || stride < nw || (stride & 3) != 0 || bm.rows.len < n * stride || seeds.len == 0 { return; }
    var cur: u64[>..] = []; cur.resize(stride, 0);
    var nxt: u64[>..] = []; nxt.resize(stride, 0);
    var vis: u64[>..] = []; vis.resize(stride, 0);
    for sd in seeds {
        let si = sd as i64;
        if si >= 0 && si < n {
            let bit = (1 as u64) << ((si & 63) as! u64);
            cur[si >> 6] |= bit;
            vis[si >> 6] |= bit;
        }
    }
    for _ in 0..max_hops {
        for w in 0..nw {
            var bits_w = cur[w];
            while bits_w != 0 {
                let tz = ctz(bits_w);
                let u = (w << 6) + tz;
                bits_w &= bits_w - 1;
                if u < n { bitmat_or_row_u64x4(nxt[..], bm.rows[..], u * stride, stride); }
            }
        }
        if !bitmat_step_vis_u64x4(vis[..], nxt[..], cur[..], stride) { break; }
    }
    var out_ids: u32[>..] = [];
    for w in 0..nw {
        var bits_w = vis[w];
        while bits_w != 0 {
            let tz = ctz(bits_w);
            out_ids.push(((w << 6) + tz) as! u32);
            bits_w &= bits_w - 1;
        }
    }
    pac::pac_from_sorted(out_ids[..], out_pac);
}

// Real AVX2 `u64x4` Bit-Matrix boolean `k`-hop reachability (`N <= 4096`, `max_hops >= 2` -> row-OR AVX2;
// sparse / `N > 4096` -> Cold-CSR / demand-indexed frontier BFS with AVX2 `bitmat_step_vis_u64x4`!).
fn prop_graph_bitmat_khop(pg: const PropGraph&, seeds: const u32[:], max_hops: i64,
                          label_filter: i64, out_pac: pac::Pac&) {
    pac::pac_clear(out_pac);
    let n = pg.n_nodes;
    if n <= 0 || seeds.len == 0 { return; }
    if label_filter > 65535 {
        // Out-of-range label matches zero edges: only valid in-bounds seed nodes (0-hop) are reachable!
        var seed_ids: u32[>..] = [];
        for sd in seeds { if sd < n { seed_ids.push(sd); } }
        pac::pac_from_u32s(seed_ids[..], out_pac);
        return;
    }
    if n <= 4096 && max_hops >= 2 {
        var bm = PropGraphBitMat {};
        if prop_graph_build_bitmat(pg, label_filter, bm) {
            prop_graph_bitmat_khop_cached(bm, seeds, max_hops, out_pac);
            return;
        }
    }
    let nw = (n + 63) >> 6;
    let stride = (nw + 3) & ~3;
    var cur: u64[>..] = []; cur.resize(stride, 0);
    var nxt: u64[>..] = []; nxt.resize(stride, 0);
    var vis: u64[>..] = []; vis.resize(stride, 0);
    for sd in seeds {
        let si = sd as i64;
        if si >= 0 && si < n {
            let bit = (1 as u64) << ((si & 63) as! u64);
            cur[si >> 6] |= bit;
            vis[si >> 6] |= bit;
        }
    }
    var nbrs: u32[>..] = [];
    let cold_lbl_fast = pg.hot_edges.len == 0 && label_filter >= 0 && pg.fwd_offs.len > n;
    for _ in 0..max_hops {
        for w in 0..nw {
            var bits_w = cur[w];
            while bits_w != 0 {
                let tz = ctz(bits_w);
                let u = (w << 6) + tz;
                bits_w &= bits_w - 1;
                if u >= n { continue; }
                if cold_lbl_fast {
                    let r0, r1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[u], pg.fwd_offs[u + 1], label_filter as! u16);
                    for ei in r0..r1 {
                        let vi = pg.fwd_dsts[ei] as i64;
                        if vi >= 0 && vi < n { nxt[vi >> 6] |= (1 as u64) << ((vi & 63) as! u64); }
                    }
                } else {
                    prop_graph_live_fwd(pg, u as! u32, label_filter, nbrs);
                    for v in nbrs {
                        let vi = v as i64;
                        if vi >= 0 && vi < n { nxt[vi >> 6] |= (1 as u64) << ((vi & 63) as! u64); }
                    }
                }
            }
        }
        if !bitmat_step_vis_u64x4(vis[..], nxt[..], cur[..], stride) { break; }
    }
    var out_ids: u32[>..] = [];
    for w in 0..nw {
        var bits_w = vis[w];
        while bits_w != 0 {
            let tz = ctz(bits_w);
            out_ids.push(((w << 6) + tz) as! u32);
            bits_w &= bits_w - 1;
        }
    }
    pac::pac_from_sorted(out_ids[..], out_pac);
}

// `53C-GRAPH-JTMS-V3`: 2-Hop ReBAC Authorization Seam (`53A-SEC-WEB-POL` closure) over live `PropGraph`:
// Allows iff direct `(subject --perm_label--> object)` OR 2-hop `(subject --member_label--> g --perm_label--> object)`.
// Zero-alloc Cold-CSR binary search when `hot_edges.len == 0`; immediate grant/revoke visibility under live `hot_edges`!
fn prop_graph_rebac_allow(pg: const PropGraph&, subject: u32, object: u32,
                          member_label: u16, perm_label: u16) -> bool {
    let si = subject as i64;
    let oi = object as i64;
    if si < 0 || si >= pg.n_nodes || oi < 0 || oi >= pg.n_nodes { return false; }
    if pg.hot_edges.len == 0 && pg.fwd_offs.len > pg.n_nodes {
        let p0, p1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[si], pg.fwd_offs[si + 1], perm_label);
        if p1 > p0 && sorted_u32_contains(pg.fwd_dsts[p0..p1], object) { return true; }
        let m0, m1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[si], pg.fwd_offs[si + 1], member_label);
        for ei in m0..m1 {
            let gi = pg.fwd_dsts[ei] as i64;
            if gi < 0 || gi >= pg.n_nodes { continue; }
            let gp0, gp1 = cold_label_range(pg.fwd_labels[..], pg.fwd_offs[gi], pg.fwd_offs[gi + 1], perm_label);
            if gp1 > gp0 && sorted_u32_contains(pg.fwd_dsts[gp0..gp1], object) { return true; }
        }
        return false;
    }
    var perms: u32[>..] = [];
    prop_graph_live_fwd(pg, subject, perm_label, perms);
    if sorted_u32_contains(perms[..], object) { return true; }
    var groups: u32[>..] = [];
    prop_graph_live_fwd(pg, subject, member_label, groups);
    for g in groups {
        prop_graph_live_fwd(pg, g, perm_label, perms);
        if sorted_u32_contains(perms[..], object) { return true; }
    }
    return false;
}

// Single-WAL `k`-hop GraphRAG filter generator: expands `seeds` over live `Dual-CSR ⊕ Hot Delta`
// and emits canonical `gfork_pack.pac::Pac` directly consumable by `gfork_search::search_dense_pac_filter`!
fn graph_khop_pac(pg: const PropGraph&, seeds: const u32[:], max_hops: i64,
                  label_filter: i64, out_pac: pac::Pac&) {
    prop_graph_bitmat_khop(pg, seeds, max_hops, label_filter, out_pac);
}
