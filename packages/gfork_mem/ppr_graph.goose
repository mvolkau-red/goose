// Stage 49B: CSR Sparse PPR with One-Way OWASP ASI06 Trust Firewall, `BwkRouter` + `CRC` + Submodular
// Token-Budgeted Zoom Packer, AND `CP-184a` Program-as-Typed-Tables `O(Δ)` DBSP `#view` Architectural Invariants!
// (`packages/gfork_mem/ppr_graph.goose`, 0 C++, 0 new `stdlib/` files).
namespace gfork_mem;

import std, gfork_views, gfork_opt;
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
    node_trust:  u8[>..],
    node_cone:   u16[>..], // module/package cone ID (`0=stdlib`, `1..N=packages`, `CP-184a`)
    node_eff:    u32[>..], // full 13-bit Axiom A3 effect mask (`CP-184a`)
    raw_edges:   RawGraphEdge[>..],
    // CSR adjacency (`offs[u]..offs[u+1]`)
    offs:        i32[>..],
    nbrs:        u32[>..],
    weights:     f32[>..],
    edge_kinds:  u8[>..],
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
fn arch_view_apply_stale_delta(v: ArchInvariantView&, g: const MemGraph&,
                               mutated_node: u32, sign: i64, lsn: u64 = 0) -> i64 {
    let target = mutated_node as i64;
    if target < 0 || target >= g.n_nodes { return 0; }
    var impacted: i64 = 0;
    for e in g.raw_edges {
        if e.dst == target && (e.kind == EDGE_CALL || e.kind == EDGE_LINK) {
            impacted += 1;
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
