// Flat-Arena Equality Saturation (E-Graph) library in pure Goose.
//   - Zero pointer chasing: dense `u32` e-class / e-node IDs + union-find + SwissTable hash-consing
//   - Works both at runtime and inside `#run` / `#insert` compile-time code generators
//   - Built-in Z3-verified bitvector/SWAR, boolean/TLA+ predicate, and columnar filter-fusion rulesets
//   - Hardware cost-model extractor (`extract_best`) eliminating phase-ordering bugs
import std;
import dictionary;
import csr;

namespace egraph;

const OP_CONST:  u8 = 0;
const OP_VAR:    u8 = 1;
const OP_ADD:    u8 = 2;
const OP_SUB:    u8 = 3;
const OP_MUL:    u8 = 4;
const OP_SHL:    u8 = 5;
const OP_SHR:    u8 = 6;
const OP_AND:    u8 = 7;
const OP_OR:     u8 = 8;
const OP_XOR:    u8 = 9;
const OP_NOT:    u8 = 10;
const OP_EQ:     u8 = 11;
const OP_LAND:   u8 = 12;
const OP_LOR:    u8 = 13;
const OP_LNOT:   u8 = 14;
const OP_FILTER:      u8 = 15;   // filter(pred = a, rel = b)
const OP_SCAN:        u8 = 16;   // scan(imm = table_id)
const OP_JOIN:        u8 = 17;   // join(left = a, right = b, imm = join_key_id)
const OP_INDEX_PROBE: u8 = 18;   // index_probe(key_pred = a, rel = b, imm = idx_id)
const OP_AGG:         u8 = 19;   // agg(rel = a, imm = agg_kind)
const OP_ZONE_SKIP:   u8 = 20;   // zone_skip(pred = a, rel = b, imm = col_id)
const OP_PROJECT:     u8 = 21;   // project(rel = a, imm = field_mask)
const OP_DELTA:       u8 = 22;   // delta(rel = a, imm = stream_id)
const JOIN_PK_FLAG:   i64 = 1 << 60; // Set on `OP_JOIN.imm` ONLY when join key is a provably unique primary key
const AGG_LINEAR_MAX: i64 = 6;       // Linear Abelian DBSP aggregates (0..6: count/sum/avg/group_*); >6 non-linear!

struct ENode {
    op:  u8,
    a:   u32,
    b:   u32,
    imm: i64,
}

pure fn arity(op: u8) -> i64 {
    if op == OP_CONST || op == OP_VAR || op == OP_SCAN { return 0; }
    if op == OP_NOT || op == OP_LNOT || op == OP_AGG || op == OP_PROJECT || op == OP_DELTA { return 1; }
    return 2;
}

struct CostModel {
    mul_cost:         i64 = 3,
    filter_cost:      i64 = 5,
    scan_cost:        i64 = 50,
    join_cost:        i64 = 40,
    index_probe_cost: i64 = 4,
    zone_skip_cost:   i64 = 12,
    agg_cost:         i64 = 6,
    project_cost:     i64 = 2,
    delta_cost:       i64 = 3,
}

pure fn default_cost_model() -> CostModel = CostModel {};

pure fn gpu_cost_model() -> CostModel {
    return CostModel {
        mul_cost:         1,
        filter_cost:      2,
        scan_cost:        15,
        join_cost:        25,
        index_probe_cost: 6,
        zone_skip_cost:   5,
        agg_cost:         3,
        project_cost:     1,
        delta_cost:       2,
    };
}

pure fn op_cost_with(op: u8, cm: const CostModel&) -> i64 {
    return match op {
        OP_CONST       => 0,
        OP_VAR         => 0,
        OP_MUL         => cm.mul_cost,
        OP_FILTER      => cm.filter_cost,
        OP_SCAN        => cm.scan_cost,
        OP_JOIN        => cm.join_cost,
        OP_INDEX_PROBE => cm.index_probe_cost,
        OP_ZONE_SKIP   => cm.zone_skip_cost,
        OP_AGG         => cm.agg_cost,
        OP_PROJECT     => cm.project_cost,
        OP_DELTA       => cm.delta_cost,
        _              => 1,
    };
}

pure fn op_cost(op: u8) -> i64 {
    let cm = default_cost_model();
    return op_cost_with(op, cm);
}

const FLAG_CONST: u8 = 1;
const FLAG_BOOL:  u8 = 2;

root struct EGraph {
    parent:    u32[>..]               = [],
    flags:     u8[>..]                = [],
    const_val: i64[>..]               = [],
    nodes:     ENode[>..]             = [],
    node_cls:  u32[>..]               = [],
    hashcons:  dictionary<ENode, u32> = dictionary<ENode, u32> {},
    dirty:     bool                   = false,
}

fn find(g: EGraph&, id: u32) -> u32 {
    var cur = id;
    while g.parent[cur as i64] != cur {
        cur = g.parent[cur as i64];
    }
    var x = id;
    while g.parent[x as i64] != cur {
        let nxt = g.parent[x as i64];
        g.parent[x as i64] = cur;
        x = nxt;
    }
    return cur;
}

fn canonicalize(g: EGraph&, n: ENode) -> ENode {
    let ar = arity(n.op);
    let ca = if ar >= 1 { find(g, n.a) } else { 0 as u32 };
    let cb = if ar >= 2 { find(g, n.b) } else { 0 as u32 };
    return ENode { op: n.op, a: ca, b: cb, imm: n.imm };
}

fn add(g: EGraph&, raw: ENode) -> u32 {
    let n = canonicalize(g, raw);
    let existing = g.hashcons.get(n);
    if existing != null { return find(g, existing); }
    let cls = g.parent.len as! u32;
    g.parent.push(cls);
    var fl: u8 = if n.op == OP_CONST { FLAG_CONST } else { 0 };
    if n.op == OP_EQ || n.op == OP_LAND || n.op == OP_LOR || n.op == OP_LNOT
       || (n.op == OP_CONST && (n.imm == 0 || n.imm == 1)) {
        fl |= FLAG_BOOL;
    }
    g.flags.push(fl);
    g.const_val.push(if n.op == OP_CONST { n.imm } else { 0 });
    g.nodes.push(n);
    g.node_cls.push(cls);
    let _ = g.hashcons.insert(n, cls);
    return cls;
}

fn add_const(g: EGraph&, v: i64) -> u32 { add(g, ENode { op: OP_CONST, a: 0, b: 0, imm: v }) }
fn add_var(g: EGraph&, id: i64) -> u32 { add(g, ENode { op: OP_VAR, a: 0, b: 0, imm: id }) }
fn add_bool_var(g: EGraph&, id: i64) -> u32 {
    let cls = add_var(g, id);
    g.flags[find(g, cls) as i64] |= FLAG_BOOL;
    return cls;
}
fn add_un(g: EGraph&, op: u8, a: u32) -> u32 { add(g, ENode { op: op, a: a, b: 0, imm: 0 }) }
fn add_bin(g: EGraph&, op: u8, a: u32, b: u32) -> u32 { add(g, ENode { op: op, a: a, b: b, imm: 0 }) }
fn add_scan(g: EGraph&, table_id: i64) -> u32 { add(g, ENode { op: OP_SCAN, a: 0, b: 0, imm: table_id }) }
fn add_join(g: EGraph&, left: u32, right: u32, join_key_id: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_JOIN, a: left, b: right, imm: join_key_id });
}
fn add_pk_join(g: EGraph&, left: u32, right: u32, join_key_id: i64 = 1) -> u32 {
    return add(g, ENode { op: OP_JOIN, a: left, b: right, imm: join_key_id | JOIN_PK_FLAG });
}
fn add_index_probe(g: EGraph&, key_pred: u32, rel: u32, idx_id: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_INDEX_PROBE, a: key_pred, b: rel, imm: idx_id });
}
fn add_zone_skip(g: EGraph&, pred: u32, rel: u32, col_id: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_ZONE_SKIP, a: pred, b: rel, imm: col_id });
}
fn add_agg(g: EGraph&, rel: u32, agg_kind: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_AGG, a: rel, b: 0, imm: agg_kind });
}
fn add_project(g: EGraph&, rel: u32, field_mask: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_PROJECT, a: rel, b: 0, imm: field_mask });
}
fn add_delta(g: EGraph&, rel: u32, stream_id: i64 = 0) -> u32 {
    return add(g, ENode { op: OP_DELTA, a: rel, b: 0, imm: stream_id });
}

fn merge(g: EGraph&, a: u32, b: u32) -> bool {
    let ra = find(g, a);
    let rb = find(g, b);
    if ra == rb { return false; }
    let dst = if ra < rb { ra } else { rb };
    let src = if ra < rb { rb } else { ra };
    g.parent[src as i64] = dst;
    let sfl = g.flags[src as i64];
    if (g.flags[dst as i64] & FLAG_CONST) == 0 && (sfl & FLAG_CONST) != 0 {
        g.const_val[dst as i64] = g.const_val[src as i64];
    }
    g.flags[dst as i64] |= sfl;
    g.dirty = true;
    return true;
}

// Restores hash-consing & congruence invariants across all e-nodes, compacting duplicates in place.
fn rebuild(g: EGraph&) {
    while g.dirty {
        g.dirty = false;
        g.hashcons.clear();
        var w: i64 = 0;
        for i in 0..g.nodes.len {
            let n = canonicalize(g, g.nodes[i]);
            let cls = find(g, g.node_cls[i]);
            let prev = g.hashcons.get(n);
            if prev != null {
                let pcls = find(g, prev);
                if pcls != cls {
                    let _ = merge(g, pcls, cls);
                }
            } else {
                let _ = g.hashcons.insert(n, cls);
                g.nodes[w] = n;
                g.node_cls[w] = cls;
                w += 1;
            }
        }
        if w < g.nodes.len {
            g.nodes.resize(w, ENode { op: 0, a: 0, b: 0, imm: 0 });
            g.node_cls.resize(w, 0);
        }
    }
}

// O(1) lookup: checks whether e-class `cls` contains a constant literal.
fn class_const(g: EGraph&, cls: u32) -> i64, bool {
    let r = find(g, cls) as i64;
    if (g.flags[r] & FLAG_CONST) != 0 { return g.const_val[r], true; }
    return 0, false;
}

// Soundness guard: boolean identity/double-negation (`x && 1 => x`, `!!x => x`) holds
// only when e-class `cls` is provably normalized to {0, 1}.
fn class_is_bool(g: EGraph&, cls: u32) -> bool {
    return (g.flags[find(g, cls) as i64] & FLAG_BOOL) != 0;
}

// Stage 38B: Deterministic egg-style BackoffScheduler preventing associative/commutative
// rewrite explosion while keeping saturation 100% deterministic.
const NUM_RULE_FAMILIES: i64 = 16;

struct BackoffScheduler {
    match_limit: i64      = 1024,
    ban_length:  i64      = 4,
    iter:        i64      = 0,
    hits:        i64[16]  = [0; 16],
    ban_until:   i64[16]  = [0; 16],
    cur_limit:   i64[16]  = [1024; 16],
}

fn sched_init(sc: BackoffScheduler&, match_limit: i64 = 1024, ban_length: i64 = 4) {
    sc.match_limit = match_limit;
    sc.ban_length = ban_length;
    sc.iter = 0;
    for r in 0..NUM_RULE_FAMILIES {
        sc.hits[r] = 0;
        sc.ban_until[r] = 0;
        sc.cur_limit[r] = match_limit;
    }
}

fn sched_begin_iter(sc: BackoffScheduler&) {
    sc.iter += 1;
    for r in 0..NUM_RULE_FAMILIES { sc.hits[r] = 0; }
}

pure fn sched_allowed(sc: const BackoffScheduler&, rule_id: i64) -> bool {
    if rule_id < 0 || rule_id >= NUM_RULE_FAMILIES { return true; }
    return sc.iter >= sc.ban_until[rule_id] && sc.hits[rule_id] < sc.cur_limit[rule_id];
}

fn sched_record_hit(sc: BackoffScheduler&, rule_id: i64) {
    if rule_id < 0 || rule_id >= NUM_RULE_FAMILIES { return; }
    sc.hits[rule_id] += 1;
    if sc.hits[rule_id] >= sc.cur_limit[rule_id] {
        sc.ban_until[rule_id] = sc.iter + sc.ban_length;
        if sc.cur_limit[rule_id] < 1048576 { sc.cur_limit[rule_id] *= 2; }
    }
}

// Builds a dense O(N) CSR index mapping each canonical e-class `c` to its member e-node IDs
// in `0..n_init`, eliminating all 4 O(N^2) inner scans in `saturate_step`!
fn build_class_csr(g: EGraph&, n_init: i64, out_csr: csr::CsrSlice<u32>&) {
    let nc = g.parent.len;
    var counts: u32[>..] = [];
    counts.resize(nc, 0);
    for j in 0..n_init {
        let r = find(g, g.node_cls[j]) as i64;
        if r >= 0 && r < nc { counts[r] += 1; }
    }
    var offs: u32[>..] = [];
    offs.resize(nc + 1, 0);
    var acc: u32 = 0;
    for c in 0..nc {
        offs[c] = acc;
        acc += counts[c];
    }
    offs[nc] = acc;
    var write_pos: u32[>..] = [];
    write_pos.resize(nc, 0);
    for c in 0..nc { write_pos[c] = offs[c]; }
    var data: u32[>..] = [];
    data.resize(acc as i64, 0);
    for j in 0..n_init {
        let r = find(g, g.node_cls[j]) as i64;
        if r >= 0 && r < nc {
            let p = write_pos[r] as i64;
            data[p] = j as! u32;
            write_pos[r] += 1;
        }
    }
    csr::slice_clear(out_csr);
    for c in 0..nc {
        let lo = offs[c] as i64;
        let hi = offs[c + 1] as i64;
        let _ = csr::slice_push(out_csr, data[lo..hi]);
    }
}

// Soundness helper: returns true iff e-class `cls` represents a single-table relation for `tid > 0`
// (O(|class|) lookup via `cls_csr` instead of O(N) full scan!).
fn class_targets_table_csr(g: EGraph&, cls_csr: const csr::CsrSlice<u32>&, cls: u32, tid: i64) -> bool {
    if tid <= 0 { return false; }
    let r = find(g, cls) as i64;
    if r < 0 || r >= csr::slice_len(cls_csr) { return false; }
    let row = csr::slice_get(cls_csr, r);
    for nid in row {
        let nd = g.nodes[nid as i64];
        if nd.op == OP_SCAN && nd.imm == tid { return true; }
        if (nd.op == OP_FILTER || nd.op == OP_INDEX_PROBE || nd.op == OP_ZONE_SKIP) && nd.imm == tid {
            return true;
        }
    }
    return false;
}

fn class_targets_table(g: EGraph&, cls: u32, tid: i64, limit: i64) -> bool {
    if tid <= 0 { return false; }
    let r = find(g, cls);
    for k in 0..limit {
        if find(g, g.node_cls[k]) != r { continue; }
        let nd = g.nodes[k];
        if nd.op == OP_SCAN && nd.imm == tid { return true; }
        if (nd.op == OP_FILTER || nd.op == OP_INDEX_PROBE || nd.op == OP_ZONE_SKIP) && nd.imm == tid {
            return true;
        }
    }
    return false;
}

// Applies one saturation iteration of Z3-sound algebraic, boolean, and columnar fusion rules
// using O(N) CSR class-indexed lookups and deterministic `BackoffScheduler`.
fn saturate_step_with(g: EGraph&, sc: BackoffScheduler&) -> i64 {
    sched_begin_iter(sc);
    var merges: i64 = 0;
    fn mrg(g: EGraph&, sc: BackoffScheduler&, rule_id: i64, a: u32, b: u32, merges: i64&) {
        if !sched_allowed(sc, rule_id) { return; }
        if merge(g, a, b) {
            merges += 1;
            sched_record_hit(sc, rule_id);
        }
    }
    let n_init = g.nodes.len;
    var cls_csr = csr::CsrSlice<u32> {};
    build_class_csr(g, n_init, cls_csr);
    for i in 0..n_init {
        if g.nodes.len > 16384 { break; }
        let n = canonicalize(g, g.nodes[i]);
        let cls = find(g, g.node_cls[i]);
        let op = n.op;
        if arity(op) == 2 {
            let ca, ha = class_const(g, n.a);
            let cb, hb = class_const(g, n.b);
            // 1. Constant folding (wrapping u64 arithmetic avoids signed-overflow traps)
            if ha && hb && sched_allowed(sc, 0) {
                let ua = ca as! u64;
                let ub = cb as! u64;
                if op == OP_ADD { mrg(g, sc, 0, cls, add_const(g, (ua + ub) as! i64), merges); }
                else if op == OP_SUB { mrg(g, sc, 0, cls, add_const(g, (ua - ub) as! i64), merges); }
                else if op == OP_MUL { mrg(g, sc, 0, cls, add_const(g, (ua * ub) as! i64), merges); }
                else if op == OP_AND { mrg(g, sc, 0, cls, add_const(g, ca & cb), merges); }
                else if op == OP_OR { mrg(g, sc, 0, cls, add_const(g, ca | cb), merges); }
                else if op == OP_XOR { mrg(g, sc, 0, cls, add_const(g, ca ^ cb), merges); }
                else if op == OP_SHL && cb >= 0 && cb < 64 { mrg(g, sc, 0, cls, add_const(g, (ua << ub) as! i64), merges); }
                else if op == OP_SHR && cb >= 0 && cb < 64 { mrg(g, sc, 0, cls, add_const(g, (ua >> ub) as! i64), merges); }
                else if op == OP_EQ { mrg(g, sc, 0, cls, add_const(g, if ca == cb { 1 } else { 0 }), merges); }
                else if op == OP_LAND { mrg(g, sc, 0, cls, add_const(g, if ca != 0 && cb != 0 { 1 } else { 0 }), merges); }
                else if op == OP_LOR { mrg(g, sc, 0, cls, add_const(g, if ca != 0 || cb != 0 { 1 } else { 0 }), merges); }
            }
            // 2. Identities, annihilators & strength reduction (all Z3-proved!)
            if op == OP_ADD {
                if sched_allowed(sc, 1) {
                    if hb && cb == 0 { mrg(g, sc, 1, cls, n.a, merges); }
                    if ha && ca == 0 { mrg(g, sc, 1, cls, n.b, merges); }
                    if n.a == n.b && sched_allowed(sc, 1) { mrg(g, sc, 1, cls, add_bin(g, OP_SHL, n.a, add_const(g, 1)), merges); }
                }
                if sched_allowed(sc, 2) { mrg(g, sc, 2, cls, add_bin(g, OP_ADD, n.b, n.a), merges); }
            } else if op == OP_SUB {
                if sched_allowed(sc, 1) {
                    if hb && cb == 0 { mrg(g, sc, 1, cls, n.a, merges); }
                    if n.a == n.b && sched_allowed(sc, 1) { mrg(g, sc, 1, cls, add_const(g, 0), merges); }
                }
            } else if op == OP_MUL {
                if sched_allowed(sc, 3) {
                    if (hb && cb == 0) || (ha && ca == 0) { mrg(g, sc, 3, cls, add_const(g, 0), merges); }
                    if hb && cb == 1 { mrg(g, sc, 3, cls, n.a, merges); }
                    if ha && ca == 1 { mrg(g, sc, 3, cls, n.b, merges); }
                    if hb && cb > 1 && (cb & (cb - 1)) == 0 && sched_allowed(sc, 3) {
                        mrg(g, sc, 3, cls, add_bin(g, OP_SHL, n.a, add_const(g, ctz(cb as! u64))), merges);
                    }
                }
                if sched_allowed(sc, 4) { mrg(g, sc, 4, cls, add_bin(g, OP_MUL, n.b, n.a), merges); }
            } else if op == OP_SHL {
                if sched_allowed(sc, 5) {
                    if hb && cb == 0 { mrg(g, sc, 5, cls, n.a, merges); }
                    if ha && ca == 0 && sched_allowed(sc, 5) { mrg(g, sc, 5, cls, add_const(g, 0), merges); }
                    if hb && cb >= 0 && cb < 64 && sched_allowed(sc, 5) {
                        let ra = find(g, n.a) as i64;
                        if ra >= 0 && ra < csr::slice_len(cls_csr) {
                            let row = csr::slice_get(cls_csr, ra);
                            for nid in row {
                                if !sched_allowed(sc, 5) { break; }
                                let j = nid as i64;
                                if g.nodes[j].op == OP_SHL {
                                    let ck1, hk1 = class_const(g, g.nodes[j].b);
                                    if hk1 && ck1 >= 0 && ck1 + cb < 64 {
                                        mrg(g, sc, 5, cls, add_bin(g, OP_SHL, g.nodes[j].a, add_const(g, ck1 + cb)), merges);
                                    }
                                }
                            }
                        }
                    }
                }
            } else if op == OP_SHR {
                if sched_allowed(sc, 5) {
                    if hb && cb == 0 { mrg(g, sc, 5, cls, n.a, merges); }
                    if ha && ca == 0 && sched_allowed(sc, 5) { mrg(g, sc, 5, cls, add_const(g, 0), merges); }
                }
            } else if op == OP_XOR {
                if sched_allowed(sc, 6) {
                    if hb && cb == 0 { mrg(g, sc, 6, cls, n.a, merges); }
                    if ha && ca == 0 { mrg(g, sc, 6, cls, n.b, merges); }
                    if n.a == n.b && sched_allowed(sc, 6) { mrg(g, sc, 6, cls, add_const(g, 0), merges); }
                }
                if sched_allowed(sc, 7) { mrg(g, sc, 7, cls, add_bin(g, OP_XOR, n.b, n.a), merges); }
            } else if op == OP_AND {
                if sched_allowed(sc, 6) {
                    if (hb && cb == 0) || (ha && ca == 0) { mrg(g, sc, 6, cls, add_const(g, 0), merges); }
                    if n.a == n.b { mrg(g, sc, 6, cls, n.a, merges); }
                }
                if sched_allowed(sc, 7) { mrg(g, sc, 7, cls, add_bin(g, OP_AND, n.b, n.a), merges); }
            } else if op == OP_OR {
                if sched_allowed(sc, 6) {
                    if hb && cb == 0 { mrg(g, sc, 6, cls, n.a, merges); }
                    if ha && ca == 0 { mrg(g, sc, 6, cls, n.b, merges); }
                    if n.a == n.b { mrg(g, sc, 6, cls, n.a, merges); }
                }
                if sched_allowed(sc, 7) { mrg(g, sc, 7, cls, add_bin(g, OP_OR, n.b, n.a), merges); }
            } else if op == OP_EQ {
                if n.a == n.b && sched_allowed(sc, 8) { mrg(g, sc, 8, cls, add_const(g, 1), merges); }
                if sched_allowed(sc, 8) { mrg(g, sc, 8, cls, add_bin(g, OP_EQ, n.b, n.a), merges); }
            } else if op == OP_LAND {
                if sched_allowed(sc, 9) {
                    if (hb && cb == 0) || (ha && ca == 0) { mrg(g, sc, 9, cls, add_const(g, 0), merges); }
                    if hb && cb != 0 && class_is_bool(g, n.a) { mrg(g, sc, 9, cls, n.a, merges); }
                    if ha && ca != 0 && class_is_bool(g, n.b) { mrg(g, sc, 9, cls, n.b, merges); }
                    if n.a == n.b && class_is_bool(g, n.a) { mrg(g, sc, 9, cls, n.a, merges); }
                }
                if sched_allowed(sc, 10) { mrg(g, sc, 10, cls, add_bin(g, OP_LAND, n.b, n.a), merges); }
            } else if op == OP_LOR {
                if sched_allowed(sc, 9) {
                    if (hb && cb != 0) || (ha && ca != 0) { mrg(g, sc, 9, cls, add_const(g, 1), merges); }
                    if hb && cb == 0 && class_is_bool(g, n.a) { mrg(g, sc, 9, cls, n.a, merges); }
                    if ha && ca == 0 && class_is_bool(g, n.b) { mrg(g, sc, 9, cls, n.b, merges); }
                    if n.a == n.b && class_is_bool(g, n.a) { mrg(g, sc, 9, cls, n.a, merges); }
                }
                if sched_allowed(sc, 10) { mrg(g, sc, 10, cls, add_bin(g, OP_LOR, n.b, n.a), merges); }
            } else if op == OP_FILTER && (sched_allowed(sc, 11) || sched_allowed(sc, 12)) {
                var pred_is_eq = false;
                let ra = find(g, n.a) as i64;
                if ra >= 0 && ra < csr::slice_len(cls_csr) {
                    for nid in csr::slice_get(cls_csr, ra) {
                        if g.nodes[nid as i64].op == OP_EQ {
                            pred_is_eq = true;
                            break;
                        }
                    }
                }
                let rb = find(g, n.b) as i64;
                if rb >= 0 && rb < csr::slice_len(cls_csr) {
                    for nid in csr::slice_get(cls_csr, rb) {
                        let child = g.nodes[nid as i64];
                        if child.op == OP_FILTER && sched_allowed(sc, 11) {
                            let fused_p = add_bin(g, OP_LAND, n.a, child.a);
                            let fused_imm = if n.imm == child.imm { n.imm } else { 0 };
                            mrg(g, sc, 11, cls, add(g, ENode { op: OP_FILTER, a: fused_p, b: child.b, imm: fused_imm }), merges);
                        } else if child.op == OP_SCAN && (n.imm == 0 || n.imm == child.imm) && sched_allowed(sc, 11) {
                            mrg(g, sc, 11, cls, add_zone_skip(g, n.a, n.b, child.imm), merges);
                            if pred_is_eq && sched_allowed(sc, 11) {
                                mrg(g, sc, 11, cls, add_index_probe(g, n.a, n.b, child.imm), merges);
                            }
                        } else if child.op == OP_JOIN && n.imm > 0 && sched_allowed(sc, 12) {
                            if class_targets_table_csr(g, cls_csr, child.a, n.imm) && sched_allowed(sc, 12) {
                                let pushed_l = add(g, ENode { op: OP_FILTER, a: n.a, b: child.a, imm: n.imm });
                                mrg(g, sc, 12, cls, add_join(g, pushed_l, child.b, child.imm), merges);
                            }
                            if class_targets_table_csr(g, cls_csr, child.b, n.imm) && sched_allowed(sc, 12) {
                                let pushed_r = add(g, ENode { op: OP_FILTER, a: n.a, b: child.b, imm: n.imm });
                                mrg(g, sc, 12, cls, add_join(g, child.a, pushed_r, child.imm), merges);
                            }
                        }
                    }
                }
            } else if op == OP_JOIN && (sched_allowed(sc, 13) || sched_allowed(sc, 15)) {
                if sched_allowed(sc, 13) {
                    mrg(g, sc, 13, cls, add_join(g, n.b, n.a, n.imm), merges);
                }
                // Stage 43D (Rule family 15): Redundant primary-key self-join elimination `Join(R, R, pk) => R`!
                // Sound ONLY when `JOIN_PK_FLAG` proves the join key is unique (`|R \bowtie_{pk} R| == |R|`).
                if find(g, n.a) == find(g, n.b) && (n.imm & JOIN_PK_FLAG) != 0 && sched_allowed(sc, 15) {
                    mrg(g, sc, 15, cls, n.a, merges);
                }
            }
        } else if arity(op) == 1 {
            let ca, ha = class_const(g, n.a);
            if ha && sched_allowed(sc, 0) {
                if op == OP_NOT { mrg(g, sc, 0, cls, add_const(g, ~ca), merges); }
                else if op == OP_LNOT { mrg(g, sc, 0, cls, add_const(g, if ca == 0 { 1 } else { 0 }), merges); }
            }
            if (op == OP_NOT || op == OP_LNOT) && sched_allowed(sc, 14) {
                let ra = find(g, n.a) as i64;
                if ra >= 0 && ra < csr::slice_len(cls_csr) {
                    for nid in csr::slice_get(cls_csr, ra) {
                        if !sched_allowed(sc, 14) { break; }
                        let j = nid as i64;
                        if g.nodes[j].op == op {
                            if op == OP_LNOT && !class_is_bool(g, g.nodes[j].a) { continue; }
                            mrg(g, sc, 14, cls, g.nodes[j].a, merges);
                        }
                    }
                }
            } else if op == OP_PROJECT && sched_allowed(sc, 15) {
                // Stage 43D (Rule family 15): Sound projection fusion & constant-predicate filter pushdown!
                let ra = find(g, n.a) as i64;
                if ra >= 0 && ra < csr::slice_len(cls_csr) {
                    for nid in csr::slice_get(cls_csr, ra) {
                        if !sched_allowed(sc, 15) { break; }
                        let ch = g.nodes[nid as i64];
                        if ch.op == OP_PROJECT {
                            let fused_m = if n.imm == 0 { ch.imm } else if ch.imm == 0 { n.imm } else { n.imm & ch.imm };
                            mrg(g, sc, 15, cls, add_project(g, ch.a, fused_m), merges);
                        } else if ch.op == OP_FILTER && n.imm != 0 {
                            let _, pred_is_const = class_const(g, ch.a);
                            if pred_is_const {
                                let pushed = add_project(g, ch.b, n.imm);
                                mrg(g, sc, 15, cls, add(g, ENode { op: OP_FILTER, a: ch.a, b: pushed, imm: ch.imm }), merges);
                            }
                        }
                    }
                }
            } else if op == OP_DELTA && sched_allowed(sc, 15) {
                // Stage 43D (Rule family 15): DBSP linear Z-set delta commutation (`Delta(Filter/Project/LinearAgg) => op(Delta)`)!
                // Non-linear aggregates (`imm < 0 || imm > AGG_LINEAR_MAX`) NEVER commute with `Delta`!
                let ra = find(g, n.a) as i64;
                if ra >= 0 && ra < csr::slice_len(cls_csr) {
                    for nid in csr::slice_get(cls_csr, ra) {
                        if !sched_allowed(sc, 15) { break; }
                        let ch = g.nodes[nid as i64];
                        if ch.op == OP_FILTER {
                            let dr = add_delta(g, ch.b, n.imm);
                            mrg(g, sc, 15, cls, add(g, ENode { op: OP_FILTER, a: ch.a, b: dr, imm: ch.imm }), merges);
                        } else if ch.op == OP_PROJECT {
                            let dr = add_delta(g, ch.a, n.imm);
                            mrg(g, sc, 15, cls, add_project(g, dr, ch.imm), merges);
                        } else if ch.op == OP_AGG && ch.imm >= 0 && ch.imm <= AGG_LINEAR_MAX {
                            let dr = add_delta(g, ch.a, n.imm);
                            mrg(g, sc, 15, cls, add_agg(g, dr, ch.imm), merges);
                        }
                    }
                }
            }
        }
    }
    rebuild(g);
    return merges;
}

fn saturate_step(g: EGraph&) -> i64 {
    var sc = BackoffScheduler {};
    sched_init(sc);
    return saturate_step_with(g, sc);
}

// Optional rule-schedule hook (`0%` tax when unused or empty): runs one saturation step
// restricted to rule families listed in `rule_order` while strictly preserving every
// existing `BackoffScheduler` / §8.2 shield ban (`sc.ban_until[r] >= saved[r]` never lowered).
fn saturate_step_ordered(g: EGraph&, sc: BackoffScheduler&, rule_order: const u8[:]) -> i64 {
    if rule_order.len == 0 { return saturate_step_with(g, sc); }
    var active: bool[16] = [false; 16];
    for r in rule_order {
        if r < NUM_RULE_FAMILIES { active[r] = true; }
    }
    let saved = sc.ban_until;
    let mask_ban: i64 = 9223372036854775807;
    for r in 0..NUM_RULE_FAMILIES {
        if !active[r] && sc.ban_until[r] < mask_ban { sc.ban_until[r] = mask_ban; }
    }
    let merges = saturate_step_with(g, sc);
    for r in 0..NUM_RULE_FAMILIES {
        if !active[r] { sc.ban_until[r] = saved[r]; }
        else if sc.ban_until[r] < saved[r] { sc.ban_until[r] = saved[r]; }
    }
    return merges;
}

fn saturate(g: EGraph&, max_iters: i64 = 16) -> i64 {
    var sc = BackoffScheduler {};
    sched_init(sc);
    var iters: i64 = 0;
    while iters < max_iters {
        iters += 1;
        if saturate_step_with(g, sc) == 0 {
            // If any rule is currently banned, fast-forward past its ban instead of terminating early!
            var min_ban: i64 = 0;
            for r in 0..NUM_RULE_FAMILIES {
                if sc.ban_until[r] > sc.iter {
                    if min_ban == 0 || sc.ban_until[r] < min_ban { min_ban = sc.ban_until[r]; }
                }
            }
            if min_ban == 0 { break; }
            sc.iter = min_ban - 1;
        }
    }
    return iters;
}

// Extracts the lowest-cost equivalent root ENode and its total cost under `cm`.
// Note: `OP_INDEX_PROBE` and `OP_ZONE_SKIP` replace full `OP_SCAN` work, so when their
// relation child is an `OP_SCAN` e-class we charge the probe/zone-skip cost directly instead
// of adding the full `scan_cost` on top!
fn extract_best_with(g: EGraph&, root_cls: u32, cm: const CostModel&) -> ENode, i64 {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    if nc == 0 || root_cls >= nc {
        return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf;
    }
    var best_cost: i64[>..] = [];
    var best_node: i64[>..] = [];
    var has_scan:  u8[>..]  = [];
    best_cost.resize(nc, inf);
    best_node.resize(nc, -1);
    has_scan.resize(nc, 0);
    for i in 0..g.nodes.len {
        if g.nodes[i].op == OP_SCAN {
            has_scan[find(g, g.node_cls[i]) as i64] = 1;
        }
    }

    var changed = true;
    while changed {
        changed = false;
        for i in 0..g.nodes.len {
            let cls = find(g, g.node_cls[i]) as i64;
            let n = g.nodes[i];
            let ar = arity(n.op);
            let raw_c = op_cost_with(n.op, cm);
            var cost = if raw_c < 0 { 0 } else if raw_c > inf { inf } else { raw_c };
            if ar >= 1 {
                let ra = find(g, n.a) as i64;
                if n.op == OP_DELTA && has_scan[ra] != 0 {
                    // O(1) incremental DBSP WAL delta replaces full table scan!
                } else {
                    let ca = best_cost[ra];
                    if ca >= inf { continue; }
                    cost = if cost > inf - ca { inf } else { cost + ca };
                }
            }
            if ar >= 2 {
                let rb = find(g, n.b) as i64;
                if (n.op == OP_INDEX_PROBE || n.op == OP_ZONE_SKIP) && has_scan[rb] != 0 {
                    // Direct index probe or zone-map pruned scan replaces full scan cost!
                } else {
                    let cb = best_cost[rb];
                    if cb >= inf { continue; }
                    cost = if cost > inf - cb { inf } else { cost + cb };
                }
            }
            if cost < best_cost[cls] {
                best_cost[cls] = cost;
                best_node[cls] = i;
                changed = true;
            }
        }
    }
    let r = find(g, root_cls) as i64;
    let bi = best_node[r];
    if bi < 0 { return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf; }
    return g.nodes[bi], best_cost[r];
}

// Extracts the lowest-cost equivalent root ENode and its total hardware cost for `root_cls`.
fn extract_best(g: EGraph&, root_cls: u32) -> ENode, i64 {
    let cm = default_cost_model();
    return extract_best_with(g, root_cls, cm);
}
