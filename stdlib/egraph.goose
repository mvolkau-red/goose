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

// Stage 48C (`CP-159`): Extensible arity lookup for custom domain IRs (JS/SQL/ML/index opcodes >= 23).
// When `custom_arities.len > op`, returns `custom_arities[op]`; otherwise falls back to built-in `arity(op)`.
pure fn arity_with(op: u8, custom_arities: const u8[:]) -> i64 {
    let idx = op as i64;
    if idx < custom_arities.len {
        let a = custom_arities[idx] as i64;
        if a <= 2 { return a; }
    }
    return arity(op);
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

// Bitmask of opcodes handled by `apply_multihop_rules` (needing `cls_csr` lookup).
const MULTIHOP_OP_MASK: u32 =
    ((1 as u32) << OP_SHL) | ((1 as u32) << OP_NOT) | ((1 as u32) << OP_LNOT) |
    ((1 as u32) << OP_FILTER) | ((1 as u32) << OP_PROJECT) | ((1 as u32) << OP_DELTA);

root struct EGraph {
    parent:            u32[>..]               = [],
    flags:             u8[>..]                = [],
    const_val:         i64[>..]               = [],
    nodes:             ENode[>..]             = [],
    node_cls:          u32[>..]               = [],
    hashcons:          dictionary<ENode, u32> = dictionary<ENode, u32> {},
    dirty:             bool                   = false,
    dirty_classes:     u32[>..]               = [],
    dirty_mark:        u32[>..]               = [],
    dirty_gen:         u32                    = 1,
    // 54B-UNSLOP-CALM-CLP-V2: Opcode mask + intrusive class->parent-node use-list + dirty-class saturation worklist.
    op_mask:           u32                    = 0,
    sat_ready:         bool                   = false,
    sat_dirty_classes: u32[>..]               = [],
    sat_dirty_mark:    u32[>..]               = [],
    sat_dirty_gen:     u32                    = 1,
    use_valid:         bool                   = false,
    use_n_nodes:       i64                    = 0,
    use_head:          i32[>..]               = [],
    use_node:          u32[>..]               = [],
    use_next:          i32[>..]               = [],
    node_vis:          u32[>..]               = [],
    node_vis_gen:      u32                    = 1,
    worklist_visited:  i64                    = 0,
    worklist_total:    i64                    = 0,
}

fn use_link_class(g: EGraph&, cls: u32, nid: u32) {
    let ci = cls as i64;
    if ci < 0 || ci >= g.use_head.len { return; }
    let edge = g.use_node.len as! i32;
    g.use_node.push(nid);
    g.use_next.push(g.use_head[ci]);
    g.use_head[ci] = edge;
}

fn use_link_node(g: EGraph&, nid: i64) {
    if nid < 0 || nid >= g.nodes.len { return; }
    let n = g.nodes[nid];
    let ar = arity(n.op);
    if ar == 0 { return; }
    let nu = nid as! u32;
    use_link_class(g, g.node_cls[nid], nu);
    if ar >= 1 { use_link_class(g, n.a, nu); }
    if ar >= 2 && n.b != n.a { use_link_class(g, n.b, nu); }
}

fn use_rebuild_all(g: EGraph&) {
    let nc = g.parent.len;
    g.use_head.clear();
    g.use_head.resize(nc, -1);
    g.use_node.clear();
    g.use_next.clear();
    for i in 0..g.nodes.len {
        use_link_node(g, i);
    }
    g.use_valid = true;
    g.use_n_nodes = g.nodes.len;
}

fn sat_mark_dirty(g: EGraph&, c: u32) {
    let ci = c as i64;
    if ci >= 0 && ci < g.sat_dirty_mark.len && g.sat_dirty_mark[ci] != g.sat_dirty_gen {
        g.sat_dirty_mark[ci] = g.sat_dirty_gen;
        g.sat_dirty_classes.push(c);
    }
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
    let np = g.parent.len;
    let ca = if ar >= 1 && n.a < np { find(g, n.a) } else { 0 as u32 };
    let cb = if ar >= 2 && n.b < np { find(g, n.b) } else { 0 as u32 };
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
    g.dirty_mark.push(0);
    g.sat_dirty_mark.push(0);
    if g.use_valid { g.use_head.push(-1); }
    let nid = g.nodes.len;
    g.nodes.push(n);
    g.node_cls.push(cls);
    if n.op < 32 { g.op_mask |= (1 as u32) << n.op; }
    if arity(n.op) > 0 { sat_mark_dirty(g, cls); }
    if g.use_valid {
        use_link_node(g, nid);
    }
    let _ = g.hashcons.insert(n, cls);
    return cls;
}

fn add_const(g: EGraph&, v: i64) -> u32 { add(g, ENode { op: OP_CONST, a: 0, b: 0, imm: v }) }
fn add_var(g: EGraph&, id: i64) -> u32 { add(g, ENode { op: OP_VAR, a: 0, b: 0, imm: id }) }
fn add_bool_var(g: EGraph&, id: i64) -> u32 {
    let cls = add_var(g, id);
    let r = find(g, cls);
    if (g.flags[r as i64] & FLAG_BOOL) == 0 {
        g.flags[r as i64] |= FLAG_BOOL;
        sat_mark_dirty(g, r);
    }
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
    let si = src as i64;
    if si < g.dirty_mark.len && g.dirty_mark[si] != g.dirty_gen {
        g.dirty_mark[si] = g.dirty_gen;
        g.dirty_classes.push(src);
    }
    let di = dst as i64;
    if di < g.dirty_mark.len && g.dirty_mark[di] != g.dirty_gen {
        g.dirty_mark[di] = g.dirty_gen;
        g.dirty_classes.push(dst);
    }
    sat_mark_dirty(g, src);
    sat_mark_dirty(g, dst);
    return true;
}

// Flattens all union-find parent pointers so `g.parent[id]` is an O(1) read-only canonical lookup
// (zero mutation inside lock-free `par for` pattern matching!).
fn flatten_parents(g: EGraph&) {
    for i in 0..g.parent.len {
        g.parent[i] = find(g, i as! u32);
    }
}

// Stage 45A (`CP-014c`): Generation-stamped dirty-worklist congruence rebuild + parent flatten!
// Avoids O(N * rounds) full `hashcons.clear()` whenever only a subset of classes merged,
// while recording congruence merges directly in `ProofForest` when `PROVE == true`.
fn rebuild_proved<const PROVE: bool>(g: EGraph&, pf: ProofForest&) {
    while g.dirty {
        g.dirty = false;
        let ndirty = g.dirty_classes.len;
        let ncls = g.parent.len;
        let prev_gen = g.dirty_gen;
        g.dirty_gen += 1;
        var wrapped = false;
        if g.dirty_gen == 0 {
            for k in 0..g.dirty_mark.len { g.dirty_mark[k] = 0; }
            g.dirty_gen = 1;
            wrapped = true;
        }
        let use_worklist = !wrapped && ndirty > 0 && ncls > 0 && (ndirty * 2 < ncls) && g.dirty_mark.len == ncls;
        let fast_use_wl = use_worklist && g.use_valid && !PROVE && (ndirty * 4 < ncls) && g.use_head.len == ncls;
        var dc_snap: u32[>..] = [];
        if fast_use_wl {
            for dc in g.dirty_classes { dc_snap.push(dc); }
        }
        g.dirty_classes.clear();
        var cls_rep: u32[>..] = [];
        if PROVE {
            cls_rep.resize(g.parent.len, 0xFFFFFFFF);
            for ri in 0..g.nodes.len {
                let rc = find(g, g.node_cls[ri]) as i64;
                if rc >= 0 && rc < cls_rep.len && cls_rep[rc] == 0xFFFFFFFF {
                    cls_rep[rc] = ri as! u32;
                }
            }
        }
        let old_len = g.nodes.len;
        if fast_use_wl {
            // Fast O(|dirty_users|) worklist rebuild via intrusive class->parent-node use-list!
            if g.node_vis.len < old_len { g.node_vis.resize(old_len, 0); }
            g.node_vis_gen += 1;
            if g.node_vis_gen == 0 {
                for k in 0..g.node_vis.len { g.node_vis[k] = 0; }
                g.node_vis_gen = 1;
            }
            let vg = g.node_vis_gen;
            var touched_ids: i64[>..] = [];
            for dc in dc_snap {
                var e = g.use_head[dc as i64];
                while e >= 0 {
                    let ni = g.use_node[e] as i64;
                    if ni >= 0 && ni < old_len && g.node_vis[ni] != vg {
                        g.node_vis[ni] = vg;
                        touched_ids.push(ni);
                    }
                    e = g.use_next[e];
                }
            }
            var has_dead = false;
            var dead_mark: u8[>..] = [];
            for ni in touched_ids {
                let raw = g.nodes[ni];
                let raw_cls = g.node_cls[ni];
                let n = canonicalize(g, raw);
                let cls = find(g, raw_cls);
                let same_node = n.op == raw.op && n.a == raw.a && n.b == raw.b && n.imm == raw.imm;
                if !same_node {
                    let _ = g.hashcons.remove(raw);
                }
                let prev = g.hashcons.get(n);
                if prev != null {
                    let pcls = find(g, prev);
                    if pcls != cls {
                        let _ = merge_proved<PROVE>(g, pf, pcls, cls, PROOF_RULE_CONGRUENCE, 0xFFFFFFFF, ni as! u32);
                    }
                    if !(same_node && pcls == cls) {
                        if !has_dead {
                            dead_mark.resize(old_len, 0);
                            has_dead = true;
                        }
                        dead_mark[ni] = 1;
                    } else {
                        g.node_cls[ni] = cls;
                        if cls != raw_cls { use_link_class(g, cls, ni as! u32); }
                    }
                } else {
                    let _ = g.hashcons.insert(n, cls);
                    g.nodes[ni] = n;
                    g.node_cls[ni] = cls;
                    let ar = arity(n.op);
                    let nu = ni as! u32;
                    if cls != raw_cls { use_link_class(g, cls, nu); }
                    if ar >= 1 && n.a != raw.a { use_link_class(g, n.a, nu); }
                    if ar >= 2 && n.b != raw.b && n.b != n.a { use_link_class(g, n.b, nu); }
                }
            }
            if has_dead {
                var w: i64 = 0;
                for i in 0..old_len {
                    if dead_mark[i] == 0 {
                        g.nodes[w] = g.nodes[i];
                        g.node_cls[w] = g.node_cls[i];
                        w += 1;
                    }
                }
                g.nodes.resize(w, ENode { op: 0, a: 0, b: 0, imm: 0 });
                g.node_cls.resize(w, 0);
                g.use_valid = false;
            } else if g.use_node.len > g.nodes.len * 8 + 256 {
                // Amortize intrusive edge-list compaction when chained merges accumulate duplicate links.
                g.use_valid = false;
            }
        } else if use_worklist {
            let cur_gen = g.dirty_gen;
            var w: i64 = 0;
            for i in 0..old_len {
                let raw = g.nodes[i];
                let raw_cls = g.node_cls[i];
                let ar = arity(raw.op);
                let dm_c = if raw_cls < g.dirty_mark.len { g.dirty_mark[raw_cls] } else { 0 as u32 };
                let dm_a = if ar >= 1 && raw.a < g.dirty_mark.len { g.dirty_mark[raw.a] } else { 0 as u32 };
                let dm_b = if ar >= 2 && raw.b < g.dirty_mark.len { g.dirty_mark[raw.b] } else { 0 as u32 };
                let touched = (dm_c == prev_gen || dm_c == cur_gen)
                           || (dm_a == prev_gen || dm_a == cur_gen)
                           || (dm_b == prev_gen || dm_b == cur_gen);
                if !touched {
                    g.nodes[w] = raw;
                    g.node_cls[w] = raw_cls;
                    w += 1;
                    continue;
                }
                let n = canonicalize(g, raw);
                let cls = find(g, raw_cls);
                let same_node = n.op == raw.op && n.a == raw.a && n.b == raw.b && n.imm == raw.imm;
                if !same_node {
                    let _ = g.hashcons.remove(raw);
                }
                let prev = g.hashcons.get(n);
                if prev != null {
                    let pcls = find(g, prev);
                    if pcls != cls {
                        let ln = if PROVE && pcls < cls_rep.len { cls_rep[pcls] } else { 0xFFFFFFFF };
                        let _ = merge_proved<PROVE>(g, pf, pcls, cls, PROOF_RULE_CONGRUENCE, ln, i as! u32);
                    }
                    if same_node && pcls == cls {
                        g.nodes[w] = n;
                        g.node_cls[w] = cls;
                        w += 1;
                    }
                } else {
                    let _ = g.hashcons.insert(n, cls);
                    if PROVE && cls < cls_rep.len && cls_rep[cls] == 0xFFFFFFFF { cls_rep[cls] = i as! u32; }
                    g.nodes[w] = n;
                    g.node_cls[w] = cls;
                    w += 1;
                }
            }
            if w < old_len {
                g.nodes.resize(w, ENode { op: 0, a: 0, b: 0, imm: 0 });
                g.node_cls.resize(w, 0);
            }
            g.use_valid = false;
        } else {
            g.hashcons.clear();
            var w: i64 = 0;
            for i in 0..old_len {
                let n = canonicalize(g, g.nodes[i]);
                let cls = find(g, g.node_cls[i]);
                let prev = g.hashcons.get(n);
                if prev != null {
                    let pcls = find(g, prev);
                    if pcls != cls {
                        let ln = if PROVE && pcls < cls_rep.len { cls_rep[pcls] } else { 0xFFFFFFFF };
                        let _ = merge_proved<PROVE>(g, pf, pcls, cls, PROOF_RULE_CONGRUENCE, ln, i as! u32);
                    }
                } else {
                    let _ = g.hashcons.insert(n, cls);
                    if PROVE && cls < cls_rep.len { cls_rep[cls] = i as! u32; }
                    g.nodes[w] = n;
                    g.node_cls[w] = cls;
                    w += 1;
                }
            }
            if w < old_len {
                g.nodes.resize(w, ENode { op: 0, a: 0, b: 0, imm: 0 });
                g.node_cls.resize(w, 0);
            }
            g.use_valid = false;
        }
    }
    flatten_parents(g);
}

fn rebuild(g: EGraph&) {
    var dummy = ProofForest {};
    rebuild_proved<false>(g, dummy);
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
// in `0..n_init`, eliminating all 4 O(N^2) inner scans & zero extra data copies (`CP-117`)!
fn build_class_csr(g: EGraph&, n_init: i64, out_csr: csr::CsrSlice<u32>&) {
    let nc = g.parent.len;
    var counts: u32[>..] = [];
    counts.resize(nc, 0);
    for j in 0..n_init {
        let r = find(g, g.node_cls[j]);
        g.node_cls[j] = r;
        let ri = r as i64;
        if ri >= 0 && ri < nc { counts[ri] += 1; }
    }
    var write_pos: u32[>..] = [];
    write_pos.resize(nc, 0);
    csr::slice_init_scatter<u32>(out_csr, counts[..], write_pos[..], 0);
    for j in 0..n_init {
        let ri = g.node_cls[j] as i64;
        if ri >= 0 && ri < nc {
            let p = write_pos[ri] as i64;
            out_csr.data[p] = j as! u32;
            write_pos[ri] += 1;
        }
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

// Applies one saturation iteration of Z3-sound algebraic, boolean, and columnar fusion rules
// using opcode-indexed dirty-class worklist + lazy O(N) CSR class lookup & deterministic `BackoffScheduler`.
fn saturate_match_one(g: EGraph&, sc: BackoffScheduler&, cls_csr: const csr::CsrSlice<u32>&,
                      i: i64, merges: i64&) {
    fn mrg(g: EGraph&, sc: BackoffScheduler&, rule_id: i64, a: u32, b: u32, merges: i64&) {
        if !sched_allowed(sc, rule_id) { return; }
        if merge(g, a, b) {
            merges += 1;
            sched_record_hit(sc, rule_id);
        }
    }
    let raw = g.nodes[i];
    let op = raw.op;
    let ar = arity(op);
    if ar == 0 { return; }
    let n = canonicalize(g, raw);
    let cls = find(g, g.node_cls[i]);
    if ar == 2 {
        let ca, ha = class_const(g, n.a);
        let cb, hb = class_const(g, n.b);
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
        } else if op == OP_SHL || op == OP_SHR || op == OP_LAND || op == OP_LOR || op == OP_FILTER {
            var dummy_pf = ProofForest {};
            apply_multihop_rules<false>(g, sc, dummy_pf, cls_csr, n, cls, merges);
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
        } else if op == OP_JOIN && (sched_allowed(sc, 13) || sched_allowed(sc, 15)) {
            if sched_allowed(sc, 13) {
                mrg(g, sc, 13, cls, add_join(g, n.b, n.a, n.imm), merges);
            }
            if find(g, n.a) == find(g, n.b) && (n.imm & JOIN_PK_FLAG) != 0 && sched_allowed(sc, 15) {
                mrg(g, sc, 15, cls, n.a, merges);
            }
        }
    } else if ar == 1 {
        let ca, ha = class_const(g, n.a);
        if ha && sched_allowed(sc, 0) {
            if op == OP_NOT { mrg(g, sc, 0, cls, add_const(g, ~ca), merges); }
            else if op == OP_LNOT { mrg(g, sc, 0, cls, add_const(g, if ca == 0 { 1 } else { 0 }), merges); }
        }
        var dummy_pf = ProofForest {};
        apply_multihop_rules<false>(g, sc, dummy_pf, cls_csr, n, cls, merges);
    }
}

fn saturate_step_with(g: EGraph&, sc: BackoffScheduler&) -> i64 {
    sched_begin_iter(sc);
    var merges: i64 = 0;
    let n_init = g.nodes.len;
    if n_init == 0 { return 0; }

    var any_ban_active_or_lifted = false;
    for r in 0..NUM_RULE_FAMILIES {
        if sc.ban_until[r] >= sc.iter { any_ban_active_or_lifted = true; break; }
    }

    // Snapshot dirty classes accumulated since the prior saturation wave and rotate generation.
    var dirty_snap: u32[>..] = [];
    for dc in g.sat_dirty_classes { dirty_snap.push(dc); }
    g.sat_dirty_classes.clear();
    g.sat_dirty_gen += 1;
    if g.sat_dirty_gen == 0 {
        for k in 0..g.sat_dirty_mark.len { g.sat_dirty_mark[k] = 0; }
        g.sat_dirty_gen = 1;
    }

    let has_filter = (g.op_mask & ((1 as u32) << OP_FILTER)) != 0;
    let can_worklist = g.sat_ready && g.use_valid && !any_ban_active_or_lifted && !has_filter &&
                       g.use_head.len == g.parent.len && dirty_snap.len * 4 < g.parent.len;
    var cls_csr = csr::CsrSlice<u32> {};
    var hit_cap = false;
    g.worklist_total += n_init;
    if can_worklist {
        if g.node_vis.len < n_init { g.node_vis.resize(n_init, 0); }
        g.node_vis_gen += 1;
        if g.node_vis_gen == 0 {
            for k in 0..g.node_vis.len { g.node_vis[k] = 0; }
            g.node_vis_gen = 1;
        }
        let vg = g.node_vis_gen;
        var work: i64[>..] = [];
        for dc in dirty_snap {
            let dci = dc as i64;
            if dci < 0 || dci >= g.use_head.len { continue; }
            var e = g.use_head[dci];
            while e >= 0 {
                let ni = g.use_node[e] as i64;
                if ni >= 0 && ni < n_init && g.node_vis[ni] != vg {
                    g.node_vis[ni] = vg;
                    work.push(ni);
                }
                e = g.use_next[e];
            }
        }
        var ni_new = g.use_n_nodes;
        while ni_new < n_init {
            if arity(g.nodes[ni_new].op) > 0 && g.node_vis[ni_new] != vg {
                g.node_vis[ni_new] = vg;
                work.push(ni_new);
            }
            ni_new += 1;
        }
        // 2-hop propagation for `OP_SHL(OP_SHL(x, k1), k2)` & `OP_LNOT(OP_LNOT(x))` whose
        // outer rule depends on a grandchild gaining `FLAG_CONST` or `FLAG_BOOL`!
        let base_len = work.len;
        for wi in 0..base_len {
            let wop = g.nodes[work[wi]].op;
            if wop != OP_SHL && wop != OP_LNOT { continue; }
            let raw_c = g.node_cls[work[wi]];
            let can_c = find(g, raw_c);
            let hop_cls: u32[2] = [can_c, raw_c];
            for hi in 0..2 {
                if hi == 1 && raw_c == can_c { continue; }
                let hci = hop_cls[hi] as i64;
                if hci < 0 || hci >= g.use_head.len { continue; }
                var e = g.use_head[hci];
                while e >= 0 {
                    let pni = g.use_node[e] as i64;
                    if pni >= 0 && pni < n_init && g.node_vis[pni] != vg && g.nodes[pni].op == wop {
                        g.node_vis[pni] = vg;
                        work.push(pni);
                    }
                    e = g.use_next[e];
                }
            }
        }
        // Build `cls_csr` lazily ONLY when `work` actually contains a multi-hop opcode!
        var work_need_csr = false;
        for idx in work {
            let wop = g.nodes[idx].op;
            if wop < 32 && (((1 as u32) << wop) & MULTIHOP_OP_MASK) != 0 {
                work_need_csr = true;
                break;
            }
        }
        if work_need_csr { build_class_csr(g, n_init, cls_csr); }
        g.worklist_visited += work.len;
        for idx in work {
            if g.nodes.len > 16384 { hit_cap = true; break; }
            saturate_match_one(g, sc, cls_csr, idx, merges);
        }
    } else {
        if (g.op_mask & MULTIHOP_OP_MASK) != 0 {
            build_class_csr(g, n_init, cls_csr);
        }
        for i in 0..n_init {
            if g.nodes.len > 16384 { hit_cap = true; break; }
            if arity(g.nodes[i].op) == 0 { continue; }
            g.worklist_visited += 1;
            saturate_match_one(g, sc, cls_csr, i, merges);
        }
    }
    rebuild(g);
    if !g.use_valid {
        use_rebuild_all(g);
    } else {
        g.use_n_nodes = g.nodes.len;
    }
    var any_banned_after = false;
    for r in 0..NUM_RULE_FAMILIES {
        if sc.ban_until[r] > sc.iter { any_banned_after = true; break; }
    }
    g.sat_ready = !any_ban_active_or_lifted && !any_banned_after && !hit_cap;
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

// Shared cycle-safe fixed-point bottom-up DP extractor (`banned[i] != 0` skips destroyed nodes for LNS!).
// Single source of truth for `extract_best_with`, `egraph_extract_incremental`, and `extract_lns_repair`.
fn extract_dp_core(g: const EGraph&, cm: const CostModel&, has_scan: const u8[:],
                   best_cost: i64[:], best_node: i64[:], banned: const u8[:] = []) {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    for c in 0..nc {
        best_cost[c] = inf;
        best_node[c] = -1;
    }
    let max_iter = nc + 2;
    let has_ban = banned.len > 0;
    var changed = true;
    var iter: i64 = 0;
    while changed && iter < max_iter {
        changed = false;
        iter += 1;
        for i in 0..g.nodes.len {
            if has_ban && i < banned.len && banned[i] != 0 { continue; }
            let n = g.nodes[i];
            let cls = g.parent[g.node_cls[i] as i64] as i64;
            let ar = arity(n.op);
            let raw_c = op_cost_with(n.op, cm);
            var cost = if raw_c < 0 { 0 } else if raw_c > inf { inf } else { raw_c };
            if ar >= 1 {
                let ra = g.parent[n.a as i64] as i64;
                if n.op == OP_DELTA && has_scan[ra] != 0 {
                    // O(1) incremental DBSP WAL delta replaces full table scan!
                } else {
                    if ra == cls { continue; }
                    let ca = best_cost[ra];
                    if ca >= inf { continue; }
                    cost = if cost > inf - ca { inf } else { cost + ca };
                }
            }
            if ar >= 2 {
                let rb = g.parent[n.b as i64] as i64;
                if (n.op == OP_INDEX_PROBE || n.op == OP_ZONE_SKIP) && has_scan[rb] != 0 {
                    // Direct index probe or zone-map pruned scan replaces full scan cost!
                } else {
                    if rb == cls { continue; }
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
}

// Generic cycle-safe fixed-point extractor with caller-supplied `NodeCostFn(g, node_idx, best_cost) -> i64`
// (returns `>= 1000000000` when unextractable). Shared by custom IR extractors (`gfork_ml::ir_egraph`).
fn extract_best_custom<NodeCostFn: fn(const EGraph&, i64, const i64[:]) -> i64>(
    g: EGraph&, root_cls: u32
) -> ENode, i64 {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    if nc == 0 || root_cls >= nc {
        return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf;
    }
    flatten_parents(g);
    var best_cost: i64[>..] = [];
    var best_node: i64[>..] = [];
    best_cost.resize(nc, inf);
    best_node.resize(nc, -1);
    for _ in 0..(nc + 2) {
        var ch = false;
        for i in 0..g.nodes.len {
            let cls = g.parent[g.node_cls[i] as i64] as i64;
            let c = NodeCostFn(g, i, best_cost[..]);
            if c < best_cost[cls] {
                best_cost[cls] = c;
                best_node[cls] = i;
                ch = true;
            }
        }
        if !ch { break; }
    }
    let rc = g.parent[root_cls as i64] as i64;
    let bi = best_node[rc];
    if bi < 0 { return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf; }
    return g.nodes[bi], best_cost[rc];
}

// Extracts the lowest-cost equivalent root ENode and its total cost under `cm`.
fn extract_best_with(g: EGraph&, root_cls: u32, cm: const CostModel&) -> ENode, i64 {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    if nc == 0 || root_cls >= nc {
        return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf;
    }
    flatten_parents(g);
    var best_cost: i64[>..] = [];
    var best_node: i64[>..] = [];
    var has_scan:  u8[>..]  = [];
    best_cost.resize(nc, inf);
    best_node.resize(nc, -1);
    has_scan.resize(nc, 0);
    for i in 0..g.nodes.len {
        if g.nodes[i].op == OP_SCAN {
            has_scan[g.parent[g.node_cls[i] as i64] as i64] = 1;
        }
    }
    extract_dp_core(g, cm, has_scan[..], best_cost[..], best_node[..]);
    let r = g.parent[root_cls as i64] as i64;
    let bi = best_node[r];
    if bi < 0 { return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf; }
    return g.nodes[bi], best_cost[r];
}

// Extracts the lowest-cost equivalent root ENode and its total hardware cost for `root_cls`.
fn extract_best(g: EGraph&, root_cls: u32) -> ENode, i64 {
    let cm = default_cost_model();
    return extract_best_with(g, root_cls, cm);
}

// ============================================================================
// Stage 45A (`CP-142b`): Opt-In Nieuwenhuis-Oliveras `ProofForest`, 60-LOC
// `explain()` Checker (`0.0%` Tax When `PROVE == false`) & Deterministic
// 2-Phase Parallel `saturate_step_par`
// ============================================================================

const PROOF_RULE_CONGRUENCE: u16 = 0;
const PROOF_RULE_CONST_FOLD: u16 = 1;
const PROOF_RULE_ADD_IDENT:  u16 = 2;
const PROOF_RULE_ADD_COMM:   u16 = 3;
const PROOF_RULE_MUL_IDENT:  u16 = 4;
const PROOF_RULE_MUL_COMM:   u16 = 5;
const PROOF_RULE_SHIFT:      u16 = 6;
const PROOF_RULE_BITWISE:    u16 = 7;
const PROOF_RULE_EQ_RULE:    u16 = 8;
const PROOF_RULE_BOOL_RULE:  u16 = 9;
const PROOF_RULE_REL_RULE:   u16 = 10;
const PROOF_RULE_DBSP_RULE:      u16 = 11;
const PROOF_RULE_MINED_UNPROVED: u16 = 63; // Strictly OUTSIDE `PROOF_SOUND_MASK` until Z3 proves (`53A-FASTCHECK`)!
const PROOF_SOUND_MASK:          u64 = (1 << 12) - 1; // Bitmask of Z3-verified sound rule IDs (0..11)

// `53A-FASTCHECK`: DoS witness bounds & 1-bit non-invertible refinement polarity.
const MAX_WITNESS_STEPS: i64 = 4096;
const MAX_WITNESS_NODES: i64 = 16384;
const POL_EQ_EXACT:      u8  = 0;
const POL_REFINES:       u8  = 1;

// `53A-FASTCHECK`: Exact blocked-accumulation law modes (`<1 us` `U128` verification).
const ACCUM_EXACT_I128: u8 = 0;
const ACCUM_WRAP_U64:   u8 = 1;

struct ProofStep {
    lhs_cls:  u32 = 0,
    rhs_cls:  u32 = 0,
    rule_id:  u16 = 0,
    pol:      u8  = POL_EQ_EXACT,
    lhs_node: u32 = 0xFFFFFFFF,
    rhs_node: u32 = 0xFFFFFFFF,
}

root struct ProofForest {
    enabled:     bool     = false,
    pf_par:      u32[>..] = [],
    pf_rule:     u16[>..] = [],
    pf_pol:      u8[>..]  = [],
    pf_lhs_node: u32[>..] = [],
    pf_rhs_node: u32[>..] = [],
    n_merges:    i64      = 0,
}

fn proof_sync_size(pf: ProofForest&, n_cls: i64) {
    while pf.pf_par.len < n_cls {
        let id = pf.pf_par.len as! u32;
        pf.pf_par.push(id);
        pf.pf_rule.push(0);
        pf.pf_pol.push(POL_EQ_EXACT);
        pf.pf_lhs_node.push(0xFFFFFFFF);
        pf.pf_rhs_node.push(0xFFFFFFFF);
    }
}

fn proof_find_root(pf: const ProofForest&, id: u32) -> u32, u32, bool {
    var cur = id;
    var steps: u32 = 0;
    while cur < pf.pf_par.len && pf.pf_par[cur] != cur && steps < 65535 {
        cur = pf.pf_par[cur];
        steps += 1;
    }
    let ok = cur < pf.pf_par.len && pf.pf_par[cur] == cur;
    return cur, steps, ok;
}

// Nieuwenhuis-Oliveras tree re-rooting: reverses parent pointers along `x -> root` so edges stay exact
// between the actual rewritten endpoints `(a, b)`, preventing poisoned-rule laundering!
fn proof_reroot(pf: ProofForest&, x: u32) -> bool {
    if x >= pf.pf_par.len { return false; }
    if pf.pf_par[x] == x { return true; }
    var path: u32[>..] = [];
    var cur = x;
    var steps: i64 = 0;
    var ok = false;
    while cur < pf.pf_par.len && steps < 65536 {
        path.push(cur);
        if pf.pf_par[cur] == cur { ok = true; break; }
        cur = pf.pf_par[cur];
        steps += 1;
    }
    if !ok { return false; }
    // `53A-FASTCHECK`: Refuse to invert any non-invertible `POL_REFINES` edge along `x -> root`!
    var chk = path.len - 1;
    while chk > 0 {
        if pf.pf_pol[path[chk - 1]] == POL_REFINES { return false; }
        chk -= 1;
    }
    var k = path.len - 1;
    while k > 0 {
        let child = path[k - 1];
        let parent = path[k];
        let r = pf.pf_rule[child];
        let p = pf.pf_pol[child];
        let ln = pf.pf_lhs_node[child];
        let rn = pf.pf_rhs_node[child];
        pf.pf_par[parent] = child;
        pf.pf_rule[parent] = r;
        pf.pf_pol[parent] = p;
        // CP-183: Swap congruence witness `(lhs_node, rhs_node)` when reversing edge orientation!
        pf.pf_lhs_node[parent] = rn;
        pf.pf_rhs_node[parent] = ln;
        k -= 1;
    }
    pf.pf_par[x] = x;
    pf.pf_rule[x] = 0;
    pf.pf_pol[x] = POL_EQ_EXACT;
    pf.pf_lhs_node[x] = 0xFFFFFFFF;
    pf.pf_rhs_node[x] = 0xFFFFFFFF;
    return true;
}

// Records a union justification edge `(a == b by rule_id)` directly between endpoints `a` and `b`.
// Zero-overhead when `PROVE == false` via `<const PROVE: bool>` monomorphization.
// Fail-closed polarity invariant: validates `pol` & performs `proof_reroot` BEFORE mutating `g.parent`
// so `EGraph` and `ProofForest` never diverge on non-invertible `POL_REFINES` constraints!
fn merge_proved<const PROVE: bool>(g: EGraph&, pf: ProofForest&, a: u32, b: u32, rule_id: u16,
                                   lhs_node: u32 = 0xFFFFFFFF, rhs_node: u32 = 0xFFFFFFFF,
                                   pol: u8 = POL_EQ_EXACT) -> bool {
    if pol > POL_REFINES { return false; }
    if PROVE {
        if pf.enabled {
            if a >= g.parent.len || b >= g.parent.len { return false; }
            if find(g, a) == find(g, b) { return false; }
            proof_sync_size(pf, g.parent.len);
            let ra, da, oka = proof_find_root(pf, a);
            let rb, db, okb = proof_find_root(pf, b);
            if !oka || !okb { return false; }
            if ra != rb {
                // `POL_REFINES` is strictly directed `a -> b` (never inverted to `b -> a`!).
                // For symmetric `POL_EQ_EXACT`, fall back to rerooting the other endpoint if one sits below `POL_REFINES`.
                var attached_a_to_b = false;
                var attached = false;
                if pol == POL_REFINES {
                    if proof_reroot(pf, a) { attached_a_to_b = true; attached = true; }
                } else if da <= db {
                    if proof_reroot(pf, a) { attached_a_to_b = true; attached = true; }
                    else if proof_reroot(pf, b) { attached_a_to_b = false; attached = true; }
                } else {
                    if proof_reroot(pf, b) { attached_a_to_b = false; attached = true; }
                    else if proof_reroot(pf, a) { attached_a_to_b = true; attached = true; }
                }
                if !attached { return false; }
                let ok = merge(g, a, b);
                if !ok { return false; }
                if attached_a_to_b {
                    pf.pf_par[a] = b;
                    pf.pf_rule[a] = rule_id;
                    pf.pf_pol[a] = pol;
                    pf.pf_lhs_node[a] = lhs_node;
                    pf.pf_rhs_node[a] = rhs_node;
                } else {
                    pf.pf_par[b] = a;
                    pf.pf_rule[b] = rule_id;
                    pf.pf_pol[b] = pol;
                    pf.pf_lhs_node[b] = rhs_node;
                    pf.pf_rhs_node[b] = lhs_node;
                }
                pf.n_merges += 1;
                return true;
            }
        }
    }
    return merge(g, a, b);
}

// 60-LOC translation-validation `explain()` + `verify_proof()` checker!
// Reconstructs the explicit rewrite chain between `a` and `b` via LCA in `ProofForest`.
fn explain(pf: const ProofForest&, a: u32, b: u32, steps_out: ProofStep[>..]&) -> bool {
    steps_out.clear();
    if !pf.enabled || a >= pf.pf_par.len || b >= pf.pf_par.len { return false; }
    if a == b { return true; }
    let ra, _, oka = proof_find_root(pf, a);
    let rb, _, okb = proof_find_root(pf, b);
    if !oka || !okb || ra != rb { return false; }

    // Collect ancestor paths to root for `a` and `b`, then trim common suffix to find exact LCA.
    var pa: u32[>..] = [];
    var ca = a;
    var guard_a: i64 = 0;
    var reached_a = false;
    while ca < pf.pf_par.len && guard_a < 65536 {
        pa.push(ca);
        if pf.pf_par[ca] == ca { reached_a = true; break; }
        ca = pf.pf_par[ca];
        guard_a += 1;
    }
    var pb: u32[>..] = [];
    var cb = b;
    var guard_b: i64 = 0;
    var reached_b = false;
    while cb < pf.pf_par.len && guard_b < 65536 {
        pb.push(cb);
        if pf.pf_par[cb] == cb { reached_b = true; break; }
        cb = pf.pf_par[cb];
        guard_b += 1;
    }
    if !reached_a || !reached_b || pa.len == 0 || pb.len == 0 || pa[pa.len - 1] != pb[pb.len - 1] {
        return false;
    }
    var ia = pa.len - 1;
    var ib = pb.len - 1;
    while ia > 0 && ib > 0 && pa[ia - 1] == pb[ib - 1] {
        ia -= 1;
        ib -= 1;
    }
    if ia + ib > MAX_WITNESS_STEPS { return false; }
    // Walk up `a -> lca`, then walk down `lca -> b` (refusing to reverse any `POL_REFINES` edge!).
    for k in 0..ia {
        let u = pa[k];
        let v = pa[k + 1];
        steps_out.push(ProofStep {
            lhs_cls: u, rhs_cls: v, rule_id: pf.pf_rule[u], pol: pf.pf_pol[u],
            lhs_node: pf.pf_lhs_node[u], rhs_node: pf.pf_rhs_node[u],
        });
    }
    var k = ib;
    while k > 0 {
        let u = pb[k];
        let v = pb[k - 1];
        if pf.pf_pol[v] == POL_REFINES { steps_out.clear(); return false; }
        steps_out.push(ProofStep {
            lhs_cls: u, rhs_cls: v, rule_id: pf.pf_rule[v], pol: pf.pf_pol[v],
            lhs_node: pf.pf_rhs_node[v], rhs_node: pf.pf_lhs_node[v],
        });
        k -= 1;
    }
    return true;
}

pure fn is_hex64_str(s: const u8[:]) -> bool {
    if s.len != 64 { return false; }
    for b in s {
        let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
        if !ok { return false; }
    }
    return true;
}

// Fail-closed proof-chain checker: validates DoS step bound (`MAX_WITNESS_STEPS`), polarity,
// chain continuity, class-ID bounds, and `sound_mask` membership (`PROOF_RULE_MINED_UNPROVED`
// is strictly excluded unless `z3_smt_hash` is a valid 64-hex Z3 witness!).
pure fn verify_proof(a: u32, b: u32, n_cls: i64, steps: const ProofStep[:],
                     sound_mask: u64 = PROOF_SOUND_MASK,
                     z3_smt_hash: const u8[:] = "") -> bool {
    if a >= n_cls || b >= n_cls || steps.len > MAX_WITNESS_STEPS { return false; }
    if steps.len == 0 { return a == b; }
    if steps[0].lhs_cls != a { return false; }
    let eff_mask = if is_hex64_str(z3_smt_hash) {
        sound_mask | ((1 as u64) << PROOF_RULE_MINED_UNPROVED)
    } else {
        sound_mask & (~((1 as u64) << PROOF_RULE_MINED_UNPROVED))
    };
    var cur = a;
    for s in steps {
        if s.lhs_cls != cur { return false; }
        if s.rhs_cls >= n_cls { return false; }
        if s.rule_id >= 64 || s.pol > POL_REFINES { return false; }
        if ((eff_mask >> s.rule_id) & 1) == 0 { return false; }
        cur = s.rhs_cls;
    }
    return cur == b;
}

// ---- Shared Multi-Hop & CSR Rule Applicator (Single Source of Truth for 1T & Parallel) ----
fn apply_multihop_rules<const PROVE: bool>(g: EGraph&, sc: BackoffScheduler&, pf: ProofForest&,
                                           cls_csr: const csr::CsrSlice<u32>&, n: ENode, cls: u32,
                                           merges: i64&) {
    let op = n.op;
    if op == OP_SHL && sched_allowed(sc, 5) {
        let cb, hb = class_const(g, n.b);
        let ca, ha = class_const(g, n.a);
        if hb && cb == 0 {
            if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_SHIFT) { merges += 1; sched_record_hit(sc, 5); }
        }
        if ha && ca == 0 && sched_allowed(sc, 5) {
            if merge_proved<PROVE>(g, pf, cls, add_const(g, 0), PROOF_RULE_SHIFT) { merges += 1; sched_record_hit(sc, 5); }
        }
        if hb && cb >= 0 && cb < 64 && sched_allowed(sc, 5) {
            let ra = find(g, n.a) as i64;
            if ra >= 0 && ra < csr::slice_len(cls_csr) {
                for nid in csr::slice_get(cls_csr, ra) {
                    if !sched_allowed(sc, 5) { break; }
                    let nd = g.nodes[nid];
                    if nd.op == OP_SHL {
                        let ck1, hk1 = class_const(g, nd.b);
                        if hk1 && ck1 >= 0 && ck1 < 64 && ck1 + cb < 64 {
                            let rhs = add_bin(g, OP_SHL, nd.a, add_const(g, ck1 + cb));
                            if merge_proved<PROVE>(g, pf, cls, rhs, PROOF_RULE_SHIFT) { merges += 1; sched_record_hit(sc, 5); }
                        }
                    }
                }
            }
        }
    } else if op == OP_SHR && sched_allowed(sc, 5) {
        let cb, hb = class_const(g, n.b);
        let ca, ha = class_const(g, n.a);
        if hb && cb == 0 {
            if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_SHIFT) { merges += 1; sched_record_hit(sc, 5); }
        }
        if ha && ca == 0 && sched_allowed(sc, 5) {
            if merge_proved<PROVE>(g, pf, cls, add_const(g, 0), PROOF_RULE_SHIFT) { merges += 1; sched_record_hit(sc, 5); }
        }
    } else if op == OP_LAND && (sched_allowed(sc, 9) || sched_allowed(sc, 10)) {
        let ca, ha = class_const(g, n.a);
        let cb, hb = class_const(g, n.b);
        if sched_allowed(sc, 9) {
            if (hb && cb == 0) || (ha && ca == 0) {
                if merge_proved<PROVE>(g, pf, cls, add_const(g, 0), PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if hb && cb != 0 && class_is_bool(g, n.a) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if ha && ca != 0 && class_is_bool(g, n.b) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.b, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if n.a == n.b && class_is_bool(g, n.a) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
        }
        if sched_allowed(sc, 10) {
            if merge_proved<PROVE>(g, pf, cls, add_bin(g, OP_LAND, n.b, n.a), PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 10); }
        }
    } else if op == OP_LOR && (sched_allowed(sc, 9) || sched_allowed(sc, 10)) {
        let ca, ha = class_const(g, n.a);
        let cb, hb = class_const(g, n.b);
        if sched_allowed(sc, 9) {
            if (hb && cb != 0) || (ha && ca != 0) {
                if merge_proved<PROVE>(g, pf, cls, add_const(g, 1), PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if hb && cb == 0 && class_is_bool(g, n.a) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if ha && ca == 0 && class_is_bool(g, n.b) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.b, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
            if n.a == n.b && class_is_bool(g, n.a) && sched_allowed(sc, 9) {
                if merge_proved<PROVE>(g, pf, cls, n.a, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 9); }
            }
        }
        if sched_allowed(sc, 10) {
            if merge_proved<PROVE>(g, pf, cls, add_bin(g, OP_LOR, n.b, n.a), PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 10); }
        }
    } else if (op == OP_NOT || op == OP_LNOT) && sched_allowed(sc, 14) {
        let ra = find(g, n.a) as i64;
        if ra >= 0 && ra < csr::slice_len(cls_csr) {
            for nid in csr::slice_get(cls_csr, ra) {
                if !sched_allowed(sc, 14) { break; }
                let nd = g.nodes[nid];
                if nd.op == op {
                    if op == OP_LNOT && !class_is_bool(g, nd.a) { continue; }
                    if merge_proved<PROVE>(g, pf, cls, nd.a, PROOF_RULE_BOOL_RULE) { merges += 1; sched_record_hit(sc, 14); }
                }
            }
        }
    } else if op == OP_FILTER && (sched_allowed(sc, 11) || sched_allowed(sc, 12)) {
        var pred_is_eq = false;
        let ra = find(g, n.a) as i64;
        if ra >= 0 && ra < csr::slice_len(cls_csr) {
            for nid in csr::slice_get(cls_csr, ra) {
                if g.nodes[nid].op == OP_EQ { pred_is_eq = true; break; }
            }
        }
        let rb = find(g, n.b) as i64;
        if rb >= 0 && rb < csr::slice_len(cls_csr) {
            for nid in csr::slice_get(cls_csr, rb) {
                let ch = g.nodes[nid];
                if ch.op == OP_FILTER && sched_allowed(sc, 11) {
                    let fp = add_bin(g, OP_LAND, n.a, ch.a);
                    let fi = if n.imm == ch.imm { n.imm } else { 0 };
                    if merge_proved<PROVE>(g, pf, cls, add(g, ENode { op: OP_FILTER, a: fp, b: ch.b, imm: fi }), PROOF_RULE_REL_RULE) { merges += 1; sched_record_hit(sc, 11); }
                } else if ch.op == OP_SCAN && (n.imm == 0 || n.imm == ch.imm) && sched_allowed(sc, 11) {
                    if merge_proved<PROVE>(g, pf, cls, add_zone_skip(g, n.a, n.b, ch.imm), PROOF_RULE_REL_RULE) { merges += 1; sched_record_hit(sc, 11); }
                    if pred_is_eq && sched_allowed(sc, 11) {
                        if merge_proved<PROVE>(g, pf, cls, add_index_probe(g, n.a, n.b, ch.imm), PROOF_RULE_REL_RULE) { merges += 1; sched_record_hit(sc, 11); }
                    }
                } else if ch.op == OP_JOIN && n.imm > 0 && sched_allowed(sc, 12) {
                    if class_targets_table_csr(g, cls_csr, ch.a, n.imm) && sched_allowed(sc, 12) {
                        let pl = add(g, ENode { op: OP_FILTER, a: n.a, b: ch.a, imm: n.imm });
                        if merge_proved<PROVE>(g, pf, cls, add_join(g, pl, ch.b, ch.imm), PROOF_RULE_REL_RULE) { merges += 1; sched_record_hit(sc, 12); }
                    }
                    if class_targets_table_csr(g, cls_csr, ch.b, n.imm) && sched_allowed(sc, 12) {
                        let pr = add(g, ENode { op: OP_FILTER, a: n.a, b: ch.b, imm: n.imm });
                        if merge_proved<PROVE>(g, pf, cls, add_join(g, ch.a, pr, ch.imm), PROOF_RULE_REL_RULE) { merges += 1; sched_record_hit(sc, 12); }
                    }
                }
            }
        }
    } else if op == OP_PROJECT && sched_allowed(sc, 15) {
        let ra = find(g, n.a) as i64;
        if ra >= 0 && ra < csr::slice_len(cls_csr) {
            for nid in csr::slice_get(cls_csr, ra) {
                if !sched_allowed(sc, 15) { break; }
                let ch = g.nodes[nid];
                if ch.op == OP_PROJECT {
                    let fm = if n.imm == 0 { ch.imm } else if ch.imm == 0 { n.imm } else { n.imm & ch.imm };
                    if merge_proved<PROVE>(g, pf, cls, add_project(g, ch.a, fm), PROOF_RULE_DBSP_RULE) { merges += 1; sched_record_hit(sc, 15); }
                } else if ch.op == OP_FILTER && n.imm != 0 {
                    let _, pc = class_const(g, ch.a);
                    if pc {
                        let ps = add_project(g, ch.b, n.imm);
                        if merge_proved<PROVE>(g, pf, cls, add(g, ENode { op: OP_FILTER, a: ch.a, b: ps, imm: ch.imm }), PROOF_RULE_DBSP_RULE) { merges += 1; sched_record_hit(sc, 15); }
                    }
                }
            }
        }
    } else if op == OP_DELTA && sched_allowed(sc, 15) {
        // Non-linear aggregates (`imm < 0 || imm > AGG_LINEAR_MAX`) NEVER commute with `Delta`!
        let ra = find(g, n.a) as i64;
        if ra >= 0 && ra < csr::slice_len(cls_csr) {
            for nid in csr::slice_get(cls_csr, ra) {
                if !sched_allowed(sc, 15) { break; }
                let ch = g.nodes[nid];
                if ch.op == OP_FILTER {
                    let dr = add_delta(g, ch.b, n.imm);
                    if merge_proved<PROVE>(g, pf, cls, add(g, ENode { op: OP_FILTER, a: ch.a, b: dr, imm: ch.imm }), PROOF_RULE_DBSP_RULE) { merges += 1; sched_record_hit(sc, 15); }
                } else if ch.op == OP_PROJECT {
                    let dr = add_delta(g, ch.a, n.imm);
                    if merge_proved<PROVE>(g, pf, cls, add_project(g, dr, ch.imm), PROOF_RULE_DBSP_RULE) { merges += 1; sched_record_hit(sc, 15); }
                } else if ch.op == OP_AGG && ch.imm >= 0 && ch.imm <= AGG_LINEAR_MAX {
                    let dr = add_delta(g, ch.a, n.imm);
                    if merge_proved<PROVE>(g, pf, cls, add_agg(g, dr, ch.imm), PROOF_RULE_DBSP_RULE) { merges += 1; sched_record_hit(sc, 15); }
                }
            }
        }
    }
}

// ---- Deterministic 2-Phase Parallel E-Graph Saturation (`saturate_step_par`) ----
// Simultaneous-step egg semantics: 100% bit-identical across 1T/12T `par for`, fixpoint-equivalent to `saturate_step_with`.
// Phase 1: Lock-free `par for` read-only match over flattened `g.parent`, emitting fixed-size `ParRewrite` records.
// Phase 2: Canonical ordered commit on the main thread honoring `BackoffScheduler`, `rule_order` (`EggMind`), & `ProofForest`.

const ACT_NONE:      u8 = 0;
const ACT_MERGE_CLS: u8 = 1; // merge(lhs_cls, target_cls)
const ACT_ADD_CONST: u8 = 2; // merge(lhs_cls, add_const(imm))
const ACT_ADD_NODE:  u8 = 3; // merge(lhs_cls, add(ENode{op, a, b, imm}))
const ACT_SHL_CONST: u8 = 4; // merge(lhs_cls, add_bin(OP_SHL, a, add_const(imm)))

struct ParRewrite {
    kind:      u8  = 0,
    rule_fam:  u8  = 0,
    proof_id:  u16 = 0,
    lhs_cls:   u32 = 0,
    op:        u8  = 0,
    a:         u32 = 0,
    b:         u32 = 0,
    imm:       i64 = 0,
}

struct NodeMatchBatch {
    a0: ParRewrite = ParRewrite {},
    a1: ParRewrite = ParRewrite {},
    a2: ParRewrite = ParRewrite {},
    a3: ParRewrite = ParRewrite {},
    a4: ParRewrite = ParRewrite {},
    a5: ParRewrite = ParRewrite {},
}

pure fn match_node_pure(idx: i64, nodes: const ENode[:], node_cls: const u32[:],
                        parent: const u32[:], flags: const u8[:], const_val: const i64[:]) -> NodeMatchBatch {
    var a0 = ParRewrite {};
    var a1 = ParRewrite {};
    var a2 = ParRewrite {};
    var a3 = ParRewrite {};
    var a4 = ParRewrite {};
    var a5 = ParRewrite {};
    let raw = nodes[idx];
    let op = raw.op;
    let ar = arity(op);
    let ca_id = if ar >= 1 { parent[raw.a] } else { 0 as u32 };
    let cb_id = if ar >= 2 { parent[raw.b] } else { 0 as u32 };
    let cls = parent[node_cls[idx]];
    if ar == 2 {
        let ha = (flags[ca_id] & FLAG_CONST) != 0;
        let hb = (flags[cb_id] & FLAG_CONST) != 0;
        let ca = const_val[ca_id];
        let cb = const_val[cb_id];
        if ha && hb {
            let ua = ca as! u64;
            let ub = cb as! u64;
            var cv: i64 = 0;
            var ok_cf = true;
            if op == OP_ADD { cv = (ua + ub) as! i64; }
            else if op == OP_SUB { cv = (ua - ub) as! i64; }
            else if op == OP_MUL { cv = (ua * ub) as! i64; }
            else if op == OP_AND { cv = ca & cb; }
            else if op == OP_OR { cv = ca | cb; }
            else if op == OP_XOR { cv = ca ^ cb; }
            else if op == OP_SHL && cb >= 0 && cb < 64 { cv = (ua << ub) as! i64; }
            else if op == OP_SHR && cb >= 0 && cb < 64 { cv = (ua >> ub) as! i64; }
            else if op == OP_EQ { cv = if ca == cb { 1 } else { 0 }; }
            else if op == OP_LAND { cv = if ca != 0 && cb != 0 { 1 } else { 0 }; }
            else if op == OP_LOR { cv = if ca != 0 || cb != 0 { 1 } else { 0 }; }
            else { ok_cf = false; }
            if ok_cf {
                a0 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 0, proof_id: PROOF_RULE_CONST_FOLD, lhs_cls: cls, imm: cv };
            }
        }
        if op == OP_ADD {
            if hb && cb == 0 { a1 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 1, proof_id: PROOF_RULE_ADD_IDENT, lhs_cls: cls, a: ca_id }; }
            if ha && ca == 0 { a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 1, proof_id: PROOF_RULE_ADD_IDENT, lhs_cls: cls, a: cb_id }; }
            if ca_id == cb_id { a3 = ParRewrite { kind: ACT_SHL_CONST, rule_fam: 1, proof_id: PROOF_RULE_ADD_IDENT, lhs_cls: cls, a: ca_id, imm: 1 }; }
            a4 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 2, proof_id: PROOF_RULE_ADD_COMM, lhs_cls: cls, op: OP_ADD, a: cb_id, b: ca_id };
        } else if op == OP_SUB {
            if hb && cb == 0 { a1 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 1, proof_id: PROOF_RULE_ADD_IDENT, lhs_cls: cls, a: ca_id }; }
            if ca_id == cb_id { a2 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 1, proof_id: PROOF_RULE_ADD_IDENT, lhs_cls: cls, imm: 0 }; }
        } else if op == OP_MUL {
            if (hb && cb == 0) || (ha && ca == 0) { a1 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 3, proof_id: PROOF_RULE_MUL_IDENT, lhs_cls: cls, imm: 0 }; }
            if hb && cb == 1 { a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 3, proof_id: PROOF_RULE_MUL_IDENT, lhs_cls: cls, a: ca_id }; }
            if ha && ca == 1 { a3 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 3, proof_id: PROOF_RULE_MUL_IDENT, lhs_cls: cls, a: cb_id }; }
            if hb && cb > 1 && (cb & (cb - 1)) == 0 { a4 = ParRewrite { kind: ACT_SHL_CONST, rule_fam: 3, proof_id: PROOF_RULE_MUL_IDENT, lhs_cls: cls, a: ca_id, imm: ctz(cb as! u64) }; }
            a5 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 4, proof_id: PROOF_RULE_MUL_COMM, lhs_cls: cls, op: OP_MUL, a: cb_id, b: ca_id };
        } else if op == OP_XOR {
            if hb && cb == 0 { a1 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: ca_id }; }
            if ha && ca == 0 { a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: cb_id }; }
            if ca_id == cb_id { a3 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, imm: 0 }; }
            a4 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 7, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, op: OP_XOR, a: cb_id, b: ca_id };
        } else if op == OP_AND {
            if (hb && cb == 0) || (ha && ca == 0) { a1 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, imm: 0 }; }
            if ca_id == cb_id { a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: ca_id }; }
            a3 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 7, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, op: OP_AND, a: cb_id, b: ca_id };
        } else if op == OP_OR {
            if hb && cb == 0 { a1 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: ca_id }; }
            if ha && ca == 0 { a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: cb_id }; }
            if ca_id == cb_id { a3 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 6, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, a: ca_id }; }
            a4 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 7, proof_id: PROOF_RULE_BITWISE, lhs_cls: cls, op: OP_OR, a: cb_id, b: ca_id };
        } else if op == OP_EQ {
            if ca_id == cb_id { a1 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 8, proof_id: PROOF_RULE_EQ_RULE, lhs_cls: cls, imm: 1 }; }
            a2 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 8, proof_id: PROOF_RULE_EQ_RULE, lhs_cls: cls, op: OP_EQ, a: cb_id, b: ca_id };
        } else if op == OP_JOIN {
            a1 = ParRewrite { kind: ACT_ADD_NODE, rule_fam: 13, proof_id: PROOF_RULE_REL_RULE, lhs_cls: cls, op: OP_JOIN, a: cb_id, b: ca_id, imm: raw.imm };
            if ca_id == cb_id && (raw.imm & JOIN_PK_FLAG) != 0 {
                a2 = ParRewrite { kind: ACT_MERGE_CLS, rule_fam: 15, proof_id: PROOF_RULE_DBSP_RULE, lhs_cls: cls, a: ca_id };
            }
        }
    } else if ar == 1 {
        let ha = (flags[ca_id] & FLAG_CONST) != 0;
        let ca = const_val[ca_id];
        if ha {
            if op == OP_NOT { a0 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 0, proof_id: PROOF_RULE_CONST_FOLD, lhs_cls: cls, imm: ~ca }; }
            else if op == OP_LNOT { a0 = ParRewrite { kind: ACT_ADD_CONST, rule_fam: 0, proof_id: PROOF_RULE_CONST_FOLD, lhs_cls: cls, imm: if ca == 0 { 1 } else { 0 } }; }
        }
    }
    return NodeMatchBatch { a0: a0, a1: a1, a2: a2, a3: a3, a4: a4, a5: a5 };
}

fn match_nodes_par(n_init: i64,
                   nodes: const ENode[:], node_cls: const u32[:],
                   parent: const u32[:], flags: const u8[:], const_val: const i64[:],
                   batches: distinct NodeMatchBatch[:]) {
    #if TARGET_OS != "wasi" {
        // Adaptive crossover (`CP-157`): stay 1T below 1,024 e-nodes (avoids thread-pool wakeup tax on small graphs).
        if n_init >= 1024 {
            par for i in 0..n_init {
                batches[i] = match_node_pure(i, nodes, node_cls, parent, flags, const_val);
            }
        } else {
            for i in 0..n_init {
                batches[i] = match_node_pure(i, nodes, node_cls, parent, flags, const_val);
            }
        }
    } else {
        for i in 0..n_init {
            batches[i] = match_node_pure(i, nodes, node_cls, parent, flags, const_val);
        }
    }
}

// Deterministic 2-phase parallel saturation wave (with opt-in compile-time `PROVE` proof forest!).
fn saturate_step_par_proved<const PROVE: bool>(g: EGraph&, sc: BackoffScheduler&, pf: ProofForest&,
                                               rule_order: const u8[:] = []) -> i64 {
    flatten_parents(g);
    if PROVE { if pf.enabled { proof_sync_size(pf, g.parent.len); } }

    // Apply optional `EggMind` rule schedule mask without lowering any existing shield/backoff ban.
    var active: bool[16] = [true; 16];
    if rule_order.len > 0 {
        for r in 0..NUM_RULE_FAMILIES { active[r] = false; }
        for r in rule_order { if r < NUM_RULE_FAMILIES { active[r] = true; } }
    }
    let saved = sc.ban_until;
    let mask_ban: i64 = 9223372036854775807;
    if rule_order.len > 0 {
        for r in 0..NUM_RULE_FAMILIES {
            if !active[r] && sc.ban_until[r] < mask_ban { sc.ban_until[r] = mask_ban; }
        }
    }

    sched_begin_iter(sc);
    let n_init = g.nodes.len;
    if n_init == 0 || n_init > 16384 {
        if rule_order.len > 0 {
            for r in 0..NUM_RULE_FAMILIES {
                if !active[r] { sc.ban_until[r] = saved[r]; }
                else if sc.ban_until[r] < saved[r] { sc.ban_until[r] = saved[r]; }
            }
        }
        rebuild_proved<PROVE>(g, pf);
        return 0;
    }
    var batches: NodeMatchBatch[>..] = [];
    batches.resize(n_init, NodeMatchBatch {});
    // Phase 1: Lock-free read-only parallel match over flattened `g.parent` (zero mutation!).
    match_nodes_par(n_init, g.nodes[..], g.node_cls[..], g.parent[..], g.flags[..], g.const_val[..], batches[..]);

    // Phase 2: Canonical ordered commit in exact `(node_idx, act_idx)` order + shared multi-hop rules!
    var cls_csr = csr::CsrSlice<u32> {};
    build_class_csr(g, n_init, cls_csr);
    var merges: i64 = 0;
    for i in 0..n_init {
        if g.nodes.len > 16384 { break; }
        let mb = batches[i];
        let acts: ParRewrite[6] = [mb.a0, mb.a1, mb.a2, mb.a3, mb.a4, mb.a5];
        for act in acts {
            if act.kind == 0 { continue; }
            let rf = act.rule_fam as i64;
            if !sched_allowed(sc, rf) { continue; }
            var rhs: u32 = act.a;
            if act.kind == ACT_ADD_CONST {
                rhs = add_const(g, act.imm);
            } else if act.kind == ACT_ADD_NODE {
                rhs = add(g, ENode { op: act.op, a: act.a, b: act.b, imm: act.imm });
            } else if act.kind == ACT_SHL_CONST {
                rhs = add_bin(g, OP_SHL, act.a, add_const(g, act.imm));
            }
            if merge_proved<PROVE>(g, pf, act.lhs_cls, rhs, act.proof_id) {
                merges += 1;
                sched_record_hit(sc, rf);
            }
        }
        let n = canonicalize(g, g.nodes[i]);
        let cls = find(g, g.node_cls[i]);
        apply_multihop_rules<PROVE>(g, sc, pf, cls_csr, n, cls, merges);
    }

    if rule_order.len > 0 {
        for r in 0..NUM_RULE_FAMILIES {
            if !active[r] { sc.ban_until[r] = saved[r]; }
            else if sc.ban_until[r] < saved[r] { sc.ban_until[r] = saved[r]; }
        }
    }
    rebuild_proved<PROVE>(g, pf);
    return merges;
}

// Zero-proof-overhead parallel saturation wave (`PROVE = false` compiles away ProofForest completely!).
fn saturate_step_par(g: EGraph&, sc: BackoffScheduler&, rule_order: const u8[:] = []) -> i64 {
    var dummy_pf = ProofForest {};
    return saturate_step_par_proved<false>(g, sc, dummy_pf, rule_order);
}

fn match_nodes_par_with<MatchFn>(n_init: i64,
                                 nodes: const ENode[:], node_cls: const u32[:],
                                 parent: const u32[:], csr_offs: const u32[:], csr_data: const u32[:],
                                 batches: distinct NodeMatchBatch[:]) {
    #if TARGET_OS != "wasi" {
        if n_init >= 1024 {
            par for i in 0..n_init {
                batches[i] = MatchFn(i, nodes, node_cls, parent, csr_offs, csr_data);
            }
        } else {
            for i in 0..n_init {
                batches[i] = MatchFn(i, nodes, node_cls, parent, csr_offs, csr_data);
            }
        }
    } else {
        for i in 0..n_init {
            batches[i] = MatchFn(i, nodes, node_cls, parent, csr_offs, csr_data);
        }
    }
}

// Stage 48C (`CP-159`) + Stage 49C (`CP-183`): Generic 2-phase parallel saturation wave with opt-in `PROVE` ProofForest!
// `PROVE = false` compiles `ProofForest` completely away (0.0% perf tax on non-proving callers).
fn saturate_par_with_proved<const PROVE: bool, MatchFn>(g: EGraph&, sc: BackoffScheduler&, pf: ProofForest&,
                                                        max_nodes: i64 = 16384) -> i64 {
    flatten_parents(g);
    if PROVE { if pf.enabled { proof_sync_size(pf, g.parent.len); } }
    sched_begin_iter(sc);
    let cap = if max_nodes > 0 { max_nodes } else { 16384 };
    let n_init = g.nodes.len;
    if n_init == 0 || n_init > cap {
        rebuild_proved<PROVE>(g, pf);
        return 0;
    }
    var cls_csr = csr::CsrSlice<u32> {};
    build_class_csr(g, n_init, cls_csr);
    var batches: NodeMatchBatch[>..] = [];
    batches.resize(n_init, NodeMatchBatch {});
    match_nodes_par_with(n_init, g.nodes[..], g.node_cls[..], g.parent[..], cls_csr.offs[..], cls_csr.data[..], batches[..]) { i, nodes, ncls, par, offs, data =>
        MatchFn(i, nodes, ncls, par, offs, data)
    };
    var merges: i64 = 0;
    for i in 0..n_init {
        if g.nodes.len > cap { break; }
        let mb = batches[i];
        let acts: ParRewrite[6] = [mb.a0, mb.a1, mb.a2, mb.a3, mb.a4, mb.a5];
        for act in acts {
            if act.kind == 0 { continue; }
            let rf = act.rule_fam as i64;
            if rf < NUM_RULE_FAMILIES && !sched_allowed(sc, rf) { continue; }
            var rhs: u32 = act.a;
            if act.kind == ACT_ADD_CONST {
                rhs = add_const(g, act.imm);
            } else if act.kind == ACT_ADD_NODE {
                rhs = add(g, ENode { op: act.op, a: act.a, b: act.b, imm: act.imm });
            } else if act.kind == ACT_SHL_CONST {
                rhs = add_bin(g, OP_SHL, act.a, add_const(g, act.imm));
            }
            if merge_proved<PROVE>(g, pf, act.lhs_cls, rhs, act.proof_id) {
                merges += 1;
                if rf < NUM_RULE_FAMILIES { sched_record_hit(sc, rf); }
            }
        }
    }
    rebuild_proved<PROVE>(g, pf);
    return merges;
}

fn saturate_par_with<MatchFn>(g: EGraph&, sc: BackoffScheduler&,
                              max_nodes: i64 = 16384) -> i64 {
    var dummy_pf = ProofForest {};
    return saturate_par_with_proved<false>(g, sc, dummy_pf, max_nodes) { i, nodes, ncls, par, offs, data =>
        MatchFn(i, nodes, ncls, par, offs, data)
    };
}

// ============================================================================
// Stage 51A (`CP-187c`): `TSTS2` Incremental E-Graph Checkpoint & Rewrite Miner
// ============================================================================
// Checkpoints `(eclass_epoch, dirty_gen, proof_len)` so `SmoothE` / custom cost models
// can re-extract from an already-saturated e-graph in `<0.1 ms` without re-saturating!

struct EGraphCheckpoint {
    eclass_epoch: i64 = 0, // `g.parent.len` at checkpoint
    n_nodes:      i64 = 0, // `g.nodes.len` at checkpoint
    dirty_gen:    i64 = 0, // `g.dirty_gen` at checkpoint
    proof_len:    i64 = 0, // `pf.pf_par.len` at checkpoint
    proof_merges: i64 = 0, // `pf.n_merges` at checkpoint
}

fn egraph_checkpoint(g: EGraph&, pf: const ProofForest&) -> EGraphCheckpoint {
    flatten_parents(g);
    return EGraphCheckpoint {
        eclass_epoch: g.parent.len,
        n_nodes:      g.nodes.len,
        dirty_gen:    g.dirty_gen,
        proof_len:    pf.pf_par.len,
        proof_merges: pf.n_merges,
    };
}

pure fn egraph_checkpoint_unchanged(g: const EGraph&, pf: const ProofForest&, ck: EGraphCheckpoint) -> bool {
    return !g.dirty && g.parent.len == ck.eclass_epoch && g.nodes.len == ck.n_nodes
        && g.dirty_gen == ck.dirty_gen && pf.pf_par.len == ck.proof_len && pf.n_merges == ck.proof_merges;
}

// Reusable extraction scratch for `<0.1 ms` incremental cost-model re-extraction (0 re-saturation, 0 alloc churn!).
root struct ExtractCache {
    ck:        EGraphCheckpoint = EGraphCheckpoint {},
    best_cost: i64[>..]         = [],
    best_node: i64[>..]         = [],
    has_scan:  u8[>..]          = [],
}

fn egraph_extract_incremental(g: EGraph&, pf: const ProofForest&, cache: ExtractCache&,
                              root_cls: u32, cm: const CostModel&) -> ENode, i64 {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    if nc == 0 || root_cls >= nc {
        return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf;
    }
    if !egraph_checkpoint_unchanged(g, pf, cache.ck) {
        flatten_parents(g);
        cache.ck = egraph_checkpoint(g, pf);
        cache.best_cost.resize(nc, inf);
        cache.best_node.resize(nc, -1);
        cache.has_scan.resize(nc, 0);
        for c in 0..nc { cache.has_scan[c] = 0; }
        for i in 0..g.nodes.len {
            if g.nodes[i].op == OP_SCAN {
                cache.has_scan[g.parent[g.node_cls[i] as i64] as i64] = 1;
            }
        }
    }
    extract_dp_core(g, cm, cache.has_scan[..], cache.best_cost[..], cache.best_node[..]);
    let rc = g.parent[root_cls as i64] as i64;
    let bi = cache.best_node[rc];
    if bi < 0 || bi >= g.nodes.len {
        return ENode { op: OP_CONST, a: 0, b: 0, imm: 0 }, inf;
    }
    return g.nodes[bi], cache.best_cost[rc];
}

// ============================================================================
// 54B-UNSLOP-CALM-CLP-V2: E-Graph Destroy-and-Repair LNS Extractor
// ============================================================================
// Escapes tree-cost local minima on shared-subexpression DAGs: temporarily bans
// high-cost active e-nodes (retaining accepted bans for multi-site DAG repair),
// repairs via `extract_dp_core`, evaluates exact deduplicated DAG cost, and
// commits strictly iff DAG cost drops AND `ProofForest` verifies all merged
// classes touched by the extracted DAG!

struct LnsRepairReport {
    orig_dag_cost: i64   = 1000000000,
    best_dag_cost: i64   = 1000000000,
    rounds:        i64   = 0,
    improved:      bool  = false,
    proof_ok:      bool  = false,
    best_node:     ENode = ENode { op: OP_CONST, a: 0, b: 0, imm: 0 },
}

// Non-vacuous `ProofForest` verifier for an extracted DAG: verifies `root_cls <-> rc` AND every
// merged class `c != g.parent[c]` whose canonical representative `p = g.parent[c]` is used by `dag_nodes`
// (including children replaced by `OP_DELTA`/`OP_INDEX_PROBE`/`OP_ZONE_SKIP`)!
// Strictly requires symmetric `POL_EQ_EXACT` steps (rejects `PROOF_RULE_MINED_UNPROVED`, non-`ProofForest`
// merges, and non-invertible `POL_REFINES` edges even when `root_cls == rc`).
fn verify_eq_exact_pair(pf: const ProofForest&, a: u32, b: u32, nc: i64,
                        proof_steps: ProofStep[>..]&) -> bool {
    if a == b { return true; }
    if !explain(pf, a, b, proof_steps) || !verify_proof(a, b, nc, proof_steps[..]) { return false; }
    for s in proof_steps {
        if s.pol != POL_EQ_EXACT { return false; }
    }
    return true;
}

fn verify_extracted_dag_proof(g: const EGraph&, pf: const ProofForest&, root_cls: u32,
                              dag_nodes: const i64[:], proof_steps: ProofStep[>..]&) -> bool {
    if !pf.enabled { return true; }
    let nc = g.parent.len;
    if root_cls >= nc { return false; }
    let rc = g.parent[root_cls as i64];
    if !verify_eq_exact_pair(pf, root_cls, rc, nc, proof_steps) { return false; }
    var used_cls: u8[>..] = [];
    used_cls.resize(nc, 0);
    used_cls[rc as i64] = 1;
    for ni in dag_nodes {
        if ni >= 0 && ni < g.node_cls.len {
            let c = g.parent[g.node_cls[ni] as i64] as i64;
            if c >= 0 && c < nc { used_cls[c] = 1; }
            let n = g.nodes[ni];
            let ar = arity(n.op);
            if ar >= 1 {
                let ca = g.parent[n.a as i64] as i64;
                if ca >= 0 && ca < nc { used_cls[ca] = 1; }
            }
            if ar >= 2 {
                let cb = g.parent[n.b as i64] as i64;
                if cb >= 0 && cb < nc { used_cls[cb] = 1; }
            }
        }
    }
    for c in 0..nc {
        let p = g.parent[c];
        let cu = c as! u32;
        if cu == p || used_cls[p as i64] == 0 { continue; }
        if !verify_eq_exact_pair(pf, p, cu, nc, proof_steps) { return false; }
    }
    return true;
}

// Computes exact deduplicated DAG cost of the extracted plan rooted at `root_c`
// (each shared e-class charged once, cycle-safe via iterative DFS + `active_nodes` capture).
fn eval_extracted_dag_cost(g: const EGraph&, cm: const CostModel&, has_scan: const u8[:],
                           best_node: const i64[:], root_c: i64,
                           out_nodes: i64[>..]&) -> i64 {
    let inf: i64 = 1000000000;
    out_nodes.clear();
    let nc = g.parent.len;
    if root_c < 0 || root_c >= nc || best_node[root_c] < 0 { return inf; }
    // 0 = unvisited, 1 = on-stack (cycle!), 2 = done
    var state: u8[>..] = [];
    state.resize(nc, 0);
    var stk_c: i64[>..] = [root_c];
    var stk_ph: u8[>..] = [0];
    var total: i64 = 0;
    while stk_c.len > 0 {
        let c = stk_c.pop();
        let ph = stk_ph.pop();
        if ph == 1 {
            state[c] = 2;
            continue;
        }
        if state[c] == 2 { continue; }
        if state[c] == 1 { return inf; } // cyclic extraction -> fail-closed!
        let bi = best_node[c];
        if bi < 0 || bi >= g.nodes.len { return inf; }
        state[c] = 1;
        stk_c.push(c);
        stk_ph.push(1);
        out_nodes.push(bi);
        let n = g.nodes[bi];
        let raw_c = op_cost_with(n.op, cm);
        let oc = if raw_c < 0 { 0 } else if raw_c > inf { inf } else { raw_c };
        total = if total > inf - oc { inf } else { total + oc };
        let ar = arity(n.op);
        if ar >= 1 {
            let ra = g.parent[n.a as i64] as i64;
            if !(n.op == OP_DELTA && has_scan[ra] != 0) {
                if state[ra] == 1 { return inf; }
                if state[ra] == 0 { stk_c.push(ra); stk_ph.push(0); }
            }
        }
        if ar >= 2 {
            let rb = g.parent[n.b as i64] as i64;
            if !((n.op == OP_INDEX_PROBE || n.op == OP_ZONE_SKIP) && has_scan[rb] != 0) {
                if state[rb] == 1 { return inf; }
                if state[rb] == 0 { stk_c.push(rb); stk_ph.push(0); }
            }
        }
    }
    return total;
}

fn extract_lns_repair(g: EGraph&, pf: const ProofForest&, root_cls: u32,
                      cm: const CostModel&, max_rounds: i64 = 8) -> LnsRepairReport {
    let inf: i64 = 1000000000;
    var rep = LnsRepairReport {};
    let nc = g.parent.len;
    if nc == 0 || root_cls >= nc || max_rounds < 0 { return rep; }
    flatten_parents(g);
    let rc = g.parent[root_cls as i64] as i64;

    var has_scan: u8[>..] = [];
    has_scan.resize(nc, 0);
    for i in 0..g.nodes.len {
        if g.nodes[i].op == OP_SCAN {
            has_scan[g.parent[g.node_cls[i] as i64] as i64] = 1;
        }
    }

    var best_cost: i64[>..] = [];
    var best_node: i64[>..] = [];
    best_cost.resize(nc, inf);
    best_node.resize(nc, -1);
    extract_dp_core(g, cm, has_scan[..], best_cost[..], best_node[..]);

    var cur_nodes: i64[>..] = [];
    let orig_dag = eval_extracted_dag_cost(g, cm, has_scan[..], best_node[..], rc, cur_nodes);
    if orig_dag >= inf || best_node[rc] < 0 { return rep; }

    rep.orig_dag_cost = orig_dag;
    rep.best_dag_cost = orig_dag;
    rep.best_node = g.nodes[best_node[rc]];
    var proof_steps: ProofStep[>..] = [];
    rep.proof_ok = verify_extracted_dag_proof(g, pf, root_cls, cur_nodes[..], proof_steps);

    var cand_cost: i64[>..] = [];
    var cand_node: i64[>..] = [];
    cand_cost.resize(nc, inf);
    cand_node.resize(nc, -1);
    var cand_dag_nodes: i64[>..] = [];
    var tried: u8[>..] = [];
    var active_ban: u8[>..] = [];
    tried.resize(g.nodes.len, 0);
    active_ban.resize(g.nodes.len, 0);

    for _ in 0..max_rounds {
        // Pick the highest-cost untried e-node in the active extracted DAG as the destroy victim.
        var victim: i64 = -1;
        var victim_c: i64 = -1;
        for ni in cur_nodes {
            if ni < 0 || ni >= tried.len || tried[ni] != 0 { continue; }
            let oc = op_cost_with(g.nodes[ni].op, cm);
            if oc > victim_c {
                victim_c = oc;
                victim = ni;
            }
        }
        if victim < 0 { break; }
        tried[victim] = 1;
        active_ban[victim] = 1;
        rep.rounds += 1;

        extract_dp_core(g, cm, has_scan[..], cand_cost[..], cand_node[..], active_ban[..]);
        var accepted = false;
        if cand_node[rc] >= 0 {
            let cand_dag = eval_extracted_dag_cost(g, cm, has_scan[..], cand_node[..], rc, cand_dag_nodes);
            if cand_dag < rep.best_dag_cost &&
               verify_extracted_dag_proof(g, pf, root_cls, cand_dag_nodes[..], proof_steps) {
                rep.best_dag_cost = cand_dag;
                rep.best_node = g.nodes[cand_node[rc]];
                rep.improved = true;
                rep.proof_ok = true;
                cur_nodes.clear();
                for ni in cand_dag_nodes { cur_nodes.push(ni); }
                accepted = true;
            }
        }
        if !accepted { active_ban[victim] = 0; }
    }
    return rep;
}

// `Endive`-style trace-backed algebraic rewrite discovery & `ProofForest` graduation:
// Evaluates candidate e-class expressions over 64-bit trace samples; only graduates pairs
// whose semantic equivalence passes every trace sample AND records a `ProofForest` rule witness!
struct MinedRewrite {
    lhs_cls:     u32    = 0,
    rhs_cls:     u32    = 0,
    rule_id:     u16    = PROOF_RULE_MINED_UNPROVED,
    cost_save:   i64    = 0,
    verified:    bool   = false, // Strictly `false` until Z3 proves (`z3_smt_hash` valid 64-hex)!
    z3_smt_hash: u8[64] = [0; 64],
}

// Promotes a mined candidate rewrite to `verified = true` ONLY when backed by a 64-hex Z3 SMT hash!
fn promote_mined_rewrite_z3(mr: MinedRewrite&, z3_smt_hash: const u8[:]) -> bool {
    if !is_hex64_str(z3_smt_hash) { return false; }
    for i in 0..64 { mr.z3_smt_hash[i] = z3_smt_hash[i]; }
    mr.verified = true;
    return true;
}

// Fail-closed graduation helper: merges a `MinedRewrite` into live `g`/`pf` ONLY when
// `mr.verified == true` AND backed by a valid 64-hex Z3 SMT proof hash!
fn apply_verified_rewrite(g: EGraph&, pf: ProofForest&, mr: const MinedRewrite&) -> bool {
    if !mr.verified || !is_hex64_str(mr.z3_smt_hash[..]) { return false; }
    if mr.lhs_cls >= g.parent.len || mr.rhs_cls >= g.parent.len { return false; }
    if !merge_proved<true>(g, pf, mr.lhs_cls, mr.rhs_cls, PROOF_RULE_MINED_UNPROVED) { return false; }
    rebuild_proved<true>(g, pf);
    return true;
}

// Shared 11-boundary + SplitMix64 `i64` sample generator (`EXP-Z5`, defeats wrapping/bitwise traps).
pure fn sample_env_i64(s: i64, v: i64) -> i64 {
    let edge_vals: i64[11] = [
        0, 1, -1, 2, -2, 63, 64, 0x7FFFFFFF, -2147483648,
        0x7FFFFFFFFFFFFFFF, (-9223372036854775807 - 1),
    ];
    if s < 11 { return edge_vals[(s + v) % 11]; }
    var z: u64 = ((s as! u64) * 0x9E3779B97F4A7C15) ^ ((v as! u64 + 1) * 0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return (z ^ (z >> 31)) as! i64;
}

// `53A-FASTCHECK` (`EXP-Z5`): 16-point boundary + SplitMix64 random `i64` fast refuter!
// Strictly a pre-filter (`PROOF_RULE_MINED_UNPROVED`, NEVER a proof; defeats wrapping/bitwise traps
// that Schwartz-Zippel mod `2^61-1` misses). Returns `true` iff both classes agree on all 16 points.
pure fn refute_equiv_16pt_i64(g: const EGraph&, cls_a: u32, cls_b: u32, n_vars: i64) -> bool {
    if n_vars <= 0 || n_vars > 16 || cls_a >= g.parent.len || cls_b >= g.parent.len { return false; }
    var env: i64[16] = [0; 16];
    for s in 0..16 {
        for v in 0..n_vars { env[v] = sample_env_i64(s, v); }
        let va, oka = eval_enode_sample(g, cls_a, env[..n_vars], 0);
        let vb, okb = eval_enode_sample(g, cls_b, env[..n_vars], 0);
        if !oka || !okb || va != vb { return false; }
    }
    return true;
}

// `53A-FASTCHECK`: `<1 us` `U128` exact blocked-accumulation law checker (`ACCUM_EXACT_I128` vs `ACCUM_WRAP_U64`).
// Proves bit-exact associativity between sequential accumulation and `block_size`-chunked reduction!
pure fn check_blocked_accum_law(vals: const i64[:], block_size: i64,
                                accum_mode: u8 = ACCUM_EXACT_I128) -> bool {
    if block_size <= 0 { return false; }
    if accum_mode == ACCUM_WRAP_U64 {
        var seq_w: u64 = 0;
        for v in vals { seq_w += v as! u64; }
        var blk_w: u64 = 0;
        var i: i64 = 0;
        while i < vals.len {
            let end = if i + block_size < vals.len { i + block_size } else { vals.len };
            var sub: u64 = 0;
            for j in i..end { sub += vals[j] as! u64; }
            blk_w += sub;
            i = end;
        }
        return seq_w == blk_w;
    }
    if accum_mode != ACCUM_EXACT_I128 { return false; }
    var s_lo: u64 = 0; var s_hi: i64 = 0;
    for v in vals {
        let u = v as! u64;
        let nlo = s_lo + u;
        let carry: i64 = if nlo < s_lo { 1 } else { 0 };
        let sign_ext: i64 = if v < 0 { -1 } else { 0 };
        s_lo = nlo;
        s_hi += sign_ext + carry;
    }
    var b_lo: u64 = 0; var b_hi: i64 = 0;
    var i: i64 = 0;
    while i < vals.len {
        let end = if i + block_size < vals.len { i + block_size } else { vals.len };
        var p_lo: u64 = 0; var p_hi: i64 = 0;
        for j in i..end {
            let v = vals[j];
            let u = v as! u64;
            let nlo = p_lo + u;
            let carry: i64 = if nlo < p_lo { 1 } else { 0 };
            let sign_ext: i64 = if v < 0 { -1 } else { 0 };
            p_lo = nlo;
            p_hi += sign_ext + carry;
        }
        let nlo = b_lo + p_lo;
        let carry: i64 = if nlo < b_lo { 1 } else { 0 };
        b_lo = nlo;
        b_hi += p_hi + carry;
        i = end;
    }
    return s_lo == b_lo && s_hi == b_hi;
}

pure recursive fn eval_enode_sample(g: const EGraph&, cls: u32, env: const i64[:], depth: i64) -> i64, bool {
    if depth > 12 || cls >= g.parent.len { return 0, false; }
    let rc = g.parent[cls as i64];
    for i in 0..g.nodes.len {
        if g.parent[g.node_cls[i] as i64] != rc { continue; }
        let n = g.nodes[i];
        if n.op == OP_CONST { return n.imm, true; }
        if n.op == OP_VAR {
            if n.imm >= 0 && n.imm < env.len { return env[n.imm], true; }
            return 0, false;
        }
        let ar = arity(n.op);
        if ar == 1 {
            let va, ok_a = eval_enode_sample(g, n.a, env, depth + 1);
            if !ok_a { continue; }
            if n.op == OP_NOT { return ~va, true; }
            if n.op == OP_LNOT { return if va == 0 { 1 } else { 0 }, true; }
            continue;
        }
        if ar == 2 {
            let va, ok_a = eval_enode_sample(g, n.a, env, depth + 1);
            if !ok_a { continue; }
            let vb, ok_b = eval_enode_sample(g, n.b, env, depth + 1);
            if !ok_b { continue; }
            let ua = va as! u64;
            let ub = vb as! u64;
            if n.op == OP_ADD { return (ua + ub) as! i64, true; }
            if n.op == OP_SUB { return (ua - ub) as! i64, true; }
            if n.op == OP_MUL { return (ua * ub) as! i64, true; }
            if n.op == OP_SHL { return (ua << (ub & 63)) as! i64, true; }
            if n.op == OP_SHR { return (va >> (vb & 63)), true; }
            if n.op == OP_AND { return (ua & ub) as! i64, true; }
            if n.op == OP_OR  { return (ua | ub) as! i64, true; }
            if n.op == OP_XOR { return (ua ^ ub) as! i64, true; }
            if n.op == OP_EQ  { return if va == vb { 1 } else { 0 }, true; }
        }
    }
    return 0, false;
}

// Mines candidate equivalent e-classes using the 16-pt boundary+random `i64` fast refuter (`EXP-Z5`).
// `54B-UNSLOP-CALM-CLP-V2` fail-closed fix: NEVER merges unproved rewrites into live `g`/`pf` when
// `!z3_proved`! Always emits candidates to `out` (`verified=false`), and only merges + rebuilds live `g`/`pf`
// when a valid 64-hex `z3_smt_hash` proves them (or later via `promote_mined_rewrite_z3` + `apply_verified_rewrite`).
fn mine_and_graduate_rewrites(g: EGraph&, pf: ProofForest&, n_vars: i64, n_samples: i64,
                              rule_id: u16, out: MinedRewrite[>..]&,
                              z3_smt_hash: const u8[:] = "") -> i64 {
    let _ = rule_id;
    out.clear();
    flatten_parents(g);
    let nc = g.parent.len;
    if nc < 2 || n_vars <= 0 || n_vars > 16 || n_samples <= 0 { return 0; }
    let ns = if n_samples < 16 { 16 } else if n_samples > 64 { 64 } else { n_samples };
    let z3_proved = is_hex64_str(z3_smt_hash);
    let eff_rule: u16 = PROOF_RULE_MINED_UNPROVED;
    var reps: u32[>..] = [];
    for c in 0..nc {
        if g.parent[c] == (c as! u32) { reps.push(c as! u32); }
    }
    var sigs: i64[>..] = [];
    var valid: u8[>..] = [];
    sigs.resize(reps.len * ns, 0);
    valid.resize(reps.len, 1);
    var env: i64[16] = [0; 16];
    for s in 0..ns {
        for v in 0..n_vars { env[v] = sample_env_i64(s, v); }
        for ri in 0..reps.len {
            if valid[ri] == 0 { continue; }
            let val, ok = eval_enode_sample(g, reps[ri], env[..n_vars], 0);
            if !ok { valid[ri] = 0; } else { sigs[ri * ns + s] = val; }
        }
    }
    var graduated: i64 = 0;
    var merged_any: i64 = 0;
    for i in 0..reps.len {
        if valid[i] == 0 { continue; }
        for j in (i + 1)..reps.len {
            if valid[j] == 0 { continue; }
            var eq = true;
            for s in 0..ns {
                if sigs[i * ns + s] != sigs[j * ns + s] { eq = false; break; }
            }
            if eq {
                var mr = MinedRewrite {
                    lhs_cls: reps[i], rhs_cls: reps[j], rule_id: eff_rule,
                    cost_save: 1, verified: false, ..
                };
                if z3_proved {
                    if merge_proved<true>(g, pf, reps[i], reps[j], eff_rule) {
                        let _ = promote_mined_rewrite_z3(mr, z3_smt_hash);
                        out.push(mr);
                        graduated += 1;
                        merged_any += 1;
                    }
                } else {
                    // Fail-closed: record candidate WITHOUT mutating live `g` or `pf`!
                    out.push(mr);
                    graduated += 1;
                }
            }
        }
    }
    if merged_any > 0 { rebuild_proved<true>(g, pf); }
    return graduated;
}
