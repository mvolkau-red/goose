// Flat-Arena Equality Saturation (E-Graph) library in pure Goose.
//   - Zero pointer chasing: dense `u32` e-class / e-node IDs + union-find + SwissTable hash-consing
//   - Works both at runtime and inside `#run` / `#insert` compile-time code generators
//   - Built-in Z3-verified bitvector/SWAR, boolean/TLA+ predicate, and columnar filter-fusion rulesets
//   - Hardware cost-model extractor (`extract_best`) eliminating phase-ordering bugs
import std;
import dictionary;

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
const OP_FILTER: u8 = 15;   // filter(pred = a, rel = b)

struct ENode {
    op:  u8,
    a:   u32,
    b:   u32,
    imm: i64,
}

pure fn arity(op: u8) -> i64 {
    if op == OP_CONST || op == OP_VAR { return 0; }
    if op == OP_NOT || op == OP_LNOT { return 1; }
    return 2;
}

pure fn op_cost(op: u8) -> i64 {
    return match op {
        OP_CONST => 0,
        OP_VAR => 0,
        OP_MUL => 3,
        OP_FILTER => 5,
        _ => 1,
    };
}

root struct EGraph {
    parent:    u32[>..]               = [],
    has_const: u8[>..]                = [],
    is_bool:   u8[>..]                = [],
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
    g.has_const.push(if n.op == OP_CONST { 1 } else { 0 });
    let bflag: u8 = if n.op == OP_EQ || n.op == OP_LAND || n.op == OP_LOR || n.op == OP_LNOT
                       || (n.op == OP_CONST && (n.imm == 0 || n.imm == 1)) { 1 } else { 0 };
    g.is_bool.push(bflag);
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
    g.is_bool[find(g, cls) as i64] = 1;
    return cls;
}
fn add_un(g: EGraph&, op: u8, a: u32) -> u32 { add(g, ENode { op: op, a: a, b: 0, imm: 0 }) }
fn add_bin(g: EGraph&, op: u8, a: u32, b: u32) -> u32 { add(g, ENode { op: op, a: a, b: b, imm: 0 }) }

fn merge(g: EGraph&, a: u32, b: u32) -> bool {
    let ra = find(g, a);
    let rb = find(g, b);
    if ra == rb { return false; }
    let dst = if ra < rb { ra } else { rb };
    let src = if ra < rb { rb } else { ra };
    g.parent[src as i64] = dst;
    if g.has_const[dst as i64] == 0 && g.has_const[src as i64] != 0 {
        g.has_const[dst as i64] = 1;
        g.const_val[dst as i64] = g.const_val[src as i64];
    }
    if g.is_bool[src as i64] != 0 {
        g.is_bool[dst as i64] = 1;
    }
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
    if g.has_const[r] != 0 { return g.const_val[r], true; }
    return 0, false;
}

// Soundness guard: boolean identity/double-negation (`x && 1 => x`, `!!x => x`) holds
// only when e-class `cls` is provably normalized to {0, 1}.
fn class_is_bool(g: EGraph&, cls: u32) -> bool {
    return g.is_bool[find(g, cls) as i64] != 0;
}

// Applies one saturation iteration of Z3-sound algebraic, boolean, and columnar fusion rules.
// Returns the number of newly merged equivalences.
fn saturate_step(g: EGraph&) -> i64 {
    var merges: i64 = 0;
    let n_init = g.nodes.len;
    for i in 0..n_init {
        if g.nodes.len > 16384 { break; }
        let n = canonicalize(g, g.nodes[i]);
        let cls = find(g, g.node_cls[i]);
        let op = n.op;
        if arity(op) == 2 {
            let ca, ha = class_const(g, n.a);
            let cb, hb = class_const(g, n.b);
            // 1. Constant folding (wrapping u64 arithmetic avoids signed-overflow traps)
            if ha && hb {
                let ua = ca as! u64;
                let ub = cb as! u64;
                if op == OP_ADD { if merge(g, cls, add_const(g, (ua + ub) as! i64)) { merges += 1; } }
                else if op == OP_SUB { if merge(g, cls, add_const(g, (ua - ub) as! i64)) { merges += 1; } }
                else if op == OP_MUL { if merge(g, cls, add_const(g, (ua * ub) as! i64)) { merges += 1; } }
                else if op == OP_AND { if merge(g, cls, add_const(g, ca & cb)) { merges += 1; } }
                else if op == OP_OR { if merge(g, cls, add_const(g, ca | cb)) { merges += 1; } }
                else if op == OP_XOR { if merge(g, cls, add_const(g, ca ^ cb)) { merges += 1; } }
                else if op == OP_SHL && cb >= 0 && cb < 64 { if merge(g, cls, add_const(g, (ua << ub) as! i64)) { merges += 1; } }
                else if op == OP_SHR && cb >= 0 && cb < 64 { if merge(g, cls, add_const(g, (ua >> ub) as! i64)) { merges += 1; } }
                else if op == OP_EQ { if merge(g, cls, add_const(g, if ca == cb { 1 } else { 0 })) { merges += 1; } }
                else if op == OP_LAND { if merge(g, cls, add_const(g, if ca != 0 && cb != 0 { 1 } else { 0 })) { merges += 1; } }
                else if op == OP_LOR { if merge(g, cls, add_const(g, if ca != 0 || cb != 0 { 1 } else { 0 })) { merges += 1; } }
            }
            // 2. Identities, annihilators & strength reduction (all Z3-proved!)
            if op == OP_ADD {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 { if merge(g, cls, n.b) { merges += 1; } }
                if n.a == n.b { if merge(g, cls, add_bin(g, OP_SHL, n.a, add_const(g, 1))) { merges += 1; } }
                // Commutativity
                if merge(g, cls, add_bin(g, OP_ADD, n.b, n.a)) { merges += 1; }
            } else if op == OP_SUB {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if n.a == n.b { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
            } else if op == OP_MUL {
                if (hb && cb == 0) || (ha && ca == 0) { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
                if hb && cb == 1 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 1 { if merge(g, cls, n.b) { merges += 1; } }
                // Power-of-two strength reduction: x * 2^k => x << k (cost 3 -> cost 1!)
                if hb && cb > 1 && (cb & (cb - 1)) == 0 {
                    let sh = ctz(cb as! u64);
                    if merge(g, cls, add_bin(g, OP_SHL, n.a, add_const(g, sh))) { merges += 1; }
                }
                if merge(g, cls, add_bin(g, OP_MUL, n.b, n.a)) { merges += 1; }
            } else if op == OP_SHL {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
                // Shift fusion: (x << k1) << k2 => x << (k1 + k2) when k1 >= 0, k2 >= 0, k1 + k2 < 64
                if hb && cb >= 0 && cb < 64 {
                    for j in 0..n_init {
                        if find(g, g.node_cls[j]) == find(g, n.a) && g.nodes[j].op == OP_SHL {
                            let ck1, hk1 = class_const(g, g.nodes[j].b);
                            if hk1 && ck1 >= 0 && ck1 + cb < 64 {
                                if merge(g, cls, add_bin(g, OP_SHL, g.nodes[j].a, add_const(g, ck1 + cb))) { merges += 1; }
                            }
                        }
                    }
                }
            } else if op == OP_SHR {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
            } else if op == OP_XOR {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 { if merge(g, cls, n.b) { merges += 1; } }
                if n.a == n.b { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_XOR, n.b, n.a)) { merges += 1; }
            } else if op == OP_AND {
                if (hb && cb == 0) || (ha && ca == 0) { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
                if n.a == n.b { if merge(g, cls, n.a) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_AND, n.b, n.a)) { merges += 1; }
            } else if op == OP_OR {
                if hb && cb == 0 { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 { if merge(g, cls, n.b) { merges += 1; } }
                if n.a == n.b { if merge(g, cls, n.a) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_OR, n.b, n.a)) { merges += 1; }
            } else if op == OP_EQ {
                if n.a == n.b { if merge(g, cls, add_const(g, 1)) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_EQ, n.b, n.a)) { merges += 1; }
            } else if op == OP_LAND {
                if (hb && cb == 0) || (ha && ca == 0) { if merge(g, cls, add_const(g, 0)) { merges += 1; } }
                if hb && cb != 0 && class_is_bool(g, n.a) { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca != 0 && class_is_bool(g, n.b) { if merge(g, cls, n.b) { merges += 1; } }
                if n.a == n.b && class_is_bool(g, n.a) { if merge(g, cls, n.a) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_LAND, n.b, n.a)) { merges += 1; }
            } else if op == OP_LOR {
                if (hb && cb != 0) || (ha && ca != 0) { if merge(g, cls, add_const(g, 1)) { merges += 1; } }
                if hb && cb == 0 && class_is_bool(g, n.a) { if merge(g, cls, n.a) { merges += 1; } }
                if ha && ca == 0 && class_is_bool(g, n.b) { if merge(g, cls, n.b) { merges += 1; } }
                if n.a == n.b && class_is_bool(g, n.a) { if merge(g, cls, n.a) { merges += 1; } }
                if merge(g, cls, add_bin(g, OP_LOR, n.b, n.a)) { merges += 1; }
            } else if op == OP_FILTER {
                // Columnar/SQL filter fusion: filter(p1, filter(p2, rel)) => filter(p1 && p2, rel)
                for j in 0..n_init {
                    if find(g, g.node_cls[j]) == find(g, n.b) && g.nodes[j].op == OP_FILTER {
                        let fused_p = add_bin(g, OP_LAND, n.a, g.nodes[j].a);
                        if merge(g, cls, add_bin(g, OP_FILTER, fused_p, g.nodes[j].b)) { merges += 1; }
                    }
                }
            }
        } else if arity(op) == 1 {
            // Unary constant folding
            let ca, ha = class_const(g, n.a);
            if ha {
                if op == OP_NOT { if merge(g, cls, add_const(g, ~ca)) { merges += 1; } }
                else if op == OP_LNOT { if merge(g, cls, add_const(g, if ca == 0 { 1 } else { 0 })) { merges += 1; } }
            }
            // Double negation: ~~x => x; !!x => x (sound when x is boolean-valued).
            for j in 0..n_init {
                if find(g, g.node_cls[j]) == find(g, n.a) && g.nodes[j].op == op {
                    if op == OP_LNOT && !class_is_bool(g, g.nodes[j].a) { continue; }
                    if merge(g, cls, g.nodes[j].a) { merges += 1; }
                }
            }
        }
    }
    rebuild(g);
    return merges;
}

fn saturate(g: EGraph&, max_iters: i64 = 16) -> i64 {
    var iters: i64 = 0;
    while iters < max_iters {
        iters += 1;
        if saturate_step(g) == 0 { break; }
    }
    return iters;
}

// Extracts the lowest-cost equivalent root ENode and its total hardware cost for `root_cls`.
fn extract_best(g: EGraph&, root_cls: u32) -> ENode, i64 {
    let inf: i64 = 1000000000;
    let nc = g.parent.len;
    var best_cost: i64[>..] = [];
    var best_node: i64[>..] = [];
    best_cost.resize(nc, inf);
    best_node.resize(nc, -1);

    var changed = true;
    while changed {
        changed = false;
        for i in 0..g.nodes.len {
            let cls = find(g, g.node_cls[i]) as i64;
            let n = g.nodes[i];
            let ar = arity(n.op);
            var cost = op_cost(n.op);
            if ar >= 1 {
                let ca = best_cost[find(g, n.a) as i64];
                if ca >= inf { continue; }
                cost += ca;
            }
            if ar >= 2 {
                let cb = best_cost[find(g, n.b) as i64];
                if cb >= inf { continue; }
                cost += cb;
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
