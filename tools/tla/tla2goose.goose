// tla2goose: a TLA+ to Goose compiler for the specs tlc.goose checks.
//
//   tla2goose [--unroll N] Spec.tla Spec.cfg [libdir ...]  >  checker.goose
//
// The front end, the value layer and the evaluator are the interpreter's. The compiler
// is the interpreter run on partial knowledge: every node is evaluated with the constants
// known and the state unknown. What is known (constants, bound names that range over a
// constant set and are unrolled) folds to a value id, by calling the interpreter's own eval;
// what is not emits Goose that does the same thing at search time. The action walker
// (act) becomes code the same way: each conjunct is emitted, and the rest of the
// conjunction (the continuation stack) is emitted inside it, so that a failing guard is
// a skipped `if` and no tree is walked at run time. Whether a variable is assigned is
// known statically at every point of the code.
//
// The generated program imports vals (the value table) and engine (search, workers,
// traces) and defines the engine's hooks. Values stay hash-consed ids ("tier 1").

import std;
import os;
import vals;
import front;
import interp;
import types;
import comptime;

fn fail_unsupported(ln: i64, msg: const u8[:]) {
    let ls = ln & 1048575;
    if ls > 0 { eprint("line ", ls, ": ", msg); } else { eprint(msg); }
    exit(4);
}

// The evaluator's ENABLED is the action walker's, which the compiler does not have; it never evaluates a
// node that depends on the state.
fn enabled_hook(n: i64, env: i64) -> bool { fail_unsupported(nodes[n].line, "ENABLED at generation"); return false; }

// ---------------------------------------------------------------- output
var g: u8[>..<] = [];        // the function being generated
var prog: u8[>..<] = [];     // finished functions
var nt: i64 = 0;             // temp counter: t<n> value ids, b<n> bools, i<n> integers
var unroll: i64 = 2;         // in action code, a constant set of at most this many elements is unrolled
var vunroll: i64 = 0;        // the same in predicates (value mode and ENABLED)
var g_unroll: i64 = 2;       // the limit in force: unroll, or vunroll inside a predicate

fn tmpn() -> i64 { nt += 1; return nt; }

// Value ids the generated code names as constants c<id>: replayed in id order at start-up.
var used: bool[>..<] = [];
recursive fn use_id(v: i64) {
    while used.len <= v { used.push(false); }
    if used[v] { return; }
    used[v] = true;
    let k = vk(v);
    if k == V_SET || k == V_FUN { for i in 0..vlen(v) { use_id(velem(v, i)); } }
}

fn wesc(s: const u8[:]) {
    for c in s {
        if c == '"' || c == '\\' { g.push('\\'); g.push(c); }
        else if c == '\n' { g.append("\\n"); }
        else { g.push(c); }
    }
}
// "file:line: " of a node, inside a string literal
fn wloc(n: i64) {
    let line = nodes[n].line;
    let f = line >> 20;
    if line <= 0 || f >= file_ends.len { return; }
    let from = if f == 0 { 0 } else { file_ends[f - 1] };
    wesc(file_names[from..file_ends[f]]);
    format(g, ":", line & 1048575, ": ");
}
// a runtime error statement
fn wfail(n: i64, what: const u8[:]) {
    g.append("fail(0, \"");
    wloc(n);
    wesc(what);
    g.append("\");\n");
}

// ---------------------------------------------------------------- symbolic values
let K_CONST = 0;   // x = a value id, known now
let K_ID = 1;      // t<x>: a value id computed at run time
let K_BOOL = 2;    // b<x>: a bool
let K_INT = 3;     // i<x>: an i64, not interned

fn wref(k: i64, x: i64) {        // as a value id
    if k == K_CONST { use_id(x); format(g, "c", x); }
    else if k == K_ID { format(g, "t", x); }
    else if k == K_BOOL { format(g, "(if b", x, " { 1 } else { 0 })"); }
    else { format(g, "mk_int(n", x, ")"); }
}
// shortcut: a guard that is no boolean counts as false, where the interpreter stops with "not a boolean"; check
// the type of the value (vk) where a spec has such a guard, or in a --debug build.
fn wbool(k: i64, x: i64) {
    if k == K_CONST { g.append(if x == v_true { "true" } else { "false" }); }
    else if k == K_ID { format(g, "(t", x, " == 1)"); }
    else if k == K_BOOL { format(g, "b", x); }
    else { g.append("false"); }
}
fn wint(k: i64, x: i64) {
    if k == K_CONST {
        let v = vint(x);
        if v == TLA_I64_MIN { g.append("(-9223372036854775807 - 1)"); }
        else { format(g, "(", v, ")"); }
    } else { format(g, "n", x); }
}
// a bool temp from an expression the caller writes between begin_bool and end_stmt
fn begin_bool() -> i64 { let b = tmpn(); format(g, "let b", b, ": bool = "); return b; }
fn begin_id() -> i64 { let t = tmpn(); format(g, "let t", t, ": i64 = "); return t; }
fn begin_int() -> i64 { let i = tmpn(); format(g, "let n", i, ": i64 = "); return i; }
fn end_stmt() { g.append(";\n"); }

// ---------------------------------------------------------------- what is known
// The compile-time environment: the interpreter's chain of bound names, each now a
// known value or the name of a Goose local.
struct CEnt { name: i64, k: i64, x: i64, up: i64 }
var cenv: CEnt[>..<] = [];
fn cpush(name: i64, k: i64, x: i64, up: i64) -> i64 {
    cenv.push(CEnt { name: name, k: k, x: x, up: up });
    return cenv.len - 1;
}
fn clookup(hops: i64, env: i64) -> i64 {
    var e = env;
    for i in 0..hops { assert(e >= 0); e = cenv[e].up; }
    assert(e >= 0);
    return e;
}

// For a node: bit 63 when it reads or depends on the state, else the set of environment
// entries (hops up from the node's environment) it reads.
let DYN: u64 = 9223372036854775808;
var sf_m: u64[>..<] = [];
var sf_d: bool[>..<] = [];
var sf_busy: bool[>..<] = [];   // sinfo is running on the node: a recursive operator calls itself

fn shr(m: u64, s: i64) -> u64 { return (m & DYN) | ((m & ~DYN) >> (s as! u64)); }

recursive fn sinfo(n: i64) -> u64 {
    while sf_d.len < nodes.len { sf_d.push(false); sf_m.push(0); sf_busy.push(false); }
    if sf_d[n] { return sf_m[n]; }
    if sf_busy[n] { return DYN; }   // a call of a recursive operator inside itself: not known
    sf_busy[n] = true;
    let nd .= nodes[n];
    let k = nd.k;
    var m: u64 = 0;
    if k == N_NUM || k == N_CONSTV || k == N_NAT || k == N_INTSET || k == N_STRSET { m = 0; }
    else if k == N_BOUND || k == N_AT { m = if nd.b >= 63 { DYN } else { (1 as u64) << (nd.b as! u64) }; }
    else if k == N_VAR || k == N_PRIME || k == N_ENABLED || k == N_UNCHANGED || k == N_BOXACT || k == N_TEMPORAL
        || k == N_NAME || k == N_INSTREF
        || (k == N_BUILTIN && (nd.a == B_PRINT || nd.a == B_PRINTT || nd.a == B_ASSERT || nd.a == B_RANDOMELEM)) { m = DYN; }
    else if k == N_SUBST { m = sinfo(nd.a) & DYN; }
    else if k == N_DEF { m = sinfo(defs[nd.a].body) & DYN; }
    else if k == N_APPLY {
        m = sinfo(defs[nd.a].body) & DYN;
        for i in 0..nd.n { m |= sinfo(kid(n, i)); }
    }
    else if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        var shift: i64 = 0;
        for i in 0..nd.n {
            let b = kid(n, i);
            m |= shr(sinfo(nodes[b].b), shift);
            shift += if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        }
        m |= shr(sinfo(nd.a), shift);
    }
    else if k == N_SETFILTER || k == N_CHOOSE {
        let b = nd.a;
        if nodes[b].c != 2 { m = sinfo(nodes[b].b); }
        let sh = if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        m |= shr(sinfo(nd.b), sh);
    }
    else if k == N_EXCEPT {
        m = sinfo(nd.a);
        for i in 0..nd.n {
            let ex = kid(n, i);
            for j in 0..nodes[ex].n { m |= sinfo(kid(ex, j)); }
            m |= shr(sinfo(nodes[ex].b), 1);
        }
    }
    else if k == N_LAMBDA { m = shr(sinfo(nd.a), nd.n); }
    else {
        for i in 0..nd.n { m |= sinfo(kid(n, i)); }
        if a_ref(n) { m |= sinfo(nd.a); }
        if b_ref(k) { m |= sinfo(nd.b); }
        if k == N_IF { m |= sinfo(nd.c); }
    }
    sf_m[n] = m;
    sf_d[n] = true;
    sf_busy[n] = false;
    return m;
}

// True when n's value is known: it reads no state and every entry it reads is known.
fn is_static(n: i64, env: i64) -> bool {
    var m = sinfo(n);
    if m & DYN != 0 { return false; }
    var e = env;
    while m != 0 {
        if e < 0 { return false; }
        if m & 1 != 0 && cenv[e].k != K_CONST { return false; }
        m = m >> 1;
        if m != 0 { e = cenv[e].up; }
    }
    return true;
}

var ftmp: i64[>..<] = [];
// The value of a static node, by the interpreter.
fn fold(n: i64, env: i64) -> i64 {
    let mark = ftmp.len;
    var e = env;
    while e >= 0 { ftmp.push(e); e = cenv[e].up; }
    let save = envs.len;
    var r: i64 = -1;
    var i = ftmp.len - 1;
    while i >= mark {
        let ce = cenv[ftmp[i]];
        r = bind(ce.name, if ce.k == K_CONST { ce.x } else { -1 }, r);
        i -= 1;
    }
    ftmp.resize(mark);
    let v = eval(n, r);
    envs.resize(save);
    return v;
}

// ---------------------------------------------------------------- shapes (tier 2)
// A state variable is one slot of the state (an id of the value table) unless TypeOK says more:
//   a function over a constant domain [D -> T]: one group of slots per key (so f[k] with a
//     known k is one slot, and [f EXCEPT ![k] = v] writes one slot, no function is built);
//   a set over a constant universe U with at most 32 elements: one slot holding a bit mask.
// The shapes are read off the invariants, not proved: a value that does not fit makes the
// program stop with exit code 4, and cgtlc.sh then runs the program of tier 1.
let SH_ATOM = 0;
let SH_MASK = 1;
let SH_ARR = 2;
struct Shape { kind: i64, dom: i64, child: i64, size: i64 }   // dom: the keys (ARR) or the universe (MASK)
var shapes: Shape[>..<] = [];
struct VInfo { slot: i64, shape: i64 }
var vinfo: VInfo[>..<] = [];
var vset: bool[>..<] = [];
var tier: i64 = 2;
var sym_ps: i64 = -1;        // the SYMMETRY set of permutations, or -1
var ns: i64 = 0;               // slots in all

let K_LOC = 4;     // x = a location in the state (see Loc): a variable, or a part of one
let K_MASK = 5;    // m<x>: a set over a universe, as a u64 (mask_u[x] is the universe)

struct Loc { v: i64, shape: i64, so: i64, dt: i64, src: i64 }   // slot vinfo[v].slot + so (+ t<dt> when dt > 0) of cur, nxt or st
var locs: Loc[>..<] = [];
var mask_u: i64[>..<] = [];
var org_set: i64[>..<] = [];   // for a loop variable t<x> over a constant set: the set, else -1
var org_j: i64[>..<] = [];     // and the loop counter j<n>
fn set_org(x: i64, s: i64, j: i64) {
    while org_set.len <= x { org_set.push(-1); org_j.push(-1); }
    org_set[x] = s;
    org_j[x] = j;
}
fn origin_pos(xk: i64, xx: i64, s: i64) -> i64 {   // the counter of the loop that makes t<xx> range over s, or -1
    if xk != K_ID || xx >= org_set.len || org_set[xx] != s { return -1; }
    return org_j[xx];
}
fn set_mu(m: i64, u: i64) {
    while mask_u.len <= m { mask_u.push(-1); }
    mask_u[m] = u;
}
fn new_loc(v: i64, shape: i64, so: i64, dt: i64, src: i64) -> i64 {
    locs.push(Loc { v: v, shape: shape, so: so, dt: dt, src: src });
    return locs.len - 1;
}
fn mk_shape(kind: i64, dom: i64, child: i64, size: i64) -> i64 {
    shapes.push(Shape { kind: kind, dom: dom, child: child, size: size });
    return shapes.len - 1;
}
var g_in_prop = false;        // generating a property: a primed expression is read after the successor is complete
var g_cur: i64 = 0;            // 0: cur; 3: chk (alias/ginit_pred); 4: nxt (zero-copy inv_nxt_direct!)
fn curn() -> const u8[:] { return if g_cur == 3 { "chk" } else if g_cur == 4 { "nxt" } else { "cur" }; }
fn curv() -> const u8[:] { return if g_cur == 3 { "chk_ver" } else if g_cur == 4 { "nxt_ver" } else { "cur_ver" }; }
fn wslot(src: i64, slot: i64, dt: i64) {
    format(g, if src == 0 { curn() } else if src == 1 { "nxt" } else if src == 2 { "st" } else { "chk" }, "[", slot);
    if dt > 0 { format(g, " + t", dt); }
    g.append("]");
}

// The state variable a node stands for (through instance substitutions), or -1.
fn var_of(n: i64) -> i64 {
    var t = n;
    while nodes[t].k == N_SUBST { t = nodes[t].a; }
    if nodes[t].k == N_VAR { return nodes[t].a; }
    return -1;
}

// Stage 47B (`CP-165`): Cycle-safe `N_DEF` dereference + `MAX_INLINE_DEPTH` guard across all compiler walkers.
const MAX_INLINE_DEPTH: i64 = 48;
var inline_depth: i64 = 0;

fn deref_def_subst(n: i64) -> i64 {
    var t = n;
    for _ in 0..64 {
        if nodes[t].k == N_SUBST { t = nodes[t].a; }
        else if nodes[t].k == N_DEF && !defs[nodes[t].a].is_rec { t = defs[nodes[t].a].body; }
        else { break; }
    }
    return t;
}

fn deref_def_only(n: i64) -> i64 {
    var t = n;
    for _ in 0..64 {
        if nodes[t].k == N_DEF && !defs[nodes[t].a].is_rec { t = defs[nodes[t].a].body; }
        else { break; }
    }
    return t;
}

// The shape a set expression asks for.
recursive fn shape_of_set(s: i64) -> i64 {
    let t = deref_def_subst(s);
    if nodes[t].k == N_FUNCSET && is_static(nodes[t].a, -1) {
        let d = fold(nodes[t].a, -1);
        if vk(d) == V_SET && vlen(d) > 0 && vlen(d) <= 64 {
            let c = shape_of_set(nodes[t].b);
            let size = vlen(d) * shapes[c].size;
            if size <= 256 { return mk_shape(SH_ARR, d, c, size); }
        }
    }
    return 0;
}

// The type conjuncts `x ∈ T` and `x ⊆ S` of an invariant's top-level conjunction.
recursive fn scan_types(n: i64) {
    let k = nodes[n].k;
    if k == N_AND { for i in 0..nodes[n].n { scan_types(kid(n, i)); } return; }
    if k == N_DEF {
        if defs[nodes[n].a].is_rec { return; }
        scan_types(defs[nodes[n].a].body);
        return;
    }
    if k == N_IN || k == N_SUBEQ {
        let v = var_of(nodes[n].a);
        if v < 0 || vset[v] { return; }
        if k == N_IN {
            let sh = shape_of_set(nodes[n].b);
            if sh != 0 { vinfo[v].shape = sh; vset[v] = true; }
        } else if is_static(nodes[n].b, -1) && !infinite_set(nodes[n].b) {
            let u = fold(nodes[n].b, -1);
            if vk(u) == V_SET && vlen(u) > 0 && vlen(u) <= 32 {
                vinfo[v].shape = mk_shape(SH_MASK, u, 0, 1);
                vset[v] = true;
            }
        }
    }
}

fn layout_vars() {
    shapes.push(Shape { kind: SH_ATOM, dom: 0, child: 0, size: 1 });
    for v in 0..var_names.len { vinfo.push(VInfo { slot: 0, shape: 0 }); vset.push(false); }
    if tier >= 2 { for i in 0..invariants.len { scan_types(defs[invariants[i]].body); } }
    ns = 0;
    for v in 0..var_names.len { vinfo[v].slot = ns; ns += shapes[vinfo[v].shape].size; }
}

// A location as a value: a leaf is read (a mask stays a mask), a function is rebuilt.
recursive fn norm_loc(k: i64, x: i64) -> i64, i64 {
    if k != K_LOC { return k, x; }
    let l = locs[x];
    let sh = shapes[l.shape];
    if sh.kind == SH_MASK {
        let m = tmpn();
        format(g, "let m", m, ": u64 = ");
        wslot(l.src, vinfo[l.v].slot + l.so, l.dt);
        g.append(" as! u64;\n");
        set_mu(m, sh.dom);
        return K_MASK, m;
    }
    if sh.kind == SH_ATOM {
        let t = begin_id();
        wslot(l.src, vinfo[l.v].slot + l.so, l.dt);
        end_stmt();
        return K_ID, t;
    }
    let m = tmpn();
    format(g, "let m", m, " = tmp.len;\n");
    let cs = shapes[sh.child].size;
    for i in 0..vlen(sh.dom) {
        let ck, cx = norm_loc(K_LOC, new_loc(l.v, sh.child, l.so + i * cs, l.dt, l.src));
        let pk, px = plain(ck, cx);
        use_id(velem(sh.dom, i));
        format(g, "tmp.push(c", velem(sh.dom, i), ");\ntmp.push(");
        wref(pk, px);
        g.append(");\n");
    }
    let t = begin_id();
    format(g, "mk_fun(m", m, ")");
    end_stmt();
    return K_ID, t;
}

// A set as a mask becomes the set.
fn plain(k: i64, x: i64) -> i64, i64 {
    if k != K_MASK { return k, x; }
    let u = mask_u[x];
    use_id(u);
    let t = begin_id();
    format(g, "rt_mask_to_set(m", x, ", c", u, ")");
    end_stmt();
    return K_ID, t;
}

// The position of the key x in the domain dom, as a number (a known key) or a local.
// Returns (k, p): K_CONST and the position, K_INT and a local, or -1 when a known key is no key.
fn key_pos(dom: i64, xk: i64, xx: i64, at: i64, what: const u8[:]) -> i64, i64 {
    if xk == K_CONST {
        for i in 0..vlen(dom) { if velem(dom, i) == xx { return K_CONST, i; } }
        return -1, 0;
    }
    let oj = origin_pos(xk, xx, dom);
    if oj >= 0 {
        let p = begin_int();
        format(g, "j", oj);
        end_stmt();
        return K_INT, p;
    }
    use_id(dom);
    let p = begin_int();
    format(g, "set_pos(c", dom, ", ");
    wref(xk, xx);
    g.append(")");
    end_stmt();
    format(g, "if n", p, " < 0 { ");
    wfail(at, what);
    g.append("}\n");
    return K_INT, p;
}

// The location of the part of l at the key x.
fn loc_at(li: i64, xk: i64, xx: i64, at: i64, what: const u8[:]) -> i64 {
    let l = locs[li];
    let sh = shapes[l.shape];
    let cs = shapes[sh.child].size;
    let pk, px = key_pos(sh.dom, xk, xx, at, what);
    if pk < 0 { wfail(at, what); return -1; }
    if pk == K_CONST { return new_loc(l.v, sh.child, l.so + px * cs, l.dt, l.src); }
    let d = tmpn();
    format(g, "let t", d, ": i64 = ");
    if l.dt > 0 { format(g, "t", l.dt, " + "); }
    format(g, "n", px, " * ", cs);
    end_stmt();
    return new_loc(l.v, sh.child, l.so, d, l.src);
}

// ---- outlining: a definition without parameters or an instance substitution that is an
// expression becomes a function of its own (sx<n>), emitted once and called where it is used:
// the same expression is not generated in every disjunct of a property.
var ol_key: i64[>..<] = [];     // node * 2 + primed
var ol_fn: i64[>..<] = [];
var nol: i64 = 0;
var gstack: u8[>..<] = [];
var gstack_marks: i64[>..<] = [];
fn g_suspend() { gstack_marks.push(gstack.len); gstack.append(g); g.clear(); }
fn g_resume() { let m = gstack_marks.pop(); g.clear(); g.append(gstack[m..gstack.len]); gstack.resize(m); }

fn outline_ok(n: i64) -> bool {
    if g_ehit >= 0 || initmode { return false; }
    if nodes[n].k == N_DEF && defs[nodes[n].a].is_rec { return false; }
    let body = if nodes[n].k == N_SUBST { nodes[n].a } else { defs[nodes[n].a].body };
    // an expression that reads nxt (primed, or with ' inside) is only kept in a property, on a complete step:
    // nxt_ver moves only at emit
    if (primed || vm_any(prime_mask(body))) && (!g_in_prop || !vm_eq(g_assigned, g_all)) { return false; }
    let t = deref_def_subst(body);
    let k = nodes[t].k;
    return k != N_VAR && k != N_PRIME && k != N_INDEX && k != N_DOTF && k != N_BOUND && k != N_EXCEPT;
}

var has_loop_memo: i64[>..<] = [];     // per node: 0 unknown, 1 no, 2 yes
recursive fn has_loop(n: i64) -> bool {
    while has_loop_memo.len < nodes.len { has_loop_memo.push(0); }
    if has_loop_memo[n] != 0 { return has_loop_memo[n] == 2; }
    has_loop_memo[n] = 1;
    let k = nodes[n].k;
    var r = k == N_CHOOSE || k == N_SETFILTER || k == N_SETMAP || k == N_EXISTS || k == N_FORALL || k == N_FUNC;
    if !r && (k == N_SUBST) { r = has_loop(nodes[n].a); }
    if !r && (k == N_DEF || k == N_APPLY) { r = has_loop(defs[nodes[n].a].body); }
    let raw_kids = k == N_LAMBDA || k == N_LETDEF || (k == N_BINDER && nodes[n].c == 1);
    if !r && !raw_kids { for i in 0..nodes[n].n { if has_loop(kid(n, i)) { r = true; break; } } }
    if !r && a_ref(n) { r = has_loop(nodes[n].a); }
    if !r && b_ref(k) { r = has_loop(nodes[n].b); }
    if !r && k == N_IF { r = has_loop(nodes[n].c); }
    has_loop_memo[n] = if r { 2 } else { 1 };
    return r;
}

var oa_key: i64[>..<] = [];
var oa_fn: i64[>..<] = [];
var oa_state: i64[>..<] = [];   // per outlined function: 0 done, 1 being written, 2 being written and called by itself (recursive)
var noa: i64 = 0;
fn apply_ok(n: i64) -> bool {
    let d .= defs[nodes[n].a];
    if d.is_rec && nodes[n].n >= 1 { return true; }
    if g_ehit >= 0 || initmode || nodes[n].n > 3 || nodes[n].n < 1 { return false; }
    let body = d.body;
    if (primed || vm_any(prime_mask(body))) && (!g_in_prop || !vm_eq(g_assigned, g_all)) { return false; }
    return has_loop(body);
}

recursive fn goutline_apply(n: i64, env: i64) -> i64, i64 {
    let d = defs[nodes[n].a];
    let mark = ftmp.len;
    for i in 0..d.np {
        let ak, ax = gx(kid(n, i), env);
        ftmp.push(ak);
        ftmp.push(ax);
    }
    let cur_tag = if g_cur == 4 { 2 } else if g_cur == 3 { 1 } else { 0 };
    let key = nodes[n].a * 32 + (if primed { 1 } else { 0 }) + cur_tag * 2
              + (if initmode { 8 } else { 0 }) + (if g_ehit >= 0 { 16 } else { 0 });
    var f: i64 = -1;
    for i in 0..oa_key.len {
        if oa_key[i] == key {
            f = oa_fn[i];
            if oa_state[f] >= 1 {
                for oi in 0..oa_state.len { if oa_state[oi] == 1 { oa_state[oi] = 2; } }
            }
        }
    }
    if f < 0 {
        f = noa;
        noa += 1;
        oa_key.push(key);
        oa_fn.push(f);
        oa_state.push(1);
        let use_cache = !initmode && g_ehit < 0
                        && !((primed || vm_any(prime_mask(d.body))) && (!g_in_prop || !vm_eq(g_assigned, g_all)));
        let ver = if primed || vm_any(prime_mask(d.body)) { "nxt_ver" } else { curv() };
        if use_cache {
            format(prog, "\nvar apv", f, ": i64[>..<] = [];\nvar apk", f, ": i64[>..<] = [];\nvar apr", f, ": i64[>..<] = [];\n");
        }
        g_suspend();
        let save = cenv.len;
        var e: i64 = -1;
        var pn: i64 = 0;
        for i in 0..d.np {
            let x = tmpn();
            if i == 0 { pn = x; }
            e = cpush(params[d.p0 + i], K_ID, x, e);
        }
        if use_cache {
            // the cache: a direct-mapped table of 64 entries
            format(g, "if apv", f, ".len == 0 { apv", f, ".resize(64, -1); apk", f, ".resize(", 64 * d.np, ", 0); apr", f, ".resize(64, 0); }\n");
            g.append("let s = ((");
            for i in 0..d.np { if i > 0 { g.append(" + "); } format(g, "t", pn + i, " * ", 31 + 2 * i); }
            g.append(") & 63);\nif apv");
            format(g, f, "[s] == ", ver, " ");
            for i in 0..d.np { format(g, "&& apk", f, "[s * ", d.np, " + ", i, "] == t", pn + i, " "); }
            format(g, "{ return apr", f, "[s]; }\n");
        }
        let rk, rx = gx(d.body, e);
        cenv.resize(save);
        format(g, "let r = ");
        wref(rk, rx);
        g.append(";\n");
        if use_cache {
            format(g, "apv", f, "[s] = ", ver, ";\n");
            for i in 0..d.np { format(g, "apk", f, "[s * ", d.np, " + ", i, "] = t", pn + i, ";\n"); }
            format(g, "apr", f, "[s] = r;\n");
        }
        g.append("return r;\n");
        line_comment(prog, d.body);
        format(prog, if oa_state[f] == 2 { "\nrecursive fn ap" } else { "\nfn ap" }, f, "(");
        oa_state[f] = 0;
        for i in 0..d.np { if i > 0 { prog.append(", "); } format(prog, "t", pn + i, ": i64"); }
        prog.append(") -> i64 {\n");
        prog.append(g);
        prog.append("}\n");
        g_resume();
    }
    let r = begin_id();
    format(g, "ap", f, "(");
    for i in 0..d.np { if i > 0 { g.append(", "); } wref(ftmp[mark + 2 * i], ftmp[mark + 2 * i + 1]); }
    g.append(")");
    end_stmt();
    ftmp.resize(mark);
    return K_ID, r;
}

recursive fn goutline(n: i64) -> i64, i64 {
    let body = if nodes[n].k == N_SUBST { nodes[n].a } else { defs[nodes[n].a].body };
    let cur_tag = if g_cur == 4 { 2 } else if g_cur == 3 { 1 } else { 0 };
    let key = n * 8 + (if primed { 1 } else { 0 }) + cur_tag * 2;
    var f: i64 = -1;
    for i in 0..ol_key.len { if ol_key[i] == key { f = ol_fn[i]; } }
    if f < 0 {
        f = nol;
        nol += 1;
        ol_key.push(key);
        ol_fn.push(f);
        let ver = if primed || vm_any(prime_mask(body)) { "nxt_ver" } else { curv() };
        format(prog, "\nvar sxv", f, ": i64 = -1;\nvar sxr", f, ": i64 = 0;\n");
        g_suspend();
        format(g, "if sxv", f, " == ", ver, " { return sxr", f, "; }\n");
        let k, x = gx(body, -1);
        format(g, "sxr", f, " = ");
        wref(k, x);
        format(g, ";\nsxv", f, " = ", ver, ";\nreturn sxr", f, ";\n");
        line_comment(prog, body);
        format(prog, "\nfn sx", f, "() -> i64 {\n");
        prog.append(g);
        prog.append("}\n");
        g_resume();
    }
    let r = begin_id();
    format(g, "sx", f, "()");
    end_stmt();
    return K_ID, r;
}

// The N_FUNC a closed expression stands for (through substitutions and definitions), over a
// known domain with one binder; -1 if it is none.
fn closed_func(n: i64) -> i64 {
    let t = deref_def_subst(n);
    if nodes[t].k != N_FUNC || nodes[t].n != 1 { return -1; }
    if nodes[kid(t, 0)].c != 0 { return -1; }
    if !is_static(nodes[kid(t, 0)].b, -1) { return -1; }
    let d = fold(nodes[kid(t, 0)].b, -1);
    if vk(d) != V_SET || vlen(d) > 16 { return -1; }
    return t;
}

recursive fn gxl(n: i64, env: i64) -> i64, i64 {
    if is_static(n, env) { return K_CONST, fold(n, env); }
    if nodes[n].k == N_INDEX && tier >= 2 {
        let f = closed_func(nodes[n].a);
        if f >= 0 {
            let b = kid(f, 0);
            let d = fold(nodes[b].b, -1);
            let xk, xx = gx(nodes[n].b, env);
            var ok = false;
            if xk == K_CONST { ok = set_pos(d, xx) >= 0; }
            else {
                ok = true;
                if origin_pos(xk, xx, d) < 0 {
                    use_id(d);
                    g.append("if !set_has(");
                    wref(K_CONST, d);
                    g.append(", ");
                    wref(xk, xx);
                    g.append(") { ");
                    wfail(n, "argument outside the domain");
                    g.append("}\n");
                }
            }
            if ok {
                let save = cenv.len;
                let e = cpush(nodes[b].a, xk, xx, -1);
                let rk, rx = gxl(nodes[f].a, e);
                cenv.resize(save);
                return rk, rx;
            }
        }
    }
    if (nodes[n].k == N_SUBST || nodes[n].k == N_DEF) && outline_ok(n) { return goutline(n); }
    if tier >= 2 {
        let k = nodes[n].k;
        if k == N_VAR && shapes[vinfo[nodes[n].a].shape].kind != SH_ATOM {
            let v = nodes[n].a;
            var src: i64 = if g_cur == 3 { 3 } else if g_cur == 4 { 1 } else { 0 };
            if initmode || primed {
                if !vm_has(g_assigned, v) { wfail(n, "variable read before it is assigned"); return K_CONST, v_false; }
                src = 1;
            }
            return K_LOC, new_loc(v, vinfo[v].shape, 0, 0, src);
        }
        if k == N_PRIME {
            var t = nodes[n].a;
            while nodes[t].k == N_SUBST { t = nodes[t].a; }
            if nodes[t].k == N_VAR && shapes[vinfo[nodes[t].a].shape].kind != SH_ATOM {
                let v = nodes[t].a;
                if !vm_has(g_assigned, v) { wfail(n, "primed variable read before it is assigned"); return K_CONST, v_false; }
                return K_LOC, new_loc(v, vinfo[v].shape, 0, 0, 1);
            }
        }
        if k == N_SUBST { return gxl(nodes[n].a, -1); }
        if k == N_DEF {
            if defs[nodes[n].a].is_rec || inline_depth >= MAX_INLINE_DEPTH {
                fail_unsupported(nodes[n].line, "compiler: 0-arg recursive operator or inline depth exceeded");
                return K_CONST, v_false;
            }
            inline_depth += 1;
            let rk, rx = gxl(defs[nodes[n].a].body, -1);
            inline_depth -= 1;
            return rk, rx;
        }
        if k == N_INDEX || k == N_DOTF {
            let bk, bx = gxl(nodes[n].a, env);
            if bk == K_LOC && shapes[locs[bx].shape].kind == SH_ARR {
                var xk: i64 = K_CONST;
                var xx: i64 = nodes[n].b;
                if k == N_INDEX { let k2, x2 = gx(nodes[n].b, env); xk = k2; xx = x2; }
                let li = loc_at(bx, xk, xx, n, "argument outside the domain");
                if li < 0 { return K_CONST, v_false; }
                return K_LOC, li;
            }
            let nk, nx = norm_loc(bk, bx);
            let pk, px = plain(nk, nx);
            return gapply(n, pk, px, env);
        }
    }
    return gxcore(n, env);
}

recursive fn gxm(n: i64, env: i64) -> i64, i64 {
    let k, x = gxl(n, env);
    return norm_loc(k, x);
}

recursive fn gx(n: i64, env: i64) -> i64, i64 {
    let k, x = gxm(n, env);
    return plain(k, x);
}

// ---------------------------------------------------------------- value mode
// gx emits Goose that computes node n in environment env and returns what to read the
// value from: a known value, or a Goose local.
recursive fn gxcore(n: i64, env: i64) -> i64, i64 {
    if is_static(n, env) { return K_CONST, fold(n, env); }
    let nd .= nodes[n];
    let k = nd.k;
    let ln = nd.line;
    if k == N_BOUND || k == N_AT {
        let e = clookup(nd.b, env);
        return cenv[e].k, cenv[e].x;
    }
    if k == N_VAR {
        if initmode || primed {
            if !vm_has(g_assigned, nd.a) { wfail(n, "variable read before it is assigned"); return K_CONST, v_false; }
            let t = begin_id();
            format(g, "nxt[", vinfo[nd.a].slot, "]");
            end_stmt();
            return K_ID, t;
        }
        let t = begin_id();
        format(g, curn(), "[", vinfo[nd.a].slot, "]");
        end_stmt();
        return K_ID, t;
    }
    if k == N_PRIME {
        var t = nd.a;
        var e2 = env;
        while nodes[t].k == N_SUBST { t = nodes[t].a; e2 = -1; }
        if nodes[t].k == N_VAR {
            let v = nodes[t].a;
            if !vm_has(g_assigned, v) { wfail(n, "primed variable read before it is assigned"); return K_CONST, v_false; }
            let r = begin_id();
            format(g, "nxt[", vinfo[v].slot, "]");
            end_stmt();
            return K_ID, r;
        }
        let save = primed;
        primed = true;
        let rk, rx = gx(t, e2);
        primed = save;
        return rk, rx;
    }
    if k == N_SUBST { return gx(nd.a, -1); }
    if k == N_DEF {
        if defs[nd.a].is_rec || inline_depth >= MAX_INLINE_DEPTH {
            fail_unsupported(nd.line, "compiler: 0-arg recursive operator or inline depth exceeded");
            return K_CONST, v_false;
        }
        inline_depth += 1;
        let rk, rx = gx(defs[nd.a].body, -1);
        inline_depth -= 1;
        return rk, rx;
    }
    if k == N_APPLY {
        if apply_ok(n) { return goutline_apply(n, env); }
        let d = defs[nd.a];
        if d.is_rec || inline_depth >= MAX_INLINE_DEPTH {
            fail_unsupported(nd.line, "compiler: recursive operator or inline depth exceeded");
            return K_CONST, v_false;
        }
        let mark = ftmp.len;
        for i in 0..d.np { let ak, ax = gx(kid(n, i), env); ftmp.push(ak); ftmp.push(ax); }
        let save = cenv.len;
        var e: i64 = -1;
        for i in 0..d.np { e = cpush(params[d.p0 + i], ftmp[mark + 2 * i], ftmp[mark + 2 * i + 1], e); }
        ftmp.resize(mark);
        inline_depth += 1;
        let rk, rx = gx(d.body, e);
        inline_depth -= 1;
        cenv.resize(save);
        return rk, rx;
    }
    if k == N_BUILTIN { return gbuiltin(n, env); }
    if k == N_AND { return gand(n, env); }
    if k == N_OR { return gor(n, env); }
    if k == N_NOT {
        let ak, ax = gx(nd.a, env);
        if ak == K_CONST { return K_CONST, mk_bool(ax != v_true); }
        let b = begin_bool();
        g.append("!");
        wbool(ak, ax);
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_IMPLIES {
        let ak, ax = gx(nd.a, env);
        if ak == K_CONST { if ax != v_true { return K_CONST, v_true; } return gx(nd.b, env); }
        let r = tmpn();
        format(g, "var b", r, ": bool = true;\nif ");
        wbool(ak, ax);
        g.append(" {\n");
        let bk, bx = gx(nd.b, env);
        format(g, "b", r, " = ");
        wbool(bk, bx);
        g.append(";\n}\n");
        return K_BOOL, r;
    }
    if k == N_EQUIV {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let b = begin_bool();
        wbool(ak, ax);
        g.append(" == ");
        wbool(bk, bx);
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_IF {
        let ck, cx = gx(nd.a, env);
        if ck == K_CONST { return gx(if cx == v_true { nd.b } else { nd.c }, env); }
        let r = tmpn();
        format(g, "var t", r, ": i64 = 0;\nif ");
        wbool(ck, cx);
        g.append(" {\n");
        let ak, ax = gx(nd.b, env);
        format(g, "t", r, " = ");
        wref(ak, ax);
        g.append(";\n} else {\n");
        let bk, bx = gx(nd.c, env);
        format(g, "t", r, " = ");
        wref(bk, bx);
        g.append(";\n}\n");
        return K_ID, r;
    }
    if k == N_CASE {
        let r = tmpn();
        format(g, "var t", r, ": i64 = 0;\n");
        var opened: i64 = 0;
        var closed = false;
        for i in 0..nd.n {
            let arm = nodes[kid(n, i)];
            var ck: i64 = K_CONST;
            var cx: i64 = v_true;
            if arm.a >= 0 { let k2, x2 = gx(arm.a, env); ck = k2; cx = x2; }
            if ck == K_CONST {
                if cx != v_true { continue; }
                let vk2, vx = gx(arm.b, env);
                format(g, "t", r, " = ");
                wref(vk2, vx);
                g.append(";\n");
                closed = true;
                break;
            }
            g.append("if ");
            wbool(ck, cx);
            g.append(" {\n");
            let vk2, vx = gx(arm.b, env);
            format(g, "t", r, " = ");
            wref(vk2, vx);
            g.append(";\n} else {\n");
            opened += 1;
        }
        if !closed { wfail(n, "no CASE arm applies"); }
        for i in 0..opened { g.append("}\n"); }
        return K_ID, r;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC || k == N_CHOOSE || k == N_SETFILTER {
        return gbinders(n, env);
    }
    if k == N_UNION {
        let sk, sx = gx(nd.a, env);
        let t = begin_id();
        g.append("rt_union(");
        wref(sk, sx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " == -1 { ");
        wfail(n, "UNION of a non-set");
        format(g, "} else if t", t, " == -2 { ");
        wfail(n, "UNION of a set of non-sets");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_DOMAIN {
        let fk, fx = gx(nd.a, env);
        let t = begin_id();
        g.append("rt_domain(");
        wref(fk, fx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "DOMAIN of a non-function");
        g.append("}\n");
        return K_ID, t;
    }
    if (k == N_EQ || k == N_NEQ || k == N_SUBEQ || k == N_PSUBSET || k == N_PSUPSET || k == N_SUPSETEQ || k == N_CUP || k == N_CAP || k == N_SETMINUS)
        && (is_maskish(nd.a) || is_maskish(nd.b)) {
        let mk, mx = gmask_op(n, env);
        if mk >= 0 { return mk, mx; }
    }
    if (k == N_IN || k == N_NOTIN) && is_maskish(nd.b) {
        let mk, mx = gmask_op(n, env);
        if mk >= 0 { return mk, mx; }
    }
    if (k == N_EQ || k == N_NEQ) && tier >= 2 && g_ehit < 0 {
        let mk, mx = gcmp_var(n, env);
        if mk >= 0 { return mk, mx; }
    }
    if k == N_EQ || k == N_NEQ {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        if is_intish(ak, ax) && is_intish(bk, bx) && (ak == K_INT || bk == K_INT) {
            let b = begin_bool();
            wint(ak, ax);
            g.append(if k == N_EQ { " == " } else { " != " });
            wint(bk, bx);
            end_stmt();
            return K_BOOL, b;
        }
        // as TLC (and the interpreter): a model value may be compared with a value of any kind
        let ta = begin_id();
        wref(ak, ax);
        end_stmt();
        let tb = begin_id();
        wref(bk, bx);
        end_stmt();
        format(g, "if vk(t", ta, ") != vk(t", tb, ") && vk(t", ta, ") != V_MVAL && vk(t", tb, ") != V_MVAL { ");
        wfail(n, "comparing values of different kinds");
        g.append("}\n");
        let b = begin_bool();
        format(g, "t", ta, if k == N_EQ { " == " } else { " != " }, "t", tb);
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_IN || k == N_NOTIN {
        let lk, lx = gxl(nd.a, env);
        if lk == K_LOC && shapes[locs[lx].shape].kind == SH_ARR {
            let mk, mx = gmember_loc(lx, nd.b, env, n);
            if mk >= 0 {
                if k == N_IN { return mk, mx; }
                let b = begin_bool();
                g.append("!");
                wbool(mk, mx);
                end_stmt();
                return K_BOOL, b;
            }
        }
        let nk0, nx0 = norm_loc(lk, lx);
        let xk, xx = plain(nk0, nx0);
        let rk, rx = gmember(xk, xx, nd.b, env, n);
        if k == N_IN { return rk, rx; }
        let b = begin_bool();
        g.append("!");
        wbool(rk, rx);
        end_stmt();
        return K_BOOL, b;
    }
    if (k == N_SUBEQ && infinite_set(nd.b)) || (k == N_PSUBSET && strictly_infinite_set(nd.b)) {
        let bn = node(N_BINDER, -7, nd.a, nd.line);
        let bound = node(N_BOUND, -7, 0, nd.line);
        nodes[bound].b = 0;
        let body = node(N_IN, bound, nd.b, nd.line);
        let mark = pstk.len;
        pstk.push(bn);
        return gx(node_kids(N_FORALL, body, mark, nd.line), env);
    }
    if (k == N_SUPSETEQ && infinite_set(nd.a)) || (k == N_PSUPSET && strictly_infinite_set(nd.a)) {
        let bn = node(N_BINDER, -7, nd.b, nd.line);
        let bound = node(N_BOUND, -7, 0, nd.line);
        nodes[bound].b = 0;
        let body = node(N_IN, bound, nd.a, nd.line);
        let mark = pstk.len;
        pstk.push(bn);
        return gx(node_kids(N_FORALL, body, mark, nd.line), env);
    }
    if (k == N_PSUBSET && infinite_set(nd.b)) || (k == N_PSUPSET && infinite_set(nd.a)) {
        fail_unsupported(nd.line, "compiler: strict subset against potentially finite Seq/RecSet not supported");
        return K_CONST, v_false;
    }
    if k == N_SUBEQ || k == N_PSUBSET || k == N_SUPSETEQ || k == N_PSUPSET {
        let rev = k == N_SUPSETEQ || k == N_PSUPSET;
        let strict = k == N_PSUBSET || k == N_PSUPSET;
        let ak, ax = gx(if rev { nd.b } else { nd.a }, env);
        let bk, bx = gx(if rev { nd.a } else { nd.b }, env);
        let ta = begin_id(); wref(ak, ax); end_stmt();
        let tb = begin_id(); wref(bk, bx); end_stmt();
        let t = begin_int();
        format(g, "rt_subseteq(t", ta, ", t", tb, ")");
        end_stmt();
        format(g, "if n", t, " < 0 { ");
        wfail(n, "subset operator on a non-set");
        g.append("}\n");
        let b = begin_bool();
        if strict { format(g, "n", t, " == 1 && t", ta, " != t", tb); }
        else { format(g, "n", t, " == 1"); }
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_CUP || k == N_CAP || k == N_SETMINUS {
        var t: i64 = 0;
        if k != N_CAP && nodes[nd.b].k == N_SETENUM && nodes[nd.b].n == 1 {
            let ak, ax = gx(nd.a, env);
            let xk, xx = gx(kid(nd.b, 0), env);
            t = begin_id();
            g.append("rt_set_with(");
            wref(ak, ax);
            g.append(", ");
            wref(xk, xx);
            g.append(if k == N_CUP { ", true)" } else { ", false)" });
        } else {
            let ak, ax = gx(nd.a, env);
            let bk, bx = gx(nd.b, env);
            t = begin_id();
            g.append("rt_set_op(");
            wref(ak, ax);
            g.append(", ");
            wref(bk, bx);
            format(g, ", ", if k == N_CUP { 0 } else if k == N_CAP { 1 } else { 2 }, ")");
        }
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "set operator on a non-set");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_LT || k == N_GT || k == N_LE || k == N_GE || k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV || k == N_MOD || k == N_POW {
        let ak, ax = gint(nd.a, env, ln);
        let bk, bx = gint(nd.b, env, ln);
        if k == N_POW {
            let r = tmpn();
            let e = tmpn();
            format(g, "let n", r, ", e", e, " = rt_pow(");
            wint(ak, ax);
            g.append(", ");
            wint(bk, bx);
            g.append(", tla_int32);\n");
            format(g, "if e", e, " == -1 { ");
            wfail(n, "negative exponent in ^");
            format(g, "} else if e", e, " == -2 { ");
            wfail(n, "integer overflow in ^");
            g.append("}\n");
            return K_INT, r;
        }
        if k == N_LT || k == N_GT || k == N_LE || k == N_GE {
            let b = begin_bool();
            wint(ak, ax);
            g.append(if k == N_LT { " < " } else if k == N_GT { " > " } else if k == N_LE { " <= " } else { " >= " });
            wint(bk, bx);
            end_stmt();
            return K_BOOL, b;
        }
        if k == N_MOD {
            g.append("if ");
            wint(bk, bx);
            g.append(" <= 0 { ");
            wfail(n, "% by a number that is not positive");
            g.append("}\n");
            let r0 = begin_int();
            wint(ak, ax);
            g.append(" % ");
            wint(bk, bx);
            end_stmt();
            let r = begin_int();
            format(g, "if n", r0, " < 0 { n", r0, " + ");
            wint(bk, bx);
            format(g, " } else { n", r0, " }");
            end_stmt();
            return K_INT, r;
        }
        if k == N_DIV {
            if nodes[n].c == 1 {
                fail(nodes[n].line, "real division '/' is unsupported for discrete integer BFS; use '\\div' for integer floor division");
            }
            let r = tmpn();
            let e = tmpn();
            format(g, "let n", r, ", e", e, " = rt_div(");
            wint(ak, ax);
            g.append(", ");
            wint(bk, bx);
            g.append(", tla_int32);\n");
            format(g, "if e", e, " == -1 { ");
            wfail(n, "\\div by zero");
            format(g, "} else if e", e, " == -2 { ");
            wfail(n, "integer overflow in \\div");
            g.append("}\n");
            return K_INT, r;
        }
        let r = tmpn();
        let ok = tmpn();
        format(g, "let n", r, ", ok", ok, " = ",
               if k == N_PLUS { "rt_add(" } else if k == N_MINUS { "rt_sub(" } else { "rt_mul(" });
        wint(ak, ax);
        g.append(", ");
        wint(bk, bx);
        g.append(", tla_int32);\n");
        format(g, "if !ok", ok, " { ");
        wfail(n, "integer overflow");
        g.append("}\n");
        return K_INT, r;
    }
    if k == N_DOTDOT {
        let ak, ax = gint(nd.a, env, ln);
        let bk, bx = gint(nd.b, env, ln);
        let t = begin_id();
        g.append("rt_range(");
        wint(ak, ax);
        g.append(", ");
        wint(bk, bx);
        g.append(")");
        end_stmt();
        return K_ID, t;
    }
    if k == N_CIRC {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let t = begin_id();
        g.append("rt_circ(");
        wref(ak, ax);
        g.append(", ");
        wref(bk, bx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "\\o: requires two strings or two sequences");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_BAGADD || k == N_BAGSUB {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let t = begin_id();
        g.append("rt_bag_op(");
        wref(ak, ax);
        g.append(", ");
        wref(bk, bx);
        g.append(if k == N_BAGADD { ", true)" } else { ", false)" });
        end_stmt();
        format(g, "if t", t, " == -3 { ");
        wfail(n, "64-bit integer overflow in bag operator");
        g.append("}\n");
        format(g, "if t", t, " < 0 { ");
        wfail(n, "bag operator requires bags");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_SQSUBEQ {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let t = begin_id();
        g.append("rt_bag_sqsubseteq(");
        wref(ak, ax);
        g.append(", ");
        wref(bk, bx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "\\sqsubseteq requires bags");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_COLONGT {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let t = begin_id();
        g.append("rt_colongt(");
        wref(ak, ax);
        g.append(", ");
        wref(bk, bx);
        g.append(")");
        end_stmt();
        return K_ID, t;
    }
    if k == N_ATAT {
        let ak, ax = gx(nd.a, env);
        let bk, bx = gx(nd.b, env);
        let t = begin_id();
        g.append("rt_atat(");
        wref(ak, ax);
        g.append(", ");
        wref(bk, bx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "@@ requires functions");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_SETENUM {
        let mark = ftmp.len;
        for i in 0..nd.n { let ek, ex = gx(kid(n, i), env); ftmp.push(ek); ftmp.push(ex); }
        let m = tmpn();
        format(g, "let m", m, " = tmp.len;\n");
        for i in 0..nd.n { g.append("tmp.push("); wref(ftmp[mark + 2 * i], ftmp[mark + 2 * i + 1]); g.append(");\n"); }
        ftmp.resize(mark);
        let t = begin_id();
        format(g, "mk_set(m", m, ")");
        end_stmt();
        return K_ID, t;
    }
    if k == N_REC || k == N_TUPLE {
        let mark = ftmp.len;
        for i in 0..nd.n {
            let ex = if k == N_REC { nodes[kid(n, i)].b } else { kid(n, i) };
            let ek, ex2 = gx(ex, env);
            ftmp.push(ek);
            ftmp.push(ex2);
        }
        let m = tmpn();
        format(g, "let m", m, " = tmp.len;\n");
        for i in 0..nd.n {
            let key = if k == N_REC { nodes[kid(n, i)].a } else { mk_int(i + 1) };
            use_id(key);
            format(g, "tmp.push(c", key, ");\ntmp.push(");
            wref(ftmp[mark + 2 * i], ftmp[mark + 2 * i + 1]);
            g.append(");\n");
        }
        ftmp.resize(mark);
        let t = begin_id();
        format(g, "mk_fun(m", m, ")");
        end_stmt();
        return K_ID, t;
    }
    if k == N_DOTF || k == N_INDEX {
        let fk, fx = gx(nd.a, env);
        return gapply(n, fk, fx, env);
    }
    if k == N_EXCEPT { return gexcept(n, env); }
    if k == N_ENABLED { return genabled(n, env); }
    if k == N_UNCHANGED {
        let u = unchanged_info(n);
        return gunchanged(u, env, n);
    }
    if k == N_FUNCSET || k == N_RECSET {
        fail_unsupported(ln, "compiler: [S -> T] or a record set that depends on the state is not supported");
        return K_CONST, v_false;
    }
    if k == N_SUBSET {
        // SUBSET of a set that depends on the state (a constant one was evaluated already)
        let sk, sx = gx(nd.a, env);
        let t = begin_id();
        g.append("rt_powerset(");
        wref(sk, sx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "SUBSET of a non-set or of a set of more than 20 elements");
        g.append("}\n");
        return K_ID, t;
    }
    if k == N_SEQSET { wfail(n, "Seq(S) is infinite"); return K_CONST, v_false; }
    if k == N_NAT { wfail(n, "Nat is infinite"); return K_CONST, v_false; }
    if k == N_INTSET { wfail(n, "Int is infinite"); return K_CONST, v_false; }
    if k == N_NAME { wfail(n, str("unknown name ", name_text(nd.a))); return K_CONST, v_false; }
    wfail(n, "cannot evaluate this (temporal operator?)");
    return K_CONST, v_false;
}

// The location li (an array of the shape of the domain of the function set s) is in s: each part
// is in the range. (-1, 0) when s is no function set over that domain.
recursive fn gmember_loc(li: i64, s0: i64, env: i64, at: i64) -> i64, i64 {
    let s = deref_def_subst(s0);
    let e = if s != s0 { -1 } else { env };
    let l = locs[li];
    let sh = shapes[l.shape];
    if nodes[s].k != N_FUNCSET || !is_static(nodes[s].a, e) || fold(nodes[s].a, e) != sh.dom { return -1, 0; }
    let r = tmpn();
    format(g, "var b", r, ": bool = true;\n");
    let cs = shapes[sh.child].size;
    var opened: i64 = 0;
    for i in 0..vlen(sh.dom) {
        let cl = new_loc(l.v, sh.child, l.so + i * cs, l.dt, l.src);
        var mk: i64 = -1;
        var mx: i64 = 0;
        if shapes[sh.child].kind == SH_ARR { let k2, x2 = gmember_loc(cl, nodes[s].b, e, at); mk = k2; mx = x2; }
        if mk < 0 {
            let vk0, vx0 = norm_loc(K_LOC, cl);
            let vk1, vx1 = plain(vk0, vx0);
            let k2, x2 = gmember(vk1, vx1, nodes[s].b, e, at);
            mk = k2;
            mx = x2;
        }
        format(g, "if b", r, " {\nif !");
        wbool(mk, mx);
        format(g, " { b", r, " = false; }\n");
        opened += 1;
    }
    for j in 0..opened { g.append("}\n"); }
    return K_BOOL, r;
}

fn is_intish(k: i64, x: i64) -> bool {
    return k == K_INT || (k == K_CONST && vk(x) == V_INT);
}
// Writes "a == b" for two operands: as integers when both are, else as ids.
fn weq(ak: i64, ax: i64, bk: i64, bx: i64) {
    if is_intish(ak, ax) && is_intish(bk, bx) && (ak == K_INT || bk == K_INT) {
        wint(ak, ax);
        g.append(" == ");
        wint(bk, bx);
    } else {
        wref(ak, ax);
        g.append(" == ");
        wref(bk, bx);
    }
}


// x' = rhs for a variable that is spread over slots, read from a complete step: the slots of nxt
// against what rhs says (rhs is the variable, an IF between such, or [x EXCEPT ![k] = e] with one
// key over a function whose values are one slot each), without building any function. (-1, 0)
// when the equation is not of that kind.
recursive fn gcmp_var(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    var lt = nd.a;
    if nodes[lt].k != N_PRIME { return -1, 0; }
    lt = nodes[lt].a;
    let v = var_of(lt);
    if v < 0 || shapes[vinfo[v].shape].kind == SH_ATOM || !vm_has(g_assigned, v) || initmode { return -1, 0; }
    if !cmp_ok(v, nd.b) { return -1, 0; }
    let r = tmpn();
    format(g, "var b", r, ": bool = false;\n");
    gcmp_into(v, nd.b, env, r);
    if nd.k == N_EQ { return K_BOOL, r; }
    let b = begin_bool();
    format(g, "!b", r);
    end_stmt();
    return K_BOOL, b;
}

// Can gcmp_into do rhs (checked first, so that nothing is emitted for a form it cannot do)?
recursive fn cmp_ok(v: i64, rhs: i64) -> bool {
    let k = nodes[rhs].k;
    if k == N_IF { return cmp_ok(v, nodes[rhs].b) && cmp_ok(v, nodes[rhs].c); }
    if var_of(rhs) == v && k != N_PRIME { return !primed; }
    if k == N_EXCEPT && var_of(nodes[rhs].a) == v && nodes[rhs].n == 1 {
        let ex = kid(rhs, 0);
        let sh = shapes[vinfo[v].shape];
        return sh.kind == SH_ARR && nodes[ex].n == 1 && shapes[sh.child].size == 1;
    }
    return false;
}

// b<r> = (nxt's slots of v are what rhs says)
recursive fn gcmp_into(v: i64, rhs: i64, env: i64, r: i64) {
    let k = nodes[rhs].k;
    let slot = vinfo[v].slot;
    let sh = shapes[vinfo[v].shape];
    if k == N_IF {
        let ck, cx = gx(nodes[rhs].a, env);
        if ck == K_CONST { gcmp_into(v, if cx == v_true { nodes[rhs].b } else { nodes[rhs].c }, env, r); return; }
        g.append("if ");
        wbool(ck, cx);
        g.append(" {\n");
        gcmp_into(v, nodes[rhs].b, env, r);
        g.append("} else {\n");
        gcmp_into(v, nodes[rhs].c, env, r);
        g.append("}\n");
        return;
    }
    if k != N_EXCEPT {
        // v' = v
        var opened: i64 = 0;
        for s in slot..slot + sh.size { format(g, "if nxt[", s, "] == ", curn(), "[", s, "] {\n"); opened += 1; }
        format(g, "b", r, " = true;\n");
        for j in 0..opened { g.append("}\n"); }
        return;
    }
    // v' = [v EXCEPT ![key] = e]
    let ex = kid(rhs, 0);
    let kk, kx = gx(kid(ex, 0), env);
    let pk, px = key_pos(sh.dom, kk, kx, ex, "EXCEPT outside the domain");
    if pk < 0 { wfail(ex, "EXCEPT outside the domain"); return; }
    // @, the old value at the key, and the new value
    let oldloc = if pk == K_CONST { new_loc(v, sh.child, px, 0, 0) } else { 0 };
    var ok: i64 = 0;
    var ox: i64 = 0;
    if pk == K_CONST {
        let k1, x1 = norm_loc(K_LOC, oldloc);
        ok = k1;
        ox = x1;
    } else {
        // a dynamic key: the old value is read through the position
        let d = tmpn();
        format(g, "let t", d, ": i64 = n", px, ";\n");
        let l2 = new_loc(v, sh.child, 0, d, 0);
        let k1, x1 = norm_loc(K_LOC, l2);
        ok = k1;
        ox = x1;
    }
    let save = cenv.len;
    let e = cpush(AT_NAME, ok, ox, env);
    let nk, nx = gxm(nodes[ex].b, e);
    cenv.resize(save);
    var opened: i64 = 0;
    for i in 0..vlen(sh.dom) {
        let s = slot + i;
        if pk == K_CONST {
            if i == px {
                if shapes[sh.child].kind == SH_MASK {
                    let mk, mx = mask_conv(nk, nx, shapes[sh.child].dom);
                    if mk < 0 {
                        let ck, cx = plain(nk, nx);
                        format(g, "if nxt[", s, "] == rt_set_to_mask(");
                        wref(ck, cx);
                        format(g, ", c", shapes[sh.child].dom, ") {\n");
                        use_id(shapes[sh.child].dom);
                    } else { format(g, "if nxt[", s, "] == (m", mx, " as! i64) {\n"); }
                } else {
                    let ck, cx = plain(nk, nx);
                    format(g, "if nxt[", s, "] == ");
                    wref(ck, cx);
                    g.append(" {\n");
                }
            } else { format(g, "if nxt[", s, "] == ", curn(), "[", s, "] {\n"); }
        } else {
            // the key is known only at run time: the slot is the new value where the position is i
            if shapes[sh.child].kind == SH_MASK {
                let mk, mx = mask_conv(nk, nx, shapes[sh.child].dom);
                if mk < 0 { wfail(rhs, "a set outside the universe of its variable"); return; }
                format(g, "if nxt[", s, "] == (if n", px, " == ", i, " { m", mx, " as! i64 } else { ", curn(), "[", s, "] }) {\n");
            } else {
                let ck, cx = plain(nk, nx);
                format(g, "if nxt[", s, "] == (if n", px, " == ", i, " { ");
                wref(ck, cx);
                format(g, " } else { ", curn(), "[", s, "] }) {\n");
            }
        }
        opened += 1;
    }
    format(g, "b", r, " = true;\n");
    for j in 0..opened { g.append("}\n"); }
}

// ---- sets as masks
recursive fn is_maskish(n: i64) -> bool {
    if tier < 2 { return false; }
    var t = n;
    for _ in 0..64 {
        let k = nodes[t].k;
        if k == N_SUBST { t = nodes[t].a; }
        else if k == N_DEF && !defs[nodes[t].a].is_rec { t = defs[nodes[t].a].body; }
        else if k == N_PRIME { t = nodes[t].a; }
        else { break; }
    }
    let k = nodes[t].k;
    if k == N_VAR { return shapes[vinfo[nodes[t].a].shape].kind == SH_MASK; }
    if k == N_CUP || k == N_CAP { return is_maskish(nodes[t].a) || is_maskish(nodes[t].b); }
    if k == N_SETMINUS { return is_maskish(nodes[t].a); }
    return false;
}

// An operand as a mask over the universe u: a mask of u, or a known set within u. (-1, 0) if not.
fn mask_conv(k: i64, x: i64, u: i64) -> i64, i64 {
    if k == K_MASK { if mask_u[x] == u { return k, x; } return -1, 0; }
    if k == K_CONST && vk(x) == V_SET {
        var m: i64 = 0;
        for i in 0..vlen(x) {
            let p = set_pos(u, velem(x, i));
            if p < 0 { return -1, 0; }
            m |= (1 as i64) << p;
        }
        let t = tmpn();
        format(g, "let m", t, ": u64 = ", m, ";\n");
        set_mu(t, u);
        return K_MASK, t;
    }
    return -1, 0;
}

// The bit of the element x of the universe u, as an expression: (kind, number); the number of a
// dynamic one is a local that is -1 when x is no element.
fn elem_bit(u: i64, xk: i64, xx: i64) -> i64, i64 {
    if xk == K_CONST { return K_CONST, set_pos(u, xx); }
    let oj = origin_pos(xk, xx, u);
    if oj >= 0 {
        let p = begin_int();
        format(g, "j", oj);
        end_stmt();
        return K_INT, p;
    }
    use_id(u);
    let p = begin_int();
    format(g, "set_pos(c", u, ", ");
    wref(xk, xx);
    g.append(")");
    end_stmt();
    return K_INT, p;
}
fn wbit(pk: i64, px: i64) {
    if pk == K_CONST { format(g, "(", (1 as i64) << px, " as u64)"); } else { format(g, "((1 as u64) << (n", px, " as! u64))"); }
}

// The operations of sets that are masks, where an operand is one; (-1, 0) when not applicable.
recursive fn gmask_op(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_IN || k == N_NOTIN {
        if !is_maskish(nd.b) { return -1, 0; }
        let sk, sx = gxm(nd.b, env);
        if sk != K_MASK { return -1, 0; }
        let xk, xx = gx(nd.a, env);
        let pk, px = elem_bit(mask_u[sx], xk, xx);
        let b = begin_bool();
        if k == N_NOTIN { g.append("!"); }
        if pk == K_CONST {
            if px < 0 { g.append("false"); } else { format(g, "((m", sx, " & "); wbit(pk, px); g.append(") != 0)"); }
        } else {
            format(g, "(n", px, " >= 0 && (m", sx, " & ");
            wbit(pk, px);
            g.append(") != 0)");
        }
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_EQ || k == N_NEQ || k == N_SUBEQ || k == N_PSUBSET || k == N_PSUPSET || k == N_SUPSETEQ {
        let ak0, ax0 = gxm(nd.a, env);
        let bk0, bx0 = gxm(nd.b, env);
        var u: i64 = -1;
        if ak0 == K_MASK { u = mask_u[ax0]; } else if bk0 == K_MASK { u = mask_u[bx0]; }
        if u < 0 { return -1, 0; }
        let ak, ax = mask_conv(ak0, ax0, u);
        let bk, bx = mask_conv(bk0, bx0, u);
        if ak < 0 || bk < 0 { return -1, 0; }
        let b = begin_bool();
        if k == N_SUBEQ { format(g, "(m", ax, " & ~m", bx, ") == 0"); }
        else if k == N_SUPSETEQ { format(g, "(m", bx, " & ~m", ax, ") == 0"); }
        else if k == N_PSUBSET { format(g, "((m", ax, " & ~m", bx, ") == 0 && m", ax, " != m", bx, ")"); }
        else if k == N_PSUPSET { format(g, "((m", bx, " & ~m", ax, ") == 0 && m", ax, " != m", bx, ")"); }
        else { format(g, "m", ax, if k == N_EQ { " == m" } else { " != m" }, bx); }
        end_stmt();
        return K_BOOL, b;
    }
    // ∪ ∩ \
    let ak0, ax0 = gxm(nd.a, env);
    if nodes[nd.b].k == N_SETENUM && nodes[nd.b].n == 1 && k != N_CAP && ak0 == K_MASK {
        let u = mask_u[ax0];
        let xk, xx = gx(kid(nd.b, 0), env);
        let pk, px = elem_bit(u, xk, xx);
        let m = tmpn();
        if k == N_CUP {
            if pk == K_CONST && px < 0 { g.append("shape_escape(\"an element outside the universe of a set\");\n"); }
            if pk != K_CONST { format(g, "if n", px, " < 0 { shape_escape(\"an element outside the universe of a set\"); }\n"); }
            format(g, "let m", m, ": u64 = m", ax0, " | ");
            if pk == K_CONST && px < 0 { g.append("0"); } else { wbit(pk, px); }
            g.append(";\n");
        } else {
            if pk == K_CONST && px < 0 { format(g, "let m", m, ": u64 = m", ax0, ";\n"); }
            else if pk == K_CONST { format(g, "let m", m, ": u64 = m", ax0, " & ~"); wbit(pk, px); g.append(";\n"); }
            else {
                format(g, "var m", m, ": u64 = m", ax0, ";\nif n", px, " >= 0 { m", m, " = m", ax0, " & ~");
                wbit(pk, px);
                g.append("; }\n");
            }
        }
        set_mu(m, u);
        return K_MASK, m;
    }
    let bk0, bx0 = gxm(nd.b, env);
    var u: i64 = -1;
    if ak0 == K_MASK { u = mask_u[ax0]; } else if bk0 == K_MASK { u = mask_u[bx0]; }
    if u < 0 { return -1, 0; }
    let ak, ax = mask_conv(ak0, ax0, u);
    let bk, bx = mask_conv(bk0, bx0, u);
    if ak < 0 || bk < 0 { return -1, 0; }
    let m = tmpn();
    format(g, "let m", m, ": u64 = m", ax, if k == N_CUP { " | m" } else if k == N_CAP { " & m" } else { " & ~m" }, bx, ";\n");
    set_mu(m, u);
    return K_MASK, m;
}

// f[x] or f.field, with the function f already computed.
recursive fn gapply(n: i64, fk: i64, fx: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    var xk: i64 = K_CONST;
    var xx: i64 = nd.b;
    if nd.k == N_INDEX { let k2, x2 = gx(nd.b, env); xk = k2; xx = x2; }
    let t = begin_id();
    g.append("rt_apply(");
    wref(fk, fx);
    g.append(", ");
    wref(xk, xx);
    g.append(")");
    end_stmt();
    format(g, "if t", t, " < 0 { rt_apply_fail(t", t, ", \"");
    wloc(n);
    g.append("\"); }\n");
    return K_ID, t;
}

// A node as an integer: a constant, or an i64 local.
recursive fn gint(n: i64, env: i64, ln: i64) -> i64, i64 {
    let k, x = gx(n, env);
    if k == K_INT { return k, x; }
    if k == K_CONST {
        if vk(x) != V_INT { wfail(n, "not an integer"); return K_CONST, mk_int(0); }
        return k, x;
    }
    if k == K_ID {
        format(g, "if vk(t", x, ") != V_INT { ");
        wfail(n, "not an integer");
        g.append("}\n");
        let i = begin_int();
        format(g, "vint(t", x, ")");
        end_stmt();
        return K_INT, i;
    }
    wfail(n, "not an integer");
    return K_CONST, mk_int(0);
}

recursive fn gbuiltin(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    if nd.a == B_CARD && is_maskish(kid(n, 0)) {
        let mk, mx = gxm(kid(n, 0), env);
        if mk == K_MASK {
            let i = begin_int();
            format(g, "popcount(m", mx, ") as! i64");
            end_stmt();
            return K_INT, i;
        }
    }
    if nd.a == B_ISFINITESET {
        return K_CONST, mk_bool(!infinite_set(kid(n, 0)));
    }
    if nd.a == B_SELECTSEQ || nd.a == B_SORTSEQ {
        let sk, sx = gx(kid(n, 0), env);
        let pn = kid(n, 1);
        let pnd .= nodes[pn];
        let is_lam = pnd.k == N_LAMBDA;
        let is_def = pnd.k == N_DEF;
        let want_np = if nd.a == B_SELECTSEQ { 1 } else { 2 };
        if is_lam && pnd.n != want_np { fail(nd.line, "SelectSeq/SortSeq lambda arity mismatch"); return K_CONST, v_false; }
        if is_def && defs[pnd.a].np != want_np { fail(nd.line, "SelectSeq/SortSeq operator arity mismatch"); return K_CONST, v_false; }
        if !is_lam && !is_def { fail(nd.line, "compiler: SelectSeq/SortSeq expects a LAMBDA or operator name"); return K_CONST, v_false; }
        let pbody = if is_lam { pnd.a } else { defs[pnd.a].body };
        let penv_base = if is_lam { env } else { -1 };
        let s_id = begin_id();
        wref(sk, sx);
        end_stmt();
        format(g, "if vk(t", s_id, ") != V_FUN { ");
        wfail(n, if nd.a == B_SELECTSEQ { "SelectSeq of a non-sequence" } else { "SortSeq of a non-sequence" });
        g.append("}\n");
        if nd.a == B_SELECTSEQ {
            let p0_nm = if is_lam { kid(pn, 0) } else { params[defs[pnd.a].p0] };
            let r = tmpn();
            let mk = tmpn();
            let idx = tmpn();
            let j = tmpn();
            let el = tmpn();
            format(g, "var el", r, ": i64[>..] = [];\nfor j", j, " in 1..vlen(t", s_id, ") / 2 + 1 {\n");
            format(g, "let t", el, ": i64 = fun_at(t", s_id, ", mk_int(j", j, "));\nif t", el, " < 0 { ");
            wfail(n, "SelectSeq of a non-sequence");
            g.append("}\n");
            let save = cenv.len;
            let e1 = cpush(p0_nm, K_ID, el, penv_base);
            let bk, bx = gx(pbody, e1);
            cenv.resize(save);
            g.append("if ");
            wbool(bk, bx);
            format(g, " { el", r, ".push(t", el, "); }\n}\n");
            format(g, "let m", mk, " = tmp.len;\nfor j", idx, " in 0..el", r, ".len { tmp.push(mk_int(j", idx, " + 1)); tmp.push(el", r, "[j", idx, "]); }\n");
            let out_t = begin_id();
            format(g, "mk_fun(m", mk, ")");
            end_stmt();
            return K_ID, out_t;
        }
        // B_SORTSEQ: stable insertion sort using inline-compiled comparator `cmp(a, b)`.
        let p0_nm = if is_lam { kid(pn, 0) } else { params[defs[pnd.a].p0] };
        let p1_nm = if is_lam { kid(pn, 1) } else { params[defs[pnd.a].p0 + 1] };
        let r = tmpn();
        let j = tmpn();
        let ev = tmpn();
        let ii = tmpn();
        let kk = tmpn();
        let key_t = tmpn();
        let cur_t = tmpn();
        let mk = tmpn();
        let idx = tmpn();
        format(g, "var sa", r, ": i64[>..] = [];\nfor j", j, " in 1..vlen(t", s_id, ") / 2 + 1 {\n");
        format(g, "let t", ev, ": i64 = fun_at(t", s_id, ", mk_int(j", j, "));\nif t", ev, " < 0 { ");
        wfail(n, "SortSeq of a non-sequence");
        format(g, "}\nsa", r, ".push(t", ev, ");\n}\n");
        format(g, "for i", ii, " in 1..sa", r, ".len {\nlet t", key_t, ": i64 = sa", r, "[i", ii, "];\nvar k", kk, ": i64 = i", ii, " - 1;\nwhile k", kk, " >= 0 {\nlet t", cur_t, ": i64 = sa", r, "[k", kk, "];\n");
        let save = cenv.len;
        let e1 = cpush(p0_nm, K_ID, key_t, penv_base);
        let e2 = cpush(p1_nm, K_ID, cur_t, e1);
        let bk, bx = gx(pbody, e2);
        cenv.resize(save);
        g.append("if ");
        wbool(bk, bx);
        format(g, " { sa", r, "[k", kk, " + 1] = t", cur_t, "; k", kk, " -= 1; } else { break; }\n}\nsa", r, "[k", kk, " + 1] = t", key_t, ";\n}\n");
        format(g, "let m", mk, " = tmp.len;\nfor j", idx, " in 0..sa", r, ".len { tmp.push(mk_int(j", idx, " + 1)); tmp.push(sa", r, "[j", idx, "]); }\n");
        let out_t = begin_id();
        format(g, "mk_fun(m", mk, ")");
        end_stmt();
        return K_ID, out_t;
    }
    if nd.a == B_FOLDSET || nd.a == B_FOLDLEFT || nd.a == B_FOLDRIGHT || nd.a == B_FOLDFUNCTIONONSET || nd.a == B_FOLDFUNCTION {
        let pn = kid(n, 0);
        let pnd .= nodes[pn];
        let is_lam = pnd.k == N_LAMBDA;
        let is_def = pnd.k == N_DEF;
        if is_lam && pnd.n != 2 { fail(nd.line, "Fold LAMBDA must take 2 parameters"); return K_CONST, v_false; }
        if is_def && defs[pnd.a].np != 2 { fail(nd.line, "Fold operator must take 2 arguments"); return K_CONST, v_false; }
        if !is_lam && !is_def { fail_unsupported(nd.line, "compiler: Fold expects a LAMBDA or operator name"); return K_CONST, v_false; }
        let pbody = if is_lam { pnd.a } else { defs[pnd.a].body };
        let penv_base = if is_lam { env } else { -1 };
        let p0_nm = if is_lam { kid(pn, 0) } else { params[defs[pnd.a].p0] };
        let p1_nm = if is_lam { kid(pn, 1) } else { params[defs[pnd.a].p0 + 1] };
        let base_arg = if nd.a == B_FOLDRIGHT { kid(n, 2) } else { kid(n, 1) };
        let col_arg = if nd.a == B_FOLDRIGHT { kid(n, 1) } else { kid(n, 2) };
        let bk0, bx0 = gx(base_arg, env);
        let ck0, cx0 = gx(col_arg, env);
        let acc = tmpn();
        format(g, "var t", acc, ": i64 = ");
        wref(bk0, bx0);
        g.append(";\n");
        let col = begin_id();
        wref(ck0, cx0);
        end_stmt();
        let j = tmpn();
        let el = tmpn();
        if nd.a == B_FOLDSET {
            format(g, "if vk(t", col, ") != V_SET { ");
            wfail(n, "FoldSet third argument must be a set");
            g.append("}\n");
            format(g, "for j", j, " in 0..vlen(t", col, ") {\nlet t", el, ": i64 = velem(t", col, ", j", j, ");\n");
        } else if nd.a == B_FOLDFUNCTIONONSET {
            let sk0, sx0 = gx(kid(n, 3), env);
            let sset = begin_id();
            wref(sk0, sx0);
            end_stmt();
            format(g, "if vk(t", col, ") != V_FUN { ");
            wfail(n, "FoldFunctionOnSet third argument must be a function");
            format(g, "}\nif vk(t", sset, ") != V_SET { ");
            wfail(n, "FoldFunctionOnSet fourth argument must be a set");
            format(g, "}\nfor j", j, " in 0..vlen(t", sset, ") {\nlet t", el, ": i64 = fun_at(t", col, ", velem(t", sset, ", j", j, "));\nif t", el, " < 0 { ");
            wfail(n, "FoldFunctionOnSet element not in DOMAIN f");
            g.append("}\n");
        } else if nd.a == B_FOLDFUNCTION {
            format(g, "if vk(t", col, ") != V_FUN { ");
            wfail(n, "FoldFunction third argument must be a function");
            g.append("}\n");
            format(g, "for j", j, " in 0..vlen(t", col, ") / 2 {\nlet t", el, ": i64 = velem(t", col, ", 2 * j", j, " + 1);\n");
        } else if nd.a == B_FOLDLEFT {
            format(g, "if vk(t", col, ") != V_FUN { ");
            wfail(n, "FoldLeft third argument must be a sequence");
            g.append("}\n");
            format(g, "for j", j, " in 1..vlen(t", col, ") / 2 + 1 {\nlet t", el, ": i64 = fun_at(t", col, ", mk_int(j", j, "));\nif t", el, " < 0 { ");
            wfail(n, "FoldLeft over non-sequence");
            g.append("}\n");
        } else {
            format(g, "if vk(t", col, ") != V_FUN { ");
            wfail(n, "FoldRight second argument must be a sequence");
            g.append("}\n");
            format(g, "var j", j, ": i64 = vlen(t", col, ") / 2;\nwhile j", j, " >= 1 {\nlet t", el, ": i64 = fun_at(t", col, ", mk_int(j", j, "));\nif t", el, " < 0 { ");
            wfail(n, "FoldRight over non-sequence");
            g.append("}\n");
        }
        let save = cenv.len;
        let e1 = if nd.a == B_FOLDLEFT { cpush(p0_nm, K_ID, acc, penv_base) } else { cpush(p0_nm, K_ID, el, penv_base) };
        let e2 = if nd.a == B_FOLDLEFT { cpush(p1_nm, K_ID, el, e1) } else { cpush(p1_nm, K_ID, acc, e1) };
        let rk, rx = gx(pbody, e2);
        cenv.resize(save);
        format(g, "t", acc, " = ");
        wref(rk, rx);
        g.append(";\n");
        if nd.a == B_FOLDRIGHT { format(g, "j", j, " -= 1;\n"); }
        g.append("}\n");
        return K_ID, acc;
    }
    if nd.a == B_PRINT || nd.a == B_PRINTT {
        let ak, ax = gx(kid(n, 0), env);
        if nd.a == B_PRINT {
            let bk, bx = gx(kid(n, 1), env);
            g.append("outb.clear(); fmt("); wref(ak, ax); g.append("); outb.append(\"  \"); fmt(");
            wref(bk, bx); g.append("); print(outb);\n");
            return bk, bx;
        }
        g.append("outb.clear(); fmt("); wref(ak, ax); g.append("); print(outb);\n");
        return K_CONST, v_true;
    }
    if nd.a == B_ASSERT {
        let ck, cx = gx(kid(n, 0), env);
        if ck == K_CONST && cx == v_true { return K_CONST, v_true; }
        g.append("if !"); wbool(ck, cx); g.append(" {\n");
        let mk, mx = gx(kid(n, 1), env);
        g.append("outb.clear(); fmt("); wref(mk, mx);
        g.append("); fail(0, str(\"Assert failed: \", outb));\n}\n");
        return K_CONST, v_true;
    }
    if nd.a != B_CARD && nd.a != B_LEN && nd.a != B_TOSTRING && nd.a != B_HEAD
        && nd.a != B_TAIL && nd.a != B_SUBSEQ && nd.a != B_APPEND
        && nd.a != B_ISABAG && nd.a != B_BAGTOS && nd.a != B_STOBAG
        && nd.a != B_BAGIN && nd.a != B_COPIESIN && nd.a != B_BAGCARD
        && nd.a != B_BAGUNION && nd.a != B_SUBBAG
        && nd.a != B_MAX && nd.a != B_MIN && nd.a != B_SUM
        && nd.a != B_FRONT && nd.a != B_LAST && nd.a != B_CONS
        && nd.a != B_REVERSE && nd.a != B_RANGE && nd.a != B_TOSET
        && nd.a != B_REMOVEAT && nd.a != B_INSERTAT && nd.a != B_RESTRICT
        && nd.a != B_ISINJECTIVE
        && nd.a != B_TLCNOOP && nd.a != B_BAGADD && nd.a != B_BAGREMOVE
        && nd.a != B_BAGREMOVEALL && nd.a != B_SUMBAG && nd.a != B_KSUBSETS
        && nd.a != B_SNOC && nd.a != B_ISPREFIX && nd.a != B_ISSUFFIX
        && nd.a != B_REMOVE && nd.a != B_REPLACEAT && nd.a != B_SETTOS {
        fail_unsupported(nd.line, "compiler: unsupported builtin (run with interpreted `tlc` instead)");
        return K_CONST, v_false;
    }
    let xk, xx = gx(kid(n, 0), env);
    if nd.a == B_MAX || nd.a == B_MIN {
        let t = begin_id();
        g.append("rt_cm_minmax(");
        wref(xk, xx);
        g.append(if nd.a == B_MAX { ", true)" } else { ", false)" });
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "Max/Min requires a non-empty set of integers");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_SUM {
        let t = begin_id();
        g.append("rt_cm_sum(");
        wref(xk, xx);
        g.append(", tla_int32)");
        end_stmt();
        format(g, "if t", t, " == -3 { ");
        wfail(n, "integer overflow in Sum");
        format(g, "} else if t", t, " < 0 { ");
        wfail(n, "Sum requires a set of integers");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_TLCNOOP { return xk, xx; }
    if nd.a == B_FRONT || nd.a == B_LAST || nd.a == B_REVERSE || nd.a == B_RANGE || nd.a == B_TOSET || nd.a == B_ISINJECTIVE || nd.a == B_SUMBAG || nd.a == B_SETTOS {
        let fn_nm = if nd.a == B_FRONT { "rt_cm_front(" }
                    else if nd.a == B_LAST { "rt_cm_last(" }
                    else if nd.a == B_REVERSE { "rt_cm_reverse(" }
                    else if nd.a == B_ISINJECTIVE { "rt_cm_is_injective(" }
                    else if nd.a == B_SUMBAG { "rt_cm_sum_bag(" }
                    else if nd.a == B_SETTOS { "rt_cm_set_to_seq(" }
                    else { "rt_cm_range(" };
        let t = begin_id();
        g.append(fn_nm); wref(xk, xx); g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "CommunityModules builtin argument error");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_CONS || nd.a == B_RESTRICT || nd.a == B_REMOVEAT || nd.a == B_BAGADD || nd.a == B_BAGREMOVE || nd.a == B_BAGREMOVEALL || nd.a == B_KSUBSETS || nd.a == B_SNOC || nd.a == B_ISPREFIX || nd.a == B_ISSUFFIX || nd.a == B_REMOVE {
        let yk, yx = gx(kid(n, 1), env);
        let t = begin_id();
        if nd.a == B_BAGREMOVE || nd.a == B_BAGREMOVEALL {
            g.append("rt_cm_bag_remove(");
            wref(xk, xx); g.append(", "); wref(yk, yx);
            g.append(if nd.a == B_BAGREMOVEALL { ", true)" } else { ", false)" });
        } else {
            let fn2 = if nd.a == B_CONS { "rt_cm_cons(" }
                      else if nd.a == B_RESTRICT { "rt_cm_restrict(" }
                      else if nd.a == B_REMOVEAT { "rt_cm_remove_at(" }
                      else if nd.a == B_BAGADD { "rt_cm_bag_add(" }
                      else if nd.a == B_KSUBSETS { "rt_cm_ksubsets(" }
                      else if nd.a == B_SNOC { "rt_cm_snoc(" }
                      else if nd.a == B_ISPREFIX { "rt_cm_is_prefix(" }
                      else if nd.a == B_ISSUFFIX { "rt_cm_is_suffix(" }
                      else { "rt_cm_remove_val(" };
            g.append(fn2);
            wref(xk, xx); g.append(", "); wref(yk, yx); g.append(")");
        }
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "CommunityModules builtin argument error");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_INSERTAT || nd.a == B_REPLACEAT {
        let ik, ix = gx(kid(n, 1), env);
        let vk2, vx2 = gx(kid(n, 2), env);
        let t = begin_id();
        g.append(if nd.a == B_INSERTAT { "rt_cm_insert_at(" } else { "rt_cm_replace_at(" });
        wref(xk, xx); g.append(", "); wref(ik, ix); g.append(", "); wref(vk2, vx2); g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "InsertAt/ReplaceAt requires a sequence and valid index");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_ISABAG {
        let t = begin_id();
        g.append("rt_is_a_bag("); wref(xk, xx); g.append(")");
        end_stmt();
        return K_ID, t;
    }
    if nd.a == B_BAGTOS || nd.a == B_STOBAG || nd.a == B_BAGCARD || nd.a == B_BAGUNION || nd.a == B_SUBBAG {
        let fn_nm = if nd.a == B_BAGTOS { "rt_bag_to_set(" }
                    else if nd.a == B_STOBAG { "rt_set_to_bag(" }
                    else if nd.a == B_BAGCARD { "rt_bag_card(" }
                    else if nd.a == B_BAGUNION { "rt_bag_union(" }
                    else { "rt_subbag(" };
        let t = begin_id();
        g.append(fn_nm); wref(xk, xx); g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "invalid bag builtin argument");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_BAGIN || nd.a == B_COPIESIN {
        let bk, bx = gx(kid(n, 1), env);
        let t = begin_id();
        g.append(if nd.a == B_BAGIN { "rt_bag_in(" } else { "rt_copies_in(" });
        wref(xk, xx); g.append(", "); wref(bk, bx); g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "BagIn/CopiesIn of a non-bag");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_CARD || nd.a == B_LEN {
        let i = begin_int();
        g.append(if nd.a == B_CARD { "rt_card(" } else { "rt_len(" });
        wref(xk, xx);
        g.append(")");
        end_stmt();
        format(g, "if n", i, " < 0 { ");
        wfail(n, if nd.a == B_CARD { "Cardinality of a non-set" } else { "Len of a non-sequence" });
        g.append("}\n");
        return K_INT, i;
    }
    if nd.a == B_TOSTRING {
        let t = begin_id();
        g.append("to_string(");
        wref(xk, xx);
        g.append(")");
        end_stmt();
        return K_ID, t;
    }
    if nd.a == B_HEAD {
        let t = begin_id();
        g.append("rt_seq_head(");
        wref(xk, xx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "Head of an empty or non-sequence");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_TAIL {
        let t = begin_id();
        g.append("rt_seq_tail(");
        wref(xk, xx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "Tail of an empty or non-sequence");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_SUBSEQ {
        let lk, lx = gint(kid(n, 1), env, nd.line);
        let hk, hx = gint(kid(n, 2), env, nd.line);
        let t = begin_id();
        g.append("rt_seq_subseq(");
        wref(xk, xx);
        g.append(", ");
        wint(lk, lx);
        g.append(", ");
        wint(hk, hx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "SubSeq of a non-sequence or out of range");
        g.append("}\n");
        return K_ID, t;
    }
    if nd.a == B_APPEND {
        let yk, yx = gx(kid(n, 1), env);
        let t = begin_id();
        g.append("seq_append(");
        wref(xk, xx);
        g.append(", ");
        wref(yk, yx);
        g.append(")");
        end_stmt();
        format(g, "if t", t, " < 0 { ");
        wfail(n, "Append to a non-sequence");
        g.append("}\n");
        return K_ID, t;
    }
    fail_unsupported(nd.line, "compiler: unsupported builtin (run with interpreted `tlc` instead)");
    return K_CONST, v_false;
}

recursive fn gand(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    for i in 0..nd.n {
        let c = kid(n, i);
        if is_static(c, env) && fold(c, env) == v_false { return K_CONST, v_false; }
    }
    let r = tmpn();
    format(g, "var b", r, ": bool = false;\n");
    var opened: i64 = 0;
    for i in 0..nd.n {
        let c = kid(n, i);
        if is_static(c, env) { continue; }
        let ck, cx = gx(c, env);
        if ck == K_CONST {
            if cx == v_false { for j in 0..opened { g.append("}\n"); } return K_CONST, v_false; }
            continue;
        }
        g.append("if ");
        wbool(ck, cx);
        g.append(" {\n");
        opened += 1;
    }
    format(g, "b", r, " = true;\n");
    for j in 0..opened { g.append("}\n"); }
    return K_BOOL, r;
}

recursive fn gor(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    for i in 0..nd.n {
        let c = kid(n, i);
        if is_static(c, env) && fold(c, env) == v_true { return K_CONST, v_true; }
    }
    let r = tmpn();
    format(g, "var b", r, ": bool = false;\n");
    var opened: i64 = 0;
    for pass in 0..2 {
      for i in 0..nd.n {
        let c = kid(n, i);
        if is_static(c, env) { continue; }
        if (nodes[c].k == N_UNCHANGED) == (pass == 1) { continue; }
        if opened > 0 { format(g, "if !b", r, " {\n"); opened += 1; } else { opened = 1; g.append("{\n"); }
        let ck, cx = gx(c, env);
        if ck == K_CONST {
            if cx == v_true { format(g, "b", r, " = true;\n"); }
        } else {
            g.append("if ");
            wbool(ck, cx);
            format(g, " { b", r, " = true; }\n");
        }
      }
    }
    for j in 0..opened { g.append("}\n"); }
    return K_BOOL, r;
}

// x in the set node s, as the interpreter's member(): infinite and function sets without
// building them.
recursive fn gmember(xk: i64, xx: i64, s: i64, env: i64, at: i64) -> i64, i64 {
    let k = nodes[s].k;
    if k == N_NAT {
        let b = begin_bool();
        g.append("(vk(");
        wref(xk, xx);
        g.append(") == V_INT && vint(");
        wref(xk, xx);
        g.append(") >= 0)");
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_INTSET {
        let b = begin_bool();
        g.append("(vk(");
        wref(xk, xx);
        g.append(") == V_INT)");
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_SUBST { return gmember(xk, xx, nodes[s].a, -1, at); }
    if k == N_DOTDOT {
        // a range is not built: 0..25000 would be 25,000 constants of the program
        let lk, lx = gx(nodes[s].a, env);
        let hk, hx = gx(nodes[s].b, env);
        let b = begin_bool();
        g.append("(vk(");
        wref(xk, xx);
        g.append(") == V_INT && vint(");
        wref(xk, xx);
        g.append(") >= vint(");
        wref(lk, lx);
        g.append(") && vint(");
        wref(xk, xx);
        g.append(") <= vint(");
        wref(hk, hx);
        g.append("))");
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_STRSET {
        let b = begin_bool();
        g.append("(vk(");
        wref(xk, xx);
        g.append(") == V_STR)");
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_SUBSET {
        // x is a set and every element is in the set
        let r = tmpn();
        format(g, "var b", r, ": bool = false;\nif vk(");
        wref(xk, xx);
        format(g, ") == V_SET {\nb", r, " = true;\n");
        let j = tmpn();
        g.append("for j");
        format(g, j, " in 0..vlen(");
        wref(xk, xx);
        g.append(") {\n");
        let v = begin_id();
        g.append("velem(");
        wref(xk, xx);
        format(g, ", j", j, ")");
        end_stmt();
        let mk, mx = gmember(K_ID, v, nodes[s].a, env, at);
        g.append("if !");
        wbool(mk, mx);
        format(g, " { b", r, " = false; break; }\n}\n}\n");
        return K_BOOL, r;
    }
    if k == N_RECSET {
        // a record with exactly these fields, each in its set
        let r = tmpn();
        format(g, "var b", r, ": bool = false;\nif vk(");
        wref(xk, xx);
        g.append(") == V_FUN && vlen(");
        wref(xk, xx);
        format(g, ") == ", 2 * nodes[s].n, " {\nb", r, " = true;\n");
        for i in 0..nodes[s].n {
            let f = kid(s, i);
            let v = begin_id();
            g.append("fun_at(");
            wref(xk, xx);
            g.append(", ");
            wref(K_CONST, nodes[f].a);
            g.append(")");
            end_stmt();
            format(g, "if t", v, " < 0 { b", r, " = false; }\nif b", r, " {\n");
            let mk, mx = gmember(K_ID, v, nodes[f].b, env, at);
            g.append("if !");
            wbool(mk, mx);
            format(g, " { b", r, " = false; }\n}\n");
        }
        g.append("}\n");
        return K_BOOL, r;
    }
    if k == N_DEF {
        if defs[nodes[s].a].is_rec || inline_depth >= MAX_INLINE_DEPTH {
            fail_unsupported(nodes[s].line, "compiler: recursive set membership operator not supported");
            return K_CONST, v_false;
        }
        inline_depth += 1;
        let rk, rx = gmember(xk, xx, defs[nodes[s].a].body, -1, at);
        inline_depth -= 1;
        return rk, rx;
    }
    if k == N_SETMINUS || k == N_CUP || k == N_CAP {
        let r = tmpn();
        // a \ b: x in a and not in b; a u b: in a or in b; a n b: in a and in b
        format(g, "var b", r, ": bool = ", if k == N_CUP { "true" } else { "false" }, ";\n");
        let ak, ax = gmember(xk, xx, nodes[s].a, env, at);
        g.append("if ");
        if k == N_CUP { g.append("!"); }
        wbool(ak, ax);
        g.append(" {\n");
        let bk, bx = gmember(xk, xx, nodes[s].b, env, at);
        format(g, "b", r, " = ");
        if k == N_SETMINUS { g.append("!"); }
        wbool(bk, bx);
        g.append(";\n}\n");
        return K_BOOL, r;
    }
    if k == N_SEQSET {
        let ek, ex = gx(nodes[s].a, env);
        let b = begin_bool();
        g.append("rt_in_seq(");
        wref(xk, xx);
        g.append(", ");
        wref(ek, ex);
        g.append(")");
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_FUNCSET {
        let dk, dx = gx(nodes[s].a, env);
        let r = tmpn();
        format(g, "var b", r, ": bool = false;\nif vk(");
        wref(xk, xx);
        g.append(") == V_FUN && vlen(");
        wref(xk, xx);
        g.append(") == 2 * vlen(");
        wref(dk, dx);
        format(g, ") {\nb", r, " = true;\n");
        let j = tmpn();
        g.append("for j");
        format(g, j, " in 0..vlen(");
        wref(dk, dx);
        g.append(") {\nif velem(");
        wref(xk, xx);
        format(g, ", 2 * j", j, ") != velem(");
        wref(dk, dx);
        format(g, ", j", j, ") { b", r, " = false; break; }\n");
        let v = begin_id();
        g.append("velem(");
        wref(xk, xx);
        format(g, ", 2 * j", j, " + 1)");
        end_stmt();
        let mk, mx = gmember(K_ID, v, nodes[s].b, env, at);
        g.append("if !");
        wbool(mk, mx);
        format(g, " { b", r, " = false; break; }\n}\n}\n");
        return K_BOOL, r;
    }
    let sk, sx = gx(s, env);
    if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(at, "\\in on a non-set"); g.append("}\n"); }
    let b = begin_bool();
    g.append("set_has(");
    wref(sk, sx);
    g.append(", ");
    wref(xk, xx);
    g.append(")");
    end_stmt();
    return K_BOOL, b;
}

// ---- binders: ∃ ∀ {e : x ∈ S} {x ∈ S : p} [x ∈ S ↦ e] CHOOSE
var g_res: i64 = 0;         // the node kind's result local
recursive fn gbinders(n: i64, env: i64) -> i64, i64 {
    let k = nodes[n].k;
    let r = tmpn();
    if k == N_EXISTS || k == N_FORALL { format(g, "var b", r, ": bool = false;\n"); }
    else if k == N_CHOOSE { format(g, "var t", r, ": i64 = -1;\nvar h", r, ": u64 = 0;\n"); }
    else { format(g, "let m", r, " = tmp.len;\n"); }
    gloops(n, 0, env, r);
    if k == N_EXISTS { return K_BOOL, r; }
    if k == N_FORALL {
        let b = begin_bool();
        format(g, "!b", r);
        end_stmt();
        return K_BOOL, b;
    }
    if k == N_CHOOSE {
        format(g, "if t", r, " < 0 { ");
        wfail(n, "CHOOSE found nothing");
        g.append("}\n");
        return K_ID, r;
    }
    let t = begin_id();
    format(g, if k == N_FUNC { "mk_fun(m" } else { "mk_set(m" }, r, ")");
    end_stmt();
    return K_ID, t;
}

// Emit level-`lvl` pushed guards of `ExistsPlan` `p` using `npad` dummy `cenv` frames; returns number of opened `{` blocks (`-1` if statically false).
recursive fn gemit_exists_guards(p: const ExistsPlan&, lvl: i64, env: i64, npad: i64) -> i64 {
    var any_g = false;
    for ci in 0..p.m { if p.conj_lvl[ci] == lvl { any_g = true; break; } }
    if !any_g { return 0; }
    let save = cenv.len;
    var pe = env;
    for _ in 0..npad { pe = cpush(-99, K_CONST, v_false, pe); }
    var opened: i64 = 0;
    var dead = false;
    for ci in 0..p.m {
        if p.conj_lvl[ci] != lvl { continue; }
        let bk, bx = gx(p.conjs[ci], pe);
        if bk == K_CONST {
            if bx != v_true { dead = true; break; }
            continue;
        }
        g.append("if ");
        wbool(bk, bx);
        g.append(" {\n");
        opened += 1;
    }
    cenv.resize(save);
    if dead {
        for _ in 0..opened { g.append("}\n"); }
        return -1;
    }
    return opened;
}

// Unified planned `\E` emitter for both value mode (`r >= 0`, sets `b<r> = true`) and action mode (`r < 0`, runs `ga` with M9 Kahn order).
recursive fn gexists_plan_emit(n: i64, i: i64, env: i64, r: i64, p: const ExistsPlan&) {
    let nb = p.nb;
    if i == nb {
        if r >= 0 {
            var opened: i64 = 0;
            for ci in 0..p.m {
                if p.conj_lvl[ci] != nb { continue; }
                let bk, bx = gx(p.conjs[ci], env);
                if bk == K_CONST {
                    if bx != v_true { for _ in 0..opened { g.append("}\n"); } return; }
                    continue;
                }
                g.append("if ");
                wbool(bk, bx);
                g.append(" {\n");
                opened += 1;
            }
            format(g, "b", r, " = true;\n");
            for _ in 0..opened { g.append("}\n"); }
            return;
        }
        var leaf: i64[32] = [0; 32];
        var nl: i64 = 0;
        for ci in 0..p.m {
            if p.conj_lvl[ci] == nb { leaf[nl] = p.conjs[ci]; nl += 1; }
        }
        if nl == 0 { gcont(); return; }
        let mark = gk.len;
        var first_r: i64 = leaf[0];
        if nl > 1 {
            var ord: i64[>..] = [];
            if kahn_order_nodes(leaf[0..nl], ord) {
                var oi = nl - 1;
                while oi >= 1 { gk.push(Cont { n: leaf[ord[oi]], env: env, inv: -1 }); oi -= 1; }
                first_r = leaf[ord[0]];
            } else {
                var oi = nl - 1;
                while oi >= 1 { gk.push(Cont { n: leaf[oi], env: env, inv: -1 }); oi -= 1; }
            }
        }
        ga(first_r, env);
        gk.resize(mark);
        return;
    }
    let b = kid(n, i);
    let npad = p.after_slots[i];
    let inv = p.inv_rhs[i];
    if inv >= 0 && nodes[b].c == 0 {
        let dom_n = nodes[b].b;
        if nodes[dom_n].k == N_DOTDOT {
            let lok, lox = gint(nodes[dom_n].a, env, nodes[b].line);
            let hik, hix = gint(nodes[dom_n].b, env, nodes[b].line);
            if lok == K_CONST && hik == K_CONST && vint(lox) > vint(hix) { return; }
            let lo_t = tmpn();
            let hi_t = tmpn();
            format(g, "let n", lo_t, ": i64 = "); wint(lok, lox); g.append(";\n");
            format(g, "let n", hi_t, ": i64 = "); wint(hik, hix); g.append(";\n");
            format(g, "if n", lo_t, " <= n", hi_t, " {\n");
            let save_p = cenv.len;
            var pe = env;
            for _ in 0..npad + 1 { pe = cpush(-99, K_CONST, v_false, pe); }
            let rk, rx = gx(inv, pe);
            cenv.resize(save_p);
            if rk == K_INT || (rk == K_CONST && vk(rx) == V_INT) {
                format(g, "if "); wint(rk, rx); format(g, " >= n", lo_t, " && "); wint(rk, rx); format(g, " <= n", hi_t, " {\n");
            } else {
                let rv = begin_id(); wref(rk, rx); end_stmt();
                format(g, "if vk(t", rv, ") == V_INT && vint(t", rv, ") >= n", lo_t, " && vint(t", rv, ") <= n", hi_t, " {\n");
            }
            let save = cenv.len;
            let e = cpush(nodes[b].a, rk, rx, env);
            let op = gemit_exists_guards(p, i, e, npad);
            if op >= 0 {
                gexists_plan_emit(n, i + 1, e, r, p);
                for _ in 0..op { g.append("}\n"); }
            }
            cenv.resize(save);
            g.append("}\n}\n");
            return;
        }
        let sk, sx = gx(dom_n, env);
        if (sk == K_CONST && vk(sx) != V_SET) || sk == K_INT || sk == K_BOOL { wfail(b, "binder over a non-set"); return; }
        if sk == K_CONST && vlen(sx) == 0 { return; }
        if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(b, "binder over a non-set"); g.append("}\n"); }
        g.append("if vlen("); wref(sk, sx); g.append(") > 0 {\n");
        let save_p = cenv.len;
        var pe = env;
        for _ in 0..npad + 1 { pe = cpush(-99, K_CONST, v_false, pe); }
        let rk, rx = gx(inv, pe);
        cenv.resize(save_p);
        g.append("if set_has("); wref(sk, sx); g.append(", "); wref(rk, rx); g.append(") {\n");
        let save = cenv.len;
        let e = cpush(nodes[b].a, rk, rx, env);
        let op = gemit_exists_guards(p, i, e, npad);
        if op >= 0 {
            gexists_plan_emit(n, i + 1, e, r, p);
            for _ in 0..op { g.append("}\n"); }
        }
        cenv.resize(save);
        g.append("}\n}\n");
        return;
    }
    let dom_n = nodes[b].b;
    if nodes[b].c == 0 && nodes[dom_n].k == N_DOTDOT {
        let lok, lox = gint(nodes[dom_n].a, env, nodes[b].line);
        let hik, hix = gint(nodes[dom_n].b, env, nodes[b].line);
        if lok == K_CONST && hik == K_CONST && vint(lox) > vint(hix) { return; }
        let lo_t = tmpn();
        let hi_t = tmpn();
        let iv_t = tmpn();
        format(g, "let n", lo_t, ": i64 = "); wint(lok, lox); g.append(";\n");
        format(g, "let n", hi_t, ": i64 = "); wint(hik, hix); g.append(";\n");
        format(g, "if n", lo_t, " <= n", hi_t, " {\nvar n", iv_t, ": i64 = n", lo_t, ";\nloop {\n");
        if r < 0 && g_ehit >= 0 { format(g, "if eh", g_ehit, " { break; }\n"); }
        let save = cenv.len;
        let e = cpush(nodes[b].a, K_INT, iv_t, env);
        let op = gemit_exists_guards(p, i, e, npad);
        if op >= 0 {
            gexists_plan_emit(n, i + 1, e, r, p);
            for _ in 0..op { g.append("}\n"); }
        }
        cenv.resize(save);
        if r >= 0 { format(g, "if b", r, " || n", iv_t, " == n", hi_t, " { break; }\nn", iv_t, " += 1;\n}\n}\n"); }
        else { format(g, "if vio_kind != 0 || n", iv_t, " == n", hi_t, " { break; }\nn", iv_t, " += 1;\n}\n}\n"); }
        return;
    }
    let is_tup = nodes[b].c == 1;
    let arity = if is_tup { nodes[b].n } else { 0 };
    let sk, sx = gx(dom_n, env);
    if (sk == K_CONST && vk(sx) != V_SET) || sk == K_INT || sk == K_BOOL { wfail(b, "binder over a non-set"); return; }
    if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(b, "binder over a non-set"); g.append("}\n"); }
    let j = tmpn();
    let xv = tmpn();
    g.append("for j"); format(g, j, " in 0..vlen("); wref(sk, sx); g.append(") {\n");
    if r < 0 && g_ehit >= 0 { format(g, "if eh", g_ehit, " { break; }\n"); }
    format(g, "let t", xv, ": i64 = velem("); wref(sk, sx); format(g, ", j", j, ");\n");
    let save = cenv.len;
    if is_tup {
        format(g, "if vk(t", xv, ") != V_FUN || vlen(t", xv, ") != ", 2 * arity, " { ");
        wfail(b, "tuple binder element has wrong arity");
        g.append("}\n");
        var e = cpush(-9, K_ID, xv, env);
        for t in 0..arity {
            let cv = tmpn();
            format(g, "let t", cv, ": i64 = fun_at(t", xv, ", mk_int(", t + 1, "));\nif t", cv, " < 0 { ");
            wfail(b, "tuple binder element is not a tuple");
            g.append("}\n");
            e = cpush(kid(b, t), K_ID, cv, e);
        }
        let op = gemit_exists_guards(p, i, e, npad);
        if op >= 0 { gexists_plan_emit(n, i + 1, e, r, p); for _ in 0..op { g.append("}\n"); } }
    } else {
        let e = cpush(nodes[b].a, K_ID, xv, env);
        let op = gemit_exists_guards(p, i, e, npad);
        if op >= 0 { gexists_plan_emit(n, i + 1, e, r, p); for _ in 0..op { g.append("}\n"); } }
    }
    cenv.resize(save);
    if r >= 0 { format(g, "if b", r, " { break; }\n"); }
    g.append("}\n");
}

// The binder i of n (a binder list, or the one of SETFILTER and CHOOSE) over its set.
recursive fn gloops(n: i64, i: i64, env: i64, r: i64) {
    let k = nodes[n].k;
    if i == 0 && k == N_EXISTS && nodes[n].n >= 1 && nodes[n].n <= 32 && nodes[n].a >= 0 && nodes[nodes[n].a].k == N_AND {
        var ep = ExistsPlan {};
        if plan_exists(n, vm_zero(), false, ep) {
            let op = gemit_exists_guards(ep, -1, env, ep.total_slots);
            if op >= 0 {
                gexists_plan_emit(n, 0, env, r, ep);
                for _ in 0..op { g.append("}\n"); }
            }
            return;
        }
    }
    let single = k == N_SETFILTER || k == N_CHOOSE;
    if (single && i == 1) || (!single && i == nodes[n].n) { gbody(n, env, r); return; }
    let b = if single { nodes[n].a } else { kid(n, i) };
    let stops = k == N_EXISTS || k == N_FORALL;
    if nodes[b].c == 2 {
        // Unbounded CHOOSE sentinel idiom (`CHOOSE x : x \notin S`) matching interp.goose
        let j = tmpn();
        let xv = tmpn();
        format(g, "for j", j, " in 0..1024 {\nlet t", xv, ": i64 = mk_mval(str(\"__sentinel_\", j", j, "));\n");
        let save = cenv.len;
        let e = cpush(nodes[b].a, K_ID, xv, env);
        gloops(n, i + 1, e, r);
        cenv.resize(save);
        format(g, "if t", r, " >= 0 { break; }\n}\n");
        return;
    }
    let is_tup = nodes[b].c == 1;
    let arity = if is_tup { nodes[b].n } else { 0 };
    let sk, sx = gx(nodes[b].b, env);
    if sk == K_CONST && vk(sx) == V_SET && vlen(sx) <= vunroll {
        var opened: i64 = 0;
        for j in 0..vlen(sx) {
            if stops && j > 0 { format(g, "if !b", r, " {\n"); opened += 1; }
            let elem = velem(sx, j);
            let save = cenv.len;
            if is_tup {
                if vk(elem) != V_FUN || vlen(elem) != 2 * arity {
                    wfail(b, "tuple binder element has wrong arity");
                } else {
                    var e = cpush(-9, K_CONST, elem, env);
                    var tup_ok = true;
                    for t in 0..arity {
                        let ev = fun_at(elem, mk_int(t + 1));
                        if ev < 0 { tup_ok = false; break; }
                        e = cpush(kid(b, t), K_CONST, ev, e);
                    }
                    if !tup_ok { wfail(b, "tuple binder element is not a tuple"); }
                    else { gloops(n, i + 1, e, r); }
                }
            } else {
                let e = cpush(nodes[b].a, K_CONST, elem, env);
                gloops(n, i + 1, e, r);
            }
            cenv.resize(save);
        }
        for j in 0..opened { g.append("}\n"); }
        return;
    }
    if sk == K_CONST && vk(sx) != V_SET { wfail(b, "binder over a non-set"); return; }
    if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(b, "binder over a non-set"); g.append("}\n"); }
    let j = tmpn();
    let xv = tmpn();
    g.append("for j");
    format(g, j, " in 0..vlen(");
    wref(sk, sx);
    g.append(") {\n");
    format(g, "let t", xv, ": i64 = velem(");
    wref(sk, sx);
    format(g, ", j", j, ");\n");
    if sk == K_CONST && !is_tup { set_org(xv, sx, j); }
    let save = cenv.len;
    if is_tup {
        format(g, "if vk(t", xv, ") != V_FUN || vlen(t", xv, ") != ", 2 * arity, " { ");
        wfail(b, "tuple binder element has wrong arity");
        g.append("}\n");
        var e = cpush(-9, K_ID, xv, env);
        for t in 0..arity {
            let cv = tmpn();
            format(g, "let t", cv, ": i64 = fun_at(t", xv, ", mk_int(", t + 1, "));\nif t", cv, " < 0 { ");
            wfail(b, "tuple binder element is not a tuple");
            g.append("}\n");
            e = cpush(kid(b, t), K_ID, cv, e);
        }
        gloops(n, i + 1, e, r);
    } else {
        let e = cpush(nodes[b].a, K_ID, xv, env);
        gloops(n, i + 1, e, r);
    }
    cenv.resize(save);
    if stops { format(g, "if b", r, " { break; }\n"); }
    g.append("}\n");
}

recursive fn gbody(n: i64, env: i64, r: i64) {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_EXISTS || k == N_FORALL {
        let bk, bx = gx(nd.a, env);
        if k == N_EXISTS { g.append("if "); } else { g.append("if !"); }
        wbool(bk, bx);
        format(g, " { b", r, " = true; }\n");
        return;
    }
    if k == N_SETMAP {
        let ek, ex = gx(nd.a, env);
        g.append("tmp.push(");
        wref(ek, ex);
        g.append(");\n");
        return;
    }
    if k == N_FUNC {
        if nd.n == 1 {
            let b0 = kid(n, 0);
            let ke = if nodes[b0].c == 1 { clookup(nodes[b0].n, env) } else { env };
            let vk2, vx = gx(nd.a, env);
            g.append("tmp.push(");
            wref(cenv[ke].k, cenv[ke].x);
            g.append(");\ntmp.push(");
            wref(vk2, vx);
            g.append(");\n");
            return;
        }
        if nd.n > 16 { fail_unsupported(nd.line, "function with > 16 binders"); return; }
        var b_ce: i64[16] = [0; 16];
        var hops: i64 = 0;
        var bi = nd.n - 1;
        while bi >= 0 {
            let bb = kid(n, bi);
            if nodes[bb].c == 1 {
                b_ce[bi] = clookup(hops + nodes[bb].n, env);
                hops += 1 + nodes[bb].n;
            } else {
                b_ce[bi] = clookup(hops, env);
                hops += 1;
            }
            bi -= 1;
        }
        let mk = tmpn();
        format(g, "let m", mk, " = tmp.len;\n");
        for i in 0..nd.n {
            format(g, "tmp.push(mk_int(", i + 1, ")); tmp.push(");
            wref(cenv[b_ce[i]].k, cenv[b_ce[i]].x);
            g.append(");\n");
        }
        let kt = begin_id();
        format(g, "mk_fun(m", mk, ")");
        end_stmt();
        let vk2, vx = gx(nd.a, env);
        format(g, "tmp.push(t", kt, ");\ntmp.push(");
        wref(vk2, vx);
        g.append(");\n");
        return;
    }
    let whole_e = if nodes[nd.a].c == 1 { clookup(nodes[nd.a].n, env) } else { env };
    if k == N_SETFILTER {
        let pk, px = gx(nd.b, env);
        g.append("if ");
        wbool(pk, px);
        g.append(" { tmp.push(");
        wref(cenv[whole_e].k, cenv[whole_e].x);
        g.append("); }\n");
        return;
    }
    // CHOOSE: the match with the smallest structural hash, as the interpreter does
    let pk, px = gx(nd.b, env);
    g.append("if ");
    wbool(pk, px);
    g.append(" {\n");
    let xh = tmpn();
    format(g, "let h", xh, " = struct_hash(");
    wref(cenv[whole_e].k, cenv[whole_e].x);
    format(g, ");\nif t", r, " < 0 || h", xh, " < h", r, " { t", r, " = ");
    wref(cenv[whole_e].k, cenv[whole_e].x);
    format(g, "; h", r, " = h", xh, "; }\n}\n");
}

// [f EXCEPT ![a][b] = v, ...]
recursive fn gexcept(n: i64, env: i64) -> i64, i64 {
    let nd .= nodes[n];
    var fk: i64 = 0;
    var fx: i64 = 0;
    let f0k, f0x = gx(nd.a, env);
    fk = f0k;
    fx = f0x;
    for i in 0..nd.n {
        let ex = kid(n, i);
        let m = nodes[ex].n;
        // olds[j] = the value at the first j+1 keys; keys evaluated in env
        let mark = ftmp.len;
        var cur_k = fk;
        var cur_x = fx;
        for j in 0..m {
            let kk, kx = gx(kid(ex, j), env);
            ftmp.push(kk);
            ftmp.push(kx);
            let o = begin_id();
            g.append("rt_apply(");
            wref(cur_k, cur_x);
            g.append(", ");
            wref(kk, kx);
            g.append(")");
            end_stmt();
            format(g, "if t", o, " == -1 { ");
            wfail(ex, "EXCEPT on a non-function");
            format(g, "} else if t", o, " == -2 { ");
            wfail(ex, "EXCEPT outside the domain");
            g.append("}\n");
            ftmp.push(cur_k);   // the container of the level
            ftmp.push(cur_x);
            cur_k = K_ID;
            cur_x = o;
        }
        // cur is the old value at the full path: @
        let save = cenv.len;
        let e = cpush(AT_NAME, cur_k, cur_x, env);
        let vk2, vx = gx(nodes[ex].b, e);
        cenv.resize(save);
        // rebuild from the inside out
        var nk = vk2;
        var nx = vx;
        var j = m - 1;
        while j >= 0 {
            let ck = ftmp[mark + 4 * j + 2];
            let cx = ftmp[mark + 4 * j + 3];
            let kk = ftmp[mark + 4 * j];
            let kx = ftmp[mark + 4 * j + 1];
            let t = begin_id();
            g.append("fun_with(");
            wref(ck, cx);
            g.append(", ");
            wref(kk, kx);
            g.append(", ");
            wref(nk, nx);
            g.append(")");
            end_stmt();
            nk = K_ID;
            nx = t;
            j -= 1;
        }
        ftmp.resize(mark);
        fk = nk;
        fx = nx;
    }
    return fk, fx;
}

// Opens the blocks that hold when the closed expression e has the same value in cur and in nxt;
// returns how many it opened. A function over a known domain is compared key by key.
recursive fn gsame(e: i64, e_env: i64) -> i64 {
    let f = if tier >= 2 && e_env == -1 { closed_func(e) } else { -1 };
    if f >= 0 {
        let b = kid(f, 0);
        let d = fold(nodes[b].b, -1);
        var opened: i64 = 0;
        for i in 0..vlen(d) {
            let save = cenv.len;
            let ee = cpush(nodes[b].a, K_CONST, velem(d, i), -1);
            let sp = primed;
            primed = false;
            let ak, ax = gx(nodes[f].a, ee);
            primed = true;
            let bk, bx = gx(nodes[f].a, ee);
            primed = sp;
            cenv.resize(save);
            g.append("if ");
            weq(ak, ax, bk, bx);
            g.append(" {\n");
            opened += 1;
        }
        return opened;
    }
    let sp = primed;
    primed = false;
    let ak, ax = gx(e, e_env);
    primed = true;
    let bk, bx = gx(e, e_env);
    primed = sp;
    g.append("if ");
    weq(ak, ax, bk, bx);
    g.append(" {\n");
    return 1;
}

// ---------------------------------------------------------------- UNCHANGED
// u: the unchanged_info of an UNCHANGED node or a [A]_v subscript. In value mode: do the
// state variables and the expressions keep their value from cur to nxt?
recursive fn gunchanged(u: i64, env: i64, at: i64) -> i64, i64 {
    let m = umasks[ulist[u]];
    let r = tmpn();
    format(g, "var b", r, ": bool = false;\n");
    var opened: i64 = 0;
    for v in 0..nv {
        if !vm_has(m, v) { continue; }
        if !vm_has(g_assigned, v) { wfail(at, "UNCHANGED of an unassigned variable"); continue; }
        for s in vinfo[v].slot..vinfo[v].slot + shapes[vinfo[v].shape].size {
            format(g, "if nxt[", s, "] == ", curn(), "[", s, "] {\n");
            opened += 1;
        }
    }
    for i in 0..ulist[u + 1] {
        let x = ulist[u + 2 + i];
        let e = if x < 0 { -x - 1 } else { x };
        let e_env = if x < 0 { -1 } else { env };
        opened += gsame(e, e_env);
    }
    format(g, "b", r, " = true;\n");
    for j in 0..opened { g.append("}\n"); }
    return K_BOOL, r;
}

// ---------------------------------------------------------------- assignment to a variable's slots
fn wescape(v: i64, what: const u8[:]) {
    g.append("shape_escape(\"");
    wesc(name_text(var_names[v]));
    g.append(": ");
    wesc(what);
    g.append("\");\n");
}

// Stores the value (k, x) into the part of shape sh that starts at slot (+ t<dt>) of nxt.
recursive fn gstore(v: i64, sh: i64, slot: i64, dt: i64, k: i64, x: i64, at: i64) {
    let s = shapes[sh];
    if s.kind == SH_ATOM {
        let pk, px = plain(k, x);
        wslot(1, slot, dt);
        g.append(" = ");
        wref(pk, px);
        g.append(";\n");
        return;
    }
    if s.kind == SH_MASK {
        if k == K_MASK && mask_u[x] == s.dom {
            wslot(1, slot, dt);
            format(g, " = m", x, " as! i64;\n");
            return;
        }
        if k == K_CONST {
            var m: i64 = 0;
            var ok = vk(x) == V_SET;
            if ok {
                for i in 0..vlen(x) {
                    let p = set_pos(s.dom, velem(x, i));
                    if p < 0 { ok = false; break; }
                    m |= (1 as i64) << p;
                }
            }
            if !ok { wescape(v, "a set outside the universe TypeOK gives it"); return; }
            wslot(1, slot, dt);
            format(g, " = ", m, ";\n");
            return;
        }
        let pk, px = plain(k, x);
        use_id(s.dom);
        let mm = begin_int();
        g.append("rt_set_to_mask(");
        wref(pk, px);
        format(g, ", c", s.dom, ")");
        end_stmt();
        format(g, "if n", mm, " < 0 { ");
        wescape(v, "a set outside the universe TypeOK gives it");
        g.append("}\n");
        wslot(1, slot, dt);
        format(g, " = n", mm, ";\n");
        return;
    }
    let cs = shapes[s.child].size;
    if k == K_CONST {
        var ok = vk(x) == V_FUN && vlen(x) == 2 * vlen(s.dom);
        if ok { for i in 0..vlen(s.dom) { if velem(x, 2 * i) != velem(s.dom, i) { ok = false; } } }
        if !ok { wescape(v, "a function whose domain is not the one TypeOK gives it"); return; }
        for i in 0..vlen(s.dom) { gstore(v, s.child, slot + i * cs, dt, K_CONST, velem(x, 2 * i + 1), at); }
        return;
    }
    let pk, px = plain(k, x);
    use_id(s.dom);
    g.append("if !rt_fun_dom_ok(");
    wref(pk, px);
    format(g, ", c", s.dom, ") { ");
    wescape(v, "a function whose domain is not the one TypeOK gives it");
    g.append("}\n");
    for i in 0..vlen(s.dom) {
        let e = begin_id();
        g.append("velem(");
        wref(pk, px);
        format(g, ", ", 2 * i + 1, ")");
        end_stmt();
        gstore(v, s.child, slot + i * cs, dt, K_ID, e, at);
    }
}

// Can [f EXCEPT ![a][b]... = e] be applied to f's slots: does every path go through functions
// over constant domains?
fn path_resolves(v: i64, ex: i64) -> bool {
    var sh = vinfo[v].shape;
    for j in 0..nodes[ex].n {
        if shapes[sh].kind != SH_ARR { return false; }
        sh = shapes[sh].child;
    }
    return true;
}

// nxt's slots of v = [v EXCEPT ...]: copy, then write the slots the paths name.
recursive fn gassign_except(v: i64, rx: i64, env: i64) {
    let slot = vinfo[v].slot;
    for s in slot..slot + shapes[vinfo[v].shape].size { format(g, "nxt[", s, "] = ", curn(), "[", s, "];\n"); }
    for i in 0..nodes[rx].n {
        let ex = kid(rx, i);
        var li = new_loc(v, vinfo[v].shape, 0, 0, 1);
        for j in 0..nodes[ex].n {
            let kk, kx = gx(kid(ex, j), env);
            li = loc_at(li, kk, kx, ex, "EXCEPT outside the domain");
            if li < 0 { return; }
        }
        let ok, ox = norm_loc(K_LOC, li);   // @: the value there now, earlier paths included
        let save = cenv.len;
        let e = cpush(AT_NAME, ok, ox, env);
        let nk, nx = gxm(nodes[ex].b, e);
        cenv.resize(save);
        let l = locs[li];
        gstore(v, l.shape, slot + l.so, l.dt, nk, nx, ex);
    }
}

// Writes nxt's slots of v for `v' = rhs`.
recursive fn gassign(v: i64, rhs: i64, env: i64) {
    let sh = vinfo[v].shape;
    let slot = vinfo[v].slot;
    if tier >= 2 && shapes[sh].kind != SH_ATOM {
        let kk = nodes[rhs].k;
        if kk == N_IF {
            let ck, cx = gx(nodes[rhs].a, env);
            if ck == K_CONST { gassign(v, if cx == v_true { nodes[rhs].b } else { nodes[rhs].c }, env); return; }
            g.append("if ");
            wbool(ck, cx);
            g.append(" {\n");
            gassign(v, nodes[rhs].b, env);
            g.append("} else {\n");
            gassign(v, nodes[rhs].c, env);
            g.append("}\n");
            return;
        }
        if !initmode && !primed && var_of(rhs) == v {
            for s in slot..slot + shapes[sh].size { format(g, "nxt[", s, "] = ", curn(), "[", s, "];\n"); }
            return;
        }
        if !initmode && kk == N_EXCEPT && var_of(nodes[rhs].a) == v && shapes[sh].kind == SH_ARR {
            var all = true;
            for i in 0..nodes[rhs].n { if !path_resolves(v, kid(rhs, i)) { all = false; } }
            if all { gassign_except(v, rhs, env); return; }
        }
    }
    let k, x = gxm(rhs, env);
    gstore(v, sh, slot, 0, k, x, rhs);
}

// ---------------------------------------------------------------- action mode
// Stage 53B-TLA-PROLOG: multi-binder `\E` guard pushdown + binder equality inversion (`gexists_planned`),
// `N_AND` equality-to-membership inversion + early guard pushdown (`plan_and_conjs`), & scalar `N_DOTDOT` narrowing.
var g_assigned = vm_zero();       // variables assigned in the successor, at this point of the code
var g_int_vars = vm_zero();       // variables proved small-int (from `N_DOTDOT` bindings in current path)
var g_all = vm_zero();
var g_ehit: i64 = -1;          // inside ENABLED: the hit flag's number; else -1
var gk: Cont[>..<] = [];
var gkbase: i64 = 0;
var unassigned_ok = true;

recursive fn gcont() {
    if gk.len == gkbase { gleaf(); return; }
    let c = gk.pop();
    if c.inv >= 0 { ga_in_inverted(c.n, c.inv, c.env); } else { ga(c.n, c.env); }
    gk.push(c);
}

recursive fn ga_in_inverted(n: i64, rhs: i64, env: i64) {
    let nd .= nodes[n];
    let v = assign_target(nd.a);
    if v < 0 { ga(n, env); return; }
    if vm_has(g_assigned, v) {
        let mk, mx = gx(n, env);
        let pk, px = gx(nd.a, env);
        let rk, rx = gx(rhs, env);
        g.append("if "); wbool(mk, mx); g.append(" && "); wref(pk, px); g.append(" == "); wref(rk, rx); g.append(" {\n");
        gcont();
        g.append("}\n");
        return;
    }
    let vs = vinfo[v].slot;
    let vsh = vinfo[v].shape;
    let s_n = nd.b;
    if nodes[s_n].k == N_DOTDOT {
        let lok, lox = gint(nodes[s_n].a, env, nd.line);
        let hik, hix = gint(nodes[s_n].b, env, nd.line);
        if lok == K_CONST && hik == K_CONST && vint(lox) > vint(hix) { return; }
        let lo_t = tmpn();
        let hi_t = tmpn();
        format(g, "let n", lo_t, ": i64 = "); wint(lok, lox); g.append(";\n");
        format(g, "let n", hi_t, ": i64 = "); wint(hik, hix); g.append(";\n");
        format(g, "if n", lo_t, " <= n", hi_t, " {\n");
        let rk, rx = gx(rhs, env);
        if rk == K_INT || (rk == K_CONST && vk(rx) == V_INT) {
            format(g, "if "); wint(rk, rx); format(g, " >= n", lo_t, " && "); wint(rk, rx); format(g, " <= n", hi_t, " {\n");
        } else {
            let rv = begin_id(); wref(rk, rx); end_stmt();
            format(g, "if vk(t", rv, ") == V_INT && vint(t", rv, ") >= n", lo_t, " && vint(t", rv, ") <= n", hi_t, " {\n");
        }
        let was_int = vm_has(g_int_vars, v);
        let is_sm = dotdot_is_small_int(s_n, vm_zero(), g_int_vars, g_assigned, 0);
        vm_set(g_assigned, v);
        if is_sm { vm_set(g_int_vars, v); }
        gstore(v, vsh, vs, 0, rk, rx, n);
        gcont();
        vm_clr(g_assigned, v);
        if !was_int { vm_clr(g_int_vars, v); }
        g.append("}\n}\n");
        return;
    }
    let sk, sx = gx(s_n, env);
    if (sk == K_CONST && vk(sx) != V_SET) || sk == K_INT || sk == K_BOOL { wfail(n, "x' in S over a non-set"); return; }
    if sk == K_CONST && vlen(sx) == 0 { return; }
    if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(n, "x' in S over a non-set"); g.append("}\n"); }
    g.append("if vlen("); wref(sk, sx); g.append(") > 0 {\n");
    let rk, rx = gx(rhs, env);
    g.append("if set_has("); wref(sk, sx); g.append(", "); wref(rk, rx); g.append(") {\n");
    vm_set(g_assigned, v);
    gstore(v, vsh, vs, 0, rk, rx, n);
    gcont();
    vm_clr(g_assigned, v);
    g.append("}\n}\n");
}

fn gleaf() {
    if g_ehit >= 0 { format(g, "eh", g_ehit, " = true;\n"); return; }
    if !vm_eq(g_assigned, g_all) {
        var v: i64 = 0;
        while vm_has(g_assigned, v) { v += 1; }
        g.append("fail(0, \"successor leaves ");
        wesc(name_text(var_names[v]));
        g.append(" unassigned\");\n");
        return;
    }
    g.append("emit();\nif vio_kind != 0 { return; }\n");
}

// ENABLED A: A's successors are searched with nxt cleared, and the first one found sets the hit flag.
// A closed A (no bound names) is written once as a function en<f>() and called: inlined, an invariant
// such as ~ENABLED Next copied the whole Next into every place it was used (an inductive Init grew to
// 24k lines). In Init the values assigned so far are the state ENABLED is asked about: they become cur
// while A runs (the interpreter does the same, tlc.goose enabled_hook).
var oe_key: i64[>..<] = [];
var oe_fn: i64[>..<] = [];
var noe: i64 = 0;
recursive fn genabled_body(a: i64, env: i64) -> i64 {
    let h = tmpn();
    let sm = tmpn();
    format(g, "let sm", sm, " = tmp.len;\nfor v in 0..nv { tmp.push(nxt[v]); nxt[v] = -1; }\nvar eh", h, ": bool = false;\n");
    let in_init = initmode;
    let swap_nxt = in_init || g_cur == 4;
    let save_cur = g_cur;
    if swap_nxt {
        format(g, "for v in 0..nv { tmp.push(cur[v]); cur[v] = tmp[sm", sm, " + v]; }\ncur_ver += 1;\n");
        initmode = false;
        g_cur = 0;
    }
    let save_assigned = g_assigned;
    let save_int_vars = g_int_vars;
    let save_ehit = g_ehit;
    let save_base = gkbase;
    let save_unroll = g_unroll;
    g_unroll = vunroll;
    g_assigned = vm_zero();
    g_int_vars = vm_zero();
    g_ehit = h;
    gkbase = gk.len;
    ga(a, env);
    gkbase = save_base;
    g_unroll = save_unroll;
    g_ehit = save_ehit;
    g_int_vars = save_int_vars;
    g_assigned = save_assigned;
    if swap_nxt {
        format(g, "for v in 0..nv { cur[v] = tmp[sm", sm, " + nv + v]; }\ncur_ver += 1;\n");
        initmode = in_init;
        g_cur = save_cur;
    }
    format(g, "for v in 0..nv { nxt[v] = tmp[sm", sm, " + v]; }\ntmp.resize(sm", sm, ");\n");
    let b = begin_bool();
    format(g, "eh", h);
    end_stmt();
    return b;
}
recursive fn genabled(n: i64, env: i64) -> i64, i64 {
    let a = nodes[n].a;
    if env >= 0 || g_ehit >= 0 {
        // bound names in scope (they are locals here), or ENABLED inside ENABLED: inline
        let b = genabled_body(a, env);
        return K_BOOL, b;
    }
    let cur_tag = if g_cur == 4 { 2 } else if g_cur == 3 { 1 } else { 0 };
    let key = n * 16 + cur_tag * 2 + (if initmode { 8 } else { 0 });
    var f: i64 = -1;
    for i in 0..oe_key.len { if oe_key[i] == key { f = oe_fn[i]; } }
    if f < 0 {
        f = noe;
        noe += 1;
        oe_key.push(key);
        oe_fn.push(f);
        g_suspend();
        let b = genabled_body(a, env);
        g.append("return ");
        wbool(K_BOOL, b);
        g.append(";\n");
        line_comment(prog, n);
        format(prog, "\nrecursive fn en", f, "() -> bool {\n");
        prog.append(g);
        prog.append("}\n");
        g_resume();
    }
    let b = begin_bool();
    format(g, "en", f, "()");
    end_stmt();
    return K_BOOL, b;
}

recursive fn ga(n: i64, env: i64) {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_AND {
        let mark = gk.len;
        var first_k: i64 = -1;
        var first_inv: i64 = -1;
        var ap = AndPlan {};
        let pr = plan_and_conjs_fast(n, g_assigned, g_int_vars, ap);
        if pr == 1 {
            var oi = ap.m - 1;
            while oi >= 1 { gk.push(Cont { n: ap.nodes[oi], env: env, inv: ap.inv[oi] }); oi -= 1; }
            first_k = ap.nodes[0];
            first_inv = ap.inv[0];
        } else if pr < 0 {
            var p_nodes: i64[>..] = [];
            var p_inv: i64[>..] = [];
            if plan_and_conjs(n, g_assigned, g_int_vars, p_nodes, p_inv) {
                var oi = p_nodes.len - 1;
                while oi >= 1 { gk.push(Cont { n: p_nodes[oi], env: env, inv: p_inv[oi] }); oi -= 1; }
                first_k = p_nodes[0];
                first_inv = p_inv[0];
            }
        }
        if first_k >= 0 {
            if first_inv >= 0 { ga_in_inverted(first_k, first_inv, env); } else { ga(first_k, env); }
            gk.resize(mark);
            return;
        }
        var i = nd.n - 1;
        while i >= 1 { gk.push(Cont { n: kid(n, i), env: env, inv: -1 }); i -= 1; }
        ga(kid(n, 0), env);
        gk.resize(mark);
        return;
    }
    if k == N_OR { for i in 0..nd.n { ga(kid(n, i), env); } return; }
    if k == N_EXISTS { gexists(n, 0, env); return; }
    if k == N_IF {
        let ck, cx = gx(nd.a, env);
        if ck == K_CONST { ga(if cx == v_true { nd.b } else { nd.c }, env); return; }
        g.append("if ");
        wbool(ck, cx);
        g.append(" {\n");
        ga(nd.b, env);
        g.append("} else {\n");
        ga(nd.c, env);
        g.append("}\n");
        return;
    }
    if initmode && g_ehit < 0 && k == N_DEF && !vm_any(prime_mask(n)) && !vm_any(vm_and(vm_andnot(read_mask(n), g_assigned), g_all)) {
        // a named state predicate of Init whose variables are all assigned (an inductive Init's ∧ Inv):
        // written once, as an invariant is (reading chk, outlining on), and called on a copy of nxt.
        // Inlined in Init, where nothing is outlined, one Inv grew to 14k lines that gcc took minutes on.
        let f = ginit_pred(n);
        format(g, "for v in 0..nv { chk[v] = nxt[v]; }\nchk_ver += 1;\nif ip", f, "() {\n");
        gcont();
        g.append("}\n");
        return;
    }
    if k == N_DEF {
        let d = defs[nd.a];
        if d.is_rec {
            fail_unsupported(nd.line, "compiler: 0-arg recursive action operator not supported");
            return;
        }
        if inline_depth >= MAX_INLINE_DEPTH {
            fail_unsupported(nd.line, "compiler: action inline depth exceeded");
            return;
        }
        inline_depth += 1;
        ga(d.body, -1);
        inline_depth -= 1;
        return;
    }
    if k == N_APPLY {
        let d = defs[nd.a];
        if d.is_rec {
            // Stage 47B (`CP-165`): Pure recursive state guards (e.g. `RECURSIVE Joined(a, b)`) fall through to
            // value-mode `gx(n, env)` -> `goutline_apply()` (`recursive fn ap<f>`) instead of infinite action inlining!
            let pure_guard = !vm_any(prime_mask(n)) && (!initmode || !vm_any(vm_and(vm_andnot(read_mask(n), g_assigned), g_all)));
            if !pure_guard {
                fail_unsupported(nd.line, "compiler: recursive action operator with primed updates not supported");
                return;
            }
            // Fall through to line 2871 (`gx(n, env)` guard evaluation)!
        } else {
            if inline_depth >= MAX_INLINE_DEPTH {
                fail_unsupported(nd.line, "compiler: action inline depth exceeded");
                return;
            }
            let mark = ftmp.len;
            for i in 0..d.np { let ak, ax = gx(kid(n, i), env); ftmp.push(ak); ftmp.push(ax); }
            let save = cenv.len;
            var e: i64 = -1;
            for i in 0..d.np { e = cpush(params[d.p0 + i], ftmp[mark + 2 * i], ftmp[mark + 2 * i + 1], e); }
            ftmp.resize(mark);
            inline_depth += 1;
            ga(d.body, e);
            inline_depth -= 1;
            cenv.resize(save);
            return;
        }
    }
    if k == N_EQ {
        let v = assign_target(nd.a);
        if v >= 0 {
            if !vm_has(g_assigned, v) {
                gassign(v, nd.b, env);
                vm_set(g_assigned, v);
                gcont();
                vm_clr(g_assigned, v);
            } else {
                // already assigned: a test of the value
                let xk, xx = gx(nd.b, env);
                let pk, px = gx(nd.a, env);   // x' as a value
                g.append("if ");
                wref(pk, px);
                g.append(" == ");
                wref(xk, xx);
                g.append(" {\n");
                gcont();
                g.append("}\n");
            }
            return;
        }
    }
    if k == N_IN {
        let v = assign_target(nd.a);
        if v >= 0 && !vm_has(g_assigned, v) {
            let vs = vinfo[v].slot;
            let vsh = vinfo[v].shape;
            if nodes[nd.b].k == N_DOTDOT {
                let lok, lox = gint(nodes[nd.b].a, env, nd.line);
                let hik, hix = gint(nodes[nd.b].b, env, nd.line);
                if lok == K_CONST && hik == K_CONST && vint(lox) > vint(hix) { return; }
                // Scan top of `gk` for ground safe-int scalar bounds on `v` (fixed-size stack arrays for §7.8!).
                var b_ops: i64[16] = [0; 16];
                var b_rhs: i64[16] = [0; 16];
                var b_env: i64[16] = [0; 16];
                var nb_b: i64 = 0;
                var scan_asgn = g_assigned;
                var scan_nint = g_int_vars;
                let is_sm = dotdot_is_small_int(nd.b, vm_zero(), g_int_vars, g_assigned, 0);
                vm_set(scan_asgn, v);
                if is_sm { vm_set(scan_nint, v); }
                var ki = gk.len - 1;
                while ki >= gkbase && nb_b < 16 {
                    let c = gk[ki];
                    if c.inv < 0 {
                        let op, rhs = extract_var_bound(c.n, v, g_assigned, vm_zero(), g_int_vars);
                        if op > 0 { b_ops[nb_b] = op; b_rhs[nb_b] = rhs; b_env[nb_b] = c.env; nb_b += 1; }
                    }
                    if !conj_is_error_free(c.n, vm_zero(), scan_nint, scan_asgn, 0) { break; }
                    scan_nint = conj_update_int_mask(c.n, vm_zero(), scan_nint, scan_asgn);
                    scan_asgn = vm_or(scan_asgn, act_writes_mask(c.n));
                    ki -= 1;
                }
                let can_unroll = nb_b == 0 && lok == K_CONST && hik == K_CONST && g_unroll > 0
                    && ((vint(hix) as! u64) - (vint(lox) as! u64)) < (g_unroll as! u64);
                if !can_unroll {
                    let lo_t = tmpn();
                    let hi_t = tmpn();
                    let emp_t = tmpn();
                    let iv_t = tmpn();
                    format(g, "var n", lo_t, ": i64 = "); wint(lok, lox); g.append(";\n");
                    format(g, "var n", hi_t, ": i64 = "); wint(hik, hix); g.append(";\n");
                    format(g, "if n", lo_t, " <= n", hi_t, " {\nvar b", emp_t, ": bool = false;\n");
                    for bi in 0..nb_b {
                        let op = b_ops[bi];
                        let rk, rx = gint(b_rhs[bi], b_env[bi], nd.line);
                        let rt = tmpn();
                        format(g, "let n", rt, ": i64 = "); wint(rk, rx); g.append(";\n");
                        if op == 1 {
                            format(g, "if n", rt, " == (-9223372036854775807 - 1) { b", emp_t, " = true; } else if n", rt, " - 1 < n", hi_t, " { n", hi_t, " = n", rt, " - 1; }\n");
                        } else if op == 2 {
                            format(g, "if n", rt, " < n", hi_t, " { n", hi_t, " = n", rt, "; }\n");
                        } else if op == 3 {
                            format(g, "if n", rt, " == 9223372036854775807 { b", emp_t, " = true; } else if n", rt, " + 1 > n", lo_t, " { n", lo_t, " = n", rt, " + 1; }\n");
                        } else if op == 4 {
                            format(g, "if n", rt, " > n", lo_t, " { n", lo_t, " = n", rt, "; }\n");
                        } else {
                            format(g, "if n", rt, " > n", lo_t, " { n", lo_t, " = n", rt, "; }\nif n", rt, " < n", hi_t, " { n", hi_t, " = n", rt, "; }\n");
                        }
                    }
                    format(g, "if !b", emp_t, " && n", lo_t, " <= n", hi_t, " {\nvar n", iv_t, ": i64 = n", lo_t, ";\nloop {\n");
                    if g_ehit >= 0 { format(g, "if eh", g_ehit, " { break; }\n"); }
                    let was_int = vm_has(g_int_vars, v);
                    vm_set(g_assigned, v);
                    if is_sm { vm_set(g_int_vars, v); }
                    gstore(v, vsh, vs, 0, K_INT, iv_t, n);
                    gcont();
                    vm_clr(g_assigned, v);
                    if !was_int { vm_clr(g_int_vars, v); }
                    format(g, "if vio_kind != 0 || n", iv_t, " == n", hi_t, " { break; }\nn", iv_t, " += 1;\n}\n}\n}\n");
                    return;
                }
            }
            let sk, sx = gx(nd.b, env);
            if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(n, "x' in S over a non-set"); g.append("}\n"); }
            if sk == K_CONST && vk(sx) != V_SET { wfail(n, "x' in S over a non-set"); return; }
            vm_set(g_assigned, v);
            if sk == K_CONST && vlen(sx) <= g_unroll {
                for j in 0..vlen(sx) { gstore(v, vsh, vs, 0, K_CONST, velem(sx, j), n); gcont(); }
            } else {
                let j = tmpn();
                g.append("for j");
                format(g, j, " in 0..vlen(");
                wref(sk, sx);
                g.append(") {\n");
                if g_ehit >= 0 { format(g, "if eh", g_ehit, " { break; }\n"); }
                let ev = begin_id();
                g.append("velem(");
                wref(sk, sx);
                format(g, ", j", j, ")");
                end_stmt();
                gstore(v, vsh, vs, 0, K_ID, ev, n);
                gcont();
                g.append("}\n");
            }
            vm_clr(g_assigned, v);
            return;
        }
    }
    if k == N_UNCHANGED {
        let u = unchanged_info(n);
        let m = umasks[ulist[u]];
        var opened: i64 = 0;
        var newly = vm_zero();
        for v in 0..nv {
            if !vm_has(m, v) { continue; }
            if vm_has(g_assigned, v) {
                for s in vinfo[v].slot..vinfo[v].slot + shapes[vinfo[v].shape].size {
                    format(g, "if nxt[", s, "] == ", curn(), "[", s, "] {\n");
                    opened += 1;
                }
            }
        }
        for v in 0..nv {
            if !vm_has(m, v) { continue; }
            if !vm_has(g_assigned, v) {
                for s in vinfo[v].slot..vinfo[v].slot + shapes[vinfo[v].shape].size { format(g, "nxt[", s, "] = ", curn(), "[", s, "];\n"); }
                vm_set(newly, v);
            }
        }
        g_assigned = vm_or(g_assigned, newly);
        for i in 0..ulist[u + 1] {
            let x = ulist[u + 2 + i];
            let e = if x < 0 { -x - 1 } else { x };
            let e_env = if x < 0 { -1 } else { env };
            if g_ehit >= 0 && vm_any(vm_andnot(read_mask(e), g_assigned)) { continue; }
            opened += gsame(e, e_env);
        }
        gcont();
        for j in 0..opened { g.append("}\n"); }
        g_assigned = vm_andnot(g_assigned, newly);
        return;
    }
    // under ENABLED, a conjunct that reads a primed variable nothing has assigned yet is
    // taken as satisfiable (see the interpreter)
    if g_ehit >= 0 && vm_any(vm_and(vm_andnot(prime_mask(n), g_assigned), g_all)) { gcont(); return; }
    let bk, bx = gx(n, env);
    if bk == K_CONST {
        if bx == v_true { gcont(); }
        return;
    }
    g.append("if ");
    wbool(bk, bx);
    g.append(" {\n");
    gcont();
    g.append("}\n");
}

var oi_key: i64[>..<] = [];
var noi: i64 = 0;
// The function ip<f>() for the named state predicate n of Init (see ga), written on first use.
recursive fn ginit_pred(n: i64) -> i64 {
    let key = nodes[n].a;
    for i in 0..oi_key.len { if oi_key[i] == key { return i; } }
    let f = noi;
    noi += 1;
    oi_key.push(key);
    g_suspend();
    let save_cur = g_cur;
    let save_assigned = g_assigned;
    let save_int_vars = g_int_vars;
    g_cur = 3;
    g_assigned = vm_zero();
    g_int_vars = vm_zero();
    initmode = false;
    let bk, bx = gx(n, -1);
    g.append("return ");
    wbool(bk, bx);
    g.append(";\n");
    initmode = true;
    g_int_vars = save_int_vars;
    g_assigned = save_assigned;
    g_cur = save_cur;
    line_comment(prog, n);
    format(prog, "\nfn ip", f, "() -> bool {\n");
    prog.append(g);
    prog.append("}\n");
    g_resume();
    return f;
}

recursive fn gexists(n: i64, i: i64, env: i64) {
    if i == 0 && nodes[n].n >= 1 && nodes[n].n <= 32 && nodes[n].a >= 0 && nodes[nodes[n].a].k == N_AND {
        var ep = ExistsPlan {};
        if plan_exists(n, g_assigned, true, ep) {
            let op = gemit_exists_guards(ep, -1, env, ep.total_slots);
            if op >= 0 {
                gexists_plan_emit(n, 0, env, -1, ep);
                for _ in 0..op { g.append("}\n"); }
            }
            return;
        }
    }
    if i == nodes[n].n { ga(nodes[n].a, env); return; }
    let b = kid(n, i);
    let is_tup = nodes[b].c == 1;
    let arity = if is_tup { nodes[b].n } else { 0 };
    let sk, sx = gx(nodes[b].b, env);
    if sk == K_CONST && vk(sx) != V_SET { wfail(b, "binder over a non-set"); return; }
    if sk == K_CONST && vlen(sx) <= g_unroll {
        for j in 0..vlen(sx) {
            let elem = velem(sx, j);
            let save = cenv.len;
            if is_tup {
                if vk(elem) != V_FUN || vlen(elem) != 2 * arity {
                    wfail(b, "tuple binder element has wrong arity");
                } else {
                    var e = cpush(-9, K_CONST, elem, env);
                    var tup_ok = true;
                    for t in 0..arity {
                        let ev = fun_at(elem, mk_int(t + 1));
                        if ev < 0 { tup_ok = false; break; }
                        e = cpush(kid(b, t), K_CONST, ev, e);
                    }
                    if !tup_ok { wfail(b, "tuple binder element is not a tuple"); }
                    else { gexists(n, i + 1, e); }
                }
            } else {
                let e = cpush(nodes[b].a, K_CONST, elem, env);
                gexists(n, i + 1, e);
            }
            cenv.resize(save);
        }
        return;
    }
    if sk == K_ID { format(g, "if vk(t", sx, ") != V_SET { "); wfail(b, "binder over a non-set"); g.append("}\n"); }
    let j = tmpn();
    let xv = tmpn();
    g.append("for j");
    format(g, j, " in 0..vlen(");
    wref(sk, sx);
    g.append(") {\n");
    if g_ehit >= 0 { format(g, "if eh", g_ehit, " { break; }\n"); }
    format(g, "let t", xv, ": i64 = velem(");
    wref(sk, sx);
    format(g, ", j", j, ");\n");
    if sk == K_CONST && !is_tup { set_org(xv, sx, j); }
    let save = cenv.len;
    if is_tup {
        format(g, "if vk(t", xv, ") != V_FUN || vlen(t", xv, ") != ", 2 * arity, " { ");
        wfail(b, "tuple binder element has wrong arity");
        g.append("}\n");
        var e = cpush(-9, K_ID, xv, env);
        for t in 0..arity {
            let cv = tmpn();
            format(g, "let t", cv, ": i64 = fun_at(t", xv, ", mk_int(", t + 1, "));\nif t", cv, " < 0 { ");
            wfail(b, "tuple binder element is not a tuple");
            g.append("}\n");
            e = cpush(kid(b, t), K_ID, cv, e);
        }
        gexists(n, i + 1, e);
    } else {
        let e = cpush(nodes[b].a, K_ID, xv, env);
        gexists(n, i + 1, e);
    }
    cenv.resize(save);
    g.append("}\n");
}

// ---------------------------------------------------------------- functions
var nfn: i64 = 0;
var fn_head: u8[>..<] = [];
// `//#line N "file"`: what follows is line N of the .tla, so errors & traps in generated Goose name it.
var lc_tmp: u8[>..] = [];
fn line_comment_fmt(n: i64) -> const u8[:] {
    lc_tmp.clear();
    if n < 0 || n >= nodes.len { return ""; }
    let line = nodes[n].line;
    let f = line >> 20;
    let ln = line & 1048575;
    if line <= 0 || ln == 0 || f >= file_ends.len { return ""; }
    let from = if f == 0 { 0 } else { file_ends[f - 1] };
    let to = file_ends[f];
    if from >= to { return ""; }
    format(lc_tmp, "//#line ", ln, " \"");
    for ch in file_names[from..to] {
        lc_tmp.push(if ch == '"' || ch < 32 || ch == 127 { '_' } else { ch });
    }
    lc_tmp.push('"');
    return lc_tmp[..];
}
fn line_comment(out: u8[>..<]&, n: i64) {
    let s = line_comment_fmt(n);
    if s.len == 0 { return; }
    out.push('\n');
    out.append(s);
}
fn line_comment_vec(out: u8[>..]&, n: i64) {
    let s = line_comment_fmt(n);
    if s.len == 0 { return; }
    out.append(s);
    out.push('\n');
}
fn begin_fn(name: const u8[:], ret: const u8[:], at: i64) {
    g.clear();
    fn_head.clear();
    line_comment(fn_head, at);
    format(fn_head, "\nfn ", name, "()", ret, " {\n");
}
// The header is written with the body: outlined functions meanwhile go to prog on their own.
fn end_fn() { prog.append(fn_head); prog.append(g); prog.append("}\n"); g.clear(); }

// The leaves of Next, one function each. A leaf is a list of conjuncts, each with its compile-time
// environment (constants bound by an unrolled ∃), run as ga runs a conjunction: leaf i is
// leaf_n/leaf_env[leaf_off[i]..leaf_off[i + 1]]. Top-level ∨ and definitions without parameters are
// looked through, and so are, among the conjuncts, a disjunction X ∧ (A ∨ B) ∧ Y (into the leaves
// X ∧ A ∧ Y and X ∧ B ∧ Y) and ∃ a ∈ S : A over a constant S of at most `unroll` elements (which ga
// unrolls anyway; one leaf per element). Only when every conjunct before it makes no choice (a guard,
// x' = e or UNCHANGED): then the successors come in the same order, so the counts and the traces are
// the same. Kept whole, a step such as (∃ a ∈ {a1, a2} : ∨ A1 ∨ ... ∨ An) ∧ B became one 16-20k-line
// function, and gcc is superlinear in the size of a function. Up to LEAVES_MAX leaves.
var leaf_n: i64[>..<] = [];
var leaf_env: i64[>..<] = [];
var leaf_off: i64[>..<] = [];
let LEAVES_MAX = 512;

// Does conjunct n (of an action) pick nothing: a guard, x' = e with e unprimed, or UNCHANGED?
recursive fn choice_free(n: i64) -> bool {
    let d = deref_def_only(n);
    if !vm_any(prime_mask(d)) { return true; }
    let k = nodes[d].k;
    if k == N_UNCHANGED { return true; }
    if k == N_EQ && nodes[nodes[d].a].k == N_PRIME && !vm_any(prime_mask(nodes[d].b)) { return true; }
    if k == N_AND {
        for i in 0..nodes[d].n { if !choice_free(kid(d, i)) { return false; } }
        return true;
    }
    return false;
}

// The lists top_leaves works on: list = lstk[base..base + len], (node, env) pairs. A new list is
// pushed above the current one and popped after (no dynamic local may live across the recursion).
var lstk: i64[>..<] = [];

// Pushes the list at base with item i replaced by its first `nrep` values already at lstk[from..]
// (moved into place): returns the base of the new list.
fn leaf_push(base: i64, len: i64, i: i64, from: i64, nrep: i64) -> i64 {
    let nb = lstk.len;
    for j in 0..2 * i { lstk.push(lstk[base + j]); }
    for j in 0..nrep { lstk.push(lstk[from + j]); }
    for j in 2 * i + 2..len { lstk.push(lstk[base + j]); }
    return nb;
}

recursive fn top_leaves(base: i64, len: i64) {
    let nleaves = leaf_off.len - 1;
    if nleaves < LEAVES_MAX {
        for i in 0..len / 2 {
            var d = lstk[base + 2 * i];
            var env = lstk[base + 2 * i + 1];
            let d2 = deref_def_only(d);
            if d2 != d { d = d2; env = -1; }
            let k = nodes[d].k;
            if k == N_AND {
                let mark = lstk.len;
                for j in 0..nodes[d].n { lstk.push(kid(d, j)); lstk.push(env); }
                let nb = leaf_push(base, len, i, mark, 2 * nodes[d].n);
                top_leaves(nb, len - 2 + 2 * nodes[d].n);
                lstk.resize(mark);
                return;
            }
            if k == N_OR {
                for j in 0..nodes[d].n {
                    let mark = lstk.len;
                    lstk.push(kid(d, j));
                    lstk.push(env);
                    let nb = leaf_push(base, len, i, mark, 2);
                    top_leaves(nb, len);
                    lstk.resize(mark);
                }
                return;
            }
            if k == N_EXISTS {
                let b = kid(d, 0);
                let set = nodes[b].b;
                if nodes[b].c == 0 && is_static(set, env) {
                    let sv = fold(set, env);
                    if vk(sv) == V_SET && vlen(sv) <= unroll {
                        for j in 0..vlen(sv) {
                            let e = cpush(nodes[b].a, K_CONST, velem(sv, j), env);
                            var body: i64 = nodes[d].a;
                            if nodes[d].n > 1 {
                                // the other binders, in the environment of this one (their sets may name it)
                                let pm = pstk.len;
                                for x in 1..nodes[d].n { pstk.push(kid(d, x)); }
                                body = node_kids(N_EXISTS, nodes[d].a, pm, nodes[d].line);
                            }
                            let mark = lstk.len;
                            lstk.push(body);
                            lstk.push(e);
                            let nb = leaf_push(base, len, i, mark, 2);
                            top_leaves(nb, len);
                            lstk.resize(mark);
                        }
                        return;
                    }
                }
            }
            if !choice_free(d) { break; }
        }
    }
    for x in 0..len / 2 { leaf_n.push(lstk[base + 2 * x]); leaf_env.push(lstk[base + 2 * x + 1]); }
    leaf_off.push(leaf_n.len);
}

var raw_slot_mark: bool[>..<] = [];
var slot_w: i64[>..<] = [];   // bits a slot needs
var idbits: i64 = 12;         // initial bits of a value id in a state (widened dynamically in-place if exceeded)
var skip_inv_mask: i64 = 0;   // bitmask of invariants already proved inductive (e.g. via Z3 --contracts), skipped in BFS
recursive fn mark_raw(sh: i64, base: i64) {
    let s = shapes[sh];
    if s.kind == SH_MASK { raw_slot_mark[base] = true; slot_w[base] = vlen(s.dom); }
    if s.kind == SH_ARR { for i in 0..vlen(s.dom) { mark_raw(s.child, base + i * shapes[s.child].size); } }
}

var smt_param_mode: bool = false;

fn main() {
    let av = args();
    if av.len >= 2 && (av[1] == "-h" || av[1] == "--help") {
        print("usage: tla2goose [options] Spec.tla Spec.cfg [libdir ...]");
        print("  --tier 1|2             Tier-1 (value-ID) or Tier-2 (flat array/bitmask) codegen");
        print("  --prove | --prove-param | --chc  Z3 inductive / parameterized / CHC proof emitter");
        print("  --contracts            Emit Goose Z3 contract stubs");
        print("  --lift | --lift-gpu | --lift-sm  Emit native Goose / GPU / state-machine code");
        print("  --exact | --no-deadlock | --int32 | --idbits N | --skip-inv MASK");
        return;
    }
    var a0: i64 = 1;
    var contracts_mode = false;
    var chc_mode = false;
    var prove_mode = false;
    var prove_param_mode = false;
    var lift_mode = false;
    var lift_gpu_mode = false;
    var lift_sm_mode = false;
    loop {
        if av.len > a0 && av[a0] == "--contracts" {
            contracts_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--chc" {
            chc_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--prove" {
            prove_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--prove-param" {
            prove_mode = true;
            prove_param_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--lift" {
            lift_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--lib" {
            lift_lib_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--lift-gpu" {
            lift_gpu_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--lift-sm" {
            lift_sm_mode = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--exact" {
            l_gpu_exact = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--no-deadlock" {
            check_deadlock = false;
            a0 += 1;
            continue;
        }
        if av.len > a0 && av[a0] == "--int32" {
            tla_int32 = true;
            a0 += 1;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--skip-inv" {
            let m, ok = parse_int(av[a0 + 1]);
            if !ok || m < 0 { print("--skip-inv takes a non-negative bitmask"); exit(2); }
            skip_inv_mask = m;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--idbits" {
            let w, ok = parse_int(av[a0 + 1]);
            if !ok || w < 1 || w > 32 { print("--idbits is 1 to 32"); exit(2); }
            idbits = w;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--tier" {
            let w, ok = parse_int(av[a0 + 1]);
            if !ok || w < 1 || w > 2 { print("--tier is 1 or 2"); exit(2); }
            tier = w;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && (av[a0] == "--unroll" || av[a0] == "--vunroll") {
            let w, ok = parse_int(av[a0 + 1]);
            if !ok || w < 0 { print("--unroll and --vunroll take a count"); exit(2); }
            if av[a0] == "--unroll" { unroll = w; } else { vunroll = w; }
            a0 += 2;
            continue;
        }
        if av.len > a0 && (av[a0] == "-h" || av[a0] == "--help") {
            print("usage: tla2goose [options] Spec.tla Spec.cfg [libdir ...]");
            return;
        }
        if av.len > a0 && av[a0].len > 0 && av[a0][0] == '-' {
            eprint("tla2goose: unknown option '", av[a0], "' (use --help)\n");
            exit(2);
        }
        break;
    }
    if lift_sm_mode {
        if av.len < a0 + 1 { print("usage: tla2goose --lift-sm Spec.tla [Spec.cfg] [libdir ...]"); exit(2); }
        let cfg_p: const u8[:] = if av.len >= a0 + 2 { av[a0 + 1] } else { "" };
        var sm_libs: u8[>..] = [];
        if av.len > a0 + 2 { for i in a0 + 2..av.len { sm_libs.append(av[i]); sm_libs.push('\n'); } }
        cmd_mode = true;
        tla2goose_emit_lift_sm(av[a0], cfg_p, sm_libs[..]);
        return;
    }
    if av.len < a0 + 2 { print("usage: tla2goose [--contracts|--chc|--prove|--prove-param|--lift|--lift-gpu|--lift-sm] [--unroll N] Spec.tla Spec.cfg [libdir ...]"); exit(2); }
    var libs: u8[>..] = [];
    for i in a0 + 2..av.len { libs.append(av[i]); libs.push('\n'); }
    cmd_mode = true;   // an error goes to standard output with exit 2 (cgtlc.sh and tests.py read it), not to a compiler
    if contracts_mode {
        tla2goose_emit_contracts(av[a0], av[a0 + 1], libs);
        return;
    }
    if chc_mode {
        tla2goose_emit_chc(av[a0], av[a0 + 1], libs);
        return;
    }
    if prove_mode {
        smt_param_mode = prove_param_mode;
        tla2goose_emit_prove(av[a0], av[a0 + 1], libs);
        return;
    }
    if lift_mode {
        tla2goose_emit_lift(av[a0], av[a0 + 1], libs);
        return;
    }
    if lift_gpu_mode {
        tla2goose_emit_lift_gpu(av[a0], av[a0 + 1], libs);
        return;
    }
    tla2goose_compile(av[a0], av[a0 + 1], libs);
}

// ---------------------------------------------------------------- --contracts (Z3 inductive mode)
var cbuf: u8[>..] = [];

var cexpr_next: bool = false;

fn emit_i64_lit(out: u8[>..]&, v: i64) {
    if v == TLA_I64_MIN { out.append("(-9223372036854775807 - 1)"); }
    else if v < 0 { format(out, "(", v, ")"); }
    else { format(out, v); }
}

recursive fn cexpr(n: i64) {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_NUM { emit_i64_lit(cbuf, vint(nd.a)); return; }
    if k == N_CONSTV {
        if vk(nd.a) == V_BOOL { cbuf.append(if nd.a == v_true { "true" } else { "false" }); return; }
        if vk(nd.a) == V_INT { emit_i64_lit(cbuf, vint(nd.a)); return; }
        fail(nd.line, "--contracts: unsupported constant value");
    }
    if k == N_VAR { if cexpr_next { cbuf.append("next_"); } cbuf.append(name_text(var_names[nd.a])); return; }
    if k == N_DEF {
        if defs[nd.a].is_rec || inline_depth >= MAX_INLINE_DEPTH { fail(nd.line, "--contracts: recursive operator not supported"); }
        inline_depth += 1;
        cexpr(defs[nd.a].body);
        inline_depth -= 1;
        return;
    }
    if k == N_NOT { cbuf.append("!("); cexpr(nd.a); cbuf.push(')'); return; }
    if k == N_AND {
        cbuf.push('(');
        for i in 0..nd.n { if i > 0 { cbuf.append(" && "); } cexpr(kid(n, i)); }
        cbuf.push(')');
        return;
    }
    if k == N_OR {
        cbuf.push('(');
        for i in 0..nd.n { if i > 0 { cbuf.append(" || "); } cexpr(kid(n, i)); }
        cbuf.push(')');
        return;
    }
    if k == N_IMPLIES { cbuf.append("(!("); cexpr(nd.a); cbuf.append(") || ("); cexpr(nd.b); cbuf.append("))"); return; }
    if k == N_EQUIV { cbuf.append("(("); cexpr(nd.a); cbuf.append(") == ("); cexpr(nd.b); cbuf.append("))"); return; }
    if k == N_IF { cbuf.append("(if "); cexpr(nd.a); cbuf.append(" { "); cexpr(nd.b); cbuf.append(" } else { "); cexpr(nd.c); cbuf.append(" })"); return; }
    if k == N_EQ || k == N_NEQ || k == N_LT || k == N_LE || k == N_GT || k == N_GE
        || k == N_PLUS || k == N_MINUS || k == N_STAR {
        let op = match k {
            N_EQ => " == ", N_NEQ => " != ", N_LT => " < ", N_LE => " <= ", N_GT => " > ", N_GE => " >= ",
            N_PLUS => " + ", N_MINUS => " - ", _ => " * ",
        };
        cbuf.push('('); cexpr(nd.a); cbuf.append(op); cexpr(nd.b); cbuf.push(')');
        return;
    }
    fail(nd.line, "--contracts: unsupported TLA+ expression in inductive mode");
}

// Collects action disjuncts of `Next` (or Init) into `out`.
recursive fn collect_disjuncts(n: i64, out: i64[>..]&) {
    let k = nodes[n].k;
    if k == N_DEF {
        if defs[nodes[n].a].is_rec { out.push(n); return; }
        collect_disjuncts(defs[nodes[n].a].body, out);
        return;
    }
    if k == N_OR {
        for i in 0..nodes[n].n { collect_disjuncts(kid(n, i), out); }
        return;
    }
    out.push(n);
}

// Splits a single action conjunct tree into guard expressions (`guards`) and
// primed variable assignments (`next_expr[v]`, or -2 for UNCHANGED, -1 if unassigned).
recursive fn split_action(n: i64, guards: i64[>..]&, next_expr: i64[>..]&) {
    let k = nodes[n].k;
    if k == N_DEF {
        if defs[nodes[n].a].is_rec { fail(nodes[n].line, "--contracts: recursive operator in action"); }
        split_action(defs[nodes[n].a].body, guards, next_expr);
        return;
    }
    if k == N_AND {
        for i in 0..nodes[n].n { split_action(kid(n, i), guards, next_expr); }
        return;
    }
    if k == N_UNCHANGED {
        let u = unchanged_info(n);
        if ulist[u + 1] > 0 { fail(nodes[n].line, "--contracts: non-variable UNCHANGED expression not supported"); }
        let m = umasks[ulist[u]];
        for v in 0..nv {
            if vm_has(m, v) {
                if next_expr[v] != -1 { fail(nodes[n].line, "--contracts: duplicate or conflicting assignment to variable"); }
                next_expr[v] = -2;
            }
        }
        return;
    }
    if k == N_EQ && nodes[nodes[n].a].k == N_PRIME && nodes[nodes[nodes[n].a].a].k == N_VAR {
        let v = nodes[nodes[nodes[n].a].a].a;
        if next_expr[v] != -1 { fail(nodes[n].line, "--contracts: duplicate or conflicting assignment to variable"); }
        next_expr[v] = nodes[n].b;
        return;
    }
    guards.push(n);
}

fn tla2goose_emit_contracts(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);

    cbuf.clear();
    format(cbuf, "// Auto-generated by `tla2goose --contracts` from ", spec, "\n");
    cbuf.append("// Verify inductive invariants with: goose check -O0 --contracts-report <this.goose>\nimport os;\n\n");

    // Build combined invariant expression inline (so Z3 reasons over arithmetic directly).
    fn emit_inv_expr() {
        if invariants.len == 0 {
            cbuf.append("true");
        } else {
            for i in 0..invariants.len {
                if i > 0 { cbuf.append(" && "); }
                cbuf.append("(");
                cexpr(defs[invariants[i]].body);
                cbuf.append(")");
            }
        }
    }

    // Parameter signature helper
    var sig: u8[>..] = [];
    var arglist: u8[>..] = [];
    for v in 0..nv {
        if v > 0 { sig.append(", "); arglist.append(", "); }
        let nm = name_text(var_names[v]);
        let ty = var_type_for(var_names[v]);
        format(sig, nm, ": ", ty);
        arglist.append(nm);
    }

    // Combined invariant predicate
    if invariants.len > 0 { line_comment_vec(cbuf, defs[invariants[0]].body); }
    format(cbuf, "pure fn inv_holds(", sig, ") -> bool {\n    return ");
    emit_inv_expr();
    cbuf.append(";\n}\n\n");

    // Base case: Init => Inv
    line_comment_vec(cbuf, init_n);
    format(cbuf, "pure fn init_preserves(", sig, ") -> bool\n    requires ");
    cexpr(init_n);
    cbuf.append("\n    ensures result\n{\n    return ");
    emit_inv_expr();
    cbuf.append(";\n}\n\n");

    // Inductive step: for each disjunct of Next, Inv /\ Guard => Inv'
    var acts: i64[>..] = [];
    collect_disjuncts(raw_next_n, acts);
    for ai in 0..acts.len {
        var guards: i64[>..] = [];
        var next_expr: i64[>..] = [];
        next_expr.resize(nv, -1);
        split_action(acts[ai], guards, next_expr);
        for gn in ghost_next_nodes { split_action(gn, guards, next_expr); }
        line_comment_vec(cbuf, acts[ai]);
        format(cbuf, "pure fn step_", ai, "_preserves(", sig, ") -> bool\n    requires ");
        emit_inv_expr();
        for gi in 0..guards.len {
            cbuf.append(" && (");
            cexpr(guards[gi]);
            cbuf.append(")");
        }
        cbuf.append("\n    ensures result\n{\n");
        for v in 0..nv {
            let nm = name_text(var_names[v]);
            if next_expr[v] == -1 {
                fail(nodes[acts[ai]].line, "--contracts: action leaves variable unassigned (must assign or mark UNCHANGED)");
            }
            format(cbuf, "    let next_", nm, ": ", var_type_for(var_names[v]), " = ");
            if next_expr[v] >= 0 { cexpr(next_expr[v]); }
            else { cbuf.append(nm); }
            cbuf.append(";\n");
        }
        // Evaluate invariant on next_* variables directly so Z3 sees pure linear arithmetic.
        cbuf.append("    return ");
        cexpr_next = true;
        emit_inv_expr();
        cexpr_next = false;
        cbuf.append(";\n}\n\n");
    }

    // Symbolic entry point so `goose check -O0 --contracts-report` verifies every obligation.
    cbuf.append("fn main() {\n    let _n = args().len;\n    if _n > 999999 {\n");
    for v in 0..nv {
        let nm = name_text(var_names[v]);
        let ty = var_type_for(var_names[v]);
        if ty == "bool" {
            format(cbuf, "        let ", nm, ": bool = (_n % 2) == 0;\n");
        } else {
            format(cbuf, "        let ", nm, ": ", ty, " = _n;\n");
        }
    }
    cbuf.append("        if ");
    cexpr(init_n);
    format(cbuf, " { let _ = init_preserves(", arglist, "); }\n");
    for ai in 0..acts.len {
        var guards: i64[>..] = [];
        var next_expr: i64[>..] = [];
        next_expr.resize(nv, -1);
        split_action(acts[ai], guards, next_expr);
        for gn in ghost_next_nodes { split_action(gn, guards, next_expr); }
        cbuf.append("        if ");
        emit_inv_expr();
        for gi in 0..guards.len {
            cbuf.append(" && (");
            cexpr(guards[gi]);
            cbuf.append(")");
        }
        format(cbuf, " { let _ = step_", ai, "_preserves(", arglist, "); }\n");
    }
    cbuf.append("    }\n}\n");

    emit(cbuf);
}

// ---------------------------------------------------------------- --chc / --prove (Z3 Arrays/Sets/Records + 1/k-Ind + CTI + BMC + Spacer)
let SMT_INT = 0;
let SMT_BOOL = 1;
let SMT_ARR_INT = 2;    // (Array Int Int)
let SMT_ARR_BOOL = 3;   // (Array Int Bool) — also used for Set(Int)
let SMT_REC = 4;        // flattened record: fields stored in smt_rec_f*
let SMT_REAL = 5;       // Real (Z3 QF_LRA)

struct SmtRecField { v: i64, fname: i64, sort: i64 }
var smt_var_sort: i64[>..] = [];
var smt_rec_fields: SmtRecField[>..] = [];
var smt_atoms: i64[>..] = [];
var smt_primed: bool = false;
var smt_bnames: i64[>..] = [];
var smt_bvals: i64[>..] = [];      // >= 0: constant val id; -1: symbolic SMT text at smt_bsym
var smt_bsym_off: i64[>..] = [];
var smt_bsym_len: i64[>..] = [];
var smt_bsym_buf: u8[>..] = [];
var smt_qctr: i64 = 0;

fn smt_field_text(fnm: i64) -> const u8[:] {
    return if vk(fnm) == V_STR { vstr(fnm) } else { name_text(fnm) };
}

fn smt_validate_field_name(fnm: i64) {
    let fs = smt_field_text(fnm);
    if fs.len == 0 { fail(0, "--prove/--chc: empty record field name"); }
    for ch in fs {
        if !is_id_char(ch) { fail(0, str("--prove/--chc: unsupported non-identifier record field name: ", fs)); }
    }
}

fn smt_sort_text(sk: i64) -> const u8[:] {
    return match sk {
        1 => "Bool",
        2 => "(Array Int Int)",
        3 => "(Array Int Bool)",
        5 => "Real",
        _ => "Int",
    };
}

fn smt_atom_id(val: i64) -> i64 {
    for i in 0..smt_atoms.len { if smt_atoms[i] == val { return 100000 + i; } }
    smt_atoms.push(val);
    return 100000 + smt_atoms.len - 1;
}

fn smt_rec_add_field(v: i64, fnm: i64, sk: i64) {
    smt_validate_field_name(fnm);
    for i in 0..smt_rec_fields.len {
        if smt_rec_fields[i].v == v && smt_rec_fields[i].fname == fnm {
            if sk != SMT_INT { smt_rec_fields[i].sort = sk; }
            return;
        }
    }
    smt_rec_fields.push(SmtRecField { v: v, fname: fnm, sort: sk });
}

fn smt_fun_is_rec(val: i64) -> bool {
    if vk(val) != V_FUN || vlen(val) == 0 { return false; }
    for i in 0..vlen(val) / 2 {
        if vk(velem(val, 2 * i)) != V_STR { return false; }
    }
    return true;
}

// Stage 50A-2 (`CP-175b`): delegate to unified `tools/tla/types.goose` (`infer_module_types`), deleting duplicate walkers!
fn smt_ty_to_sort(k: i64, ek: i64, vk0: i64) -> i64 {
    if k == TY_BOOL { return SMT_BOOL; }
    if k == TY_REAL { return SMT_REAL; }
    if k == TY_SET { return SMT_ARR_BOOL; }
    if k == TY_REC { return SMT_REC; }
    if k == TY_FUN || k == TY_SEQ { return if vk0 == TY_BOOL || ek == TY_BOOL { SMT_ARR_BOOL } else { SMT_ARR_INT }; }
    return SMT_INT;
}

fn smt_guess_expr_sort(n: i64, depth: i64) -> i64 {
    let k, ek, vk0 = ty_infer_expr(n, depth);
    return smt_ty_to_sort(k, ek, vk0);
}

fn smt_init_types() {
    smt_var_sort.clear();
    smt_rec_fields.clear();
    smt_atoms.clear();
    smt_bnames.clear();
    smt_bvals.clear();
    smt_bsym_off.clear();
    smt_bsym_len.clear();
    smt_bsym_buf.clear();
    smt_qctr = 0;
    infer_module_types();
    for v in 0..nv {
        let tv = ty_vars[v];
        smt_var_sort.push(smt_ty_to_sort(tv.kind, tv.elem_k, tv.val_k));
    }
    for f in ty_fields {
        if f.var_idx >= 0 && f.var_idx < nv && smt_var_sort[f.var_idx] == SMT_REC {
            smt_rec_add_field(f.var_idx, f.fname, smt_ty_to_sort(f.kind, f.elem_k, TY_UNK));
        }
    }
    // Check @history ever/since/historically ghost booleans
    for h in history_specs {
        if h.kind == HIST_EVER || h.kind == HIST_SINCE || h.kind == HIST_HISTORICALLY { smt_var_sort[h.ghost_var] = SMT_BOOL; }
    }
    // Second pass so `@history prev`/`prev_distinct` ghosts inherit inferred non-Int sort & record fields from their source var
    for h in history_specs {
        if h.kind == HIST_PREV || h.kind == HIST_PREV_DISTINCT {
            for sv in 0..user_nv {
                if var_names[sv] == h.arg1_name {
                    smt_var_sort[h.ghost_var] = smt_var_sort[sv];
                    if smt_var_sort[sv] == SMT_REC {
                        let nf = smt_rec_fields.len;
                        for fi in 0..nf {
                            if smt_rec_fields[fi].v == sv {
                                smt_rec_add_field(h.ghost_var, smt_rec_fields[fi].fname, smt_rec_fields[fi].sort);
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
}

recursive fn smt_expr_is_real(n: i64, depth: i64) -> bool {
    if n < 0 || depth <= 0 { return false; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_VAR && nd.a >= 0 && nd.a < smt_var_sort.len { return smt_var_sort[nd.a] == SMT_REAL; }
    if k == N_PRIME { return smt_expr_is_real(nd.a, depth - 1); }
    if k == N_DEF && !defs[nd.a].is_rec { return smt_expr_is_real(defs[nd.a].body, depth - 1); }
    if k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV {
        return smt_expr_is_real(nd.a, depth - 1) || smt_expr_is_real(nd.b, depth - 1);
    }
    if k == N_IF { return smt_expr_is_real(nd.b, depth - 1) || smt_expr_is_real(nd.c, depth - 1); }
    return false;
}

recursive fn sexpr_as_real(n: i64) {
    if smt_expr_is_real(n, 12) { sexpr(n); return; }
    if (nodes[n].k == N_NUM || nodes[n].k == N_CONSTV) && vk(nodes[n].a) == V_INT {
        let iv = vint(nodes[n].a);
        if iv == TLA_I64_MIN { cbuf.append("(- 9223372036854775808.0)"); }
        else if iv < 0 { format(cbuf, "(- ", -iv, ".0)"); }
        else { format(cbuf, iv, ".0"); }
        return;
    }
    cbuf.append("(to_real "); sexpr(n); cbuf.push(')');
}

recursive fn uses_prime_var(n: i64, v: i64) -> bool {
    if n < 0 { return false; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_PRIME && nodes[nd.a].k == N_VAR && nodes[nd.a].a == v { return true; }
    if k == N_DEF {
        if defs[nd.a].is_rec { return false; }
        return uses_prime_var(defs[nd.a].body, v);
    }
    if k == N_AND || k == N_OR || k == N_SETENUM || k == N_REC || k == N_EXCEPT {
        for i in 0..nd.n { if uses_prime_var(kid(n, i), v) { return true; } }
        if k == N_EXCEPT { return uses_prime_var(nd.a, v); }
        return false;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_FUNC { return uses_prime_var(nd.a, v); }
    if k == N_NOT || k == N_PRIME || k == N_DOTF { return uses_prime_var(nd.a, v); }
    if k == N_IF { return uses_prime_var(nd.a, v) || uses_prime_var(nd.b, v) || uses_prime_var(nd.c, v); }
    if k == N_IMPLIES || k == N_EQUIV || k == N_EQ || k == N_NEQ || k == N_IN || k == N_NOTIN || k == N_SUBEQ
        || k == N_CUP || k == N_CAP || k == N_SETMINUS || k == N_INDEX
        || k == N_LT || k == N_GT || k == N_LE || k == N_GE || k == N_PLUS || k == N_MINUS
        || k == N_STAR || k == N_DIV || k == N_MOD || k == N_DOTDOT {
        return uses_prime_var(nd.a, v) || uses_prime_var(nd.b, v);
    }
    return false;
}

recursive fn smt_emit_val_id(val: i64) {
    let k = vk(val);
    if k == V_BOOL { cbuf.append(if val == v_true { "true" } else { "false" }); return; }
    if k == V_INT {
        let iv = vint(val);
        if iv == TLA_I64_MIN { cbuf.append("(- 9223372036854775808)"); }
        else if iv < 0 { format(cbuf, "(- ", -iv, ")"); } else { format(cbuf, iv); }
        return;
    }
    if k == V_STR || k == V_MVAL {
        format(cbuf, smt_atom_id(val));
        return;
    }
    if k == V_SET {
        let len = vlen(val);
        for _ in 0..len { cbuf.append("(store "); }
        cbuf.append("((as const (Array Int Bool)) false)");
        for i in 0..len {
            cbuf.push(' ');
            smt_emit_val_id(velem(val, i));
            cbuf.append(" true)");
        }
        return;
    }
    if k == V_FUN {
        let np = vlen(val) / 2;
        let is_b = np > 0 && vk(velem(val, 1)) == V_BOOL;
        // Check if all values are identical (common `[k \in S |-> 0]`) -> compact const array!
        var all_same = np > 0;
        for i in 1..np { if velem(val, 2 * i + 1) != velem(val, 1) { all_same = false; break; } }
        if all_same {
            format(cbuf, "((as const (Array Int ", if is_b { "Bool" } else { "Int" }, ")) ");
            smt_emit_val_id(velem(val, 1));
            cbuf.push(')');
            return;
        }
        for _ in 0..np { cbuf.append("(store "); }
        format(cbuf, "((as const (Array Int ", if is_b { "Bool" } else { "Int" }, ")) ", if is_b { "false" } else { "0" }, ")");
        for i in 0..np {
            cbuf.push(' ');
            smt_emit_val_id(velem(val, 2 * i));
            cbuf.push(' ');
            smt_emit_val_id(velem(val, 2 * i + 1));
            cbuf.push(')');
        }
        return;
    }
    fail(0, "--prove/--chc: unsupported constant value");
}

fn smt_var_ref(v: i64, primed_v: bool) {
    cbuf.append(if primed_v { "next_" } else { "v_" });
    cbuf.append(name_text(var_names[v]));
}

fn smt_rec_field_ref(v: i64, fnm: i64, primed_v: bool) {
    cbuf.append(if primed_v { "next_" } else { "v_" });
    cbuf.append(name_text(var_names[v]));
    cbuf.append("__");
    cbuf.append(smt_field_text(fnm));
}

fn smt_push_sym(bname: i64, sym: const u8[:]) {
    smt_bnames.push(bname);
    smt_bvals.push(-1);
    let off = smt_bsym_buf.len;
    smt_bsym_buf.append(sym);
    smt_bsym_off.push(off);
    smt_bsym_len.push(sym.len);
}
fn smt_push_val(bname: i64, val: i64) {
    smt_bnames.push(bname);
    smt_bvals.push(val);
    smt_bsym_off.push(0);
    smt_bsym_len.push(0);
}
fn smt_pop_bind() {
    smt_bnames.pop();
    smt_bvals.pop();
    smt_bsym_off.pop();
    smt_bsym_len.pop();
}

recursive fn smt_uses_bound(n: i64, target_depth: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_BOUND || k == N_AT { return nd.b == target_depth; }
    if k == N_DEF { return false; }
    if k == N_FORALL || k == N_EXISTS || k == N_FUNC {
        for i in 0..nd.n { if smt_uses_bound(nodes[kid(n, i)].b, target_depth + i) { return true; } }
        return smt_uses_bound(nd.a, target_depth + nd.n);
    }
    if k == N_EXCEPT {
        if smt_uses_bound(nd.a, target_depth) { return true; }
        for i in 0..nd.n {
            let ex = kid(n, i);
            for j in 0..nodes[ex].n { if smt_uses_bound(kid(ex, j), target_depth) { return true; } }
            if smt_uses_bound(nodes[ex].b, target_depth + 1) { return true; }
        }
        return false;
    }
    if k == N_AND || k == N_OR || k == N_SETENUM || k == N_REC || k == N_TUPLE {
        for i in 0..nd.n { if smt_uses_bound(kid(n, i), target_depth) { return true; } }
        return false;
    }
    if k == N_NOT || k == N_PRIME || k == N_DOTF { return smt_uses_bound(nd.a, target_depth); }
    if k == N_IF { return smt_uses_bound(nd.a, target_depth) || smt_uses_bound(nd.b, target_depth) || smt_uses_bound(nd.c, target_depth); }
    if k == N_FIELD { return smt_uses_bound(nd.b, target_depth); }
    if a_ref(n) && smt_uses_bound(nd.a, target_depth) { return true; }
    if b_ref(k) && smt_uses_bound(nd.b, target_depth) { return true; }
    return false;
}

recursive fn smt_emit_dom_guard(dom: i64, sym_pfx: const u8[:], qid: i64) {
    if nodes[dom].k == N_DOTDOT {
        cbuf.append("(and (<= "); sexpr(nodes[dom].a); format(cbuf, " ", sym_pfx, qid, ") (<= ", sym_pfx, qid, " "); sexpr(nodes[dom].b); cbuf.append("))");
    } else if nodes[dom].k == N_NAT {
        format(cbuf, "(>= ", sym_pfx, qid, " 0)");
    } else if nodes[dom].k == N_INTSET {
        cbuf.append("true");
    } else {
        cbuf.append("(select "); sexpr(dom); format(cbuf, " ", sym_pfx, qid, ")");
    }
}

recursive fn smt_emit_quant_chain(n: i64, bi: i64, is_all: bool) {
    let nd = nodes[n];
    if bi >= nd.n { sexpr(nd.a); return; }
    let b = kid(n, bi);
    let is_tup = nodes[b].c == 1;
    let dom = nodes[b].b;
    if nodes[dom].isk == 1 {
        let sv = eval(dom, -1);
        if vk(sv) == V_SET && vlen(sv) <= 16 {
            let len = vlen(sv);
            if len == 0 { cbuf.append(if is_all { "true" } else { "false" }); return; }
            if len > 1 { cbuf.append(if is_all { "(and" } else { "(or" }); }
            for j in 0..len {
                if len > 1 { cbuf.push(' '); }
                let elem = velem(sv, j);
                if is_tup {
                    let arity = nodes[b].n;
                    if vk(elem) != V_FUN || vlen(elem) != 2 * arity { fail(nodes[b].line, "--prove/--chc: tuple binder element arity mismatch"); }
                    smt_push_val(-9, elem);
                    for t in 0..arity {
                        let ev = fun_at(elem, mk_int(t + 1));
                        if ev < 0 { fail(nodes[b].line, "--prove/--chc: tuple binder element is not a tuple"); }
                        smt_push_val(kid(b, t), ev);
                    }
                    smt_emit_quant_chain(n, bi + 1, is_all);
                    for _ in 0..arity + 1 { smt_pop_bind(); }
                } else {
                    smt_push_val(nodes[b].a, elem);
                    smt_emit_quant_chain(n, bi + 1, is_all);
                    smt_pop_bind();
                }
            }
            if len > 1 { cbuf.push(')'); }
            return;
        }
    }
    if is_tup { fail(nodes[b].line, "--prove/--chc: tuple binder requires finite constant domain (<= 16)"); }
    let qid = smt_qctr; smt_qctr += 1;
    format(cbuf, if is_all { "(forall ((_q" } else { "(exists ((_q" }, qid, " Int)) ", if is_all { "(=> " } else { "(and " });
    smt_emit_dom_guard(dom, "_q", qid);
    { smt_push_sym(nodes[b].a, str("_q", qid)); }
    cbuf.push(' ');
    smt_emit_quant_chain(n, bi + 1, is_all);
    smt_pop_bind();
    cbuf.append("))");
}

var smt_ex_buf: u8[>..] = [];

recursive fn smt_emit_except_path(base_off: i64, base_len: i64, ex: i64, depth: i64) {
    let nkeys = nodes[ex].n;
    let k_mark = smt_ex_buf.len;
    let key_off = smt_ex_buf.len;
    {
        let tmp_s = cbuf.len;
        sexpr(kid(ex, depth));
        smt_ex_buf.append(cbuf[tmp_s..]);
        cbuf.resize(tmp_s);
    }
    let key_len = smt_ex_buf.len - key_off;
    let sel_off = smt_ex_buf.len;
    smt_ex_buf.append("(select ");
    smt_ex_buf.append(smt_ex_buf[base_off..base_off + base_len]);
    smt_ex_buf.push(' ');
    smt_ex_buf.append(smt_ex_buf[key_off..key_off + key_len]);
    smt_ex_buf.push(')');
    let sel_len = smt_ex_buf.len - sel_off;

    cbuf.append("(store ");
    cbuf.append(smt_ex_buf[base_off..base_off + base_len]);
    cbuf.push(' ');
    cbuf.append(smt_ex_buf[key_off..key_off + key_len]);
    cbuf.push(' ');
    if depth + 1 >= nkeys {
        smt_push_sym(AT_NAME, smt_ex_buf[sel_off..sel_off + sel_len]);
        sexpr(nodes[ex].b);
        smt_pop_bind();
    } else {
        smt_emit_except_path(sel_off, sel_len, ex, depth + 1);
    }
    cbuf.push(')');
    smt_ex_buf.resize(k_mark);
}

recursive fn sexpr(n: i64) {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_NUM {
        let v = vint(nd.a);
        if v == TLA_I64_MIN { cbuf.append("(- 9223372036854775808)"); }
        else if v < 0 { format(cbuf, "(- ", -v, ")"); } else { format(cbuf, v); }
        return;
    }
    if k == N_CONSTV { smt_emit_val_id(nd.a); return; }
    if k == N_VAR { smt_var_ref(nd.a, smt_primed); return; }
    if k == N_BOUND || k == N_AT {
        let idx = smt_bnames.len - 1 - nd.b;
        if idx < 0 || idx >= smt_bnames.len { fail(nd.line, "--prove/--chc: unbound variable or @"); }
        if smt_bvals[idx] >= 0 { smt_emit_val_id(smt_bvals[idx]); }
        else { cbuf.append(smt_bsym_buf[smt_bsym_off[idx]..smt_bsym_off[idx] + smt_bsym_len[idx]]); }
        return;
    }
    if k == N_PRIME {
        let save = smt_primed;
        smt_primed = true;
        sexpr(nd.a);
        smt_primed = save;
        return;
    }
    if k == N_DEF {
        if defs[nd.a].is_rec || inline_depth >= MAX_INLINE_DEPTH { fail(nd.line, "--prove/--chc: recursive operator not supported"); }
        inline_depth += 1;
        sexpr(defs[nd.a].body);
        inline_depth -= 1;
        return;
    }
    if k == N_DOTF {
        // Record field read: r.field or r'.field
        var rv: i64 = -1;
        var rp = smt_primed;
        var base = nd.a;
        if nodes[base].k == N_PRIME { rp = true; base = nodes[base].a; }
        if nodes[base].k == N_VAR && smt_var_sort[nodes[base].a] == SMT_REC {
            rv = nodes[base].a;
            smt_rec_field_ref(rv, nd.b, rp);
            return;
        }
        fail(nd.line, "--prove/--chc: field access on non-record variable");
    }
    if k == N_TUPLE {
        let is_b = nd.n > 0 && smt_guess_expr_sort(kid(n, 0), 8) == SMT_BOOL;
        for _ in 0..nd.n { cbuf.append("(store "); }
        format(cbuf, "((as const (Array Int ", if is_b { "Bool" } else { "Int" }, ")) ", if is_b { "false" } else { "0" }, ")");
        for i in 0..nd.n {
            format(cbuf, " ", i + 1, " ");
            sexpr(kid(n, i));
            cbuf.push(')');
        }
        return;
    }
    if k == N_INDEX {
        if nodes[nd.a].k == N_TUPLE && (nodes[nd.b].k == N_NUM || (nodes[nd.b].k == N_CONSTV && vk(nodes[nd.b].a) == V_INT)) {
            let idx = vint(nodes[nd.b].a);
            if idx >= 1 && idx <= nodes[nd.a].n {
                sexpr(kid(nd.a, idx - 1));
                return;
            }
        }
        cbuf.append("(select ");
        sexpr(nd.a);
        cbuf.push(' ');
        sexpr(nd.b);
        cbuf.push(')');
        return;
    }
    if k == N_EXCEPT {
        // [f EXCEPT ![k1] = v1, ![k2][k3] = v2] -> nested `(store ...)` supporting multi-key paths and sequential `@`.
        let ex_mark = smt_ex_buf.len;
        let base_off = smt_ex_buf.len;
        {
            let tmp_s = cbuf.len;
            sexpr(nd.a);
            smt_ex_buf.append(cbuf[tmp_s..]);
            cbuf.resize(tmp_s);
        }
        var cur_off = base_off;
        var cur_len = smt_ex_buf.len - base_off;
        for i in 0..nd.n {
            let ex = kid(n, i);
            let next_off = smt_ex_buf.len;
            {
                let tmp_s = cbuf.len;
                smt_emit_except_path(cur_off, cur_len, ex, 0);
                smt_ex_buf.append(cbuf[tmp_s..]);
                cbuf.resize(tmp_s);
            }
            cur_off = next_off;
            cur_len = smt_ex_buf.len - next_off;
        }
        cbuf.append(smt_ex_buf[cur_off..cur_off + cur_len]);
        smt_ex_buf.resize(ex_mark);
        return;
    }
    if k == N_FUNC {
        if nd.n != 1 { fail(nd.line, "--prove/--chc: multi-binder function literal not supported"); }
        let b = kid(n, 0);
        if nodes[b].c == 1 { fail(nodes[b].line, "--prove/--chc: tuple binder function literal not supported"); }
        let dom = nodes[b].b;
        let elem_sort = smt_guess_expr_sort(nd.a, 8);
        let es_txt = if elem_sort == SMT_BOOL { "Bool" } else { "Int" };
        if !smt_uses_bound(nd.a, 0) {
            format(cbuf, "((as const (Array Int ", es_txt, ")) ");
            smt_push_sym(nodes[b].a, "0");
            sexpr(nd.a);
            smt_pop_bind();
            cbuf.push(')');
            return;
        }
        if nodes[dom].isk == 1 {
            let sv = eval(dom, -1);
            if vk(sv) == V_SET && vlen(sv) <= 32 {
                for _ in 0..vlen(sv) { cbuf.append("(store "); }
                format(cbuf, "((as const (Array Int ", es_txt, ")) ", if elem_sort == SMT_BOOL { "false" } else { "0" }, ")");
                for j in 0..vlen(sv) {
                    let elem = velem(sv, j);
                    cbuf.push(' ');
                    smt_emit_val_id(elem);
                    cbuf.push(' ');
                    smt_push_val(nodes[b].a, elem);
                    sexpr(nd.a);
                    smt_pop_bind();
                    cbuf.push(')');
                }
                return;
            }
        }
        fail(nd.line, "--prove/--chc: non-constant function body over large/dynamic domain not supported");
        return;
    }
    if k == N_SETENUM {
        for _ in 0..nd.n { cbuf.append("(store "); }
        cbuf.append("((as const (Array Int Bool)) false)");
        for i in 0..nd.n {
            cbuf.push(' ');
            sexpr(kid(n, i));
            cbuf.append(" true)");
        }
        return;
    }
    if k == N_CUP {
        if nodes[nd.b].k == N_SETENUM && nodes[nd.b].n == 1 {
            cbuf.append("(store "); sexpr(nd.a); cbuf.push(' '); sexpr(kid(nd.b, 0)); cbuf.append(" true)");
            return;
        }
        cbuf.append("((_ map or) "); sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); cbuf.push(')');
        return;
    }
    if k == N_CAP {
        cbuf.append("((_ map and) "); sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); cbuf.push(')');
        return;
    }
    if k == N_SETMINUS {
        if nodes[nd.b].k == N_SETENUM && nodes[nd.b].n == 1 {
            cbuf.append("(store "); sexpr(nd.a); cbuf.push(' '); sexpr(kid(nd.b, 0)); cbuf.append(" false)");
            return;
        }
        cbuf.append("((_ map and) "); sexpr(nd.a); cbuf.append(" ((_ map not) "); sexpr(nd.b); cbuf.append("))");
        return;
    }
    if k == N_SUBEQ || k == N_SUPSETEQ || k == N_PSUBSET || k == N_PSUPSET {
        let rev = k == N_SUPSETEQ || k == N_PSUPSET;
        let strict = k == N_PSUBSET || k == N_PSUPSET;
        let la = if rev { nd.b } else { nd.a };
        let lb = if rev { nd.a } else { nd.b };
        let qid = smt_qctr; smt_qctr += 1;
        if strict { cbuf.append("(and "); }
        format(cbuf, "(forall ((_e", qid, " Int)) (=> (select ");
        sexpr(la);
        format(cbuf, " _e", qid, ") (select ");
        sexpr(lb);
        format(cbuf, " _e", qid, ")))");
        if strict {
            cbuf.append(" (not (= ");
            sexpr(la);
            cbuf.push(' ');
            sexpr(lb);
            cbuf.append(")))");
        }
        return;
    }
    if k == N_FORALL || k == N_EXISTS {
        smt_emit_quant_chain(n, 0, k == N_FORALL);
        return;
    }
    if k == N_NOT { cbuf.append("(not "); sexpr(nd.a); cbuf.push(')'); return; }
    if k == N_AND {
        if nd.n == 0 { cbuf.append("true"); return; }
        if nd.n == 1 { sexpr(kid(n, 0)); return; }
        cbuf.append("(and");
        for i in 0..nd.n { cbuf.push(' '); sexpr(kid(n, i)); }
        cbuf.push(')');
        return;
    }
    if k == N_OR {
        if nd.n == 0 { cbuf.append("false"); return; }
        if nd.n == 1 { sexpr(kid(n, 0)); return; }
        cbuf.append("(or");
        for i in 0..nd.n { cbuf.push(' '); sexpr(kid(n, i)); }
        cbuf.push(')');
        return;
    }
    if k == N_IMPLIES { cbuf.append("(=> "); sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); cbuf.push(')'); return; }
    if k == N_EQUIV { cbuf.append("(= "); sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); cbuf.push(')'); return; }
    if k == N_IF {
        let is_r = smt_expr_is_real(nd.b, 12) || smt_expr_is_real(nd.c, 12);
        cbuf.append("(ite "); sexpr(nd.a); cbuf.push(' ');
        if is_r { sexpr_as_real(nd.b); cbuf.push(' '); sexpr_as_real(nd.c); }
        else { sexpr(nd.b); cbuf.push(' '); sexpr(nd.c); }
        cbuf.push(')');
        return;
    }
    if k == N_NEQ {
        let is_r = smt_expr_is_real(nd.a, 12) || smt_expr_is_real(nd.b, 12);
        cbuf.append("(not (= ");
        if is_r { sexpr_as_real(nd.a); cbuf.push(' '); sexpr_as_real(nd.b); }
        else { sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); }
        cbuf.append("))");
        return;
    }
    if k == N_IN || k == N_NOTIN {
        let rk = nodes[nd.b].k;
        if k == N_NOTIN { cbuf.append("(not "); }
        if rk == N_DOTDOT {
            cbuf.append("(and (<= "); sexpr(nodes[nd.b].a); cbuf.push(' '); sexpr(nd.a);
            cbuf.append(") (<= "); sexpr(nd.a); cbuf.push(' '); sexpr(nodes[nd.b].b); cbuf.append("))");
        } else if rk == N_NAT {
            cbuf.append("(>= "); sexpr(nd.a); cbuf.append(" 0)");
        } else if rk == N_INTSET {
            cbuf.append("(or (>= "); sexpr(nd.a); cbuf.append(" 0) (< "); sexpr(nd.a); cbuf.append(" 0))");
        } else if rk == N_REALSET {
            cbuf.append("true");
        } else if rk == N_SETENUM {
            let en = nodes[nd.b].n;
            if en == 0 { cbuf.append("false"); }
            else if en == 1 { cbuf.append("(= "); sexpr(nd.a); cbuf.push(' '); sexpr(kid(nd.b, 0)); cbuf.push(')'); }
            else {
                cbuf.append("(or");
                for i in 0..en { cbuf.append(" (= "); sexpr(nd.a); cbuf.push(' '); sexpr(kid(nd.b, i)); cbuf.push(')'); }
                cbuf.push(')');
            }
        } else if rk == N_VAR || rk == N_PRIME || rk == N_CUP || rk == N_CAP || rk == N_SETMINUS || rk == N_CONSTV || rk == N_DEF {
            if rk == N_CONSTV && vk(nodes[nd.b].a) == V_SET {
                let sv = nodes[nd.b].a;
                let en = vlen(sv);
                if en == 0 { cbuf.append("false"); }
                else if en == 1 { cbuf.append("(= "); sexpr(nd.a); cbuf.push(' '); smt_emit_val_id(velem(sv, 0)); cbuf.push(')'); }
                else {
                    cbuf.append("(or");
                    for i in 0..en { cbuf.append(" (= "); sexpr(nd.a); cbuf.push(' '); smt_emit_val_id(velem(sv, i)); cbuf.push(')'); }
                    cbuf.push(')');
                }
            } else {
                cbuf.append("(select "); sexpr(nd.b); cbuf.push(' '); sexpr(nd.a); cbuf.push(')');
            }
        } else {
            fail(nd.line, "--prove/--chc: unsupported set membership");
        }
        if k == N_NOTIN { cbuf.push(')'); }
        return;
    }
    if k == N_EQ && nodes[nd.a].k == N_VAR && smt_var_sort[nodes[nd.a].a] == SMT_REC {
        let rv = nodes[nd.a].a;
        if nodes[nd.b].k == N_REC {
            cbuf.append("(and");
            for fi in 0..nodes[nd.b].n {
                let f = kid(nd.b, fi);
                cbuf.append(" (= "); smt_rec_field_ref(rv, nodes[f].a, smt_primed); cbuf.push(' '); sexpr(nodes[f].b); cbuf.push(')');
            }
            cbuf.push(')');
            return;
        }
        if nodes[nd.b].k == N_CONSTV && smt_fun_is_rec(nodes[nd.b].a) {
            let fv = nodes[nd.b].a;
            cbuf.append("(and");
            for fi in 0..vlen(fv) / 2 {
                cbuf.append(" (= "); smt_rec_field_ref(rv, velem(fv, 2 * fi), smt_primed); cbuf.push(' ');
                smt_emit_val_id(velem(fv, 2 * fi + 1)); cbuf.push(')');
            }
            cbuf.push(')');
            return;
        }
        if nodes[nd.b].k == N_VAR && smt_var_sort[nodes[nd.b].a] == SMT_REC {
            let rv2 = nodes[nd.b].a;
            cbuf.append("(and true");
            for rf in smt_rec_fields {
                if rf.v != rv { continue; }
                cbuf.append(" (= "); smt_rec_field_ref(rv, rf.fname, smt_primed); cbuf.push(' ');
                smt_rec_field_ref(rv2, rf.fname, smt_primed); cbuf.push(')');
            }
            cbuf.push(')');
            return;
        }
        fail(nd.line, "--prove/--chc: unsupported record equality");
    }
    if k == N_EQ || k == N_LT || k == N_LE || k == N_GT || k == N_GE
        || k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV || k == N_MOD {
        let is_real = smt_expr_is_real(nd.a, 12) || smt_expr_is_real(nd.b, 12);
        if k == N_DIV && nd.c == 1 && !is_real {
            fail(nd.line, "--prove/--chc: real division '/' requires Real-sorted variable (declare x \\in Real) — refusing silent integer floor div");
        }
        if k == N_DIV || k == N_MOD {
            let bk = nodes[nd.b].k;
            let pos_const = (bk == N_NUM && vint(nodes[nd.b].a) > 0) ||
                            (bk == N_CONSTV && vk(nodes[nd.b].a) == V_INT && vint(nodes[nd.b].a) > 0);
            if !pos_const {
                fail(nd.line, "--prove/--chc: div/mod requires a positive constant divisor");
            }
            if is_real && k == N_MOD { fail(nd.line, "--prove/--chc: mod unsupported on Real"); }
        }
        let op = match k {
            N_EQ => "=", N_LT => "<", N_LE => "<=", N_GT => ">", N_GE => ">=",
            N_PLUS => "+", N_MINUS => "-", N_STAR => "*",
            N_DIV => if is_real { "/" } else { "div" },
            _ => "mod",
        };
        cbuf.push('('); cbuf.append(op); cbuf.push(' ');
        if is_real { sexpr_as_real(nd.a); cbuf.push(' '); sexpr_as_real(nd.b); }
        else { sexpr(nd.a); cbuf.push(' '); sexpr(nd.b); }
        cbuf.push(')');
        return;
    }
    fail(nd.line, "--prove/--chc: unsupported TLA+ expression");
}

fn smt_emit_var_eq_rhs(v: i64, rhs: i64) {
    if smt_var_sort[v] != SMT_REC {
        cbuf.append(" (= "); smt_var_ref(v, true); cbuf.push(' ');
        if smt_var_sort[v] == SMT_REAL { sexpr_as_real(rhs); } else { sexpr(rhs); }
        cbuf.push(')');
        return;
    }
    // Flattened record assignment: r' = [a |-> ..., b |-> ...] or r' = [r EXCEPT !.a = ...]
    if nodes[rhs].k == N_REC {
        for fi in 0..nodes[rhs].n {
            let f = kid(rhs, fi);
            cbuf.append(" (= "); smt_rec_field_ref(v, nodes[f].a, true); cbuf.push(' '); sexpr(nodes[f].b); cbuf.push(')');
        }
        return;
    }
    if nodes[rhs].k == N_CONSTV && smt_fun_is_rec(nodes[rhs].a) {
        let fv = nodes[rhs].a;
        for fi in 0..vlen(fv) / 2 {
            cbuf.append(" (= "); smt_rec_field_ref(v, velem(fv, 2 * fi), true); cbuf.push(' ');
            smt_emit_val_id(velem(fv, 2 * fi + 1)); cbuf.push(')');
        }
        return;
    }
    if nodes[rhs].k == N_VAR && smt_var_sort[nodes[rhs].a] == SMT_REC {
        let src_v = nodes[rhs].a;
        for rf in smt_rec_fields {
            if rf.v != v { continue; }
            cbuf.append(" (= "); smt_rec_field_ref(v, rf.fname, true); cbuf.push(' ');
            smt_rec_field_ref(src_v, rf.fname, false); cbuf.push(')');
        }
        return;
    }
    if nodes[rhs].k == N_EXCEPT {
        var src_v = v;
        var src_p = false;
        var base = nodes[rhs].a;
        if nodes[base].k == N_PRIME { src_p = true; base = nodes[base].a; }
        if nodes[base].k != N_VAR || smt_var_sort[nodes[base].a] != SMT_REC {
            fail(nodes[rhs].line, "--prove/--chc: record EXCEPT base must be a record variable");
        }
        src_v = nodes[base].a;
        for ei in 0..nodes[rhs].n {
            let ex = kid(rhs, ei);
            if nodes[ex].n != 1 { fail(nodes[rhs].line, "--prove/--chc: multi-key record EXCEPT not supported"); }
            let key_n = kid(ex, 0);
            if nodes[key_n].k != N_CONSTV { fail(nodes[rhs].line, "--prove/--chc: dynamic key in record EXCEPT not supported"); }
            let kf = nodes[key_n].a;
            var matched_field = false;
            for rf in smt_rec_fields { if rf.v == v && rf.fname == kf { matched_field = true; break; } }
            if !matched_field { fail(nodes[rhs].line, "--prove/--chc: unknown field in record EXCEPT"); }
        }
        for rf in smt_rec_fields {
            if rf.v != v { continue; }
            let f_mark = smt_ex_buf.len;
            var cur_off = smt_ex_buf.len;
            smt_ex_buf.append(if src_p { "next_" } else { "v_" });
            smt_ex_buf.append(name_text(var_names[src_v]));
            smt_ex_buf.append("__");
            smt_ex_buf.append(smt_field_text(rf.fname));
            var cur_len = smt_ex_buf.len - cur_off;
            for ei in 0..nodes[rhs].n {
                let ex = kid(rhs, ei);
                let key_n = kid(ex, 0);
                if nodes[key_n].k == N_CONSTV && nodes[key_n].a == rf.fname {
                    smt_push_sym(AT_NAME, smt_ex_buf[cur_off..cur_off + cur_len]);
                    let next_off = smt_ex_buf.len;
                    {
                        let tmp_s = cbuf.len;
                        sexpr(nodes[ex].b);
                        smt_ex_buf.append(cbuf[tmp_s..]);
                        cbuf.resize(tmp_s);
                    }
                    smt_pop_bind();
                    cur_off = next_off;
                    cur_len = smt_ex_buf.len - next_off;
                }
            }
            cbuf.append(" (= "); smt_rec_field_ref(v, rf.fname, true); cbuf.push(' ');
            cbuf.append(smt_ex_buf[cur_off..cur_off + cur_len]);
            cbuf.push(')');
            smt_ex_buf.resize(f_mark);
        }
        return;
    }
    fail(nodes[rhs].line, "--prove/--chc: unsupported record assignment");
}

fn smt_emit_var_unchanged(v: i64) {
    if smt_var_sort[v] != SMT_REC {
        cbuf.append(" (= "); smt_var_ref(v, true); cbuf.push(' '); smt_var_ref(v, false); cbuf.push(')');
        return;
    }
    for rf in smt_rec_fields {
        if rf.v != v { continue; }
        cbuf.append(" (= "); smt_rec_field_ref(v, rf.fname, true); cbuf.push(' '); smt_rec_field_ref(v, rf.fname, false); cbuf.push(')');
    }
}

recursive fn smt_emit_act_exists(n: i64, bi: i64) {
    let nd = nodes[n];
    if bi >= nd.n { smt_emit_action_conjuncts(nd.a); return; }
    let b = kid(n, bi);
    if nodes[b].c == 1 { fail(nodes[b].line, "--prove/--chc: tuple binders in existential action not supported"); }
    let dom = nodes[b].b;
    let qid = smt_qctr; smt_qctr += 1;
    format(cbuf, "(exists ((_ax", qid, " Int)) (and ");
    smt_emit_dom_guard(dom, "_ax", qid);
    { smt_push_sym(nodes[b].a, str("_ax", qid)); }
    cbuf.push(' ');
    smt_emit_act_exists(n, bi + 1);
    smt_pop_bind();
    cbuf.append("))");
}

recursive fn smt_emit_action_conjuncts(act_node: i64) {
    // Handle existential wrapper `\E x \in S, y \in T : Body` directly!
    if nodes[act_node].k == N_EXISTS {
        smt_emit_act_exists(act_node, 0);
        return;
    }
    var guards: i64[>..] = [];
    var next_expr: i64[>..] = [];
    next_expr.resize(nv, -1);
    split_action(act_node, guards, next_expr);
    for gn in ghost_next_nodes { split_action(gn, guards, next_expr); }
    cbuf.append("(and true");
    for gi in 0..guards.len { cbuf.push(' '); sexpr(guards[gi]); }
    for v in 0..nv {
        if next_expr[v] >= 0 { smt_emit_var_eq_rhs(v, next_expr[v]); }
        else if next_expr[v] == -2 { smt_emit_var_unchanged(v); }
        else {
            var constrained = false;
            for gi in 0..guards.len { if uses_prime_var(guards[gi], v) { constrained = true; break; } }
            if !constrained { fail(nodes[act_node].line, "--prove/--chc: action leaves variable unassigned"); }
        }
    }
    cbuf.push(')');
}

fn tla2goose_emit_prove(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    if invariants.len == 0 { fail(0, "--prove: spec has no invariants"); }
    smt_init_types();

    let extra_props = props.len + tprops.len + sometimes_defs.len + ctl_specs.len + ltl_text_specs.len + prob_specs.len
                    + (if postcondition_def >= 0 { 1 } else { 0 });
    let dlock_flag: i64 = if check_deadlock { 1 } else { 0 };
    var total_smt_vars: i64 = 0;
    for v in 0..nv {
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields { if rf.v == v { total_smt_vars += 1; } }
        } else { total_smt_vars += 1; }
    }
    cbuf.clear();
    format(cbuf, "; tla2goose-prove vars=", total_smt_vars, " invariants=", invariants.len,
           " props=", extra_props, " deadlock=", dlock_flag, " spec=", spec, "\n");
    for v in 0..nv {
        let nm = name_text(var_names[v]);
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields {
                if rf.v != v { continue; }
                let fnm = smt_field_text(rf.fname);
                format(cbuf, "; var ", nm, "__", fnm, " ", smt_sort_text(rf.sort), "\n");
            }
        } else {
            format(cbuf, "; var ", nm, " ", smt_sort_text(smt_var_sort[v]), "\n");
        }
    }
    for i in 0..invariants.len {
        format(cbuf, "; inv ", i, " ", name_text(defs[invariants[i]].name), "\n");
    }
    if smt_param_mode {
        cbuf.append("(declare-sort Node 0)\n");
    }

    var params_v: u8[>..] = [];
    var params_n: u8[>..] = [];
    for v in 0..nv {
        let nm = name_text(var_names[v]);
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields {
                if rf.v != v { continue; }
                let fnm = smt_field_text(rf.fname);
                let st = smt_sort_text(rf.sort);
                format(params_v, "(v_", nm, "__", fnm, " ", st, ") ");
                format(params_n, "(next_", nm, "__", fnm, " ", st, ") ");
            }
        } else {
            let st = smt_sort_text(smt_var_sort[v]);
            format(params_v, "(v_", nm, " ", st, ") ");
            format(params_n, "(next_", nm, " ", st, ") ");
        }
    }

    format(cbuf, "(define-fun __init (", params_v, ") Bool ");
    sexpr(init_n);
    cbuf.append(")\n");

    var acts: i64[>..] = [];
    collect_disjuncts(raw_next_n, acts);
    format(cbuf, "(define-fun __next (", params_v, params_n, ") Bool (or");
    for ai in 0..acts.len {
        cbuf.push(' ');
        smt_emit_action_conjuncts(acts[ai]);
    }
    cbuf.append("))\n");

    for i in 0..invariants.len {
        format(cbuf, "(define-fun __inv_", i, " (", params_v, ") Bool ");
        sexpr(defs[invariants[i]].body);
        cbuf.append(")\n");
    }
    emit(cbuf);
}

fn tla2goose_emit_chc(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    if invariants.len == 0 { fail(0, "--chc: spec has no invariants"); }
    smt_init_types();

    let extra_props = props.len + tprops.len + sometimes_defs.len + ctl_specs.len + ltl_text_specs.len + prob_specs.len
                    + (if postcondition_def >= 0 { 1 } else { 0 });
    let dlock_flag: i64 = if check_deadlock { 1 } else { 0 };
    cbuf.clear();
    format(cbuf, "; tla2goose-chc invariants=", invariants.len, " props=", extra_props, " deadlock=", dlock_flag, "\n");
    cbuf.append("(declare-rel Inv (");
    var first_s = true;
    for v in 0..nv {
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields {
                if rf.v != v { continue; }
                if !first_s { cbuf.push(' '); }
                cbuf.append(smt_sort_text(rf.sort));
                first_s = false;
            }
        } else {
            if !first_s { cbuf.push(' '); }
            cbuf.append(smt_sort_text(smt_var_sort[v]));
            first_s = false;
        }
    }
    cbuf.append("))\n");
    for i in 0..invariants.len { format(cbuf, "(declare-rel bad_", i, " ())\n"); }
    for v in 0..nv {
        let nm = name_text(var_names[v]);
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields {
                if rf.v != v { continue; }
                let fnm = smt_field_text(rf.fname);
                let st = smt_sort_text(rf.sort);
                format(cbuf, "(declare-var v_", nm, "__", fnm, " ", st, ")\n");
                format(cbuf, "(declare-var next_", nm, "__", fnm, " ", st, ")\n");
            }
        } else {
            let st = smt_sort_text(smt_var_sort[v]);
            format(cbuf, "(declare-var v_", nm, " ", st, ")\n");
            format(cbuf, "(declare-var next_", nm, " ", st, ")\n");
        }
    }

    var inv_cur: u8[>..] = [];
    var inv_nxt: u8[>..] = [];
    inv_cur.append("(Inv");
    inv_nxt.append("(Inv");
    for v in 0..nv {
        let nm = name_text(var_names[v]);
        if smt_var_sort[v] == SMT_REC {
            for rf in smt_rec_fields {
                if rf.v != v { continue; }
                let fnm = smt_field_text(rf.fname);
                format(inv_cur, " v_", nm, "__", fnm);
                format(inv_nxt, " next_", nm, "__", fnm);
            }
        } else {
            format(inv_cur, " v_", nm);
            format(inv_nxt, " next_", nm);
        }
    }
    inv_cur.push(')');
    inv_nxt.push(')');

    cbuf.append("(rule (=> ");
    sexpr(init_n);
    format(cbuf, " ", inv_cur, "))\n");

    var acts: i64[>..] = [];
    collect_disjuncts(raw_next_n, acts);
    for ai in 0..acts.len {
        cbuf.append("(rule (=> (and ");
        cbuf.append(inv_cur);
        cbuf.push(' ');
        smt_emit_action_conjuncts(acts[ai]);
        format(cbuf, ") ", inv_nxt, "))\n");
    }

    for i in 0..invariants.len {
        format(cbuf, "(rule (=> (and ", inv_cur, " (not ");
        sexpr(defs[invariants[i]].body);
        format(cbuf, ")) bad_", i, "))\n");
        format(cbuf, "(query bad_", i, ")\n");
    }
    emit(cbuf);
}

// ---------------------------------------------------------------- --lift (TLA+ / PlusCal -> Native Goose `@spec`)
let LV_BOOL     = 0;
let LV_INT      = 1;
let LV_ARR_BOOL = 2;
let LV_ARR_INT  = 3;
let LV_MASK     = 4;
let LV_REC      = 5;
let LV_TUP      = 6;
let LV_SEQ      = 7;

struct LiftEnv {
    up:   i64,
    off:  i64,
    len:  i64,
    kind: i64, // 0 = scalar/int, 1 = bool, 2 = tuple binder
}

var lift_lib_mode: bool     = false;
var l_gpu_mode:    bool     = false;
var l_gpu_u32:     bool     = false;
var l_vk:       i64[>..]     = [];  // per-var LV_* kind
var l_vdom:     i64[>..]     = [];  // per-var domain V_SET id (for LV_ARR_*)
var l_vcodom:   i64[>..]     = [];  // per-var codomain V_SET id (for LV_ARR_INT in --lift-gpu)
var l_vt_off:   i64[>..]     = [];  // per-var start offset in l_vt_doms (for LV_MASK tuple/scalar universe)
var l_vt_len:   i64[>..]     = [];  // per-var arity in l_vt_doms (1 for scalar set, k for k-tuple set)
var l_vt_doms:  i64[>..]     = [];  // component V_SET value ids for bitmask universes
var l_rf_off:   i64[>..]     = [];  // per-var offset in l_rf_names/l_rf_bool (LV_REC / LV_TUP)
var l_rf_len:   i64[>..]     = [];  // per-var field count (LV_REC) or arity (LV_TUP)
var l_rf_names: i64[>..]     = [];  // V_STR field names for LV_REC
var l_rf_bool:  bool[>..]    = [];  // per-field is_bool for LV_REC / LV_TUP
var l_seq_cap:  i64[>..]     = [];  // per-var bounded capacity K for LV_SEQ
var l_seq_bool: bool[>..]    = [];  // per-var element is_bool for LV_SEQ
var l_vrange_set: i64[>..]   = [];  // per-var finite V_SET id (for --lift-gpu)
var l_vrange_lo:  i64[>..]   = [];  // per-var finite integer lo (inclusive, for --lift-gpu)
var l_vrange_hi:  i64[>..]   = [];  // per-var finite integer hi (inclusive, for --lift-gpu)
var l_vrange_has: bool[>..]  = [];  // per-var has finite int range
var l_gpu_shift:  i64[>..]   = [];  // per-var bit offset within its u64 word
var l_gpu_word:   i64[>..]   = [];  // per-var u64 word index (0..7 for StateNW, 0 for <=63b)
var l_gpu_bits:   i64[>..]   = [];  // per-var bit width
var l_gpu_elem_b: i64[>..]   = [];  // per-element bit width for LV_ARR_INT
var l_gpu_elem_lo: i64[>..]  = [];  // per-element lo for LV_ARR_INT
var l_gpu_phase:  i64        = 0;   // 0=off, 1=enabled_mask bit, 2=apply_action single-slot, 3=shared dedup emit
var l_gpu_aid:    i64        = 0;   // active action id during phase 1/2
var l_gpu_nw:     i64        = 1;   // number of u64 words (1 for <=63b, 2..8 for StateNW)
var l_gpu_tier:   i64        = 1;   // 1=Tier-A 1-bit bitmap (<=28b), 2=Tier-B Q32 (29..48b), 20=Tier-B exact u64 (49..63b), 3=Tier-C StateNW
var l_gpu_mixed:  bool       = false; // true when Tier-A uses mixed-radix product encoding
var l_gpu_space:  i64        = 0;   // exact Tier-A state-space size (<= 2^28)
var l_gpu_mr_stride: i64[>..] = []; // per-var starting mixed-radix stride
var l_gpu_mr_card:   i64[>..] = []; // per-var element cardinality for mixed-radix
var l_gpu_exact:  bool       = false; // --exact flag for >64b (fails closed to Tier-2 CPU)
var l_strs:     i64[>..]     = [];  // deduplicated V_STR / V_MVAL value ids
var l_envs:     LiftEnv[>..] = [];  // parent-linked lexical binder environments
var l_bnames:   u8[>..]      = [];  // binder Goose expression names
var l_assigned: bool[>..]    = [];  // per-var assignment tracking in lift_emit_act_seq
var l_vis_defs: bool[>..]    = [];
var l_tmp:      i64          = 0;
var l_primed:   bool         = false;

fn lift_tmp() -> i64 { l_tmp += 1; return l_tmp; }

fn lift_push_env(up: i64, nm: const u8[:], kd: i64) -> i64 {
    let id = l_envs.len;
    l_envs.push(LiftEnv { up: up, off: l_bnames.len, len: nm.len, kind: kd });
    l_bnames.append(nm);
    return id;
}

fn lift_env_at(env: i64, hops: i64) -> i64 {
    var e = env;
    var h = hops;
    while h > 0 && e >= 0 {
        e = l_envs[e].up;
        h -= 1;
    }
    return e;
}

fn lift_binder_name(env: i64, hops: i64) -> const u8[:] {
    let e = lift_env_at(env, hops);
    assert(e >= 0);
    return l_bnames[l_envs[e].off..l_envs[e].off + l_envs[e].len];
}

fn lift_same_mask_univ(a: i64, b: i64) -> bool {
    if a < 0 || a >= nv || b < 0 || b >= nv { return false; }
    if l_vk[a] != LV_MASK || l_vk[b] != LV_MASK { return false; }
    if l_vt_len[a] <= 0 || l_vt_len[a] != l_vt_len[b] { return false; }
    for i in 0..l_vt_len[a] {
        if l_vt_doms[l_vt_off[a] + i] != l_vt_doms[l_vt_off[b] + i] { return false; }
    }
    return true;
}

// Computes the bitmask of `u` elements inside 1D mask universe `univ`.
fn lift_mask_allowed_bits(u: i64, univ: i64) -> u64 {
    var mask: u64 = 0;
    for ui in 0..vlen(univ) {
        let ev = velem(univ, ui);
        for ji in 0..vlen(u) {
            if velem(u, ji) == ev {
                mask |= (1 as u64) << (ui as! u64);
                break;
            }
        }
    }
    return mask;
}

fn lift_str_id(v: i64) -> i64 {
    for i in 0..l_strs.len { if l_strs[i] == v { return i; } }
    l_strs.push(v);
    return l_strs.len - 1;
}

fn lift_append_san_ident(out: u8[>..]&, s: const u8[:]) {
    if s.len == 0 { out.append("X"); return; }
    for i in 0..s.len {
        let ch = s[i];
        if is_id_char(ch) { out.push(ch); } else { out.push('_'); }
    }
}

fn lift_append_str_const(out: u8[>..]&, v: i64) {
    let sid = lift_str_id(v);
    out.append("S_");
    let raw = vstr(v);
    lift_append_san_ident(out, raw);
    format(out, "_", sid);
}

// Checks if `dom` (a V_SET) is a contiguous integer range `lo..lo+n-1`; returns `(is_contig, lo)`.
fn lift_dom_contig(dom: i64) -> bool, i64 {
    let n = vlen(dom);
    if n <= 0 { return false, 0; }
    if vk(velem(dom, 0)) != V_INT { return false, 0; }
    let lo = vint(velem(dom, 0));
    for i in 1..n {
        let e = velem(dom, i);
        if vk(e) != V_INT || vint(e) != lo + i { return false, 0; }
    }
    return true, lo;
}

fn lift_set_is_bool(s: i64) -> bool {
    if vk(s) != V_SET || vlen(s) == 0 { return false; }
    for i in 0..vlen(s) { if vk(velem(s, i)) != V_BOOL { return false; } }
    return true;
}

fn lift_emit_val_const(out: u8[>..]&, v: i64) {
    let kd = vk(v);
    if kd == V_BOOL { out.append(if v == v_true { "true" } else { "false" }); return; }
    if kd == V_INT {
        let iv = vint(v);
        if iv == TLA_I64_MIN { out.append("(-9223372036854775807 - 1)"); }
        else if iv < 0 { format(out, "(", iv, ")"); }
        else { format(out, iv); }
        return;
    }
    if kd == V_STR || kd == V_MVAL { lift_append_str_const(out, v); return; }
    if kd == V_SET && vlen(v) == 0 { out.append("0"); return; }
    fail(0, "--lift: unsupported constant value");
}

// Emits an index expression `0..vlen(dom)-1` mapping Goose `i64` expression `kexpr` into `dom`.
fn lift_emit_dom_index_str(out: u8[>..]&, dom: i64, kexpr: const u8[:]) {
    let contig, lo = lift_dom_contig(dom);
    if contig {
        if lo == 0 { format(out, "(", kexpr, ")"); }
        else { format(out, "((", kexpr, ") - ", lo, ")"); }
        return;
    }
    out.append("(match ");
    out.append(kexpr);
    out.append(" { ");
    for i in 0..vlen(dom) {
        lift_emit_val_const(out, velem(dom, i));
        format(out, " => ", i, ", ");
    }
    out.append("_ => -1 })");
}

fn lift_strip(n: i64) -> i64 {
    var t = n;
    loop {
        if nodes[t].k == N_SUBST { t = nodes[t].a; }
        else if nodes[t].k == N_DEF { t = defs[nodes[t].a].body; }
        else { break; }
    }
    return t;
}

fn lift_rec_find_field(v: i64, fname: i64) -> i64 {
    let off = l_rf_off[v];
    for i in 0..l_rf_len[v] {
        if l_rf_names[off + i] == fname { return i; }
    }
    return -1;
}

fn lift_field_text(fnm: i64) -> const u8[:] {
    return vstr(fnm);
}

fn lift_var_pfx(primed_v: bool) -> const u8[:] {
    if l_gpu_mode { return if primed_v { "nxt_" } else { "cur_" }; }
    return if primed_v { "nxt." } else { "cur." };
}

fn lift_emit_seq_zero_tail(out: u8[>..]&, v: i64) {
    let vnm = name_text(var_names[v]);
    let cap = l_seq_cap[v];
    let zval = if l_seq_bool[v] { "false" } else { "0" };
    let zi = lift_tmp();
    format(out, "for _zi", zi, " in nxt.", vnm, ".len..", cap, " { nxt.", vnm, ".data[_zi", zi, "] = ", zval, "; }\n");
}

// Order-independent check: returns `(true, min_val)` iff `dom` (distinct V_SET) is the exact integer range `min..min+n-1`.
fn lift_set_int_range(dom: i64) -> bool, i64 {
    let n = vlen(dom);
    if n <= 0 { return false, 0; }
    if vk(velem(dom, 0)) != V_INT { return false, 0; }
    var mn = vint(velem(dom, 0));
    var mx = mn;
    for i in 1..n {
        let e = velem(dom, i);
        if vk(e) != V_INT { return false, 0; }
        let v = vint(e);
        if v < mn { mn = v; }
        if v > mx { mx = v; }
    }
    if ((mx as! u64) - (mn as! u64)) != ((n - 1) as! u64) { return false, 0; }
    return true, mn;
}

// Josh Vera #82/#87 fix: ALWAYS union finite domain sets (never shrink `TypeOK` `0..10` to `Init` `0..1`
// or drop `{9}` from `(1..3) \cup {9}`!). Contiguous range optimization applies iff the FULL union is contiguous.
fn lift_record_vrange_set(v: i64, sv: i64) {
    if vk(sv) != V_SET || vlen(sv) <= 0 { return; }
    let u = if l_vrange_set[v] < 0 { sv } else { set_op(l_vrange_set[v], sv, 0) };
    l_vrange_set[v] = u;
    let contig, lo = lift_set_int_range(u);
    if contig {
        l_vrange_lo[v] = lo;
        l_vrange_hi[v] = lo + vlen(u) - 1;
        l_vrange_has[v] = true;
    } else {
        l_vrange_has[v] = false;
    }
}

// Scans `Init` and `TypeOK` / `invariants` to infer concrete Goose types for every variable.
recursive fn lift_scan_init(n: i64) {
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_AND || nd.k == N_OR { for i in 0..nd.n { lift_scan_init(kid(t, i)); } return; }
    if nd.k == N_EXISTS { lift_scan_init(nd.a); return; }
    if nd.k == N_EQ || nd.k == N_IN {
        let v = var_of(nd.a);
        if v < 0 || v >= nv { return; }
        let rhs = lift_strip(nd.b);
        if nd.k == N_EQ && nodes[rhs].k == N_REC && nodes[rhs].n > 0 {
            if l_vk[v] != LV_REC {
                l_vk[v] = LV_REC;
                l_rf_off[v] = l_rf_names.len;
                l_rf_len[v] = nodes[rhs].n;
                for fi in 0..nodes[rhs].n {
                    let f = kid(rhs, fi);
                    l_rf_names.push(nodes[f].a);
                    let fb = lift_strip(nodes[f].b);
                    let is_b = (nodes[fb].k == N_CONSTV || nodes[fb].k == N_NUM) && vk(nodes[fb].a) == V_BOOL;
                    l_rf_bool.push(is_b);
                }
            }
        } else if nd.k == N_EQ && nodes[rhs].k == N_TUPLE {
            if nodes[rhs].n == 0 {
                l_vk[v] = LV_SEQ;
            } else if l_vk[v] != LV_SEQ && l_vk[v] != LV_TUP {
                l_vk[v] = LV_TUP;
                l_rf_off[v] = l_rf_bool.len;
                l_rf_len[v] = nodes[rhs].n;
                for fi in 0..nodes[rhs].n {
                    let fe = lift_strip(kid(rhs, fi));
                    let is_b = (nodes[fe].k == N_CONSTV || nodes[fe].k == N_NUM) && vk(nodes[fe].a) == V_BOOL;
                    l_rf_names.push(0);
                    l_rf_bool.push(is_b);
                }
            }
        } else if nd.k == N_EQ && (nodes[rhs].k == N_CONSTV || nodes[rhs].k == N_NUM) {
            let cv = nodes[rhs].a;
            if vk(cv) == V_BOOL { l_vk[v] = LV_BOOL; }
            else if vk(cv) == V_INT || vk(cv) == V_STR || vk(cv) == V_MVAL { l_vk[v] = LV_INT; }
            else if vk(cv) == V_SET && vlen(cv) == 0 { l_vk[v] = LV_MASK; }
            else if vk(cv) == V_FUN && vlen(cv) == 0 { l_vk[v] = LV_SEQ; }
            else if vk(cv) == V_FUN && vlen(cv) > 0 {
                let npairs = vlen(cv) / 2;
                var all_str = true;
                for i in 0..npairs {
                    if vk(velem(cv, 2 * i)) != V_STR { all_str = false; break; }
                }
                if all_str && l_vk[v] != LV_REC {
                    l_vk[v] = LV_REC;
                    l_rf_off[v] = l_rf_names.len;
                    l_rf_len[v] = npairs;
                    for i in 0..npairs {
                        l_rf_names.push(velem(cv, 2 * i));
                        l_rf_bool.push(vk(velem(cv, 2 * i + 1)) == V_BOOL);
                    }
                } else if !all_str {
                    let mark = tmp.len;
                    var all_bool = true;
                    for i in 0..npairs {
                        tmp.push(velem(cv, 2 * i));
                        if vk(velem(cv, 2 * i + 1)) != V_BOOL { all_bool = false; }
                    }
                    let dset = mk_set(mark);
                    l_vk[v] = if all_bool { LV_ARR_BOOL } else { LV_ARR_INT };
                    l_vdom[v] = dset;
                }
            }
        } else if nd.k == N_EQ && nodes[rhs].k == N_FUNC && nodes[rhs].n == 1 {
            let b = kid(rhs, 0);
            if is_static(nodes[b].b, -1) && !infinite_set(nodes[b].b) {
                let dset = fold(nodes[b].b, -1);
                if vk(dset) == V_SET && vlen(dset) > 0 {
                    let body = lift_strip(nodes[rhs].a);
                    let is_b = (nodes[body].k == N_CONSTV || nodes[body].k == N_NUM) && vk(nodes[body].a) == V_BOOL;
                    l_vk[v] = if is_b { LV_ARR_BOOL } else { LV_ARR_INT };
                    l_vdom[v] = dset;
                }
            }
        } else if nd.k == N_EQ && nodes[rhs].k == N_SETENUM && nodes[rhs].n == 0 {
            l_vk[v] = LV_MASK;
        } else if nd.k == N_IN && is_static(rhs, -1) && !infinite_set(rhs) {
            let sv = fold(rhs, -1);
            if lift_set_is_bool(sv) { l_vk[v] = LV_BOOL; }
        }
    }
}

// Scans invariants & Next for `Len(v) <= K` / `Len(v) < K` sequence bounds and `Append`/`Tail` usage.
recursive fn lift_scan_seq_bounds(n: i64, depth: i64) {
    if depth <= 0 || n < 0 || n >= nodes.len { return; }
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_BUILTIN && (nd.a == B_APPEND || nd.a == B_TAIL || nd.a == B_HEAD || nd.a == B_SUBSEQ) {
        let v = var_of(lift_strip(kid(t, 0)));
        if v >= 0 && v < nv && (l_vk[v] == LV_INT || l_vk[v] == LV_TUP || l_vk[v] == LV_SEQ) {
            l_vk[v] = LV_SEQ;
        }
    }
    if (nd.k == N_LE || nd.k == N_LT) {
        let lhs = lift_strip(nd.a);
        let rhs = lift_strip(nd.b);
        if nodes[lhs].k == N_BUILTIN && nodes[lhs].a == B_LEN && is_static(rhs, -1) && !infinite_set(rhs) {
            let v = var_of(lift_strip(kid(lhs, 0)));
            let kv = fold(rhs, -1);
            if v >= 0 && v < nv && vk(kv) == V_INT {
                let bound = vint(kv);
                if bound > 0 && bound <= 256 && (l_seq_cap[v] == 0 || bound > l_seq_cap[v]) {
                    l_seq_cap[v] = bound;
                }
            }
        }
    }
    if nd.k == N_DEF { lift_scan_seq_bounds(defs[nd.a].body, depth - 1); return; }
    if nd.k == N_APPLY {
        for i in 0..nd.n { lift_scan_seq_bounds(kid(t, i), depth - 1); }
        lift_scan_seq_bounds(defs[nd.a].body, depth - 1);
        return;
    }
    if nd.k != N_LAMBDA && nd.k != N_LETDEF && !(nd.k == N_BINDER && nd.c == 1) {
        for i in 0..nd.n { lift_scan_seq_bounds(kid(t, i), depth - 1); }
    }
    if a_ref(t) { lift_scan_seq_bounds(nd.a, depth - 1); }
    if b_ref(nd.k) { lift_scan_seq_bounds(nd.b, depth - 1); }
    if nd.k == N_IF { lift_scan_seq_bounds(nd.c, depth - 1); }
}

recursive fn lift_scan_type_inv(n: i64) {
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_AND { for i in 0..nd.n { lift_scan_type_inv(kid(t, i)); } return; }
    if nd.k == N_IN {
        let v = var_of(nd.a);
        if v >= 0 && v < nv {
            let rhs = lift_strip(nd.b);
            if nodes[rhs].k == N_SEQSET {
                l_vk[v] = LV_SEQ;
                let dom_n = lift_strip(nodes[rhs].a);
                if is_static(dom_n, -1) && !infinite_set(dom_n) {
                    l_seq_bool[v] = lift_set_is_bool(fold(dom_n, -1));
                }
            } else if nodes[rhs].k == N_RECSET && nodes[rhs].n > 0 {
                if l_vk[v] != LV_REC {
                    l_vk[v] = LV_REC;
                    l_rf_off[v] = l_rf_names.len;
                    l_rf_len[v] = nodes[rhs].n;
                    for fi in 0..nodes[rhs].n {
                        let f = kid(rhs, fi);
                        l_rf_names.push(nodes[f].a);
                        let fs = lift_strip(nodes[f].b);
                        let is_b = is_static(fs, -1) && !infinite_set(fs) && lift_set_is_bool(fold(fs, -1));
                        l_rf_bool.push(is_b);
                    }
                }
            } else if nodes[rhs].k == N_CROSS && nodes[rhs].n > 0 && l_vk[v] != LV_SEQ {
                if l_vk[v] != LV_TUP {
                    l_vk[v] = LV_TUP;
                    l_rf_off[v] = l_rf_bool.len;
                    l_rf_len[v] = nodes[rhs].n;
                    for fi in 0..nodes[rhs].n {
                        let fs = lift_strip(kid(rhs, fi));
                        let is_b = is_static(fs, -1) && !infinite_set(fs) && lift_set_is_bool(fold(fs, -1));
                        l_rf_names.push(0);
                        l_rf_bool.push(is_b);
                    }
                }
            } else if nodes[rhs].k == N_FUNCSET && is_static(nodes[rhs].a, -1) && !infinite_set(nodes[rhs].a) {
                let dset = fold(nodes[rhs].a, -1);
                if vk(dset) == V_SET && vlen(dset) > 0 {
                    var is_b = false;
                    if is_static(nodes[rhs].b, -1) && !infinite_set(nodes[rhs].b) {
                        let rset = fold(nodes[rhs].b, -1);
                        is_b = lift_set_is_bool(rset);
                        if !is_b { l_vcodom[v] = rset; }
                    }
                    if l_vdom[v] < 0 {
                        l_vk[v] = if is_b { LV_ARR_BOOL } else { LV_ARR_INT };
                        l_vdom[v] = dset;
                    }
                }
            } else if nodes[rhs].k == N_SUBSET && l_vt_len[v] == 0 && is_static(nodes[rhs].a, -1) && !infinite_set(nodes[rhs].a) {
                let u = fold(nodes[rhs].a, -1);
                if vk(u) == V_SET && vlen(u) > 0 && vlen(u) <= 64 {
                    l_vk[v] = LV_MASK;
                    l_vt_off[v] = l_vt_doms.len;
                    l_vt_len[v] = 1;
                    l_vt_doms.push(u);
                }
            } else if is_static(rhs, -1) && !infinite_set(rhs) {
                let sv = fold(rhs, -1);
                if l_vk[v] == LV_INT && l_vdom[v] < 0 && l_vt_len[v] == 0 && lift_set_is_bool(sv) {
                    l_vk[v] = LV_BOOL;
                } else {
                    lift_record_vrange_set(v, sv);
                }
            }
        }
        return;
    }
    if nd.k == N_SUBEQ {
        let v = var_of(nd.a);
        if v >= 0 && v < nv && l_vt_len[v] == 0 && is_static(nd.b, -1) && !infinite_set(nd.b) {
            let u = fold(nd.b, -1);
            if vk(u) == V_SET && vlen(u) > 0 && vlen(u) <= 64 {
                l_vk[v] = LV_MASK;
                l_vt_off[v] = l_vt_doms.len;
                l_vt_len[v] = 1;
                l_vt_doms.push(u);
            }
        }
        return;
    }
    // `\A ev \in s : ev[1] \in D1 /\ ev[2] \in D2 /\ ...` infers tuple bitmask universe!
    if nd.k == N_FORALL && nd.n == 1 {
        let b = kid(t, 0);
        if nodes[b].c != 0 { return; }
        let v = var_of(nodes[b].b);
        if v >= 0 && v < nv && l_vk[v] == LV_MASK && l_vt_len[v] == 0 {
            var comps: i64[>..] = [];
            comps.resize(8, -1);
            var max_c: i64 = 0;
            let body = lift_strip(nd.a);
            if nodes[body].k == N_AND {
                for ci in 0..nodes[body].n {
                    let cj = lift_strip(kid(body, ci));
                    if nodes[cj].k == N_IN {
                        let lhs = lift_strip(nodes[cj].a);
                        if nodes[lhs].k == N_INDEX && nodes[lift_strip(nodes[lhs].a)].k == N_BOUND &&
                           nodes[lift_strip(nodes[lhs].a)].b == 0 && (nodes[lift_strip(nodes[lhs].b)].k == N_CONSTV || nodes[lift_strip(nodes[lhs].b)].k == N_NUM) {
                            let kv = nodes[lift_strip(nodes[lhs].b)].a;
                            if vk(kv) == V_INT {
                                let idx = vint(kv);
                                if idx >= 1 && idx <= 8 && is_static(nodes[cj].b, -1) && !infinite_set(nodes[cj].b) {
                                    let dset = fold(nodes[cj].b, -1);
                                    if vk(dset) == V_SET && vlen(dset) > 0 {
                                        comps[idx - 1] = dset;
                                        if idx > max_c { max_c = idx; }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if max_c > 0 {
                var prod: i64 = 1;
                var all_ok = true;
                for ci in 0..max_c {
                    if comps[ci] < 0 { all_ok = false; break; }
                    prod *= vlen(comps[ci]);
                }
                if all_ok && prod <= 64 {
                    l_vt_off[v] = l_vt_doms.len;
                    l_vt_len[v] = max_c;
                    for ci in 0..max_c { l_vt_doms.push(comps[ci]); }
                }
            }
        }
    }
}

// Pre-scans the entire AST to register all string constants so they can be emitted at top of file.
recursive fn lift_collect_strs(n: i64) {
    if n < 0 || n >= nodes.len { return; }
    let nd = nodes[n];
    if nd.k == N_CONSTV || nd.k == N_NUM {
        let cv = nd.a;
        let kd = vk(cv);
        if kd == V_STR || kd == V_MVAL { let _ = lift_str_id(cv); }
        else if kd == V_SET || kd == V_FUN {
            for i in 0..vlen(cv) {
                let e = velem(cv, i);
                if vk(e) == V_STR || vk(e) == V_MVAL { let _ = lift_str_id(e); }
            }
        }
        return;
    }
    if nd.k == N_SUBST { lift_collect_strs(nd.a); return; }
    if nd.k == N_DEF {
        if nd.a >= 0 && nd.a < l_vis_defs.len && !l_vis_defs[nd.a] {
            l_vis_defs[nd.a] = true;
            lift_collect_strs(defs[nd.a].body);
        }
        return;
    }
    if nd.k == N_APPLY {
        for i in 0..nd.n { lift_collect_strs(kid(n, i)); }
        if nd.a >= 0 && nd.a < l_vis_defs.len && !l_vis_defs[nd.a] {
            l_vis_defs[nd.a] = true;
            lift_collect_strs(defs[nd.a].body);
        }
        return;
    }
    if nd.k != N_LAMBDA && nd.k != N_LETDEF && !(nd.k == N_BINDER && nd.c == 1) {
        for i in 0..nd.n { lift_collect_strs(kid(n, i)); }
    }
    if a_ref(n) { lift_collect_strs(nd.a); }
    if b_ref(nd.k) { lift_collect_strs(nd.b); }
    if nd.k == N_IF { lift_collect_strs(nd.c); }
}

// Emits `bit_<var>(c0, ...)` call for a tuple/scalar element of mask variable `v`.
recursive fn lift_emit_mask_bit(out: u8[>..]&, v: i64, elem_n: i64, env: i64) {
    let t = lift_strip(elem_n);
    let nd = nodes[t];
    let arity = l_vt_len[v];
    format(out, "bit_", name_text(var_names[v]), "(");
    if arity > 1 && nd.k == N_TUPLE && nd.n == arity {
        for i in 0..arity {
            if i > 0 { out.append(", "); }
            lift_emit_expr(out, kid(t, i), env);
        }
    } else if arity == 1 {
        lift_emit_expr(out, t, env);
    } else {
        fail(nd.line, "--lift: mask element does not match bitmask arity");
    }
    out.push(')');
}

fn lift_emit_for_dom(out: u8[>..]&, bvar: const u8[:], dom: i64) {
    if vlen(dom) == 0 {
        format(out, "for ", bvar, " in 0..0 {\n");
        return;
    }
    let contig, lo = lift_set_int_range(dom);
    if contig {
        format(out, "for ", bvar, " in ", lo, "..", lo + vlen(dom), " {\n");
        return;
    }
    let arr_t = lift_tmp();
    let ety = if lift_set_is_bool(dom) { "bool" } else { "i64" };
    format(out, "let _d", arr_t, ": ", ety, "[", vlen(dom), "] = [");
    for i in 0..vlen(dom) {
        if i > 0 { out.append(", "); }
        lift_emit_val_const(out, velem(dom, i));
    }
    format(out, "];\nfor ", bvar, " in _d", arr_t, " {\n");
}

// Emits a multi-binder quantifier (`\A` or `\E`) as a block expression returning `bool`.
recursive fn lift_emit_quant(out: u8[>..]&, qn: i64, is_all: bool, env: i64, divmod_only: bool = false) {
    let nd = nodes[qn];
    let rv = lift_tmp();
    if divmod_only {
        format(out, "(if true { var _q", rv, " = true; var _qdone", rv, " = false;\n");
    } else {
        format(out, "(if true { var _q", rv, " = ", if is_all { "true" } else { "false" }, ";\n");
    }
    var is_loop: bool[32] = [false; 32];
    var n_closes: i64 = 0;
    var cur_env = env;
    for i in 0..nd.n {
        let b = kid(qn, i);
        if nodes[b].c == 1 { fail(nodes[b].line, "--lift: tuple binders not supported"); }
        let dom_n = lift_strip(nodes[b].b);
        let mv = var_of(dom_n);
        if mv >= 0 && mv < nv && l_vk[mv] == LV_MASK && l_vt_len[mv] > 0 {
            let arity = l_vt_len[mv];
            let pfx_id = lift_tmp();
            for ci in 0..arity {
                {
                    let cname = str("_b", pfx_id, "_", ci);
                    lift_emit_for_dom(out, cname[..], l_vt_doms[l_vt_off[mv] + ci]);
                }
                if n_closes < 32 { is_loop[n_closes] = true; }
                n_closes += 1;
            }
            let bt = lift_tmp();
            format(out, "let _bt", bt, " = bit_", name_text(var_names[mv]), "(");
            for ci in 0..arity {
                if ci > 0 { out.append(", "); }
                format(out, "_b", pfx_id, "_", ci);
            }
            format(out, ");\nif _bt", bt, " < 64 && (((", lift_var_pfx(l_primed),
                   name_text(var_names[mv]), " >> _bt", bt, ") & 1) != 0) {\n");
            if n_closes < 32 { is_loop[n_closes] = false; }
            n_closes += 1;
            if arity == 1 {
                let b0 = str("_b", pfx_id, "_0");
                cur_env = lift_push_env(cur_env, b0[..], if lift_set_is_bool(l_vt_doms[l_vt_off[mv]]) { 1 } else { 0 });
            } else {
                let pfx = str("_b", pfx_id);
                cur_env = lift_push_env(cur_env, pfx[..], 2);
            }
        } else if is_static(dom_n, -1) && !infinite_set(dom_n) {
            let dset = fold(dom_n, -1);
            if vk(dset) != V_SET { fail(nodes[b].line, "--lift: quantifier domain must be a set"); }
            let bid = lift_tmp();
            {
                let bn = str("_b", bid);
                lift_emit_for_dom(out, bn[..], dset);
                cur_env = lift_push_env(cur_env, bn[..], if lift_set_is_bool(dset) { 1 } else { 0 });
            }
            if n_closes < 32 { is_loop[n_closes] = true; }
            n_closes += 1;
        } else {
            fail(nodes[b].line, "--lift: unsupported dynamic quantifier domain");
        }
    }
    if divmod_only {
        out.append("if !(");
        lift_emit_divmod_ok(out, nd.a, cur_env);
        format(out, ") { _q", rv, " = false; _qdone", rv, " = true; break; }\n");
        if is_all {
            out.append("if !(");
            lift_emit_expr(out, nd.a, cur_env);
            format(out, ") { _qdone", rv, " = true; break; }\n");
        } else {
            out.append("if (");
            lift_emit_expr(out, nd.a, cur_env);
            format(out, ") { _qdone", rv, " = true; break; }\n");
        }
    } else if is_all {
        out.append("if !(");
        lift_emit_expr(out, nd.a, cur_env);
        format(out, ") { _q", rv, " = false; break; }\n");
    } else {
        out.append("if (");
        lift_emit_expr(out, nd.a, cur_env);
        format(out, ") { _q", rv, " = true; break; }\n");
    }
    var ci = n_closes - 1;
    while ci >= 0 {
        out.append("}\n");
        if ci > 0 && ci - 1 < 32 && is_loop[ci - 1] {
            if divmod_only { format(out, "if _qdone", rv, " { break; }\n"); }
            else if is_all { format(out, "if !_q", rv, " { break; }\n"); }
            else { format(out, "if _q", rv, " { break; }\n"); }
        }
        ci -= 1;
    }
    format(out, "_q", rv, " } else { false })");
}

recursive fn lift_emit_expr(out: u8[>..]&, n: i64, env: i64) {
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_CONSTV || nd.k == N_NUM { lift_emit_val_const(out, nd.a); return; }
    if nd.k == N_VAR {
        if l_gpu_mode && (l_vk[nd.a] == LV_ARR_BOOL || l_vk[nd.a] == LV_ARR_INT) {
            fail(nd.line, "--lift-gpu: bare array variable reference not supported");
        }
        format(out, lift_var_pfx(l_primed), name_text(var_names[nd.a]));
        return;
    }
    if nd.k == N_PRIME {
        let saved = l_primed;
        l_primed = true;
        lift_emit_expr(out, nd.a, env);
        l_primed = saved;
        return;
    }
    if nd.k == N_BOUND || nd.k == N_AT {
        out.append(lift_binder_name(env, nd.b));
        return;
    }
    if nd.k == N_NOT { out.append("!("); lift_emit_expr(out, nd.a, env); out.push(')'); return; }
    if nd.k == N_AND {
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(" && "); }
            lift_emit_expr(out, kid(t, i), env);
        }
        out.push(')');
        return;
    }
    if nd.k == N_OR {
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(" || "); }
            lift_emit_expr(out, kid(t, i), env);
        }
        out.push(')');
        return;
    }
    if nd.k == N_IMPLIES {
        out.append("(!(");
        lift_emit_expr(out, nd.a, env);
        out.append(") || (");
        lift_emit_expr(out, nd.b, env);
        out.append("))");
        return;
    }
    if nd.k == N_EQUIV {
        out.append("((");
        lift_emit_expr(out, nd.a, env);
        out.append(") == (");
        lift_emit_expr(out, nd.b, env);
        out.append("))");
        return;
    }
    if nd.k == N_EQ || nd.k == N_NEQ || nd.k == N_LT || nd.k == N_LE || nd.k == N_GT || nd.k == N_GE ||
       nd.k == N_PLUS || nd.k == N_MINUS || nd.k == N_STAR {
        if nd.k == N_EQ || nd.k == N_NEQ {
            let la = lift_strip(nd.a);
            let lb = lift_strip(nd.b);
            let va = var_of(la);
            let vb = var_of(lb);
            let lb_empty_seq = (nodes[lb].k == N_TUPLE && nodes[lb].n == 0) || (nodes[lb].k == N_CONSTV && vk(nodes[lb].a) == V_FUN && vlen(nodes[lb].a) == 0);
            let la_empty_seq = (nodes[la].k == N_TUPLE && nodes[la].n == 0) || (nodes[la].k == N_CONSTV && vk(nodes[la].a) == V_FUN && vlen(nodes[la].a) == 0);
            if va >= 0 && va < nv && l_vk[va] == LV_SEQ && lb_empty_seq {
                format(out, "(", lift_var_pfx(l_primed), name_text(var_names[va]), ".len", if nd.k == N_EQ { " == 0)" } else { " != 0)" });
                return;
            }
            if vb >= 0 && vb < nv && l_vk[vb] == LV_SEQ && la_empty_seq {
                format(out, "(", lift_var_pfx(l_primed), name_text(var_names[vb]), ".len", if nd.k == N_EQ { " == 0)" } else { " != 0)" });
                return;
            }
            if l_gpu_mode {
                var pa = l_primed; var na = la;
                if nodes[na].k == N_PRIME { pa = true; na = lift_strip(nodes[na].a); }
                var pb = l_primed; var nb = lb;
                if nodes[nb].k == N_PRIME { pb = true; nb = lift_strip(nodes[nb].a); }
                let ava = var_of(na); let avb = var_of(nb);
                if ava >= 0 && avb >= 0 && (l_vk[ava] == LV_ARR_BOOL || l_vk[ava] == LV_ARR_INT) &&
                   l_vk[ava] == l_vk[avb] && l_vdom[ava] == l_vdom[avb] {
                    let an = vlen(l_vdom[ava]);
                    if nd.k == N_NEQ { out.append("!"); }
                    out.push('(');
                    for ai in 0..an {
                        if ai > 0 { out.append(" && "); }
                        format(out, "(", lift_var_pfx(pa), name_text(var_names[ava]), "_", ai, " == ",
                               lift_var_pfx(pb), name_text(var_names[avb]), "_", ai, ")");
                    }
                    if an == 0 { out.append("true"); }
                    out.push(')');
                    return;
                }
            }
        }
        // Josh Vera #81 fix: emit checked `tla_add`/`tla_sub`/`tla_mul` on `--lift` CPU (never silent 64-bit wrap!).
        if !l_gpu_mode && (nd.k == N_PLUS || nd.k == N_MINUS || nd.k == N_STAR) {
            out.append(if nd.k == N_PLUS { "tla_add(" } else if nd.k == N_MINUS { "tla_sub(" } else { "tla_mul(" });
            lift_emit_expr(out, nd.a, env);
            out.append(", ");
            lift_emit_expr(out, nd.b, env);
            out.push(')');
            return;
        }
        let op = if nd.k == N_EQ { " == " } else if nd.k == N_NEQ { " != " }
                 else if nd.k == N_LT { " < " } else if nd.k == N_LE { " <= " }
                 else if nd.k == N_GT { " > " } else if nd.k == N_GE { " >= " }
                 else if nd.k == N_PLUS { " + " } else if nd.k == N_MINUS { " - " } else { " * " };
        out.append("((");
        lift_emit_expr(out, nd.a, env);
        out.append(")");
        out.append(op);
        out.append("(");
        lift_emit_expr(out, nd.b, env);
        out.append("))");
        return;
    }
    if nd.k == N_DIV || nd.k == N_MOD {
        if nd.k == N_DIV && nd.c == 1 {
            fail(nd.line, "real division '/' is unsupported for discrete integer lifting; use '\\div' for integer floor division");
        }
        out.append(if nd.k == N_DIV { "tla_div(" } else { "tla_mod(" });
        lift_emit_expr(out, nd.a, env);
        out.append(", ");
        lift_emit_expr(out, nd.b, env);
        out.push(')');
        return;
    }
    if nd.k == N_IF {
        out.append("(if ");
        lift_emit_expr(out, nd.a, env);
        out.append(" { ");
        lift_emit_expr(out, nd.b, env);
        out.append(" } else { ");
        lift_emit_expr(out, nd.c, env);
        out.append(" })");
        return;
    }
    if nd.k == N_CASE {
        var n_open: i64 = 0;
        var has_other = false;
        for i in 0..nd.n {
            let arm = kid(t, i);
            if nodes[arm].a < 0 {
                has_other = true;
                lift_emit_expr(out, nodes[arm].b, env);
                break;
            }
            out.append("(if ");
            lift_emit_expr(out, nodes[arm].a, env);
            out.append(" { ");
            lift_emit_expr(out, nodes[arm].b, env);
            out.append(" } else { ");
            n_open += 1;
        }
        if !has_other {
            if nd.n == 0 { fail(nd.line, "--lift: empty CASE expression"); }
            out.append("assert(false); ");
            lift_emit_expr(out, nodes[kid(t, 0)].b, env);
        }
        for _ in 0..n_open { out.append(" })"); }
        return;
    }
    if nd.k == N_DOTF {
        let base = lift_strip(nd.a);
        var bp = l_primed;
        var bnode = base;
        if nodes[bnode].k == N_PRIME { bp = true; bnode = lift_strip(nodes[bnode].a); }
        let v = var_of(bnode);
        if v >= 0 && v < nv && l_vk[v] == LV_REC && lift_rec_find_field(v, nd.b) >= 0 {
            format(out, lift_var_pfx(bp), name_text(var_names[v]), ".", lift_field_text(nd.b));
            return;
        }
        fail(nd.line, "--lift: unsupported field access");
    }
    if nd.k == N_BUILTIN {
        if nd.a == B_LEN {
            let a0 = lift_strip(kid(t, 0));
            var bp = l_primed;
            var bnode = a0;
            if nodes[bnode].k == N_PRIME { bp = true; bnode = lift_strip(nodes[bnode].a); }
            let v = var_of(bnode);
            if v >= 0 && v < nv && l_vk[v] == LV_SEQ {
                format(out, "(", lift_var_pfx(bp), name_text(var_names[v]), ".len as i64)");
                return;
            }
            if v >= 0 && v < nv && l_vk[v] == LV_TUP {
                format(out, l_rf_len[v]);
                return;
            }
        }
        if nd.a == B_HEAD {
            let a0 = lift_strip(kid(t, 0));
            var bp = l_primed;
            var bnode = a0;
            if nodes[bnode].k == N_PRIME { bp = true; bnode = lift_strip(nodes[bnode].a); }
            let v = var_of(bnode);
            if v >= 0 && v < nv && l_vk[v] == LV_SEQ {
                format(out, lift_var_pfx(bp), name_text(var_names[v]), ".data[0]");
                return;
            }
        }
        fail(nd.line, "--lift: unsupported builtin in expression");
    }
    if nd.k == N_INDEX {
        let base = lift_strip(nd.a);
        if nodes[base].k == N_BOUND {
            let e = lift_env_at(env, nodes[base].b);
            if e >= 0 && l_envs[e].kind == 2 && (nodes[lift_strip(nd.b)].k == N_CONSTV || nodes[lift_strip(nd.b)].k == N_NUM) {
                let kv = nodes[lift_strip(nd.b)].a;
                if vk(kv) == V_INT {
                    format(out, lift_binder_name(env, nodes[base].b), "_", vint(kv) - 1);
                    return;
                }
            }
        }
        var bp = l_primed;
        var bnode = base;
        if nodes[bnode].k == N_PRIME { bp = true; bnode = lift_strip(nodes[bnode].a); }
        let v = var_of(bnode);
        if v >= 0 && v < nv && (l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT) {
            if l_gpu_mode {
                let n = vlen(l_vdom[v]);
                let defv = if l_vk[v] == LV_ARR_BOOL { "false" } else { "0" };
                let pfx = lift_var_pfx(bp);
                let vnm = name_text(var_names[v]);
                out.append("(match (");
                lift_emit_dom_index_node(out, l_vdom[v], nd.b, env);
                out.append(") { ");
                for ai in 0..n {
                    format(out, ai, " => ", pfx, vnm, "_", ai, ", ");
                }
                format(out, "_ => ", defv, " })");
                return;
            }
            format(out, lift_var_pfx(bp), name_text(var_names[v]), "[");
            lift_emit_dom_index_node(out, l_vdom[v], nd.b, env);
            out.push(']');
            return;
        }
        if v >= 0 && v < nv && l_vk[v] == LV_TUP {
            let kn = lift_strip(nd.b);
            if (nodes[kn].k == N_CONSTV || nodes[kn].k == N_NUM) && vk(nodes[kn].a) == V_INT {
                let idx = vint(nodes[kn].a);
                if idx >= 1 && idx <= l_rf_len[v] {
                    format(out, lift_var_pfx(bp), name_text(var_names[v]), ".e", idx - 1);
                    return;
                }
            }
        }
        if v >= 0 && v < nv && l_vk[v] == LV_SEQ {
            format(out, lift_var_pfx(bp), name_text(var_names[v]), ".data[(");
            lift_emit_expr(out, nd.b, env);
            out.append(") - 1]");
            return;
        }
        fail(nd.line, "--lift: unsupported index base");
    }
    if nd.k == N_SUBEQ {
        let lv = var_of(lift_strip(nd.a));
        let rhs = lift_strip(nd.b);
        if lv >= 0 && lv < nv && l_vk[lv] == LV_MASK && l_vt_len[lv] == 1 && is_static(rhs, -1) && !infinite_set(rhs) {
            let u = fold(rhs, -1);
            let univ = l_vt_doms[l_vt_off[lv]];
            if u == univ {
                out.append("true");
                return;
            }
            let allowed = lift_mask_allowed_bits(u, univ);
            out.append("((");
            lift_emit_expr(out, nd.a, env);
            format(out, " & ~(", allowed, " as u64)) == 0)");
            return;
        }
        let rv = var_of(rhs);
        if lift_same_mask_univ(lv, rv) {
            out.append("((");
            lift_emit_expr(out, nd.a, env);
            out.append(" & ~(");
            lift_emit_expr(out, nd.b, env);
            out.append(")) == 0)");
            return;
        }
        fail(nd.line, "--lift: unsupported \\subseteq expression");
    }
    if nd.k == N_IN || nd.k == N_NOTIN {
        let neg = nd.k == N_NOTIN;
        let rhs = lift_strip(nd.b);
        if neg { out.append("!("); }
        let mv = var_of(rhs);
        if mv >= 0 && mv < nv && l_vk[mv] == LV_MASK && l_vt_len[mv] > 0 {
            let bt = lift_tmp();
            format(out, "(if true { let _bt", bt, " = ");
            lift_emit_mask_bit(out, mv, nd.a, env);
            format(out, "; _bt", bt, " < 64 && (((", lift_var_pfx(l_primed),
                   name_text(var_names[mv]), " >> _bt", bt, ") & 1) != 0) } else { false })");
        } else if nodes[rhs].k == N_SUBSET {
            let lv = var_of(lift_strip(nd.a));
            if lv >= 0 && lv < nv && l_vk[lv] == LV_MASK && l_vt_len[lv] == 1 &&
               is_static(nodes[rhs].a, -1) && !infinite_set(nodes[rhs].a) {
                let u = fold(nodes[rhs].a, -1);
                let univ = l_vt_doms[l_vt_off[lv]];
                if u == univ {
                    out.append("true");
                } else {
                    let allowed = lift_mask_allowed_bits(u, univ);
                    out.append("((");
                    lift_emit_expr(out, nd.a, env);
                    format(out, " & ~(", allowed, " as u64)) == 0)");
                }
            } else {
                fail(nd.line, "--lift: unsupported SUBSET membership expression");
            }
        } else if nodes[rhs].k == N_NAT {
            out.append("((");
            lift_emit_expr(out, nd.a, env);
            out.append(") >= 0)");
        } else if nodes[rhs].k == N_INTSET {
            out.append("true");
        } else if nodes[rhs].k == N_FUNCSET && is_static(nodes[rhs].a, -1) && !infinite_set(nodes[rhs].a) {
            let av = var_of(nd.a);
            let fdom = fold(nodes[rhs].a, -1);
            if av < 0 || av >= nv || (l_vk[av] != LV_ARR_BOOL && l_vk[av] != LV_ARR_INT) || fdom != l_vdom[av] {
                fail(nd.line, "--lift: unsupported function-set membership");
            }
            let rnode = lift_strip(nodes[rhs].b);
            let dlen = vlen(l_vdom[av]);
            if nodes[rnode].k == N_NAT && l_vk[av] == LV_ARR_INT {
                if l_gpu_mode {
                    let pfx = lift_var_pfx(l_primed);
                    let vnm = name_text(var_names[av]);
                    out.push('(');
                    for ai in 0..dlen {
                        if ai > 0 { out.append(" && "); }
                        format(out, "(", pfx, vnm, "_", ai, " >= 0)");
                    }
                    out.push(')');
                } else {
                    let rv = lift_tmp();
                    format(out, "(if true { var _ok", rv, " = true; for _i", rv, " in 0..", dlen, " { if ",
                           lift_var_pfx(l_primed), name_text(var_names[av]), "[_i", rv,
                           "] < 0 { _ok", rv, " = false; break; } } _ok", rv, " } else { false })");
                }
            } else if nodes[rnode].k == N_INTSET && l_vk[av] == LV_ARR_INT {
                out.append("true");
            } else if is_static(rnode, -1) && !infinite_set(rnode) {
                let rset = fold(rnode, -1);
                if vk(rset) != V_SET { fail(nd.line, "--lift: function-set codomain must be a set"); }
                if lift_set_is_bool(rset) && vlen(rset) == 2 && l_vk[av] == LV_ARR_BOOL {
                    out.append("true");
                } else if vlen(rset) == 0 {
                    out.append(if dlen == 0 { "true" } else { "false" });
                } else if l_gpu_mode {
                    let contig, lo = lift_set_int_range(rset);
                    let pfx = lift_var_pfx(l_primed);
                    let vnm = name_text(var_names[av]);
                    out.push('(');
                    for ai in 0..dlen {
                        if ai > 0 { out.append(" && "); }
                        if contig {
                            format(out, "(", pfx, vnm, "_", ai, " >= ");
                            emit_i64_lit(out, lo);
                            format(out, " && ", pfx, vnm, "_", ai, " <= ");
                            emit_i64_lit(out, lo + vlen(rset) - 1);
                            out.push(')');
                        } else {
                            out.push('(');
                            for ri in 0..vlen(rset) {
                                if ri > 0 { out.append(" || "); }
                                format(out, pfx, vnm, "_", ai, " == ");
                                lift_emit_val_const(out, velem(rset, ri));
                            }
                            out.push(')');
                        }
                    }
                    out.push(')');
                } else {
                    let rv = lift_tmp();
                    let contig, lo = lift_set_int_range(rset);
                    format(out, "(if true { var _ok", rv, " = true; for _i", rv, " in 0..", dlen, " { let _v", rv,
                           " = ", lift_var_pfx(l_primed), name_text(var_names[av]), "[_i", rv, "]; ");
                    if contig {
                        format(out, "if _v", rv, " < ", lo, " || _v", rv, " >= ", lo + vlen(rset), " { _ok", rv, " = false; break; } ");
                    } else {
                        out.append("if !(");
                        for ri in 0..vlen(rset) {
                            if ri > 0 { out.append(" || "); }
                            format(out, "_v", rv, " == ");
                            lift_emit_val_const(out, velem(rset, ri));
                        }
                        format(out, ") { _ok", rv, " = false; break; } ");
                    }
                    format(out, "} _ok", rv, " } else { false })");
                }
            } else {
                fail(nd.line, "--lift: unsupported function-set codomain");
            }
        } else if nodes[rhs].k == N_SEQSET {
            let sv = var_of(lift_strip(nd.a));
            if sv >= 0 && sv < nv && l_vk[sv] == LV_SEQ {
                let dnode = lift_strip(nodes[rhs].a);
                let rv = lift_tmp();
                let vnm = name_text(var_names[sv]);
                let pfx = lift_var_pfx(l_primed);
                if nodes[dnode].k == N_NAT {
                    format(out, "(if true { var _ok", rv, " = true; for _i", rv, " in 0..", pfx, vnm, ".len { if ", pfx, vnm, ".data[_i", rv, "] < 0 { _ok", rv, " = false; break; } } _ok", rv, " } else { false })");
                } else if nodes[dnode].k == N_INTSET {
                    out.append("true");
                } else if is_static(dnode, -1) && !infinite_set(dnode) {
                    let dset = fold(dnode, -1);
                    if lift_set_is_bool(dset) && vlen(dset) == 2 && l_seq_bool[sv] {
                        out.append("true");
                    } else {
                        let contig, lo = lift_dom_contig(dset);
                        format(out, "(if true { var _ok", rv, " = true; for _i", rv, " in 0..", pfx, vnm, ".len { let _v", rv, " = ", pfx, vnm, ".data[_i", rv, "]; ");
                        if contig {
                            format(out, "if _v", rv, " < ", lo, " || _v", rv, " >= ", lo + vlen(dset), " { _ok", rv, " = false; break; } ");
                        } else {
                            out.append("if !(");
                            for ri in 0..vlen(dset) {
                                if ri > 0 { out.append(" || "); }
                                format(out, "_v", rv, " == ");
                                lift_emit_val_const(out, velem(dset, ri));
                            }
                            format(out, ") { _ok", rv, " = false; break; } ");
                        }
                        format(out, "} _ok", rv, " } else { false })");
                    }
                } else {
                    fail(nd.line, "--lift: unsupported Seq(D) domain");
                }
            } else {
                fail(nd.line, "--lift: Seq(D) membership on non-sequence variable");
            }
        } else if nodes[rhs].k == N_RECSET {
            let rv_v = var_of(lift_strip(nd.a));
            if rv_v >= 0 && rv_v < nv && l_vk[rv_v] == LV_REC {
                let pfx = lift_var_pfx(l_primed);
                out.push('(');
                for fi in 0..nodes[rhs].n {
                    if fi > 0 { out.append(" && "); }
                    let f = kid(rhs, fi);
                    let fdom = lift_strip(nodes[f].b);
                    let fnm_id = nodes[f].a;
                    if nodes[fdom].k == N_NAT {
                        format(out, "(", pfx, name_text(var_names[rv_v]), ".", lift_field_text(fnm_id), " >= 0)");
                    } else if nodes[fdom].k == N_INTSET {
                        out.append("true");
                    } else if is_static(fdom, -1) && !infinite_set(fdom) {
                        let dset = fold(fdom, -1);
                        if lift_set_is_bool(dset) && vlen(dset) == 2 {
                            out.append("true");
                        } else {
                            let contig, lo = lift_dom_contig(dset);
                            if contig {
                                format(out, "(", pfx, name_text(var_names[rv_v]), ".", lift_field_text(fnm_id), " >= ", lo, " && ", pfx, name_text(var_names[rv_v]), ".", lift_field_text(fnm_id), " < ", lo + vlen(dset), ")");
                            } else {
                                out.push('(');
                                for di in 0..vlen(dset) {
                                    if di > 0 { out.append(" || "); }
                                    format(out, pfx, name_text(var_names[rv_v]), ".", lift_field_text(fnm_id), " == ");
                                    lift_emit_val_const(out, velem(dset, di));
                                }
                                out.push(')');
                            }
                        }
                    } else {
                        fail(nd.line, "--lift: unsupported record field domain");
                    }
                }
                out.push(')');
            } else {
                fail(nd.line, "--lift: record-set membership on non-record variable");
            }
        } else if nodes[rhs].k == N_CROSS {
            let tv_v = var_of(lift_strip(nd.a));
            if tv_v >= 0 && tv_v < nv && l_vk[tv_v] == LV_TUP && nodes[rhs].n == l_rf_len[tv_v] {
                let pfx = lift_var_pfx(l_primed);
                out.push('(');
                for fi in 0..nodes[rhs].n {
                    if fi > 0 { out.append(" && "); }
                    let fdom = lift_strip(kid(rhs, fi));
                    if nodes[fdom].k == N_NAT {
                        format(out, "(", pfx, name_text(var_names[tv_v]), ".e", fi, " >= 0)");
                    } else if nodes[fdom].k == N_INTSET {
                        out.append("true");
                    } else if is_static(fdom, -1) && !infinite_set(fdom) {
                        let dset = fold(fdom, -1);
                        if lift_set_is_bool(dset) && vlen(dset) == 2 {
                            out.append("true");
                        } else {
                            let contig, lo = lift_dom_contig(dset);
                            if contig {
                                format(out, "(", pfx, name_text(var_names[tv_v]), ".e", fi, " >= ", lo, " && ", pfx, name_text(var_names[tv_v]), ".e", fi, " < ", lo + vlen(dset), ")");
                            } else {
                                out.push('(');
                                for di in 0..vlen(dset) {
                                    if di > 0 { out.append(" || "); }
                                    format(out, pfx, name_text(var_names[tv_v]), ".e", fi, " == ");
                                    lift_emit_val_const(out, velem(dset, di));
                                }
                                out.push(')');
                            }
                        }
                    } else {
                        fail(nd.line, "--lift: unsupported tuple component domain");
                    }
                }
                out.push(')');
            } else {
                fail(nd.line, "--lift: Cartesian product membership on non-tuple variable");
            }
        } else if nodes[rhs].k == N_DOTDOT {
            let rv = lift_tmp();
            format(out, "(if true { let _x", rv, " = ");
            lift_emit_expr(out, nd.a, env);
            format(out, "; _x", rv, " >= (");
            lift_emit_expr(out, nodes[rhs].a, env);
            format(out, ") && _x", rv, " <= (");
            lift_emit_expr(out, nodes[rhs].b, env);
            out.append(") } else { false })");
        } else if is_static(rhs, -1) && !infinite_set(rhs) {
            let sv = fold(rhs, -1);
            if vk(sv) != V_SET { fail(nd.line, "--lift: RHS of \\in must be a set"); }
            if lift_set_is_bool(sv) && vlen(sv) == 2 {
                out.append("true");
            } else if vlen(sv) == 0 {
                out.append("false");
            } else {
                let contig, lo = lift_dom_contig(sv);
                let rv = lift_tmp();
                format(out, "(if true { let _x", rv, " = ");
                lift_emit_expr(out, nd.a, env);
                out.append("; ");
                if contig {
                    format(out, "_x", rv, " >= ", lo, " && _x", rv, " < ", lo + vlen(sv));
                } else {
                    for si in 0..vlen(sv) {
                        if si > 0 { out.append(" || "); }
                        format(out, "_x", rv, " == ");
                        lift_emit_val_const(out, velem(sv, si));
                    }
                }
                out.append(" } else { false })");
            }
        } else {
            fail(nd.line, "--lift: unsupported set membership expression");
        }
        if neg { out.push(')'); }
        return;
    }
    if nd.k == N_FORALL { lift_emit_quant(out, t, true, env); return; }
    if nd.k == N_EXISTS { lift_emit_quant(out, t, false, env); return; }
    if nd.k == N_CUP || nd.k == N_SETMINUS {
        let mv = var_of(lift_strip(nd.a));
        let rhs = lift_strip(nd.b);
        if mv >= 0 && mv < nv && l_vk[mv] == LV_MASK && l_vt_len[mv] > 0 && nodes[rhs].k == N_SETENUM {
            let mr = lift_tmp();
            format(out, "(if true { var _m", mr, ": u64 = ");
            lift_emit_expr(out, nd.a, env);
            out.append("; ");
            for ei in 0..nodes[rhs].n {
                let bt = lift_tmp();
                format(out, "{ let _bt", bt, " = ");
                lift_emit_mask_bit(out, mv, kid(rhs, ei), env);
                if nd.k == N_CUP {
                    format(out, "; assert(_bt", bt, " < 64); _m", mr, " |= (1 as u64) << _bt", bt, "; } ");
                } else {
                    format(out, "; if _bt", bt, " < 64 { _m", mr, " &= ~((1 as u64) << _bt", bt, "); } } ");
                }
            }
            format(out, "_m", mr, " } else { 0 })");
            return;
        }
        let rv = var_of(rhs);
        if !lift_same_mask_univ(mv, rv) {
            fail(nd.line, "--lift: set union/difference requires matching bitmask universes");
        }
        if nd.k == N_CUP {
            out.push('('); lift_emit_expr(out, nd.a, env); out.append(" | "); lift_emit_expr(out, nd.b, env); out.push(')');
        } else {
            out.push('('); lift_emit_expr(out, nd.a, env); out.append(" & ~("); lift_emit_expr(out, nd.b, env); out.append("))");
        }
        return;
    }
    if nd.k == N_APPLY {
        let d = defs[nd.a];
        if d.is_rec || inline_depth >= MAX_INLINE_DEPTH { fail(nd.line, "--lift: recursive operator not supported"); }
        let np = nd.n;
        let base_id = lift_tmp();
        l_tmp += np;
        out.append("(match 0 { _ => { ");
        for i in 0..np {
            format(out, "let _ap", base_id + i, " = ");
            lift_emit_expr(out, kid(t, i), env);
            out.append("; ");
        }
        var call_env: i64 = -1;
        for i in 0..np {
            let nm = str("_ap", base_id + i);
            call_env = lift_push_env(call_env, nm[..], 0);
        }
        inline_depth += 1;
        lift_emit_expr(out, d.body, call_env);
        inline_depth -= 1;
        out.append(" } })");
        return;
    }
    if nd.k == N_SETENUM && nd.n == 0 { out.append("0"); return; }
    fail(nd.line, "--lift: unsupported TLA+ expression");
}

// Emits an index expression `0..vlen(dom)-1` mapping AST node `key_n` into `dom` (zero-alloc, §7.8-safe).
recursive fn lift_emit_dom_index_node(out: u8[>..]&, dom: i64, key_n: i64, env: i64) {
    let contig, lo = lift_dom_contig(dom);
    if contig {
        out.push('(');
        lift_emit_expr(out, key_n, env);
        if lo != 0 { format(out, ") - ", lo); } else { out.push(')'); }
        return;
    }
    out.append("(match ");
    lift_emit_expr(out, key_n, env);
    out.append(" { ");
    for i in 0..vlen(dom) {
        lift_emit_val_const(out, velem(dom, i));
        format(out, " => ", i, ", ");
    }
    out.append("_ => -1 })");
}

// Emits a single state variable assignment (`nxt.v = rhs` or `nxt.v[idx] = ...`).
recursive fn lift_emit_assign(out: u8[>..]&, v: i64, rhs_n: i64, env: i64) {
    let rhs = lift_strip(rhs_n);
    let nd = nodes[rhs];
    let vnm = name_text(var_names[v]);
    let npfx = lift_var_pfx(true);
    if l_vk[v] == LV_REC {
        if nd.k == N_REC {
            for fi in 0..nd.n {
                let f = kid(rhs, fi);
                format(out, "nxt.", vnm, ".", lift_field_text(nodes[f].a), " = ");
                lift_emit_expr(out, nodes[f].b, env);
                out.append(";\n");
            }
            return;
        }
        if nd.k == N_CONSTV && vk(nd.a) == V_FUN {
            let cv = nd.a;
            for fi in 0..vlen(cv) / 2 {
                format(out, "nxt.", vnm, ".", lift_field_text(velem(cv, 2 * fi)), " = ");
                lift_emit_val_const(out, velem(cv, 2 * fi + 1));
                out.append(";\n");
            }
            return;
        }
        if nd.k == N_EXCEPT {
            if var_of(lift_strip(nd.a)) != v { lift_emit_assign(out, v, nd.a, env); }
            for i in 0..nd.n {
                let ex = kid(rhs, i);
                if nodes[ex].n != 1 { fail(nd.line, "--lift: multi-key record EXCEPT not supported"); }
                let kn = kid(ex, 0);
                if nodes[kn].k != N_CONSTV || vk(nodes[kn].a) != V_STR { fail(nd.line, "--lift: dynamic key in record EXCEPT"); }
                let fidx = lift_rec_find_field(v, nodes[kn].a);
                if fidx < 0 { fail(nd.line, "--lift: unknown field in record EXCEPT"); }
                let fnm_id = nodes[kn].a;
                let rv = lift_tmp();
                var at_env = env;
                {
                    let at_nm = str("nxt.", vnm, ".", lift_field_text(fnm_id));
                    at_env = lift_push_env(env, at_nm[..], if l_rf_bool[l_rf_off[v] + fidx] { 1 } else { 0 });
                }
                format(out, "{ let _nv", rv, " = ");
                lift_emit_expr(out, nodes[ex].b, at_env);
                format(out, "; nxt.", vnm, ".", lift_field_text(fnm_id), " = _nv", rv, "; }\n");
            }
            return;
        }
        format(out, "nxt.", vnm, " = ");
        lift_emit_expr(out, rhs, env);
        out.append(";\n");
        return;
    }
    if l_vk[v] == LV_TUP {
        if nd.k == N_TUPLE && nd.n == l_rf_len[v] {
            for fi in 0..nd.n {
                format(out, "nxt.", vnm, ".e", fi, " = ");
                lift_emit_expr(out, kid(rhs, fi), env);
                out.append(";\n");
            }
            return;
        }
        if nd.k == N_EXCEPT {
            if var_of(lift_strip(nd.a)) != v { lift_emit_assign(out, v, nd.a, env); }
            for i in 0..nd.n {
                let ex = kid(rhs, i);
                if nodes[ex].n != 1 { fail(nd.line, "--lift: multi-key tuple EXCEPT not supported"); }
                let kn = lift_strip(kid(ex, 0));
                if (nodes[kn].k != N_CONSTV && nodes[kn].k != N_NUM) || vk(nodes[kn].a) != V_INT {
                    fail(nd.line, "--lift: non-constant tuple EXCEPT index");
                }
                let idx = vint(nodes[kn].a);
                if idx < 1 || idx > l_rf_len[v] { fail(nd.line, "--lift: tuple EXCEPT index out of range"); }
                let rv = lift_tmp();
                var at_env = env;
                {
                    let at_nm = str("nxt.", vnm, ".e", idx - 1);
                    at_env = lift_push_env(env, at_nm[..], if l_rf_bool[l_rf_off[v] + idx - 1] { 1 } else { 0 });
                }
                format(out, "{ let _nv", rv, " = ");
                lift_emit_expr(out, nodes[ex].b, at_env);
                format(out, "; nxt.", vnm, ".e", idx - 1, " = _nv", rv, "; }\n");
            }
            return;
        }
        format(out, "nxt.", vnm, " = ");
        lift_emit_expr(out, rhs, env);
        out.append(";\n");
        return;
    }
    if l_vk[v] == LV_SEQ {
        let cap = l_seq_cap[v];
        if (nd.k == N_TUPLE && nd.n == 0) || (nd.k == N_CONSTV && vk(nd.a) == V_FUN && vlen(nd.a) == 0) {
            format(out, "nxt.", vnm, ".len = 0;\n");
            lift_emit_seq_zero_tail(out, v);
            return;
        }
        if nd.k == N_TUPLE {
            if nd.n > cap { fail(nd.line, "--lift: sequence literal exceeds bounded capacity"); }
            format(out, "nxt.", vnm, ".len = ", nd.n, ";\n");
            for fi in 0..nd.n {
                format(out, "nxt.", vnm, ".data[", fi, "] = ");
                lift_emit_expr(out, kid(rhs, fi), env);
                out.append(";\n");
            }
            lift_emit_seq_zero_tail(out, v);
            return;
        }
        if nd.k == N_BUILTIN && nd.a == B_APPEND {
            let rv = lift_tmp();
            format(out, "{ let _src", rv, " = ");
            lift_emit_expr(out, kid(rhs, 0), env);
            format(out, "; let _el", rv, " = ");
            lift_emit_expr(out, kid(rhs, 1), env);
            format(out, "; assert(_src", rv, ".len < ", cap, "); nxt.", vnm, " = _src", rv, "; nxt.", vnm, ".data[_src", rv, ".len] = _el", rv, "; nxt.", vnm, ".len = _src", rv, ".len + 1;\n");
            lift_emit_seq_zero_tail(out, v);
            out.append("}\n");
            return;
        }
        if nd.k == N_BUILTIN && nd.a == B_TAIL {
            let rv = lift_tmp();
            format(out, "{ let _src", rv, " = ");
            lift_emit_expr(out, kid(rhs, 0), env);
            format(out, "; assert(_src", rv, ".len > 0); nxt.", vnm, ".len = _src", rv, ".len - 1; for _si", rv, " in 0..nxt.", vnm, ".len { nxt.", vnm, ".data[_si", rv, "] = _src", rv, ".data[_si", rv, " + 1]; }\n");
            lift_emit_seq_zero_tail(out, v);
            out.append("}\n");
            return;
        }
        if nd.k == N_BUILTIN && nd.a == B_SUBSEQ {
            let rv = lift_tmp();
            format(out, "{ let _src", rv, " = ");
            lift_emit_expr(out, kid(rhs, 0), env);
            format(out, "; let _lo", rv, " = ");
            lift_emit_expr(out, kid(rhs, 1), env);
            format(out, "; let _hi", rv, " = ");
            lift_emit_expr(out, kid(rhs, 2), env);
            format(out, "; let _cnt", rv, ": i32 = if _hi", rv, " < _lo", rv, " { 0 } else { (_hi", rv, " - _lo", rv, " + 1) as! i32 }; if _cnt", rv, " > 0 { assert(_lo", rv, " >= 1 && _hi", rv, " <= _src", rv, ".len); } assert(_cnt", rv, " <= ", cap, "); nxt.", vnm, ".len = _cnt", rv, "; for _si", rv, " in 0.._cnt", rv, " { nxt.", vnm, ".data[_si", rv, "] = _src", rv, ".data[(_lo", rv, " - 1) + _si", rv, "]; }\n");
            lift_emit_seq_zero_tail(out, v);
            out.append("}\n");
            return;
        }
        if nd.k == N_EXCEPT {
            if var_of(lift_strip(nd.a)) != v { lift_emit_assign(out, v, nd.a, env); }
            for i in 0..nd.n {
                let ex = kid(rhs, i);
                if nodes[ex].n != 1 { fail(nd.line, "--lift: multi-key sequence EXCEPT not supported"); }
                let rv = lift_tmp();
                format(out, "{ let _ei", rv, " = (");
                lift_emit_expr(out, kid(ex, 0), env);
                format(out, ") - 1; assert(_ei", rv, " >= 0 && _ei", rv, " < nxt.", vnm, ".len); ");
                var at_env = env;
                {
                    let at_nm = str("nxt.", vnm, ".data[_ei", rv, "]");
                    at_env = lift_push_env(env, at_nm[..], if l_seq_bool[v] { 1 } else { 0 });
                }
                format(out, "let _nv", rv, " = ");
                lift_emit_expr(out, nodes[ex].b, at_env);
                format(out, "; nxt.", vnm, ".data[_ei", rv, "] = _nv", rv, "; }\n");
            }
            lift_emit_seq_zero_tail(out, v);
            return;
        }
        format(out, "nxt.", vnm, " = ");
        lift_emit_expr(out, rhs, env);
        out.append(";\n");
        lift_emit_seq_zero_tail(out, v);
        return;
    }
    if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
        if nd.k == N_EXCEPT {
            if var_of(lift_strip(nd.a)) != v {
                lift_emit_assign(out, v, nd.a, env);
            }
            for i in 0..nd.n {
                let ex = kid(rhs, i);
                if nodes[ex].n != 1 { fail(nd.line, "--lift: multi-key EXCEPT not supported"); }
                let rv = lift_tmp();
                let dom = l_vdom[v];
                lift_gpu_emit_divmod_guard(out, kid(ex, 0), env);
                format(out, "{ let _ek", rv, " = ");
                lift_emit_expr(out, kid(ex, 0), env);
                format(out, "; let _ix", rv, " = ");
                {
                    let ekn = str("_ek", rv);
                    lift_emit_dom_index_str(out, dom, ekn[..]);
                }
                var at_env = env;
                if l_gpu_mode {
                    let dlen = vlen(dom);
                    let defv = if l_vk[v] == LV_ARR_BOOL { "false" } else { "0" };
                    var at_s: u8[>..] = [];
                    format(at_s, "(match _ix", rv, " { ");
                    for ai in 0..dlen { format(at_s, ai, " => ", npfx, vnm, "_", ai, ", "); }
                    format(at_s, "_ => ", defv, " })");
                    at_env = lift_push_env(env, at_s[..], if l_vk[v] == LV_ARR_BOOL { 1 } else { 0 });
                    format(out, "; if _ix", rv, " >= 0 && _ix", rv, " < ", dlen, " { ");
                    lift_gpu_emit_divmod_guard(out, nodes[ex].b, at_env);
                    format(out, "let _nv", rv, " = ");
                    lift_emit_expr(out, nodes[ex].b, at_env);
                    out.append("; ");
                    for ai in 0..dlen {
                        if ai > 0 { out.append(" else "); }
                        format(out, "if _ix", rv, " == ", ai, " { ", npfx, vnm, "_", ai, " = _nv", rv, "; }");
                    }
                    out.append(" } }\n");
                } else {
                    {
                        let at_nm = str(npfx, vnm, "[_ix", rv, "]");
                        at_env = lift_push_env(env, at_nm[..], if l_vk[v] == LV_ARR_BOOL { 1 } else { 0 });
                    }
                    format(out, "; let _nv", rv, " = ");
                    lift_emit_expr(out, nodes[ex].b, at_env);
                    format(out, "; ", npfx, vnm, "[_ix", rv, "] = _nv", rv, "; }\n");
                }
            }
            return;
        }
        if nd.k == N_CONSTV && vk(nd.a) == V_FUN {
            let cv = nd.a;
            let dset = l_vdom[v];
            for di in 0..vlen(dset) {
                let dk = velem(dset, di);
                var found = false;
                for pi in 0..vlen(cv) / 2 {
                    if velem(cv, 2 * pi) == dk {
                        if l_gpu_mode { format(out, npfx, vnm, "_", di, " = "); }
                        else { format(out, npfx, vnm, "[", di, "] = "); }
                        lift_emit_val_const(out, velem(cv, 2 * pi + 1));
                        out.append(";\n");
                        found = true;
                        break;
                    }
                }
                if !found { fail(nd.line, "--lift: missing key in folded function assignment"); }
            }
            return;
        }
        if nd.k == N_FUNC && nd.n == 1 {
            let b = kid(rhs, 0);
            let dset = l_vdom[v];
            if nodes[b].c == 1 || !is_static(nodes[b].b, -1) || infinite_set(nodes[b].b) || fold(nodes[b].b, -1) != dset {
                fail(nd.line, "--lift: function assignment domain mismatch or tuple binder");
            }
            if l_gpu_mode {
                let bid = lift_tmp();
                let bn = str("_b", bid);
                let f_env = lift_push_env(env, bn[..], if lift_set_is_bool(dset) { 1 } else { 0 });
                for di in 0..vlen(dset) {
                    format(out, "{ let ", bn, " = ");
                    lift_emit_val_const(out, velem(dset, di));
                    out.append("; ");
                    lift_gpu_emit_divmod_guard(out, nd.a, f_env);
                    format(out, npfx, vnm, "_", di, " = ");
                    lift_emit_expr(out, nd.a, f_env);
                    out.append("; }\n");
                }
                return;
            }
            let bid = lift_tmp();
            let bn = str("_b", bid);
            lift_emit_for_dom(out, bn[..], dset);
            let f_env = lift_push_env(env, bn[..], if lift_set_is_bool(dset) { 1 } else { 0 });
            format(out, npfx, vnm, "[");
            lift_emit_dom_index_str(out, dset, bn[..]);
            out.append("] = ");
            lift_emit_expr(out, nd.a, f_env);
            out.append(";\n}\n");
            return;
        }
        if l_gpu_mode {
            var sp = l_primed; var sn = rhs;
            if nodes[sn].k == N_PRIME { sp = true; sn = lift_strip(nodes[sn].a); }
            let sv = var_of(sn);
            if sv >= 0 && sv < nv && l_vk[sv] == l_vk[v] && l_vdom[sv] == l_vdom[v] {
                for di in 0..vlen(l_vdom[v]) {
                    format(out, npfx, vnm, "_", di, " = ", lift_var_pfx(sp), name_text(var_names[sv]), "_", di, ";\n");
                }
                return;
            }
            fail(nd.line, "--lift-gpu: unsupported array assignment");
        }
        format(out, npfx, vnm, " = ");
        lift_emit_expr(out, rhs, env);
        out.append(";\n");
        return;
    }
    if l_vk[v] == LV_MASK && nd.k == N_CONSTV && vk(nd.a) == V_SET && vlen(nd.a) == 0 {
        format(out, npfx, vnm, " = 0;\n");
        return;
    }
    format(out, npfx, vnm, " = ");
    lift_emit_expr(out, rhs, env);
    out.append(";\n");
}

// Continuation-passing lifter for `Init` (`is_init = true`) and `Next` action bodies (`is_init = false`).
// Uses flat global stacks `l_seq` + `l_seq_env` to preserve lexical environments & obey §7.8 recursion hygiene.
var l_seq:     i64[>..] = [];
var l_seq_env: i64[>..] = [];

fn lift_gpu_save_nxt(out: u8[>..]&, sv: i64) {
    if !l_gpu_mode { format(out, "let _save", sv, " = nxt;\n"); return; }
    for v in 0..nv {
        if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
            for ai in 0..vlen(l_vdom[v]) {
                format(out, "let _sv", sv, "_", v, "_", ai, " = nxt_", name_text(var_names[v]), "_", ai, ";\n");
            }
        } else {
            format(out, "let _sv", sv, "_", v, " = nxt_", name_text(var_names[v]), ";\n");
        }
    }
}

fn lift_gpu_restore_nxt(out: u8[>..]&, sv: i64) {
    if !l_gpu_mode { format(out, "nxt = _save", sv, ";\n"); return; }
    for v in 0..nv {
        if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
            for ai in 0..vlen(l_vdom[v]) {
                format(out, "nxt_", name_text(var_names[v]), "_", ai, " = _sv", sv, "_", v, "_", ai, ";\n");
            }
        } else {
            format(out, "nxt_", name_text(var_names[v]), " = _sv", sv, "_", v, ";\n");
        }
    }
}

// Emits 1-word (mixed-radix or bitfield) or multi-word pack expression.
fn lift_gpu_emit_pack_expr(out: u8[>..]&, pfx: const u8[:]) {
    lift_gpu_emit_pack_word_expr(out, pfx, 0);
}

fn lift_gpu_emit_bounds_cond(out: u8[>..]&, pfx: const u8[:]) {
    let scalar_arr = pfx == "nxt_";
    var first = true;
    out.append("(");
    for v in 0..nv {
        let vnm = name_text(var_names[v]);
        if l_vk[v] == LV_INT {
            if !first { out.append(" && "); } first = false;
            if l_vrange_has[v] {
                format(out, "(", pfx, vnm, " >= ");
                emit_i64_lit(out, l_vrange_lo[v]);
                format(out, " && ", pfx, vnm, " <= ");
                emit_i64_lit(out, l_vrange_hi[v]);
                out.push(')');
            } else {
                let dset = l_vrange_set[v];
                out.push('(');
                for di in 0..vlen(dset) {
                    if di > 0 { out.append(" || "); }
                    format(out, pfx, vnm, " == ");
                    lift_emit_val_const(out, velem(dset, di));
                }
                out.push(')');
            }
        } else if l_vk[v] == LV_MASK {
            let allowed: u64 = if l_gpu_bits[v] >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1 };
            if !first { out.append(" && "); } first = false;
            format(out, "(((", pfx, vnm, ") & ~(", allowed, " as u64)) == 0)");
        } else if l_vk[v] == LV_ARR_INT {
            let n = vlen(l_vdom[v]);
            let elo = l_gpu_elem_lo[v];
            let ehi = elo + vlen(l_vcodom[v]) - 1;
            for i in 0..n {
                if !first { out.append(" && "); } first = false;
                if scalar_arr { format(out, "(", pfx, vnm, "_", i, " >= "); }
                else { format(out, "(", pfx, vnm, "[", i, "] >= "); }
                emit_i64_lit(out, elo);
                if scalar_arr { format(out, " && ", pfx, vnm, "_", i, " <= "); }
                else { format(out, " && ", pfx, vnm, "[", i, "] <= "); }
                emit_i64_lit(out, ehi);
                out.push(')');
            }
        }
    }
    if first { out.append("true"); }
    out.append(")");
}

// Detects whether an action subtree can emit >1 successor (disjunction, existential, or nondet membership).
recursive fn lift_gpu_act_is_nondet(n: i64, depth: i64 = 64) -> bool {
    if depth <= 0 || n < 0 || n >= nodes.len { return true; }
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_OR || nd.k == N_EXISTS { return true; }
    if nd.k == N_IN {
        let lhs = lift_strip(nd.a);
        if nodes[lhs].k == N_PRIME { return true; }
    }
    if nd.k == N_AND {
        for i in 0..nd.n { if lift_gpu_act_is_nondet(kid(t, i), depth - 1) { return true; } }
        return false;
    }
    if nd.k == N_IF {
        return lift_gpu_act_is_nondet(nd.b, depth - 1) || lift_gpu_act_is_nondet(nd.c, depth - 1);
    }
    if (nd.k == N_DEF || nd.k == N_APPLY) && nd.a >= 0 && nd.a < defs.len {
        return lift_gpu_act_is_nondet(defs[nd.a].body, depth - 1);
    }
    return false;
}

// Shared GPU seen-set dedup + frontier enqueue emitter (Tier-A 1-bit bitmap, Tier-B Q32, Tier-B exact u64).
// Used by BOTH Phase-2 deterministic action loop and Phase-3 nondeterministic leaves so the two paths never drift!
fn lift_gpu_emit_dedup_insert(out: u8[>..]&, indent: const u8[:], ns_var: const u8[:]) {
    if l_gpu_tier == 1 {
        format(out, indent, "let _bi: u32 = ", ns_var, " - 1;\n");
        format(out, indent, "let _wi: u32 = _bi >> 5;\n");
        format(out, indent, "let _bm: u32 = (1 as u32) << (_bi & 31);\n");
        format(out, indent, "if _wi < seen_bm.len && (gpu::atomic_load_u32(seen_bm, _wi) & _bm) == 0 {\n");
        format(out, indent, "    let _old = gpu::atomic_or_u32(seen_bm, _wi, _bm);\n");
        format(out, indent, "    if (_old & _bm) == 0 && 0 < meta.len {\n");
        format(out, indent, "        let _pos = gpu::atomic_add_u32(meta, 0, 1);\n");
        format(out, indent, "        if _pos < nxt_front.len { nxt_front[_pos] = ", ns_var, "; }\n");
        format(out, indent, "        else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n");
        format(out, indent, "    }\n");
        format(out, indent, "}\n");
    } else if l_gpu_tier == 2 {
        format(out, indent, "let _h = gpu_bfs::q32_biject_w(", ns_var, " - 1, w_bits);\n");
        format(out, indent, "let _bmask: u64 = ((1 as u64) << bucket_bits) - 1;\n");
        format(out, indent, "let _home: u32 = (_h & _bmask) as! u32;\n");
        format(out, indent, "let _tag24: u32 = ((_h >> bucket_bits) & 0x00ffffff) as! u32;\n");
        format(out, indent, "var _st: u32 = 0;\n");
        format(out, indent, "var _ins = false;\n");
        format(out, indent, "var _fnd = false;\n");
        format(out, indent, "while _st < 16 {\n");
        format(out, indent, "    let _b: u32 = (_home + _st) & (_bmask as! u32);\n");
        format(out, indent, "    let _base: u32 = _b << 3;\n");
        format(out, indent, "    let _want: u32 = gpu_bfs::q32_pack_entry(epoch, _st, _tag24);\n");
        format(out, indent, "    var _j: u32 = 0;\n");
        format(out, indent, "    while _j < 8 {\n");
        format(out, indent, "        let _sl: u32 = _base + _j;\n");
        format(out, indent, "        if _sl < seen.len {\n");
        format(out, indent, "            let _ce = gpu::atomic_load_u32(seen, _sl);\n");
        format(out, indent, "            if _ce == _want { _fnd = true; break; }\n");
        format(out, indent, "            if ((_ce >> 28) & 0xF) != epoch {\n");
        format(out, indent, "                let _pv = gpu::atomic_cas_u32(seen, _sl, _ce, _want);\n");
        format(out, indent, "                if _pv == _want { _fnd = true; break; }\n");
        format(out, indent, "                if _pv == _ce { _ins = true; break; }\n");
        format(out, indent, "            }\n");
        format(out, indent, "        }\n");
        format(out, indent, "        _j += 1;\n");
        format(out, indent, "    }\n");
        format(out, indent, "    if _fnd || _ins { break; }\n");
        format(out, indent, "    _st += 1;\n");
        format(out, indent, "}\n");
        format(out, indent, "if !_fnd && !_ins && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n");
        format(out, indent, "if _ins && 0 < meta.len {\n");
        format(out, indent, "    let _pos = gpu::atomic_add_u32(meta, 0, 1);\n");
        format(out, indent, "    if _pos < nxt_front.len { nxt_front[_pos] = ", ns_var, "; }\n");
        format(out, indent, "    else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n");
        format(out, indent, "}\n");
    } else {
        format(out, indent, "let _h = mix64(", ns_var, ");\n");
        format(out, indent, "var _pr: u32 = 0;\n");
        format(out, indent, "while _pr < 64 {\n");
        format(out, indent, "    let _sl = ((_h as! u32) + _pr) & table_mask;\n");
        format(out, indent, "    if _sl < seen.len {\n");
        format(out, indent, "        let _cv = gpu::atomic_load_u64(seen, _sl);\n");
        format(out, indent, "        if _cv == ", ns_var, " { break; }\n");
        format(out, indent, "        if _cv == 0 {\n");
        format(out, indent, "            let _pv = gpu::atomic_cas_u64(seen, _sl, 0, ", ns_var, ");\n");
        format(out, indent, "            if _pv == ", ns_var, " { break; }\n");
        format(out, indent, "            if _pv == 0 {\n");
        format(out, indent, "                if 0 < meta.len {\n");
        format(out, indent, "                    let _pos = gpu::atomic_add_u32(meta, 0, 1);\n");
        format(out, indent, "                    if _pos < nxt_front.len { nxt_front[_pos] = ", ns_var, "; }\n");
        format(out, indent, "                    else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n");
        format(out, indent, "                }\n");
        format(out, indent, "                break;\n");
        format(out, indent, "            }\n");
        format(out, indent, "        }\n");
        format(out, indent, "    }\n");
        format(out, indent, "    _pr += 1;\n");
        format(out, indent, "}\n");
        format(out, indent, "if _pr >= 64 && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n");
    }
}

// Stage 50B (`--lift-gpu` v2): 2-phase leaf emitter (deterministic actions use 2-phase `apply_action` + 1 shared dedup loop;
// nondeterministic & multi-word leaves emit directly into `seen`/`nxt_front` so 0 sibling successors are ever lost!).
fn lift_gpu_emit_leaf(out: u8[>..]&) {
    if l_gpu_phase == 1 {
        format(out, "em |= ((1 as u64) << ", l_gpu_aid, ");\n");
        return;
    }
    if l_gpu_phase == 2 {
        out.append("if !");
        lift_gpu_emit_bounds_cond(out, "nxt_");
        out.append(" { return 0xffffffffffffffff; }\n");
        out.append("return ");
        lift_gpu_emit_pack_expr(out, "nxt_");
        out.append(";\n");
        return;
    }
    // Phase 3 (nondet 1W or multi-word NW): check bounds & insert every leaf into seen/nxt_front immediately!
    out.append("if !");
    lift_gpu_emit_bounds_cond(out, "nxt_");
    if l_gpu_nw == 1 {
        if l_gpu_tier == 1 {
            out.append(" { if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); } if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); } return; }\n");
            out.append("{\n    let _ns: u32 = (");
            lift_gpu_emit_pack_expr(out, "nxt_");
            out.append(") as! u32;\n");
        } else {
            out.append(" { if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); } if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); } return; }\n");
            out.append("{\n    let _ns: u64 = ");
            lift_gpu_emit_pack_expr(out, "nxt_");
            out.append(";\n");
        }
        lift_gpu_emit_dedup_insert(out, "    ", "_ns");
        out.append("}\n");
    } else {
        out.append(" { if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); } if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, w0 | 1); } return; }\n");
        out.append("{\n");
        for wi in 0..l_gpu_nw {
            format(out, "    let _cw", wi, ": u64 = ");
            lift_gpu_emit_pack_word_expr(out, "nxt_", wi);
            out.append(";\n");
        }
        out.append("    var _fp: u64 = 0x9e3779b97f4a7c15;\n");
        for wi in 0..l_gpu_nw { format(out, "    _fp = mix64(_fp ^ _cw", wi, ");\n"); }
        out.append("    if _fp == 0 { _fp = 1; }\n    var _pr: u32 = 0;\n");
        out.append("    while _pr < 64 { let _sl = ((_fp as! u32) + _pr) & table_mask; if _sl < seen_fp.len { let _cv = gpu::atomic_load_u64(seen_fp, _sl); if _cv == _fp { break; } if _cv == 0 { let _pv = gpu::atomic_cas_u64(seen_fp, _sl, 0, _fp); if _pv == _fp { break; } if _pv == 0 { if 0 < meta.len { let _pos = gpu::atomic_add_u32(meta, 0, 1); if _pos < nxt_front.len {\n");
        for wi in 0..l_gpu_nw { format(out, "        nxt_front[_pos].w", wi, " = _cw", wi, ";\n"); }
        out.append("    } else if 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); } } break; } } } _pr += 1; }\n");
        out.append("    if _pr >= 64 && 2 < meta.len { let _ = gpu::atomic_or_u32(meta, 2, 1); }\n}\n");
    }
}

fn lift_gpu_emit_pack_word_expr(out: u8[>..]&, pfx: const u8[:], word_idx: i64) {
    let scalar_arr = pfx == "nxt_";
    if l_gpu_mixed && word_idx == 0 && l_gpu_nw == 1 {
        var first = true;
        out.append("(");
        for v in 0..nv {
            let vnm = name_text(var_names[v]);
            let s0 = l_gpu_mr_stride[v];
            let c0 = l_gpu_mr_card[v];
            if c0 <= 1 { continue; }
            if l_vk[v] == LV_BOOL {
                if !first { out.append(" + "); } first = false;
                if s0 == 1 { format(out, "(if ", pfx, vnm, " { 1 as u64 } else { 0 as u64 })"); }
                else { format(out, "(if ", pfx, vnm, " { ", s0, " as u64 } else { 0 as u64 })"); }
            } else if l_vk[v] == LV_MASK {
                let mask: u64 = ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1;
                if !first { out.append(" + "); } first = false;
                if s0 == 1 { format(out, "((", pfx, vnm, ") & ", mask, ")"); }
                else { format(out, "(((", pfx, vnm, ") & ", mask, ") * ", s0, ")"); }
            } else if l_vk[v] == LV_INT {
                if !first { out.append(" + "); } first = false;
                out.append("((");
                if l_vrange_has[v] {
                    format(out, "(", pfx, vnm, " - ");
                    emit_i64_lit(out, l_vrange_lo[v]);
                    out.append(") as! u64");
                } else {
                    let dset = l_vrange_set[v];
                    format(out, "(match ", pfx, vnm, " { ");
                    for di in 0..vlen(dset) { lift_emit_val_const(out, velem(dset, di)); format(out, " => ", di, ", "); }
                    out.append("_ => 0 }) as! u64");
                }
                if s0 == 1 { out.append("))"); } else { format(out, ") * ", s0, ")"); }
            } else if l_vk[v] == LV_ARR_BOOL {
                let n = vlen(l_vdom[v]);
                var st = s0;
                for i in 0..n {
                    if !first { out.append(" + "); } first = false;
                    if scalar_arr { format(out, "(if ", pfx, vnm, "_", i, " { ", st, " as u64 } else { 0 as u64 })"); }
                    else { format(out, "(if ", pfx, vnm, "[", i, "] { ", st, " as u64 } else { 0 as u64 })"); }
                    st *= 2;
                }
            } else if l_vk[v] == LV_ARR_INT {
                let n = vlen(l_vdom[v]);
                let elo = l_gpu_elem_lo[v];
                var st = s0;
                for i in 0..n {
                    if !first { out.append(" + "); } first = false;
                    if scalar_arr { format(out, "(((", pfx, vnm, "_", i, " - "); }
                    else { format(out, "(((", pfx, vnm, "[", i, "] - "); }
                    emit_i64_lit(out, elo);
                    if st == 1 { out.append(") as! u64))"); }
                    else { format(out, ") as! u64) * ", st, ")"); }
                    st *= c0;
                }
            }
        }
        if first { out.append("0 as u64"); }
        out.append(") + 1");
        return;
    }
    var first = true;
    out.append("(");
    for v in 0..nv {
        if l_gpu_word[v] != word_idx { continue; }
        let vnm = name_text(var_names[v]);
        let sh = l_gpu_shift[v];
        if l_vk[v] == LV_BOOL {
            if !first { out.append(" | "); } first = false;
            format(out, "(if ", pfx, vnm, " { (1 as u64) << ", sh, " } else { 0 as u64 })");
        } else if l_vk[v] == LV_MASK {
            let mask: u64 = if l_gpu_bits[v] >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1 };
            if !first { out.append(" | "); } first = false;
            format(out, "(((", pfx, vnm, ") & ", mask, ") << ", sh, ")");
        } else if l_vk[v] == LV_INT {
            let mask: u64 = if l_gpu_bits[v] >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1 };
            if !first { out.append(" | "); } first = false;
            if l_vrange_has[v] {
                format(out, "((((", pfx, vnm, " - ");
                emit_i64_lit(out, l_vrange_lo[v]);
                format(out, ") as! u64) & ", mask, ") << ", sh, ")");
            } else {
                let dset = l_vrange_set[v];
                format(out, "(((match ", pfx, vnm, " { ");
                for di in 0..vlen(dset) {
                    lift_emit_val_const(out, velem(dset, di)); format(out, " => ", di, ", ");
                }
                format(out, "_ => 0 }) as! u64) << ", sh, ")");
            }
        } else if l_vk[v] == LV_ARR_BOOL {
            let n = vlen(l_vdom[v]);
            for i in 0..n {
                if !first { out.append(" | "); } first = false;
                if scalar_arr { format(out, "(if ", pfx, vnm, "_", i, " { (1 as u64) << ", sh + i, " } else { 0 as u64 })"); }
                else { format(out, "(if ", pfx, vnm, "[", i, "] { (1 as u64) << ", sh + i, " } else { 0 as u64 })"); }
            }
        } else if l_vk[v] == LV_ARR_INT {
            let n = vlen(l_vdom[v]);
            let eb = l_gpu_elem_b[v];
            let emask: u64 = if eb >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (eb as! u64)) - 1 };
            let elo = l_gpu_elem_lo[v];
            for i in 0..n {
                if !first { out.append(" | "); } first = false;
                if scalar_arr { format(out, "((((", pfx, vnm, "_", i, " - "); }
                else { format(out, "((((", pfx, vnm, "[", i, "] - "); }
                emit_i64_lit(out, elo);
                format(out, ") as! u64) & ", emask, ") << ", sh + i * eb, ")");
            }
        }
    }
    if first { out.append("0 as u64"); }
    if word_idx == 0 && l_gpu_nw == 1 { out.append(") + 1"); } else { out.append(")"); }
}

// Josh Vera #81 (`--lift-gpu`): pure short-circuiting validity check for `\div` / `%` so GPU kernels
// branch-guard `gpu::atomic_or_u32(meta, 1, 1)` on div-by-zero / `I64_MIN / -1` / `mod <= 0` with 0 valid-path atomic tax!
recursive fn lift_tree_has_divmod(n: i64, depth: i64 = 32) -> bool {
    if n < 0 || depth <= 0 { return false; }
    let t = lift_strip(n);
    let nd = nodes[t];
    if nd.k == N_DIV || nd.k == N_MOD { return true; }
    if nd.k == N_APPLY && !defs[nd.a].is_rec && lift_tree_has_divmod(defs[nd.a].body, depth - 1) { return true; }
    if nd.k != N_LAMBDA && nd.k != N_LETDEF && !(nd.k == N_BINDER && nd.c == 1) {
        for i in 0..nd.n { if lift_tree_has_divmod(kid(t, i), depth - 1) { return true; } }
    }
    if a_ref(t) && lift_tree_has_divmod(nd.a, depth - 1) { return true; }
    if b_ref(nd.k) && lift_tree_has_divmod(nd.b, depth - 1) { return true; }
    if nd.k == N_IF && lift_tree_has_divmod(nd.c, depth - 1) { return true; }
    return false;
}

recursive fn lift_emit_divmod_ok(out: u8[>..]&, n: i64, env: i64, depth: i64 = 32) {
    if n < 0 || depth <= 0 || !lift_tree_has_divmod(n, depth) { out.append("true"); return; }
    let t = lift_strip(n);
    let nd = nodes[t];
    let k = nd.k;
    if k == N_DIV || k == N_MOD {
        out.push('(');
        lift_emit_divmod_ok(out, nd.a, env, depth - 1);
        out.append(" && ");
        lift_emit_divmod_ok(out, nd.b, env, depth - 1);
        out.append(if k == N_DIV { " && tla_div_ok(" } else { " && tla_mod_ok(" });
        lift_emit_expr(out, nd.a, env);
        out.append(", ");
        lift_emit_expr(out, nd.b, env);
        out.append("))");
        return;
    }
    if k == N_IF {
        out.push('(');
        lift_emit_divmod_ok(out, nd.a, env, depth - 1);
        out.append(" && (if ");
        lift_emit_expr(out, nd.a, env);
        out.append(" { ");
        lift_emit_divmod_ok(out, nd.b, env, depth - 1);
        out.append(" } else { ");
        lift_emit_divmod_ok(out, nd.c, env, depth - 1);
        out.append(" }))");
        return;
    }
    if k == N_AND {
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(" && "); }
            let ci = kid(t, i);
            if i == 0 {
                lift_emit_divmod_ok(out, ci, env, depth - 1);
            } else {
                out.append("(!(");
                for j in 0..i { if j > 0 { out.append(" && "); } lift_emit_expr(out, kid(t, j), env); }
                out.append(") || ");
                lift_emit_divmod_ok(out, ci, env, depth - 1);
                out.push(')');
            }
        }
        out.push(')');
        return;
    }
    if k == N_OR {
        out.push('(');
        for i in 0..nd.n {
            if i > 0 { out.append(" && "); }
            let ci = kid(t, i);
            if i == 0 {
                lift_emit_divmod_ok(out, ci, env, depth - 1);
            } else {
                out.append("((");
                for j in 0..i { if j > 0 { out.append(" || "); } lift_emit_expr(out, kid(t, j), env); }
                out.append(") || ");
                lift_emit_divmod_ok(out, ci, env, depth - 1);
                out.push(')');
            }
        }
        out.push(')');
        return;
    }
    if k == N_IMPLIES {
        out.push('(');
        lift_emit_divmod_ok(out, nd.a, env, depth - 1);
        out.append(" && (!(");
        lift_emit_expr(out, nd.a, env);
        out.append(") || ");
        lift_emit_divmod_ok(out, nd.b, env, depth - 1);
        out.append("))");
        return;
    }
    if k == N_PRIME {
        let prev_p = l_primed;
        l_primed = true;
        lift_emit_divmod_ok(out, nd.a, env, depth - 1);
        l_primed = prev_p;
        return;
    }
    if k == N_FORALL || k == N_EXISTS {
        lift_emit_quant(out, t, k == N_FORALL, env, true);
        return;
    }
    if k == N_CASE {
        var n_open: i64 = 0;
        var has_other = false;
        for i in 0..nd.n {
            let arm = kid(t, i);
            if nodes[arm].a < 0 {
                has_other = true;
                lift_emit_divmod_ok(out, nodes[arm].b, env, depth - 1);
                break;
            }
            out.push('(');
            lift_emit_divmod_ok(out, nodes[arm].a, env, depth - 1);
            out.append(" && (if ");
            lift_emit_expr(out, nodes[arm].a, env);
            out.append(" { ");
            lift_emit_divmod_ok(out, nodes[arm].b, env, depth - 1);
            out.append(" } else { ");
            n_open += 1;
        }
        if !has_other { out.append("true"); }
        for _ in 0..n_open { out.append(" }))"); }
        return;
    }
    if k == N_APPLY {
        let d = defs[nd.a];
        if d.is_rec || inline_depth >= MAX_INLINE_DEPTH { out.append("true"); return; }
        let np = nd.n;
        let base_id = lift_tmp();
        l_tmp += np;
        out.append("(match 0 { _ => { var _dok = true; ");
        var n_open: i64 = 0;
        for i in 0..np {
            let arg = kid(t, i);
            if lift_tree_has_divmod(arg, depth - 1) {
                out.append("if _dok { _dok = ");
                lift_emit_divmod_ok(out, arg, env, depth - 1);
                out.append("; } ");
            }
            out.append("if _dok { ");
            format(out, "let _ap", base_id + i, " = ");
            lift_emit_expr(out, arg, env);
            out.append("; ");
            n_open += 1;
        }
        if lift_tree_has_divmod(d.body, depth - 1) {
            var call_env: i64 = -1;
            for i in 0..np {
                let nm = str("_ap", base_id + i);
                call_env = lift_push_env(call_env, nm[..], 0);
            }
            inline_depth += 1;
            out.append("_dok = ");
            lift_emit_divmod_ok(out, d.body, call_env, depth - 1);
            out.append("; ");
            inline_depth -= 1;
        }
        for _ in 0..n_open { out.append("} "); }
        out.append("_dok } })");
        return;
    }
    var first = true;
    out.push('(');
    if k != N_LAMBDA && k != N_LETDEF && !(k == N_BINDER && nd.c == 1) {
        for i in 0..nd.n {
            let ci = kid(t, i);
            if lift_tree_has_divmod(ci, depth - 1) {
                if !first { out.append(" && "); } first = false;
                lift_emit_divmod_ok(out, ci, env, depth - 1);
            }
        }
    }
    if a_ref(t) && lift_tree_has_divmod(nd.a, depth - 1) {
        if !first { out.append(" && "); } first = false;
        lift_emit_divmod_ok(out, nd.a, env, depth - 1);
    }
    if b_ref(k) && lift_tree_has_divmod(nd.b, depth - 1) {
        if !first { out.append(" && "); } first = false;
        lift_emit_divmod_ok(out, nd.b, env, depth - 1);
    }
    if first { out.append("true"); }
    out.push(')');
}

fn lift_gpu_emit_divmod_guard(out: u8[>..]&, n: i64, env: i64) {
    if !l_gpu_mode || !lift_tree_has_divmod(n) { return; }
    out.append("if !(");
    lift_emit_divmod_ok(out, n, env);
    out.append(") { ");
    if l_gpu_phase == 1 {
        out.append("return 0x8000000000000000; }\n");
    } else if l_gpu_phase == 2 {
        out.append("return 0xffffffffffffffff; }\n");
    } else {
        out.append("if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); } ");
        if l_gpu_nw > 1 { out.append("if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, w0 | 1); } "); }
        else if l_gpu_u32 { out.append("if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); } "); }
        else { out.append("if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); } "); }
        out.append("return; }\n");
    }
}

recursive fn lift_emit_act_seq(out: u8[>..]&, base: i64, end: i64, act_id: i64, is_init: bool) {
    if base >= end {
        if is_init { out.append("out.push(nxt);\n"); }
        else if l_gpu_mode { lift_gpu_emit_leaf(out); }
        else { format(out, "spec::emit(em, ", act_id, ", nxt);\n"); }
        return;
    }
    let t = lift_strip(l_seq[base]);
    let env = l_seq_env[base];
    let nd = nodes[t];
    if nd.k == N_UNCHANGED {
        if is_init { fail(nd.line, "--lift: UNCHANGED not valid in Init"); }
        let u = unchanged_info(t);
        if ulist[u + 1] > 0 { fail(nd.line, "--lift: UNCHANGED of complex expression not supported"); }
        let m = umasks[ulist[u]];
        var newly = vm_zero();
        var opened: i64 = 0;
        for v in 0..nv {
            if !vm_has(m, v) { continue; }
            if l_assigned[v] {
                let vnm = name_text(var_names[v]);
                if l_gpu_mode && (l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT) {
                    let an = vlen(l_vdom[v]);
                    out.append("if (");
                    for ai in 0..an {
                        if ai > 0 { out.append(" && "); }
                        format(out, lift_var_pfx(true), vnm, "_", ai, " == ", lift_var_pfx(false), vnm, "_", ai);
                    }
                    if an == 0 { out.append("true"); }
                    out.append(") {\n");
                } else {
                    format(out, "if ", lift_var_pfx(true), vnm, " == ", lift_var_pfx(false), vnm, " {\n");
                }
                opened += 1;
            } else {
                l_assigned[v] = true;
                vm_set(newly, v);
            }
        }
        lift_emit_act_seq(out, base + 1, end, act_id, is_init);
        for v in 0..nv { if vm_has(newly, v) { l_assigned[v] = false; } }
        for _ in 0..opened { out.append("}\n"); }
        return;
    }
    if nd.k == N_AND {
        let nb = l_seq.len;
        for i in 0..nd.n { l_seq.push(kid(t, i)); l_seq_env.push(env); }
        for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
        let ne = l_seq.len;
        lift_emit_act_seq(out, nb, ne, act_id, is_init);
        l_seq.resize(nb, 0);
        l_seq_env.resize(nb, -1);
        return;
    }
    if nd.k == N_OR {
        let sv = lift_tmp();
        out.append("{\n");
        lift_gpu_save_nxt(out, sv);
        for i in 0..nd.n {
            lift_gpu_restore_nxt(out, sv);
            let nb = l_seq.len;
            l_seq.push(kid(t, i)); l_seq_env.push(env);
            for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
            let ne = l_seq.len;
            lift_emit_act_seq(out, nb, ne, act_id, is_init);
            l_seq.resize(nb, 0);
            l_seq_env.resize(nb, -1);
        }
        lift_gpu_restore_nxt(out, sv);
        out.append("}\n");
        return;
    }
    if nd.k == N_IF {
        let sv = lift_tmp();
        out.append("{\n");
        lift_gpu_save_nxt(out, sv);
        lift_gpu_emit_divmod_guard(out, nd.a, env);
        out.append("if ");
        lift_emit_expr(out, nd.a, env);
        out.append(" {\n");
        let nb1 = l_seq.len;
        l_seq.push(nd.b); l_seq_env.push(env);
        for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
        let ne1 = l_seq.len;
        lift_emit_act_seq(out, nb1, ne1, act_id, is_init);
        l_seq.resize(nb1, 0);
        l_seq_env.resize(nb1, -1);
        out.append("} else {\n");
        lift_gpu_restore_nxt(out, sv);
        let nb2 = l_seq.len;
        l_seq.push(nd.c); l_seq_env.push(env);
        for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
        let ne2 = l_seq.len;
        lift_emit_act_seq(out, nb2, ne2, act_id, is_init);
        l_seq.resize(nb2, 0);
        l_seq_env.resize(nb2, -1);
        out.append("}\n");
        lift_gpu_restore_nxt(out, sv);
        out.append("}\n");
        return;
    }
    if nd.k == N_EXISTS {
        let sv = lift_tmp();
        out.append("{\n");
        lift_gpu_save_nxt(out, sv);
        var n_closes: i64 = 0;
        var inner_env = env;
        for i in 0..nd.n {
            let b = kid(t, i);
            if nodes[b].c == 1 { fail(nodes[b].line, "--lift: tuple binders not supported"); }
            let dom_n = lift_strip(nodes[b].b);
            if !is_static(dom_n, -1) || infinite_set(dom_n) {
                fail(nodes[b].line, "--lift: existential action binder requires finite constant domain");
            }
            let dset = fold(dom_n, -1);
            let bid = lift_tmp();
            {
                let bn = str("_b", bid);
                lift_emit_for_dom(out, bn[..], dset);
                inner_env = lift_push_env(inner_env, bn[..], if lift_set_is_bool(dset) { 1 } else { 0 });
            }
            n_closes += 1;
        }
        lift_gpu_restore_nxt(out, sv);
        let nb = l_seq.len;
        l_seq.push(nd.a); l_seq_env.push(inner_env);
        for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
        let ne = l_seq.len;
        lift_emit_act_seq(out, nb, ne, act_id, is_init);
        l_seq.resize(nb, 0);
        l_seq_env.resize(nb, -1);
        for ci in 0..n_closes { out.append("}\n"); }
        lift_gpu_restore_nxt(out, sv);
        out.append("}\n");
        return;
    }
    if nd.k == N_EQ {
        let lhs = lift_strip(nd.a);
        let v = if is_init { var_of(lhs) }
                else if nodes[lhs].k == N_PRIME { var_of(nodes[lhs].a) } else { -1 };
        if v >= 0 && v < nv && !l_assigned[v] {
            let rbk = nodes[lift_strip(nd.b)].k;
            if rbk != N_EXCEPT && rbk != N_FUNC { lift_gpu_emit_divmod_guard(out, nd.b, env); }
            l_assigned[v] = true;
            lift_emit_assign(out, v, nd.b, env);
            lift_emit_act_seq(out, base + 1, end, act_id, is_init);
            l_assigned[v] = false;
            return;
        }
    }
    if nd.k == N_IN {
        let lhs = lift_strip(nd.a);
        let target_v = if is_init { var_of(lhs) }
                       else if nodes[lhs].k == N_PRIME { var_of(nodes[lhs].a) } else { -1 };
        if target_v >= 0 && target_v < nv && !l_assigned[target_v] {
            let rhs = lift_strip(nd.b);
            if is_static(rhs, -1) && !infinite_set(rhs) {
                if l_vk[target_v] != LV_BOOL && l_vk[target_v] != LV_INT {
                    fail(nd.line, "--lift: nondeterministic membership assignment requires scalar variable");
                }
                let dset = fold(rhs, -1);
                let sv = lift_tmp();
                let cid = lift_tmp();
                out.append("{\n");
                lift_gpu_save_nxt(out, sv);
                {
                    let bn = str("_ch", cid);
                    lift_emit_for_dom(out, bn[..], dset);
                }
                lift_gpu_restore_nxt(out, sv);
                format(out, lift_var_pfx(true), name_text(var_names[target_v]), " = _ch", cid, ";\n");
                l_assigned[target_v] = true;
                lift_emit_act_seq(out, base + 1, end, act_id, is_init);
                l_assigned[target_v] = false;
                out.append("}\n");
                lift_gpu_restore_nxt(out, sv);
                out.append("}\n");
                return;
            }
        }
    }
    if nd.k == N_APPLY {
        let d = defs[nd.a];
        if d.is_rec || inline_depth >= MAX_INLINE_DEPTH { fail(nd.line, "--lift: recursive operator in action not supported"); }
        let np = nd.n;
        let base_id = lift_tmp();
        l_tmp += np;
        out.append("{\n");
        for i in 0..np {
            lift_gpu_emit_divmod_guard(out, kid(t, i), env);
            format(out, "let _ap", base_id + i, " = ");
            lift_emit_expr(out, kid(t, i), env);
            out.append(";\n");
        }
        var call_env: i64 = -1;
        for i in 0..np {
            let nm = str("_ap", base_id + i);
            call_env = lift_push_env(call_env, nm[..], 0);
        }
        let nb = l_seq.len;
        l_seq.push(d.body); l_seq_env.push(call_env);
        for j in base + 1..end { l_seq.push(l_seq[j]); l_seq_env.push(l_seq_env[j]); }
        let ne = l_seq.len;
        inline_depth += 1;
        lift_emit_act_seq(out, nb, ne, act_id, is_init);
        inline_depth -= 1;
        l_seq.resize(nb, 0);
        l_seq_env.resize(nb, -1);
        out.append("}\n");
        return;
    }
    // Plain guard predicate.
    lift_gpu_emit_divmod_guard(out, t, env);
    out.append("if ");
    lift_emit_expr(out, t, env);
    out.append(" {\n");
    lift_emit_act_seq(out, base + 1, end, act_id, is_init);
    out.append("}\n");
}

fn lift_mod_stem(path: const u8[:]) -> const u8[:] {
    var s: i64 = 0;
    for i in 0..path.len {
        if path[i] == '/' || path[i] == '\\' { s = i + 1; }
    }
    var e = path.len;
    for i in s..path.len {
        if path[i] == '.' { e = i; break; }
    }
    return path[s..e];
}

fn lift_init_type_tables() {
    l_vk.clear(); l_vdom.clear(); l_vcodom.clear(); l_vt_off.clear(); l_vt_len.clear(); l_vt_doms.clear();
    l_rf_off.clear(); l_rf_len.clear(); l_rf_names.clear(); l_rf_bool.clear();
    l_seq_cap.clear(); l_seq_bool.clear();
    l_vrange_set.clear(); l_vrange_lo.clear(); l_vrange_hi.clear(); l_vrange_has.clear();
    l_gpu_shift.clear(); l_gpu_bits.clear(); l_gpu_elem_b.clear(); l_gpu_elem_lo.clear();
    l_strs.clear(); l_envs.clear(); l_bnames.clear();
    l_assigned.clear(); l_assigned.resize(nv, false);
    l_vis_defs.clear(); l_vis_defs.resize(defs.len, false);
    l_seq.clear(); l_seq_env.clear();
    l_tmp = 0; l_primed = false; l_gpu_mode = false;
    for _ in 0..nv {
        l_vk.push(LV_INT);
        l_vdom.push(-1);
        l_vcodom.push(-1);
        l_vt_off.push(0);
        l_vt_len.push(0);
        l_rf_off.push(0);
        l_rf_len.push(0);
        l_seq_cap.push(0);
        l_seq_bool.push(false);
        l_vrange_set.push(-1);
        l_vrange_lo.push(0);
        l_vrange_hi.push(0);
        l_vrange_has.push(false);
        l_gpu_shift.push(0);
        l_gpu_bits.push(0);
        l_gpu_elem_b.push(0);
        l_gpu_elem_lo.push(0);
    }
    lift_scan_init(init_n);
    for i in 0..invariants.len { lift_scan_type_inv(defs[invariants[i]].body); }
    for i in 0..invariants.len { lift_scan_seq_bounds(defs[invariants[i]].body, 24); }
    lift_scan_seq_bounds(next_n, 24);
    for v in 0..nv {
        if l_vk[v] == LV_SEQ && l_seq_cap[v] <= 0 { l_seq_cap[v] = 16; }
    }

    // Pre-collect all string constants across Init, Next, invariants, and sometimes defs.
    lift_collect_strs(init_n);
    lift_collect_strs(next_n);
    for i in 0..invariants.len { lift_collect_strs(defs[invariants[i]].body); }
    for i in 0..sometimes_defs.len { lift_collect_strs(defs[sometimes_defs[i]].body); }
    for d in l_vt_doms {
        for i in 0..vlen(d) {
            let e = velem(d, i);
            if vk(e) == V_STR || vk(e) == V_MVAL { let _ = lift_str_id(e); }
        }
    }
    for v in 0..nv {
        if l_vrange_set[v] >= 0 {
            let d = l_vrange_set[v];
            for i in 0..vlen(d) {
                let e = velem(d, i);
                if vk(e) == V_STR || vk(e) == V_MVAL { let _ = lift_str_id(e); }
            }
        }
    }
}

fn tla2goose_emit_lift(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    load_temporal();
    if props.len + lps.len + tprops.len + ic_props.len + il_props.len + ip_props.len +
       ctl_specs.len + ltl_text_specs.len + prob_specs.len +
       constraints.len + action_constraints.len > 0 || symmetry_def >= 0 || view_def >= 0 || postcondition_def >= 0 {
        fail(0, "--lift: .cfg uses PROPERTIES/CTL/LTL/PROB/CONSTRAINTS/ACTION_CONSTRAINTS/POSTCONDITION/SYMMETRY/VIEW not yet supported by --lift (use `tla2goose` or `tlc` instead)");
    }

    lift_init_type_tables();

    var mod_nm: u8[>..] = [];
    lift_append_san_ident(mod_nm, lift_mod_stem(spec));
    var model_ty: u8[>..] = [];
    format(model_ty, mod_nm[..], "_Model");

    var out: u8[>..] = [];
    format(out, "// Auto-lifted from ", spec, " via `tla2goose --lift", if lift_lib_mode { " --lib" } else { "" }, "` (native Goose `@spec`)\n");
    if lift_lib_mode { format(out, "namespace ", mod_nm[..], ";\n"); }
    out.append("import std, os, spec;\n\n");
    out.append("pure fn tla_add(a: i64, b: i64) -> i64 { assert(!((b > 0 && a > 9223372036854775807 - b) || (b < 0 && a < (-9223372036854775807 - 1) - b))); return a + b; }\n");
    out.append("pure fn tla_sub(a: i64, b: i64) -> i64 { assert(!((b < 0 && a > 9223372036854775807 + b) || (b > 0 && a < (-9223372036854775807 - 1) + b))); return a - b; }\n");
    out.append("pure fn tla_mul(a: i64, b: i64) -> i64 { if a == 0 || b == 0 { return 0; } let mn = (-9223372036854775807 - 1); let mx = 9223372036854775807; assert(!((a == -1 && b == mn) || (b == -1 && a == mn))); if a > 0 { if b > 0 { assert(a <= mx / b); } else { assert(b >= mn / a); } } else { if b > 0 { assert(a >= mn / b); } else { assert(a >= mx / b); } } return a * b; }\n");
    out.append("pure fn tla_div(a: i64, b: i64) -> i64 { assert(b != 0 && !(a == (-9223372036854775807 - 1) && b == -1)); let q = a / b; let r = a % b; return if r != 0 && ((a < 0) != (b < 0)) { q - 1 } else { q }; }\n");
    out.append("pure fn tla_mod(a: i64, b: i64) -> i64 { assert(b > 0); let r = a % b; return if r < 0 { r + b } else { r }; }\n\n");

    // String/model-value enum constants.
    for i in 0..l_strs.len {
        out.append("const ");
        lift_append_str_const(out, l_strs[i]);
        format(out, ": i64 = ", i, ";\n");
    }
    if l_strs.len > 0 { out.push('\n'); }

    // POD helper structs for LV_REC, LV_TUP, and tail-zeroed bounded LV_SEQ variables.
    for v in 0..nv {
        let vnm = name_text(var_names[v]);
        if l_vk[v] == LV_REC {
            format(out, "struct Rec_", vnm, " {\n");
            let off = l_rf_off[v];
            for fi in 0..l_rf_len[v] {
                let ft = lift_field_text(l_rf_names[off + fi]);
                if l_rf_bool[off + fi] { format(out, "    ", ft, ": bool = false,\n"); }
                else { format(out, "    ", ft, ": i64 = 0,\n"); }
            }
            out.append("}\n\n");
        } else if l_vk[v] == LV_TUP {
            format(out, "struct Tup_", vnm, " {\n");
            let off = l_rf_off[v];
            for fi in 0..l_rf_len[v] {
                if l_rf_bool[off + fi] { format(out, "    e", fi, ": bool = false,\n"); }
                else { format(out, "    e", fi, ": i64 = 0,\n"); }
            }
            out.append("}\n\n");
        } else if l_vk[v] == LV_SEQ {
            let cap = l_seq_cap[v];
            format(out, "struct Seq_", vnm, " {\n    len: i32 = 0,\n");
            if l_seq_bool[v] { format(out, "    data: bool[", cap, "] = [false; ", cap, "],\n}\n\n"); }
            else { format(out, "    data: i64[", cap, "] = [0; ", cap, "],\n}\n\n"); }
        }
    }

    // Bitmask index helpers for LV_MASK variables (returns 64 on out-of-domain key; zero shift UB).
    for v in 0..nv {
        if l_vk[v] != LV_MASK || l_vt_len[v] == 0 { continue; }
        let arity = l_vt_len[v];
        format(out, "pure fn bit_", name_text(var_names[v]), "(");
        for ci in 0..arity {
            if ci > 0 { out.append(", "); }
            let d = l_vt_doms[l_vt_off[v] + ci];
            format(out, "c", ci, if lift_set_is_bool(d) { ": bool" } else { ": i64" });
        }
        out.append(") -> u64 {\n");
        var stride: i64 = 1;
        for ci in 0..arity {
            let d = l_vt_doms[l_vt_off[v] + ci];
            var cs: u8[>..] = [];
            format(cs, "c", ci);
            format(out, "    let d", ci, ": i64 = ");
            lift_emit_dom_index_str(out, d, cs[..]);
            format(out, ";\n    if d", ci, " < 0 || d", ci, " >= ", vlen(d), " { return 64; }\n");
        }
        out.append("    let b: i64 = ");
        for ci in 0..arity {
            if ci > 0 { out.append(" + "); }
            format(out, "d", ci, " * ", stride);
            stride *= vlen(l_vt_doms[l_vt_off[v] + ci]);
        }
        out.append(";\n    return b as! u64;\n}\n\n");
    }

    // Typed `@spec::model` struct!
    format(out, "@spec::model(\"", mod_nm[..], "\")\nstruct ", model_ty[..], " {\n");
    for v in 0..nv {
        let vnm = name_text(var_names[v]);
        if l_vk[v] == LV_BOOL { format(out, "    ", vnm, ": bool = false,\n"); }
        else if l_vk[v] == LV_INT { format(out, "    ", vnm, ": i64 = 0,\n"); }
        else if l_vk[v] == LV_MASK { format(out, "    ", vnm, ": u64 = 0,\n"); }
        else if l_vk[v] == LV_REC { format(out, "    ", vnm, ": Rec_", vnm, " = Rec_", vnm, " {},\n"); }
        else if l_vk[v] == LV_TUP { format(out, "    ", vnm, ": Tup_", vnm, " = Tup_", vnm, " {},\n"); }
        else if l_vk[v] == LV_SEQ { format(out, "    ", vnm, ": Seq_", vnm, " = Seq_", vnm, " {},\n"); }
        else if l_vk[v] == LV_ARR_BOOL {
            let n = vlen(l_vdom[v]);
            format(out, "    ", vnm, ": bool[", n, "] = [false; ", n, "],\n");
        } else {
            let n = vlen(l_vdom[v]);
            format(out, "    ", vnm, ": i64[", n, "] = [0; ", n, "],\n");
        }
    }
    out.append("}\n\n");

    // Init collector (`l_primed = true` so `Init` guards/RHS reference `nxt.<var>`, not undeclared `cur`).
    line_comment_vec(out, init_n);
    format(out, "fn init_states(out: ", model_ty[..], "[>..]&) {\n    var nxt = ", model_ty[..], " {};\n");
    l_seq.clear(); l_seq_env.clear();
    for v in 0..nv { l_assigned[v] = false; }
    l_seq.push(init_n); l_seq_env.push(-1);
    l_primed = true;
    lift_emit_act_seq(out, 0, 1, 0, true);
    l_primed = false;
    out.append("}\n\n");

    // Invariants (`@spec::invariant`).
    for i in 0..invariants.len {
        let inm = name_text(defs[invariants[i]].name);
        line_comment_vec(out, defs[invariants[i]].body);
        format(out, "@spec::invariant(\"", inm, "\")\npure fn inv_", inm, "(cur: const ", model_ty[..], "&) -> bool {\n    return ");
        lift_emit_expr(out, defs[invariants[i]].body, -1);
        out.append(";\n}\n\n");
    }

    // `@sometimes` witnesses (`@spec::sometimes`).
    for i in 0..sometimes_defs.len {
        let wnm = name_text(defs[sometimes_defs[i]].name);
        line_comment_vec(out, defs[sometimes_defs[i]].body);
        format(out, "@spec::sometimes(\"", wnm, "\")\npure fn wit_", wnm, "(cur: const ", model_ty[..], "&) -> bool {\n    return ");
        lift_emit_expr(out, defs[sometimes_defs[i]].body, -1);
        out.append(";\n}\n\n");
    }

    // Actions (`@spec::action`).
    let na = if act_nodes.len > 0 { act_nodes.len } else { 1 };
    for ai in 0..na {
        let anm = if act_nodes.len > 0 { name_text(act_name_ids[ai]) } else { "Next" };
        let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
        line_comment_vec(out, deref_def_only(anode));
        format(out, "@spec::action\nfn act_", ai, "_", anm, "(cur: const ", model_ty[..], "&, em: spec::Emitter<", model_ty[..], ">&) {\n");
        out.append("    var nxt = cur;\n");
        l_seq.clear(); l_seq_env.clear();
        for v in 0..nv { l_assigned[v] = false; }
        l_seq.push(anode); l_seq_env.push(-1);
        lift_emit_act_seq(out, 0, 1, ai, false);
        out.append("}\n\n");
    }

    // Unified ADL model hooks (`spec_step`, `spec_inv`, `spec_wit`, `spec_temp`).
    format(out, "fn spec_step(cur: const ", model_ty[..], "&, em: spec::Emitter<", model_ty[..], ">&) {\n");
    for ai in 0..na {
        let anm = if act_nodes.len > 0 { name_text(act_name_ids[ai]) } else { "Next" };
        format(out, "    act_", ai, "_", anm, "(cur, em);\n");
    }
    out.append("}\n\n");
    format(out, "pure fn spec_inv(cur: const ", model_ty[..], "&, idx: i64) -> bool {\n    return match idx {\n");
    for i in 0..invariants.len {
        let inm = name_text(defs[invariants[i]].name);
        format(out, "        ", i, " => inv_", inm, "(cur),\n");
    }
    out.append("        _ => true,\n    };\n}\n\n");
    format(out, "pure fn spec_wit(cur: const ", model_ty[..], "&, idx: i64) -> bool {\n    return match idx {\n");
    for i in 0..sometimes_defs.len {
        let wnm = name_text(defs[sometimes_defs[i]].name);
        format(out, "        ", i, " => wit_", wnm, "(cur),\n");
    }
    out.append("        _ => false,\n    };\n}\n\n");
    format(out, "pure fn spec_temp(cur: const ", model_ty[..], "&, idx: i64, is_q: bool) -> bool = false\n\n");

    // Main verification driver using `spec::verify_exact` (omitted under `--lib`).
    if !lift_lib_mode {
        out.append("fn main() {\n");
        out.append("    var fmt: const u8[:] = \"text\";\n    var check_cov = false;\n");
        out.append("    let av = args();\n    var ai: i64 = 1;\n    while ai < av.len {\n");
        out.append("        if av[ai] == \"--format=json\" { fmt = \"json\"; }\n");
        out.append("        else if av[ai] == \"--format=sarif\" { fmt = \"sarif\"; }\n");
        out.append("        else if av[ai] == \"--check-coverage\" { check_cov = true; }\n");
        out.append("        ai += 1;\n    }\n");
        format(out, "    var inits: ", model_ty[..], "[>..] = [];\n    init_states(inits);\n");
        format(out, "    let act_names: (const u8[:])[", na, "] = [");
        for ai in 0..na {
            if ai > 0 { out.append(", "); }
            let anm = if act_nodes.len > 0 { name_text(act_name_ids[ai]) } else { "Next" };
            format(out, "\"", anm, "\"");
        }
        out.append("];\n");
        format(out, "    let inv_names: (const u8[:])[", invariants.len, "] = [");
        for i in 0..invariants.len {
            if i > 0 { out.append(", "); }
            format(out, "\"", name_text(defs[invariants[i]].name), "\"");
        }
        out.append("];\n");
        format(out, "    let wit_names: (const u8[:])[", sometimes_defs.len, "] = [");
        for i in 0..sometimes_defs.len {
            if i > 0 { out.append(", "); }
            format(out, "\"", name_text(defs[sometimes_defs[i]].name), "\"");
        }
        out.append("];\n");
        out.append("    let temps: spec::TemporalDesc[0] = [];\n");
        format(out, "    let opts = spec::VerifyOpts { check_deadlock: ", if check_deadlock { "true" } else { "false" },
               ", check_coverage: check_cov, progress_every: if fmt == \"text\" { 262144 } else { 0 }, .. };\n");
        out.append("    var rep = spec::VerifyReport {};\n");
        out.append("    spec::verify_exact(inits[..], act_names[..], inv_names[..], wit_names[..], temps[..], opts, rep);\n");
        format(out, "    var vout: u8[>..] = [];\n    spec::format_verdict(vout, \"", mod_nm[..], "\", rep, fmt);\n");
        out.append("    print(vout[..]);\n    if !rep.ok { exit(1); }\n}\n");
    }
    emit(out);
}

pure fn gpu_bits_for_card(card: i64) -> i64 {
    if card <= 2 { return 1; }
    var b: i64 = 1;
    var p: i64 = 2;
    while p < card && b < 64 { b += 1; p *= 2; }
    return b;
}

// Stage 53B (`53B-TLA-GPU1`): Direct zero-shift / full-mask bitfield unpack + Mixed-Radix unpack!
// Replaces the synthetic 55-line `egraph` stub (`lift_gpu_run_bitfield_superopt`).
fn lift_gpu_emit_bit_extract(out: u8[>..]&, wexpr: const u8[:], sh: i64, mask: u64, skip_shift: bool, skip_mask: bool) {
    if skip_shift && skip_mask { out.append(wexpr); return; }
    if skip_shift { format(out, "(", wexpr, " & ", mask, ")"); return; }
    if skip_mask { format(out, "(", wexpr, " >> ", sh, ")"); return; }
    format(out, "((", wexpr, " >> ", sh, ") & ", mask, ")");
}

fn lift_gpu_emit_mr_digit(out: u8[>..]&, stride: i64, card: i64) {
    if card <= 1 { out.append("(0 as u32)"); return; }
    if stride == 1 { format(out, "(_mr % ", card, ")"); return; }
    format(out, "((_mr / ", stride, ") % ", card, ")");
}

fn lift_gpu_emit_unpack_vars(out: u8[>..]&, indent: const u8[:], is_nw: bool) {
    if l_gpu_mixed && !is_nw {
        format(out, indent, "let _mr: u32 = raw as! u32;\n");
        for v in 0..nv {
            let vnm = name_text(var_names[v]);
            let s0 = l_gpu_mr_stride[v];
            let c0 = l_gpu_mr_card[v];
            if l_vk[v] == LV_BOOL {
                format(out, indent, "let cur_", vnm, ": bool = ");
                lift_gpu_emit_mr_digit(out, s0, 2);
                out.append(" != 0;\n");
                format(out, indent, "var nxt_", vnm, ": bool = cur_", vnm, ";\n");
            } else if l_vk[v] == LV_MASK {
                format(out, indent, "let cur_", vnm, ": u64 = (");
                lift_gpu_emit_mr_digit(out, s0, c0);
                out.append(") as u64;\n");
                format(out, indent, "var nxt_", vnm, ": u64 = cur_", vnm, ";\n");
            } else if l_vk[v] == LV_INT {
                if l_vrange_has[v] {
                    format(out, indent, "let cur_", vnm, ": i64 = (");
                    lift_gpu_emit_mr_digit(out, s0, c0);
                    out.append(" as i64) + ");
                    emit_i64_lit(out, l_vrange_lo[v]);
                    out.append(";\n");
                } else {
                    let dset = l_vrange_set[v];
                    format(out, indent, "let cur_", vnm, ": i64 = match (");
                    lift_gpu_emit_mr_digit(out, s0, c0);
                    out.append(" as i64) { ");
                    for di in 0..vlen(dset) { format(out, di, " => "); lift_emit_val_const(out, velem(dset, di)); out.append(", "); }
                    out.append("_ => 0 };\n");
                }
                format(out, indent, "var nxt_", vnm, ": i64 = cur_", vnm, ";\n");
            } else if l_vk[v] == LV_ARR_BOOL {
                let n = vlen(l_vdom[v]);
                var st = s0;
                for i in 0..n {
                    format(out, indent, "let cur_", vnm, "_", i, ": bool = ");
                    lift_gpu_emit_mr_digit(out, st, 2);
                    out.append(" != 0;\n");
                    format(out, indent, "var nxt_", vnm, "_", i, ": bool = cur_", vnm, "_", i, ";\n");
                    st *= 2;
                }
            } else if l_vk[v] == LV_ARR_INT {
                let n = vlen(l_vdom[v]);
                var st = s0;
                for i in 0..n {
                    format(out, indent, "let cur_", vnm, "_", i, ": i64 = (");
                    lift_gpu_emit_mr_digit(out, st, c0);
                    out.append(" as i64) + ");
                    emit_i64_lit(out, l_gpu_elem_lo[v]);
                    out.append(";\n");
                    format(out, indent, "var nxt_", vnm, "_", i, ": i64 = cur_", vnm, "_", i, ";\n");
                    st *= c0;
                }
            }
        }
        return;
    }
    for v in 0..nv {
        let vnm = name_text(var_names[v]);
        let sh = l_gpu_shift[v];
        let wi = l_gpu_word[v];
        let sk_sh = sh == 0;
        let sk_mk = l_gpu_bits[v] >= 64;
        var wexpr: u8[>..] = [];
        if is_nw { format(wexpr, "w", wi); } else { wexpr.append("raw"); }
        if l_vk[v] == LV_BOOL {
            format(out, indent, "let cur_", vnm, ": bool = ");
            lift_gpu_emit_bit_extract(out, wexpr[..], sh, 1, sk_sh, false);
            out.append(" != 0;\n");
            format(out, indent, "var nxt_", vnm, ": bool = cur_", vnm, ";\n");
        } else if l_vk[v] == LV_MASK {
            let mask: u64 = if l_gpu_bits[v] >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1 };
            format(out, indent, "let cur_", vnm, ": u64 = ");
            lift_gpu_emit_bit_extract(out, wexpr[..], sh, mask, sk_sh, sk_mk);
            out.append(";\n");
            format(out, indent, "var nxt_", vnm, ": u64 = cur_", vnm, ";\n");
        } else if l_vk[v] == LV_INT {
            let mask: u64 = if l_gpu_bits[v] >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (l_gpu_bits[v] as! u64)) - 1 };
            if l_vrange_has[v] {
                format(out, indent, "let cur_", vnm, ": i64 = (");
                lift_gpu_emit_bit_extract(out, wexpr[..], sh, mask, sk_sh, sk_mk);
                out.append(" as! i64) + ");
                emit_i64_lit(out, l_vrange_lo[v]);
                out.append(";\n");
            } else {
                let dset = l_vrange_set[v];
                format(out, indent, "let cur_", vnm, ": i64 = match (");
                lift_gpu_emit_bit_extract(out, wexpr[..], sh, mask, sk_sh, sk_mk);
                out.append(" as! i64) { ");
                for di in 0..vlen(dset) {
                    format(out, di, " => "); lift_emit_val_const(out, velem(dset, di)); out.append(", ");
                }
                out.append("_ => 0 };\n");
            }
            format(out, indent, "var nxt_", vnm, ": i64 = cur_", vnm, ";\n");
        } else if l_vk[v] == LV_ARR_BOOL {
            let n = vlen(l_vdom[v]);
            for i in 0..n {
                format(out, indent, "let cur_", vnm, "_", i, ": bool = ");
                lift_gpu_emit_bit_extract(out, wexpr[..], sh + i, 1, sk_sh && i == 0, false);
                out.append(" != 0;\n");
                format(out, indent, "var nxt_", vnm, "_", i, ": bool = cur_", vnm, "_", i, ";\n");
            }
        } else if l_vk[v] == LV_ARR_INT {
            let n = vlen(l_vdom[v]);
            let eb = l_gpu_elem_b[v];
            let emask: u64 = if eb >= 64 { 0xffffffffffffffff } else { ((1 as u64) << (eb as! u64)) - 1 };
            for i in 0..n {
                format(out, indent, "let cur_", vnm, "_", i, ": i64 = (");
                lift_gpu_emit_bit_extract(out, wexpr[..], sh + i * eb, emask, sk_sh && i == 0, eb >= 64);
                out.append(" as! i64) + ");
                emit_i64_lit(out, l_gpu_elem_lo[v]);
                out.append(";\n");
                format(out, indent, "var nxt_", vnm, "_", i, ": i64 = cur_", vnm, "_", i, ";\n");
            }
        }
    }
}

// Stage 52A-3 (`CP-177`): Real AST-driven `tla2goose --lift-sm` (TLA+ Spec -> `#sm::machine` Goose Codegen!).
pure fn lift_sm_is_goose_kw(s: const u8[:]) -> bool {
    return s == "fn" || s == "var" || s == "let" || s == "const" || s == "if" || s == "else" ||
           s == "for" || s == "while" || s == "match" || s == "return" || s == "break" ||
           s == "continue" || s == "struct" || s == "enum" || s == "import" || s == "namespace" ||
           s == "type" || s == "in" || s == "as" || s == "is" || s == "true" || s == "false" ||
           s == "null" || s == "defer" || s == "pure" || s == "export" || s == "extern" ||
           s == "mod" || s == "mut" || s == "pub" || s == "async" || s == "await" ||
           s == "yield" || s == "comptime" || s == "recursive" || s == "root" || s == "distinct" ||
           s == "soa" || s == "par" || s == "simd" || s == "thread_fn" || s == "self" ||
           s == "loop" || s == "linear";
}

fn lift_sm_san_ident(raw: const u8[:], pfx: const u8[:], out: u8[>..]&) {
    out.clear();
    if raw.len == 0 { out.append(pfx); out.append("Anon"); return; }
    if raw[0] >= '0' && raw[0] <= '9' { out.append(pfx); }
    for b in raw {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
        out.push(if ok { b } else { '_' });
    }
    if lift_sm_is_goose_kw(out[..]) { out.push('_'); }
}

recursive fn lift_sm_collect_actions(n: i64, acts: i64[>..]&, seen_defs: i64[>..]&, depth: i64 = 16, is_root: bool = true) {
    if n < 0 || depth <= 0 { return; }
    let nd = nodes[n];
    if nd.k == N_OR {
        for i in 0..nd.n { lift_sm_collect_actions(kid(n, i), acts, seen_defs, depth - 1, false); }
        return;
    }
    if nd.k == N_EXISTS { lift_sm_collect_actions(nd.a, acts, seen_defs, depth - 1, false); return; }
    if nd.k == N_DEF || nd.k == N_APPLY {
        let d_idx = nd.a;
        if d_idx < 0 || d_idx >= defs.len { return; }
        // Expand `SPECIFICATION Spec` root `N_DEF(Next)` or wrapper defs whose body is a disjunction (`N_OR`/`N_EXISTS`).
        if nd.k == N_DEF {
            let body = defs[d_idx].body;
            let body_k = if body >= 0 && body < nodes.len { nodes[body].k } else { -1 };
            let should_expand = is_root || body_k == N_OR || body_k == N_EXISTS;
            if should_expand {
                var vis = false;
                for sd in seen_defs { if sd == d_idx { vis = true; break; } }
                if !vis {
                    seen_defs.push(d_idx);
                    let before = acts.len;
                    lift_sm_collect_actions(body, acts, seen_defs, depth - 1, false);
                    if acts.len > before { return; }
                }
            }
        }
        let nm = defs[d_idx].name;
        var dup = false;
        for ex in acts { if ex == nm { dup = true; break; } }
        if !dup { acts.push(nm); }
        return;
    }
}

fn tla2goose_emit_lift_sm(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    infer_module_types();
    let root_m = mods.len - 1;
    let raw_mod = if root_m >= 0 { name_text(mods[root_m].name) } else { "Spec" };
    var mod_name: u8[>..] = [];
    lift_sm_san_ident(raw_mod, "M_", mod_name);
    var acts: i64[>..] = [];
    var seen_defs: i64[>..] = [];
    if next_n >= 0 { lift_sm_collect_actions(next_n, acts, seen_defs, 16, true); }
    var out: u8[>..] = [];
    var san: u8[>..] = [];
    format(out, "// Auto-lifted via `tla2goose --lift-sm` from ", spec, "\n");
    out.append("import gfork_sm;\n\n");
    format(out, "enum ", mod_name[..], "Phase {\n    Init,\n");
    if acts.len == 0 {
        out.append("    After_Step,\n");
    } else {
        for nm in acts {
            lift_sm_san_ident(name_text(nm), "A_", san);
            format(out, "    After_", san[..], ",\n");
        }
    }
    out.append("}\n\n");
    format(out, "enum ", mod_name[..], "Cmd {\n");
    if acts.len == 0 {
        out.append("    Step,\n");
    } else {
        for nm in acts {
            lift_sm_san_ident(name_text(nm), "A_", san);
            format(out, "    ", san[..], ",\n");
        }
    }
    out.append("}\n\n");
    line_comment_vec(out, init_n);
    format(out, "#sm::machine struct ", mod_name[..], "Machine {\n");
    format(out, "    phase: ", mod_name[..], "Phase = ", mod_name[..], "Phase.Init,\n");
    let unv = if user_nv > 0 && user_nv <= nv { user_nv } else { nv };
    for v in 0..unv {
        lift_sm_san_ident(name_text(var_names[v]), "v_", san);
        if san[..] == "phase" { continue; }
        let gty: const u8[:] = if v < ty_vars.len && ty_vars[v].kind == TY_BOOL { "bool = false" } else { "i64 = 0" };
        format(out, "    ", san[..], ": ", gty, ",\n");
    }
    out.append("}\n\n");
    line_comment_vec(out, next_n);
    format(out, "pure fn decide(m: const ", mod_name[..], "Machine&, cmd: ", mod_name[..], "Cmd) -> ", mod_name[..], "Phase {\n");
    out.append("    let _ = m;\n    match cmd {\n");
    if acts.len == 0 {
        format(out, "        .Step => { return ", mod_name[..], "Phase.After_Step; },\n");
    } else {
        for nm in acts {
            lift_sm_san_ident(name_text(nm), "A_", san);
            format(out, "        .", san[..], " => { return ", mod_name[..], "Phase.After_", san[..], "; },\n");
        }
    }
    out.append("    }\n}\n\n");
    format(out, "pure fn evolve(m: const ", mod_name[..], "Machine&, next_phase: ", mod_name[..], "Phase) -> ", mod_name[..], "Machine {\n");
    out.append("    var nxt = m;\n    nxt.phase = next_phase;\n    return nxt;\n}\n\n");
    format(out, "fn ", mod_name[..], "_step(m: ", mod_name[..], "Machine&, cmd: ", mod_name[..], "Cmd) -> bool {\n");
    out.append("    m = evolve(m, decide(m, cmd));\n    return true;\n}\n");
    emit(out[..]);
}

fn tla2goose_emit_lift_gpu(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    load_temporal();
    if props.len + lps.len + tprops.len + ic_props.len + il_props.len + ip_props.len +
       sometimes_defs.len + ctl_specs.len + ltl_text_specs.len + prob_specs.len +
       constraints.len + action_constraints.len > 0 || symmetry_def >= 0 || view_def >= 0 || postcondition_def >= 0 {
        fail_unsupported(0, "--lift-gpu: temporal/@sometimes/@ctl/@ltl/@prob/CONSTRAINTS/SYMMETRY/VIEW are not supported on GPU BFS");
    }

    lift_init_type_tables();

    // Consume 50A-2 `types.goose` inferred domains if any variable lacked explicit TypeOK bounds.
    infer_module_types();
    for v in 0..nv {
        if l_vk[v] == LV_INT && !l_vrange_has[v] && l_vrange_set[v] < 0 && v < ty_vars.len {
            let tv = ty_vars[v];
            if tv.kind == TY_INT && tv.has_int_lo && tv.has_int_hi && !tv.int_widened && tv.int_hi >= tv.int_lo {
                l_vrange_has[v] = true;
                l_vrange_lo[v] = tv.int_lo;
                l_vrange_hi[v] = tv.int_hi;
            }
        }
    }

    // Step 1: Compute per-variable bit widths (up to 512b multi-word StateNW!).
    l_gpu_word.clear();
    l_gpu_word.resize(nv, 0);
    var raw_bits: i64[>..] = [];
    raw_bits.resize(nv, 0);
    for v in 0..nv {
        if l_vk[v] == LV_BOOL {
            raw_bits[v] = 1;
        } else if l_vk[v] == LV_MASK {
            if l_vt_len[v] == 0 { fail_unsupported(0, str("--lift-gpu: bitmask variable `", name_text(var_names[v]), "` has unknown finite universe")); }
            var prod: i64 = 1;
            for ci in 0..l_vt_len[v] {
                let dlen = vlen(l_vt_doms[l_vt_off[v] + ci]);
                if dlen <= 0 || dlen > 64 || prod > 64 / dlen { fail_unsupported(0, str("--lift-gpu: bitmask variable `", name_text(var_names[v]), "` exceeds 64-bit word")); }
                prod *= dlen;
            }
            raw_bits[v] = prod;
        } else if l_vk[v] == LV_INT {
            if l_vrange_has[v] {
                if l_vrange_hi[v] < l_vrange_lo[v] { fail_unsupported(0, str("--lift-gpu: invalid integer range for `", name_text(var_names[v]), "`")); }
                let span_u: u64 = (l_vrange_hi[v] as! u64) - (l_vrange_lo[v] as! u64);
                if span_u >= ((1 as u64) << 62) { fail_unsupported(0, str("--lift-gpu: invalid integer range for `", name_text(var_names[v]), "`")); }
                raw_bits[v] = gpu_bits_for_card((span_u as! i64) + 1);
            } else if l_vrange_set[v] >= 0 && vlen(l_vrange_set[v]) > 0 {
                raw_bits[v] = gpu_bits_for_card(vlen(l_vrange_set[v]));
            } else {
                fail_unsupported(0, str("--lift-gpu: variable `", name_text(var_names[v]), "` has unbounded domain (add finite TypeOK bound)"));
            }
        } else if l_vk[v] == LV_ARR_BOOL {
            let n = vlen(l_vdom[v]);
            if n > 64 { fail_unsupported(0, str("--lift-gpu: bool array `", name_text(var_names[v]), "` exceeds 64-bit word")); }
            raw_bits[v] = n;
        } else if l_vk[v] == LV_ARR_INT {
            if l_vcodom[v] < 0 { fail_unsupported(0, str("--lift-gpu: function variable `", name_text(var_names[v]), "` has unbounded codomain")); }
            let contig, lo = lift_set_int_range(l_vcodom[v]);
            if !contig { fail_unsupported(0, str("--lift-gpu: function variable `", name_text(var_names[v]), "` requires contiguous integer codomain")); }
            let n = vlen(l_vdom[v]);
            let eb = gpu_bits_for_card(vlen(l_vcodom[v]));
            l_gpu_elem_b[v] = eb;
            l_gpu_elem_lo[v] = lo;
            if n * eb > 64 { fail_unsupported(0, str("--lift-gpu: int array `", name_text(var_names[v]), "` exceeds 64-bit word")); }
            raw_bits[v] = n * eb;
        } else {
            fail_unsupported(0, str("--lift-gpu: variable `", name_text(var_names[v]), "` uses composite record/tuple/seq not packable in GPU StateNW"));
        }
        l_gpu_bits[v] = raw_bits[v];
    }

    // Step 2 (Futamura 2nd): Co-locate action-coupled variables in the same u64 word!
    var order: i64[>..] = [];
    var placed: bool[>..] = [];
    placed.resize(nv, false);
    var act_wmasks: VMask[>..] = [];
    for ai in 0..act_nodes.len { act_wmasks.push(prime_mask(act_nodes[ai])); }
    for ai in 0..act_wmasks.len {
        for v in 0..nv {
            if !placed[v] && vm_has(act_wmasks[ai], v) {
                placed[v] = true;
                order.push(v);
            }
        }
    }
    for v in 0..nv {
        if !placed[v] { placed[v] = true; order.push(v); }
    }

    // Pack ordered variables into words (w0 uses <=63 bits if single-word for non-zero key = packed + 1, else 64b/word).
    var sum_bits: i64 = 0;
    for v in 0..nv { sum_bits += raw_bits[v]; }
    var cur_word: i64 = 0;
    var cur_off: i64 = 0;
    let max_w0: i64 = if sum_bits <= 63 { 63 } else { 64 };
    for oi in 0..order.len {
        let v = order[oi];
        let b = raw_bits[v];
        let lim = if cur_word == 0 { max_w0 } else { 64 };
        if cur_off + b > lim {
            cur_word += 1;
            cur_off = 0;
            if cur_word >= 8 {
                fail_unsupported(0, str("--lift-gpu: packed state exceeds 512-bit (8-word StateNW) GPU limit"));
            }
        }
        l_gpu_word[v] = cur_word;
        l_gpu_shift[v] = cur_off;
        cur_off += b;
    }
    let total_words: i64 = cur_word + 1;
    let total_bits: i64 = if total_words == 1 { cur_off } else { cur_word * 64 + cur_off };
    l_gpu_nw = total_words;

    // Step 2b (`53B-TLA-GPU1`): Compute exact mixed-radix product `mr_prod` to pull multi-var specs
    // into Tier-A `<= 28b` 1-bit VRAM bitmap (`0.125 B/st`, `4.34x` faster & `61.3x` less VRAM than Q32!).
    l_gpu_mr_stride.clear(); l_gpu_mr_stride.resize(nv, 1);
    l_gpu_mr_card.clear();   l_gpu_mr_card.resize(nv, 1);
    let MR_LIM: i64 = 1 << 28; // 268,435,456 exact states (<= 32 MiB 1-bit bitmap)
    var mr_prod: i64 = 1;
    var mr_ok = true;
    var all_pow2 = true;
    for oi in 0..order.len {
        let v = order[oi];
        var elem_c: i64 = 1;
        var reps: i64 = 1;
        if l_vk[v] == LV_BOOL { elem_c = 2; }
        else if l_vk[v] == LV_MASK {
            if raw_bits[v] > 28 { mr_ok = false; elem_c = 1; }
            else { elem_c = (1 as i64) << raw_bits[v]; }
        } else if l_vk[v] == LV_INT {
            if l_vrange_has[v] {
                let span_u: u64 = (l_vrange_hi[v] as! u64) - (l_vrange_lo[v] as! u64);
                if span_u >= (MR_LIM as u64) { mr_ok = false; elem_c = 1; }
                else { elem_c = (span_u as! i64) + 1; }
            } else {
                elem_c = vlen(l_vrange_set[v]);
            }
        } else if l_vk[v] == LV_ARR_BOOL {
            elem_c = 2; reps = vlen(l_vdom[v]);
        } else if l_vk[v] == LV_ARR_INT {
            elem_c = vlen(l_vcodom[v]); reps = vlen(l_vdom[v]);
        }
        if elem_c <= 0 { mr_ok = false; break; }
        if (elem_c & (elem_c - 1)) != 0 { all_pow2 = false; }
        l_gpu_mr_stride[v] = mr_prod;
        l_gpu_mr_card[v] = elem_c;
        for _ in 0..reps {
            if !mr_ok || elem_c > MR_LIM / mr_prod { mr_ok = false; break; }
            mr_prod *= elem_c;
        }
    }
    let pow2_space: i64 = if total_words == 1 && total_bits <= 28 { (1 as i64) << total_bits } else { MR_LIM + 1 };
    if mr_ok && mr_prod <= MR_LIM {
        l_gpu_tier = 1;
        l_gpu_nw = 1;
        l_gpu_mixed = (total_words > 1 || total_bits > 28) || (!all_pow2 && mr_prod * 2 <= pow2_space);
        l_gpu_space = if l_gpu_mixed { mr_prod } else { pow2_space };
    } else if total_words == 1 && total_bits <= 48 {
        l_gpu_tier = 2;
        l_gpu_mixed = false;
        l_gpu_space = 0;
    } else if total_words == 1 {
        l_gpu_tier = 20;
        l_gpu_mixed = false;
        l_gpu_space = 0;
    } else {
        if l_gpu_exact {
            fail_unsupported(0, "--lift-gpu --exact: >64-bit exact GPU TreeDB is deferred; use Tier-2 CPU --exact");
        }
        l_gpu_tier = 3;
        l_gpu_mixed = false;
        l_gpu_space = 0;
    }
    let eff_words: i64 = l_gpu_nw;
    let eff_bits: i64 = if l_gpu_mixed { gpu_bits_for_card(l_gpu_space) } else { total_bits };
    let tier_label: const u8[:] = if l_gpu_tier == 1 { if l_gpu_mixed { "Tier-A 1-bit bitmap (mixed-radix)" } else { "Tier-A 1-bit bitmap" } }
                                  else if l_gpu_tier == 2 { "Tier-B Q32 lossless" }
                                  else if l_gpu_tier == 20 { "Tier-B exact u64" }
                                  else { "Tier-C StateNW" };

    var mod_nm: u8[>..] = [];
    lift_append_san_ident(mod_nm, lift_mod_stem(spec));
    var state_ty: u8[>..] = [];
    format(state_ty, mod_nm[..], "_GpuState");

    var out: u8[>..] = [];
    format(out, "// Auto-lifted from ", spec, " via `tla2goose --lift-gpu` v3 (", tier_label, ", State", eff_words, "W, ", eff_bits, " bits, space=", l_gpu_space, ")\n");
    if lift_lib_mode { format(out, "namespace ", mod_nm[..], ";\n"); }
    out.append("import std, os, gpu, gpu_bfs;\n\n");
    out.append("pure fn tla_div_ok(a: i64, b: i64) -> bool { return b != 0 && !(a == (-9223372036854775807 - 1) && b == -1); }\n");
    out.append("pure fn tla_mod_ok(a: i64, b: i64) -> bool { return b > 0; }\n");
    out.append("pure fn tla_div(a: i64, b: i64) -> i64 { if !tla_div_ok(a, b) { return 0; } let q = a / b; let r = a % b; return if r != 0 && ((a < 0) != (b < 0)) { q - 1 } else { q }; }\n");
    out.append("pure fn tla_mod(a: i64, b: i64) -> i64 { if !tla_mod_ok(a, b) { return 0; } let r = a % b; return if r < 0 { r + b } else { r }; }\n\n");

    for i in 0..l_strs.len {
        out.append("const ");
        lift_append_str_const(out, l_strs[i]);
        format(out, ": i64 = ", i, ";\n");
    }
    if l_strs.len > 0 { out.push('\n'); }

    for v in 0..nv {
        if l_vk[v] != LV_MASK || l_vt_len[v] == 0 { continue; }
        let arity = l_vt_len[v];
        format(out, "pure fn bit_", name_text(var_names[v]), "(");
        for ci in 0..arity {
            if ci > 0 { out.append(", "); }
            let d = l_vt_doms[l_vt_off[v] + ci];
            format(out, "c", ci, if lift_set_is_bool(d) { ": bool" } else { ": i64" });
        }
        out.append(") -> u64 {\n");
        var stride: i64 = 1;
        for ci in 0..arity {
            let d = l_vt_doms[l_vt_off[v] + ci];
            var cs: u8[>..] = [];
            format(cs, "c", ci);
            format(out, "    let d", ci, ": i64 = ");
            lift_emit_dom_index_str(out, d, cs[..]);
            format(out, ";\n    if d", ci, " < 0 || d", ci, " >= ", vlen(d), " { return 64; }\n");
        }
        out.append("    let b: i64 = ");
        for ci in 0..arity {
            if ci > 0 { out.append(" + "); }
            format(out, "d", ci, " * ", stride);
            stride *= vlen(l_vt_doms[l_vt_off[v] + ci]);
        }
        out.append(";\n    return b as! u64;\n}\n\n");
    }

    let na = if act_nodes.len > 0 { act_nodes.len } else { 1 };
    format(out, "const GPU_PACKED_BITS: i64 = ", eff_bits, ";\n");
    format(out, "const GPU_STATE_WORDS: i64 = ", eff_words, ";\n");
    format(out, "const GPU_BFS_TIER: i64 = ", l_gpu_tier, ";\n");
    format(out, "const GPU_SPACE_SIZE: i64 = ", l_gpu_space, ";\n");
    format(out, "const GPU_MIXED_RADIX: bool = ", l_gpu_mixed, ";\n");
    format(out, "const GPU_NUM_ACTIONS: i64 = ", na, ";\n");
    format(out, "const GPU_HAS_SYMMETRY: bool = ", symmetry_def >= 0, ";\n\n");

    // Coalesced `soa struct StateNW` for multi-word GPU states (128-512b) + host struct.
    if eff_words > 1 {
        format(out, "soa struct State", eff_words, "W {\n");
        for wi in 0..eff_words { format(out, "    w", wi, ": u64 = 0,\n"); }
        out.append("}\n\n");
    }

    format(out, "struct ", state_ty[..], " {\n");
    for v in 0..nv {
        let vnm = name_text(var_names[v]);
        if l_vk[v] == LV_BOOL { format(out, "    ", vnm, ": bool = false,\n"); }
        else if l_vk[v] == LV_INT { format(out, "    ", vnm, ": i64 = 0,\n"); }
        else if l_vk[v] == LV_MASK { format(out, "    ", vnm, ": u64 = 0,\n"); }
        else if l_vk[v] == LV_ARR_BOOL { format(out, "    ", vnm, ": bool[", vlen(l_vdom[v]), "] = [false; ", vlen(l_vdom[v]), "],\n"); }
        else { format(out, "    ", vnm, ": i64[", vlen(l_vdom[v]), "] = [0; ", vlen(l_vdom[v]), "],\n"); }
    }
    out.append("}\n\n");

    format(out, "pure fn in_gpu_bounds(s: const ", state_ty[..], "&) -> bool {\n    return ");
    lift_gpu_emit_bounds_cond(out, "s.");
    out.append(";\n}\n\n");

    if eff_words == 1 {
        format(out, "pure fn pack_state(s: const ", state_ty[..], "&) -> u64 {\n    return ");
        lift_gpu_emit_pack_word_expr(out, "s.", 0);
        out.append(";\n}\n\n");
    } else {
        format(out, "pure fn pack_state_w(s: const ", state_ty[..], "&, wi: i64) -> u64 {\n");
        for wi in 0..eff_words {
            format(out, "    if wi == ", wi, " { return ");
            lift_gpu_emit_pack_word_expr(out, "s.", wi);
            out.append("; }\n");
        }
        out.append("    return 0;\n}\n\n");
    }

    // Host `init_states`.
    line_comment_vec(out, init_n);
    format(out, "fn init_states(out: ", state_ty[..], "[>..]&) {\n    var nxt = ", state_ty[..], " {};\n");
    l_gpu_mode = false;
    l_seq.clear(); l_seq_env.clear();
    for v in 0..nv { l_assigned[v] = false; }
    l_seq.push(init_n); l_seq_env.push(-1);
    l_primed = true;
    lift_emit_act_seq(out, 0, 1, 0, true);
    l_primed = false;
    out.append("}\n\n");

    // ---- Shared Pure 2-Phase Transition & Invariant Kernels (1 body for Scalar == simd for == par simd for == #gpu::kernel!) ----
    l_gpu_mode = true;
    l_gpu_u32 = l_gpu_tier == 1;
    let is_nw = eff_words > 1;

    // 1. `pure fn inv_ok(...) -> bool`
    if invariants.len > 0 { line_comment_vec(out, defs[invariants[0]].body); }
    out.append("pure fn inv_ok(");
    if is_nw {
        for wi in 0..eff_words { if wi > 0 { out.append(", "); } format(out, "w", wi, ": u64"); }
    } else {
        out.append("raw: u64");
    }
    out.append(") -> bool {\n");
    if invariants.len == 0 {
        out.append("    return true;\n}\n\n");
    } else {
        lift_gpu_emit_unpack_vars(out, "    ", is_nw);
        out.append("    return ");
        for i in 0..invariants.len {
            if i > 0 { out.append(" && "); }
            let ibody = defs[invariants[i]].body;
            if lift_tree_has_divmod(ibody) {
                out.push('(');
                lift_emit_divmod_ok(out, ibody, -1);
                out.append(" && (");
                lift_emit_expr(out, ibody, -1);
                out.append("))");
            } else {
                lift_emit_expr(out, ibody, -1);
            }
        }
        out.append(";\n}\n\n");
    }

    // 2. Phase 1: `pure fn enabled_mask(...) -> u64` (bits 0..62 = actions; bit 63 = arithmetic error sentinel!)
    if na > 63 {
        fail_unsupported(0, "--lift-gpu: more than 63 actions exceeds 63-bit enabled_mask (bit 63 reserved for arith error)");
    }
    var act_nondet: bool[>..] = [];
    var has_det_act = false;
    var has_nondet_act = false;
    for ai in 0..na {
        let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
        let ndt = lift_gpu_act_is_nondet(anode);
        act_nondet.push(ndt);
        if ndt { has_nondet_act = true; } else { has_det_act = true; }
    }
    line_comment_vec(out, next_n);
    out.append("pure fn enabled_mask(");
    if is_nw {
        for wi in 0..eff_words { if wi > 0 { out.append(", "); } format(out, "w", wi, ": u64"); }
    } else {
        out.append("raw: u64");
    }
    out.append(") -> u64 {\n");
    lift_gpu_emit_unpack_vars(out, "    ", is_nw);
    out.append("    var em: u64 = 0;\n");
    l_gpu_phase = 1;
    for ai in 0..na {
        l_gpu_aid = ai;
        // Reset `nxt_* = cur_*` before each action so assignments from action `ai - 1` never leak into `ai`!
        for v in 0..nv {
            if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                for ei in 0..vlen(l_vdom[v]) { format(out, "    nxt_", name_text(var_names[v]), "_", ei, " = cur_", name_text(var_names[v]), "_", ei, ";\n"); }
            } else {
                format(out, "    nxt_", name_text(var_names[v]), " = cur_", name_text(var_names[v]), ";\n");
            }
        }
        let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
        l_seq.clear(); l_seq_env.clear();
        for v in 0..nv { l_assigned[v] = false; }
        l_seq.push(anode); l_seq_env.push(-1);
        lift_emit_act_seq(out, 0, 1, ai, false);
    }
    l_gpu_phase = 0;
    out.append("    return em;\n}\n\n");

    // 3. Phase 2: `pure fn apply_action(...) -> u64` for deterministic single-word actions (0=disabled, 0xffffffffffffffff=bounds viol, else key+1).
    if !is_nw {
        out.append("pure fn apply_action(raw: u64, aid: u32) -> u64 {\n");
        lift_gpu_emit_unpack_vars(out, "    ", false);
        l_gpu_phase = 2;
        for ai in 0..na {
            if act_nondet[ai] { continue; }
            l_gpu_aid = ai;
            let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
            format(out, "    if aid == ", ai, " {\n");
            l_seq.clear(); l_seq_env.clear();
            for v in 0..nv { l_assigned[v] = false; }
            l_seq.push(anode); l_seq_env.push(-1);
            lift_emit_act_seq(out, 0, 1, ai, false);
            out.append("        return 0;\n    }\n");
        }
        l_gpu_phase = 0;
        out.append("    return 0;\n}\n\n");

        // E6a 5-Way Equivalence CPU Batches (`Scalar` always; `simd for`/`par simd for` gated to `--lib` so standalone
        // `--fast` cold GPU launches never pull in `2.5 MB` `runtime_lanes.h`!).
        out.append("fn step_batch_scalar(keys: const u64[:], out_mask: distinct u64[:], out_inv: distinct u32[:]) {\n");
        out.append("    let n = keys.len;\n    for i in 0..n {\n        if i < out_mask.len && i < out_inv.len {\n");
        out.append("            let raw = keys[i] - 1;\n            out_inv[i] = if inv_ok(raw) { 1 } else { 0 };\n            out_mask[i] = enabled_mask(raw);\n        }\n    }\n}\n\n");
        if lift_lib_mode {
            out.append("fn step_batch_simd(keys: const u64[:], out_mask: distinct u64[:], out_inv: distinct u32[:]) {\n");
            out.append("    let n = if keys.len < out_mask.len { keys.len } else { out_mask.len };\n    let m = if n < out_inv.len { n } else { out_inv.len };\n");
            out.append("    simd for i in 0..m {\n        let raw = keys[i] - 1;\n        out_inv[i] = if inv_ok(raw) { 1 } else { 0 };\n        out_mask[i] = enabled_mask(raw);\n    }\n}\n\n");
            out.append("fn step_batch_par_simd(keys: const u64[:], out_mask: distinct u64[:], out_inv: distinct u32[:]) {\n");
            out.append("    let n = if keys.len < out_mask.len { keys.len } else { out_mask.len };\n    let m = if n < out_inv.len { n } else { out_inv.len };\n");
            out.append("    par simd for i in 0..m {\n        let raw = keys[i] - 1;\n        out_inv[i] = if inv_ok(raw) { 1 } else { 0 };\n        out_mask[i] = enabled_mask(raw);\n    }\n}\n\n");
        }

        // Instant human-readable state decoder for GPU `viol_key` counterexample witness!
        out.append("fn print_viol_state(key: u64) {\n    if key == 0 { return; }\n    let raw: u64 = key - 1;\n");
        lift_gpu_emit_unpack_vars(out, "    ", false);
        out.append("    var s: u8[>..] = [];\n    s.append(\"Violating state: \");\n");
        for v in 0..nv {
            let vnm = name_text(var_names[v]);
            if v > 0 { out.append("    s.append(\", \");\n"); }
            if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                format(out, "    s.append(\"", vnm, " = [\");\n");
                for ei in 0..vlen(l_vdom[v]) {
                    if ei > 0 { out.append("    s.append(\", \");\n"); }
                    format(out, "    format(s, cur_", vnm, "_", ei, ");\n");
                }
                out.append("    s.append(\"]\");\n");
            } else {
                format(out, "    format(s, \"", vnm, " = \", cur_", vnm, ");\n");
            }
        }
        out.append("    print(s[..]);\n}\n\n");

        // `<2 ms` TSTS2 GPU-resident invariant-only rescan kernel!
        out.append("#gpu::kernel(256)\n");
        out.append("fn inv_rescan(states: const u64[:], n_states: u32, meta: distinct u32[:], viol: distinct u64[:]) {\n");
        out.append("    let gid = gpu::gid_x();\n    if gid < n_states && gid < states.len {\n        let key = states[gid];\n");
        out.append("        if !inv_ok(key - 1) {\n            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        }\n    }\n}\n\n");

        // Adaptive 3-Tier `#gpu::kernel(256) fn bfs_step`:
        //   Tier-A (`l_gpu_tier == 1`): 1-bit direct-mapped VRAM bitmap (`0.125 B/st`, read-before-`atomicOr`, direct `atomic_add_u32`)
        //   Tier-B (`l_gpu_tier == 2`): Arm E1 GPU `Quotient32BTable` (`5.46 B/st`, 0ms epoch, `atomic_load_u32` pre-check, direct `atomic_add_u32`)
        //   Tier-B fallback (`l_gpu_tier == 20`): exact `u64` open-addressed table (`49..63b`, `atomic_load_u64` pre-check, direct `atomic_add_u32`)
        out.append("#gpu::kernel(256)\n");
        if l_gpu_tier == 1 {
            out.append("fn bfs_step(cur_front: const u32[:], cur_len: u32,\n");
            out.append("            nxt_front: distinct u32[:], seen_bm: distinct u32[:],\n");
            out.append("            meta: distinct u32[:], viol: distinct u32[:]) {\n");
            out.append("    let gid = gpu::gid_x();\n    if gid >= cur_len || gid >= cur_front.len { return; }\n");
            out.append("    let key = cur_front[gid];\n    let raw: u64 = (key as u64) - 1;\n");
            out.append("    if !inv_ok(raw) {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); }\n        return;\n    }\n");
            out.append("    let em = enabled_mask(raw);\n");
            out.append("    if (em & 0x8000000000000000) != 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); }\n        return;\n    }\n");
            if check_deadlock {
                out.append("    if em == 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); }\n        return;\n    }\n");
            }
            if has_det_act {
                format(out, "    for aid in 0..", na, " {\n        if ((em >> (aid as u64)) & 1) == 0 { continue; }\n");
                out.append("        let ns64 = apply_action(raw, aid as! u32);\n");
                out.append("        if ns64 == 0xffffffffffffffff {\n            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n            if 0 < viol.len { let _ = gpu::atomic_cas_u32(viol, 0, 0, key); }\n            return;\n        }\n");
                out.append("        if ns64 == 0 { continue; }\n        let ns: u32 = ns64 as! u32;\n");
                lift_gpu_emit_dedup_insert(out, "        ", "ns");
                out.append("    }\n");
            }
            if has_nondet_act {
                lift_gpu_emit_unpack_vars(out, "    ", false);
                l_gpu_phase = 3;
                for ai in 0..na {
                    if !act_nondet[ai] { continue; }
                    let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
                    format(out, "    if ((em >> ", ai, ") & 1) != 0 {\n");
                    for v in 0..nv {
                        if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                            for ei in 0..vlen(l_vdom[v]) { format(out, "        nxt_", name_text(var_names[v]), "_", ei, " = cur_", name_text(var_names[v]), "_", ei, ";\n"); }
                        } else {
                            format(out, "        nxt_", name_text(var_names[v]), " = cur_", name_text(var_names[v]), ";\n");
                        }
                    }
                    l_seq.clear(); l_seq_env.clear();
                    for v in 0..nv { l_assigned[v] = false; }
                    l_seq.push(anode); l_seq_env.push(-1);
                    lift_emit_act_seq(out, 0, 1, ai, false);
                    out.append("    }\n");
                }
                l_gpu_phase = 0;
            }
            out.append("}\n\n");
        } else if l_gpu_tier == 2 {
            out.append("fn bfs_step(cur_front: const u64[:], cur_len: u32,\n");
            out.append("            nxt_front: distinct u64[:], seen: distinct u32[:],\n");
            out.append("            bucket_bits: u32, w_bits: u32, epoch: u32,\n");
            out.append("            meta: distinct u32[:], viol: distinct u64[:]) {\n");
            out.append("    let gid = gpu::gid_x();\n    if gid >= cur_len || gid >= cur_front.len { return; }\n");
            out.append("    let key = cur_front[gid];\n    let raw = key - 1;\n");
            out.append("    if !inv_ok(raw) {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            out.append("    let em = enabled_mask(raw);\n");
            out.append("    if (em & 0x8000000000000000) != 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            if check_deadlock {
                out.append("    if em == 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            }
            if has_det_act {
                format(out, "    for aid in 0..", na, " {\n        if ((em >> (aid as u64)) & 1) == 0 { continue; }\n");
                out.append("        let ns = apply_action(raw, aid as! u32);\n");
                out.append("        if ns == 0xffffffffffffffff {\n            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n            return;\n        }\n");
                out.append("        if ns == 0 { continue; }\n");
                lift_gpu_emit_dedup_insert(out, "        ", "ns");
                out.append("    }\n");
            }
            if has_nondet_act {
                lift_gpu_emit_unpack_vars(out, "    ", false);
                l_gpu_phase = 3;
                for ai in 0..na {
                    if !act_nondet[ai] { continue; }
                    let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
                    format(out, "    if ((em >> ", ai, ") & 1) != 0 {\n");
                    for v in 0..nv {
                        if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                            for ei in 0..vlen(l_vdom[v]) { format(out, "        nxt_", name_text(var_names[v]), "_", ei, " = cur_", name_text(var_names[v]), "_", ei, ";\n"); }
                        } else {
                            format(out, "        nxt_", name_text(var_names[v]), " = cur_", name_text(var_names[v]), ";\n");
                        }
                    }
                    l_seq.clear(); l_seq_env.clear();
                    for v in 0..nv { l_assigned[v] = false; }
                    l_seq.push(anode); l_seq_env.push(-1);
                    lift_emit_act_seq(out, 0, 1, ai, false);
                    out.append("    }\n");
                }
                l_gpu_phase = 0;
            }
            out.append("}\n\n");
        } else {
            out.append("fn bfs_step(cur_front: const u64[:], cur_len: u32,\n");
            out.append("            nxt_front: distinct u64[:], seen: distinct u64[:], table_mask: u32,\n");
            out.append("            meta: distinct u32[:], viol: distinct u64[:]) {\n");
            out.append("    let gid = gpu::gid_x();\n    if gid >= cur_len || gid >= cur_front.len { return; }\n");
            out.append("    let key = cur_front[gid];\n    let raw = key - 1;\n");
            out.append("    if !inv_ok(raw) {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            out.append("    let em = enabled_mask(raw);\n");
            out.append("    if (em & 0x8000000000000000) != 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            if check_deadlock {
                out.append("    if em == 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n        return;\n    }\n");
            }
            if has_det_act {
                format(out, "    for aid in 0..", na, " {\n        if ((em >> (aid as u64)) & 1) == 0 { continue; }\n");
                out.append("        let ns = apply_action(raw, aid as! u32);\n");
                out.append("        if ns == 0xffffffffffffffff {\n            if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n            if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, key); }\n            return;\n        }\n");
                out.append("        if ns == 0 { continue; }\n");
                lift_gpu_emit_dedup_insert(out, "        ", "ns");
                out.append("    }\n");
            }
            if has_nondet_act {
                lift_gpu_emit_unpack_vars(out, "    ", false);
                l_gpu_phase = 3;
                for ai in 0..na {
                    if !act_nondet[ai] { continue; }
                    let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
                    format(out, "    if ((em >> ", ai, ") & 1) != 0 {\n");
                    for v in 0..nv {
                        if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                            for ei in 0..vlen(l_vdom[v]) { format(out, "        nxt_", name_text(var_names[v]), "_", ei, " = cur_", name_text(var_names[v]), "_", ei, ";\n"); }
                        } else {
                            format(out, "        nxt_", name_text(var_names[v]), " = cur_", name_text(var_names[v]), ";\n");
                        }
                    }
                    l_seq.clear(); l_seq_env.clear();
                    for v in 0..nv { l_assigned[v] = false; }
                    l_seq.push(anode); l_seq_env.push(-1);
                    lift_emit_act_seq(out, 0, 1, ai, false);
                    out.append("    }\n");
                }
                l_gpu_phase = 0;
            }
            out.append("}\n\n");
        }
    } else {
        // Multi-word coalesced `soa struct StateNW` GPU kernel (`128-512b`).
        out.append("#gpu::kernel(256)\n");
        format(out, "fn bfs_step_nw(cur_front: const State", eff_words, "W[:], cur_len: u32,\n");
        format(out, "               nxt_front: distinct State", eff_words, "W[:], seen_fp: distinct u64[:], table_mask: u32,\n");
        out.append("               meta: distinct u32[:], viol: distinct u64[:]) {\n");
        out.append("    let gid = gpu::gid_x();\n    if gid >= cur_len || gid >= cur_front.len { return; }\n");
        for wi in 0..eff_words { format(out, "    let w", wi, " = cur_front[gid].w", wi, ";\n"); }
        // Anchor every SoA column against post-Opt DCE column pruning so PTX `.param` ABI matches `run_fp_bfs_nw` 100%!
        out.append("    if cur_len == 0xffffffff {\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, ");
        for wi in 0..eff_words { if wi > 0 { out.append(" ^ "); } format(out, "w", wi); }
        out.append("); }\n        if 0 < meta.len { let _ap = gpu::atomic_add_u32(meta, 0, 1); if _ap < nxt_front.len { ");
        for wi in 0..eff_words { format(out, "nxt_front[_ap].w", wi, " = w", wi, "; "); }
        out.append("} }\n        return;\n    }\n");
        out.append("    if !inv_ok(");
        for wi in 0..eff_words { if wi > 0 { out.append(", "); } format(out, "w", wi); }
        out.append(") {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, w0 | 1); }\n        return;\n    }\n");
        out.append("    let em = enabled_mask(");
        for wi in 0..eff_words { if wi > 0 { out.append(", "); } format(out, "w", wi); }
        out.append(");\n");
        out.append("    if (em & 0x8000000000000000) != 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, w0 | 1); }\n        return;\n    }\n");
        if check_deadlock {
            out.append("    if em == 0 {\n        if 1 < meta.len { let _ = gpu::atomic_or_u32(meta, 1, 1); }\n        if 0 < viol.len { let _ = gpu::atomic_cas_u64(viol, 0, 0, w0 | 1); }\n        return;\n    }\n");
        }
        lift_gpu_emit_unpack_vars(out, "    ", true);
        l_gpu_phase = 3;
        for ai in 0..na {
            let anode = if act_nodes.len > 0 { act_nodes[ai] } else { next_n };
            format(out, "    if ((em >> ", ai, ") & 1) != 0 {\n");
            for v in 0..nv {
                if l_vk[v] == LV_ARR_BOOL || l_vk[v] == LV_ARR_INT {
                    for ei in 0..vlen(l_vdom[v]) { format(out, "        nxt_", name_text(var_names[v]), "_", ei, " = cur_", name_text(var_names[v]), "_", ei, ";\n"); }
                } else {
                    format(out, "        nxt_", name_text(var_names[v]), " = cur_", name_text(var_names[v]), ";\n");
                }
            }
            l_seq.clear(); l_seq_env.clear();
            for v in 0..nv { l_assigned[v] = false; }
            l_seq.push(anode); l_seq_env.push(-1);
            lift_emit_act_seq(out, 0, 1, ai, false);
            out.append("    }\n");
        }
        l_gpu_phase = 0;
        out.append("}\n\n");
    }
    l_gpu_mode = false;

    if !lift_lib_mode {
        out.append("fn main() {\n");
        out.append("    var tbits: i64 = 20;\n    var fcap: i64 = 262144;\n    var spill: u8[>..] = [];\n");
        out.append("    let av = args();\n    var ai: i64 = 1;\n    while ai < av.len {\n");
        out.append("        if av[ai] == \"--table-bits\" && ai + 1 < av.len { let v, ok = parse_int(av[ai + 1]); if ok { tbits = v; } ai += 2; continue; }\n");
        out.append("        if av[ai] == \"--frontier-cap\" && ai + 1 < av.len { let v, ok = parse_int(av[ai + 1]); if ok { fcap = v; } ai += 2; continue; }\n");
        out.append("        if av[ai] == \"--spill-dir\" && ai + 1 < av.len { spill.clear(); spill.append(av[ai + 1]); ai += 2; continue; }\n");
        out.append("        ai += 1;\n    }\n");
        format(out, "    var inits: ", state_ty[..], "[>..] = [];\n    init_states(inits);\n");
        if l_gpu_tier == 1 {
            out.append("    var init_keys: u32[>..] = [];\n    for s in inits { if !in_gpu_bounds(s) { print(\"Error: Initial state violates finite GPU bounds.\"); exit(12); } init_keys.push(pack_state(s) as! u32); }\n");
            out.append("    let ctx, ok_ctx = gpu::open_best();\n    if !ok_ctx { eprint(\"error: no hardware GPU device available\"); exit(2); }\n");
            out.append("    let k, ok_k = gpu::load_bundle(ctx, gpu_bundle(bfs_step), \"bfs_step\");\n    if !ok_k { gpu::close(ctx); eprint(\"error: failed to load GPU bundle\"); exit(2); }\n");
            out.append("    var rep = gpu_bfs::GpuBfsReport {};\n");
            out.append("    gpu_bfs::run_exact_bfs_bitmap(ctx, k, init_keys[..], GPU_SPACE_SIZE, gpu_bfs::GpuBfsCfg { table_bits: tbits, frontier_cap: fcap, spill_dir: spill[..], .. }, rep);\n");
        } else if l_gpu_tier == 2 {
            out.append("    var init_keys: u64[>..] = [];\n    for s in inits { if !in_gpu_bounds(s) { print(\"Error: Initial state violates finite GPU bounds.\"); exit(12); } init_keys.push(pack_state(s)); }\n");
            out.append("    let ctx, ok_ctx = gpu::open_best();\n    if !ok_ctx { eprint(\"error: no hardware GPU device available\"); exit(2); }\n");
            out.append("    let k, ok_k = gpu::load_ptx(ctx, gpu_ptx(bfs_step), \"bfs_step\");\n    if !ok_k { gpu::close(ctx); eprint(\"error: failed to load PTX (Tier-B Q32 GPU BFS requires CUDA)\"); exit(2); }\n");
            out.append("    var rep = gpu_bfs::GpuBfsReport {};\n");
            out.append("    gpu_bfs::run_exact_bfs_q32(ctx, k, init_keys[..], GPU_PACKED_BITS, gpu_bfs::GpuBfsCfg { table_bits: tbits, frontier_cap: fcap, spill_dir: spill[..], .. }, rep);\n");
        } else if l_gpu_tier == 20 {
            out.append("    var init_keys: u64[>..] = [];\n    for s in inits { if !in_gpu_bounds(s) { print(\"Error: Initial state violates finite GPU bounds.\"); exit(12); } init_keys.push(pack_state(s)); }\n");
            out.append("    let ctx, ok_ctx = gpu::open_best();\n    if !ok_ctx { eprint(\"error: no hardware GPU device available\"); exit(2); }\n");
            out.append("    let k, ok_k = gpu::load_ptx(ctx, gpu_ptx(bfs_step), \"bfs_step\");\n    if !ok_k { gpu::close(ctx); eprint(\"error: failed to load PTX (64-bit GPU BFS requires CUDA)\"); exit(2); }\n");
            out.append("    var rep = gpu_bfs::GpuBfsReport {};\n");
            out.append("    gpu_bfs::run_exact_bfs(ctx, k, init_keys[..], gpu_bfs::GpuBfsCfg { table_bits: tbits, frontier_cap: fcap, spill_dir: spill[..], .. }, rep);\n");
        } else {
            out.append("    var init_words: u64[>..] = [];\n    for s in inits { if !in_gpu_bounds(s) { print(\"Error: Initial state violates finite GPU bounds.\"); exit(12); } for wi in 0..GPU_STATE_WORDS { init_words.push(pack_state_w(s, wi)); } }\n");
            out.append("    let ctx, ok_ctx = gpu::open_best();\n    if !ok_ctx { eprint(\"error: no hardware GPU device available\"); exit(2); }\n");
            out.append("    let k, ok_k = gpu::load_ptx(ctx, gpu_ptx(bfs_step_nw), \"bfs_step_nw\");\n    if !ok_k { gpu::close(ctx); eprint(\"error: failed to load PTX (Tier-C StateNW GPU BFS requires CUDA)\"); exit(2); }\n");
            out.append("    var rep = gpu_bfs::GpuBfsReport {};\n");
            out.append("    gpu_bfs::run_fp_bfs_nw(ctx, k, GPU_STATE_WORDS, init_words[..], gpu_bfs::GpuBfsCfg { table_bits: tbits, frontier_cap: fcap, spill_dir: spill[..], .. }, rep);\n");
        }
        out.append("    gpu::unload(k);\n    gpu::close(ctx);\n");
        out.append("    if rep.violation {\n        print(\"Error: Violation found on GPU (key=\", rep.viol_key, \", states=\", rep.states, \", level=\", rep.levels, \").\");\n");
        if !is_nw { out.append("        print_viol_state(rep.viol_key);\n"); }
        out.append("        exit(12);\n    }\n");
        out.append("    if !rep.ok { eprint(\"error: \", rep.err[..]); exit(2); }\n");
        format(out, "    print(\"Model checking completed (GPU BFS v3 ", tier_label, ", \", GPU_PACKED_BITS, \" bits). No error has been found.\");\n");
        out.append("    print(rep.states, \" distinct states found across \", rep.levels, \" levels (\");\n");
        out.append("    print(rep.states_per_s / 1000000.0, \" Mstates/s, wall=\", rep.total_ms, \" ms).\");\n}\n");
    }
    l_gpu_u32 = false;
    l_gpu_nw = 1;
    l_gpu_tier = 1;
    l_gpu_mixed = false;
    l_gpu_space = 0;
    emit(out);
}

var cmd_mode: bool = false;

// The compiler as a function, for `#insert #run tla2goose_compile("Spec.tla", "Spec.cfg", "libdir libdir");`
// (paths relative to the including file): it emits the checker's text through comptime.emit, which prints
// to standard output when no compiler runs it, so main() below is the same program as a command.
// The compile-time environment of an instance of a property (the bindings of its ∀, all constants).
recursive fn genv_of(env: i64) -> i64 {
    if env < 0 { return -1; }
    let up = genv_of(envs[env].up);
    return cpush(envs[env].name, K_CONST, envs[env].val, up);
}

fn tla2goose_compile(spec: const u8[:], cfg: const u8[:], libs: const u8[:]) {
    ct_fail = !cmd_mode;
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    libs_text.append(libs);
    load_model(spec, cfg);
    if symmetry_def >= 0 {
        sym_ps = eval(defs[symmetry_def].body, -1);
        if vk(sym_ps) != V_SET { fail(nodes[defs[symmetry_def].body].line, "SYMMETRY must evaluate to a set of permutations"); }
        for i in 0..vlen(sym_ps) {
            if vk(velem(sym_ps, i)) != V_FUN { fail(nodes[defs[symmetry_def].body].line, "SYMMETRY element is not a function"); }
        }
        use_id(sym_ps);
    }
    load_temporal();   // before the invariants and step properties are written: it adds those of a refinement property
    if iee_props.len > 0 { fail(0, "tla2goose: \\EE safety refinement requires tlc directly"); }
    if symmetry_def >= 0 && (lps.len > 0 || ic_props.len > 0 || il_props.len > 0 || iwp_props.len > 0 || ip_props.len > 0 || icond_props.len > 0) {
        fail(0, "tla2goose: SYMMETRY under temporal/CTL/prob properties requires tlc's G_prop stabilizer (fail-closed)");
    }
    layout_vars();
    g_unroll = unroll;
    g_all = vm_all(nv);
    use_id(v_false);
    use_id(v_true);
    use_id(v_empty);

    // Init
    begin_fn("gen_init", "", init_n);
    initmode = true;
    g_assigned = vm_zero();
    g_int_vars = vm_zero();
    ga(init_n, -1);
    initmode = false;
    g_int_vars = vm_zero();
    end_fn();

    // Next, partitioned by top-level action disjunct (enables --por, --coverage, --trace _action, DTMC in compiled checkers!)
    leaf_n.clear();
    leaf_env.clear();
    leaf_off.clear();
    leaf_off.push(0);
    var act_leaf_lo: i64[>..] = [];
    var act_leaf_hi: i64[>..] = [];
    let na_top = act_nodes.len;
    if na_top > 0 {
        for ai in 0..na_top {
            act_leaf_lo.push(leaf_off.len - 1);
            lstk.clear();
            lstk.push(act_nodes[ai]);
            lstk.push(-1);
            for gn in ghost_next_nodes { lstk.push(gn); lstk.push(-1); }
            top_leaves(0, lstk.len);
            act_leaf_hi.push(leaf_off.len - 1);
        }
    } else {
        lstk.clear();
        lstk.push(next_n);
        lstk.push(-1);
        top_leaves(0, 2);
    }
    let nleaves = leaf_off.len - 1;
    for i in 0..nleaves {
        let a0 = leaf_off[i];
        let a1 = leaf_off[i + 1];
        begin_fn(str("gen_next", i), "", leaf_n[a0]);
        g_assigned = vm_zero();
        g_int_vars = vm_zero();
        gk.clear();
        gkbase = 0;
        // the conjuncts after the first wait on the continuation stack, as in ga's ∧ (Kahn-sorted for M9 parity!)
        var leaf_ord: i64[>..] = [];
        if kahn_order_nodes(leaf_n[a0..a1], leaf_ord) {
            var oi = leaf_ord.len - 1;
            while oi >= 1 {
                let idx = a0 + leaf_ord[oi];
                gk.push(Cont { n: leaf_n[idx], env: leaf_env[idx], inv: -1 });
                oi -= 1;
            }
            let fidx = a0 + leaf_ord[0];
            ga(leaf_n[fidx], leaf_env[fidx]);
        } else {
            var j = a1 - 1;
            while j > a0 { gk.push(Cont { n: leaf_n[j], env: leaf_env[j], inv: -1 }); j -= 1; }
            ga(leaf_n[a0], leaf_env[a0]);
        }
        gk.clear();
        end_fn();
    }
    var jiti_val_keys: i64[>..] = [];
    var jiti_val_off: i64[>..] = [];
    var jiti_val_acts: i64[>..] = [];
    var jiti_defaults: i64[>..] = [];
    var jiti_disc_v: i64 = -1;
    var jiti_key_kind: i64 = -1;
    if na_top > 0 && na_top == act_nodes.len {
        jiti_disc_v, jiti_key_kind = analyze_jiti_next(jiti_val_keys, jiti_val_off, jiti_val_acts, jiti_defaults);
    }
    let use_jiti = jiti_disc_v >= 0 && shapes[vinfo[jiti_disc_v].shape].kind == SH_ATOM;
    prog.append("\nfn hook_next() {\n");
    if use_jiti {
        let dslot = vinfo[jiti_disc_v].slot;
        format(prog, "match cur[", dslot, "] {\n");
        for ki in 0..jiti_val_keys.len {
            let kv = jiti_val_keys[ki];
            use_id(kv);
            format(prog, "c", kv, " => {\n");
            for idx in jiti_val_off[ki]..jiti_val_off[ki + 1] {
                let ai = jiti_val_acts[idx];
                for li in act_leaf_lo[ai]..act_leaf_hi[ai] {
                    format(prog, "    gen_next", li, "();\n    if vio_kind != 0 { return; }\n");
                }
            }
            prog.append("},\n");
        }
        if jiti_key_kind >= 0 {
            format(prog, "_ => { if vk(cur[", dslot, "]) != ", jiti_key_kind, " && vk(cur[", dslot, "]) != V_MVAL { fail(0, \"comparing values of different kinds\"); } },\n}\n");
        } else {
            prog.append("_ => {},\n}\n");
        }
        for da in jiti_defaults {
            for li in act_leaf_lo[da]..act_leaf_hi[da] {
                format(prog, "gen_next", li, "();\nif vio_kind != 0 { return; }\n");
            }
        }
    } else {
        for i in 0..nleaves { format(prog, "gen_next", i, "();\nif vio_kind != 0 { return; }\n"); }
    }
    prog.append("}\n");
    prog.append("\nfn hook_next_action(a: i64) {\nmatch a {\n");
    for ai in 0..na_top {
        format(prog, ai, " => {\n");
        for li in act_leaf_lo[ai]..act_leaf_hi[ai] {
            format(prog, "    gen_next", li, "();\n    if vio_kind != 0 { return; }\n");
        }
        prog.append("},\n");
    }
    prog.append("_ => { hook_next(); },\n}\n}\n");
    format(prog, "\nfn hook_nactions() -> i64 { return ", na_top, "; }\n");
    prog.append("fn hook_action_name(a: i64) -> const u8[:] {\nmatch a {\n");
    for ai in 0..na_top { format(prog, ai, " => \"", name_text(act_name_ids[ai]), "\",\n"); }
    prog.append("_ => \"\",\n}\n}\n");
    prog.append("fn hook_action_weight(a: i64) -> f64 {\nmatch a {\n");
    for ai in 0..na_top { format(prog, ai, " => ", act_weights[ai], ",\n"); }
    prog.append("_ => 1.0,\n}\n}\n");
    prog.append("fn hook_action_comp(a: i64) -> i64 {\nmatch a {\n");
    for ai in 0..na_top { format(prog, ai, " => ", act_comp[ai], ",\n"); }
    prog.append("_ => 0,\n}\n}\n");
    format(prog, "fn hook_ncomps() -> i64 { return ", num_act_comps, "; }\n");
    prog.append("fn hook_comp_ample(cid: i64) -> bool {\nmatch cid {\n");
    for ci in 0..num_act_comps { format(prog, ci, " => ", if comp_ample[ci] { "true" } else { "false" }, ",\n"); }
    prog.append("_ => false,\n}\n}\n");
    format(prog, "fn hook_user_nvars() -> i64 { return ", user_nv, "; }\n");
    format(prog, "fn hook_has_view_or_sym() -> bool { return ", if view_def >= 0 || symmetry_def >= 0 { "true" } else { "sym_ord_mode != 0 || sym_use_1wl" }, "; }\n");
    prog.append("\nfn hook_init() { gen_init(); }\n");
    format(prog, "\nfn hook_nvars() -> i64 { return ", nv, "; }\n");
    prog.append("\nfn hook_var_value(v: i64, st: i64[:]) -> i64 {\nmatch v {\n");
    for v in 0..nv {
        g.clear();
        format(g, v, " => {\n");
        let vk0, vx0 = norm_loc(K_LOC, new_loc(v, vinfo[v].shape, 0, 0, 2));
        let vk1, vx1 = plain(vk0, vx0);
        g.append("return ");
        wref(vk1, vx1);
        g.append(";\n},\n");
        prog.append(g);
        g.clear();
    }
    prog.append("_ => { return 0; },\n}\nreturn 0;\n}\n");

    fn emit_state_pred(name: const u8[:], body: i64, env: i64) {
        begin_fn(name, " -> bool", body);
        g_assigned = vm_zero();
        g_cur = 4;
        let bk, bx = gx(body, env);
        g.append("return ");
        wbool(bk, bx);
        g.append(";\n");
        end_fn();
        g_cur = 0;
    }
    // invariants: the index of the first that fails
    for i in 0..invariants.len {
        if i < 63 && ((skip_inv_mask >> i) & 1) != 0 { continue; }
        emit_state_pred(str("gen_inv", i), defs[invariants[i]].body, -1);
    }
    for i in 0..init_preds.len {
        emit_state_pred(str("gen_initp", i), defs[init_preds[i]].body, -1);
    }
    prog.append("\nfn hook_inv() -> i64 {\n");
    for i in 0..invariants.len {
        if i < 63 && ((skip_inv_mask >> i) & 1) != 0 { continue; }
        format(prog, "if !gen_inv", i, "() { return ", i, "; }\n");
    }
    if init_preds.len > 0 {
        prog.append("if cur_index < 0 {\n");
        for i in 0..init_preds.len { format(prog, "if !gen_initp", i, "() { return ", INIT_PRED + i, "; }\n"); }
        prog.append("}\n");
    }
    prog.append("return -1;\n}\n");

    for i in 0..sometimes_defs.len {
        emit_state_pred(str("gen_some", i), defs[sometimes_defs[i]].body, -1);
    }
    prog.append("\nfn hook_sometimes() -> u64 {\nvar b: u64 = 0;\n");
    for i in 0..sometimes_defs.len {
        if i < 64 {
            format(prog, "if ((sometimes_hit >> ", i, ") & 1) == 0 && gen_some", i, "() { b |= (1 as u64) << ", i, "; }\n");
        }
    }
    prog.append("return b;\n}\n");
    for i in 0..constraints.len {
        emit_state_pred(str("gen_con", i), defs[constraints[i]].body, -1);
    }
    prog.append("\nfn hook_constraint() -> bool {\n");
    if constraints.len > 0 {
        for i in 0..constraints.len { format(prog, "if !gen_con", i, "() { return false; }\n"); }
    }
    prog.append("return true;\n}\n");
    if view_def >= 0 {
        begin_fn("gen_view", " -> i64", defs[view_def].body);
        g_assigned = vm_zero();
        g_cur = 4;
        let vk0, vx0 = gx(defs[view_def].body, -1);
        g.append("return ");
        wref(vk0, vx0);
        g.append(";\n");
        end_fn();
        g_cur = 0;
        prog.append("\nfn hook_view() -> u64 {\nreturn struct_hash(gen_view()) | 1;\n}\n");
    } else {
        prog.append("\nfn hook_view() -> u64 { return 0; }\n");
    }
    if alias_def >= 0 {
        begin_fn("gen_alias", " -> i64", defs[alias_def].body);
        g_assigned = vm_zero();
        g_cur = 3;
        let ak0, ax0 = gx(defs[alias_def].body, -1);
        g.append("return ");
        wref(ak0, ax0);
        g.append(";\n");
        end_fn();
        g_cur = 0;
        prog.append("\nfn hook_alias(row: i64[:]) -> bool {\nfor v in 0..nv { chk[v] = row[v]; }\nchk_ver += 1;\nprint_alias_val(gen_alias());\nreturn true;\n}\n");
    } else {
        prog.append("\nfn hook_alias(row: i64[:]) -> bool { let _ = row; return false; }\n");
    }
    // Tier-2 direct-slot SYMMETRY canonicalizer: hashes SH_ATOM / SH_MASK / SH_ARR slots directly
    // under every permutation without reconstructing V_SET / V_FUN values (exact match to engine's sym_fp).
    if sym_ps >= 0 && tier >= 2 {
        var sym_fn_cnt: i64 = 0;
        recursive fn emit_sym_shape(out: u8[>..<]&, sh: i64, slot: i64, cnt: i64&) -> i64 {
            let s = shapes[sh];
            let rid = cnt; cnt += 1;
            if s.kind == SH_ATOM {
                format(out, "let sh", rid, ": u64 = perm_val_hash(st[", slot, "], pi);\n");
                return rid;
            }
            if s.kind == SH_MASK {
                use_id(s.dom);
                format(out, "var sa", rid, ": u64 = 0;\nvar sb", rid, ": u64 = st[", slot, "] as! u64;\nwhile sb", rid, " != 0 { let bi", rid, " = ctz(sb", rid, "); sa", rid, " += hash_mix(perm_val_hash(velem(c", s.dom, ", bi", rid, "), pi)); sb", rid, " &= sb", rid, " - 1; }\nlet sh", rid, ": u64 = hash_mix(hash_mix((V_SET as! u64) + 101) ^ sa", rid, ") | 1;\n");
                return rid;
            }
            let cs = shapes[s.child].size;
            format(out, "var fa", rid, ": u64 = 0;\n");
            for di in 0..vlen(s.dom) {
                let dk = velem(s.dom, di);
                use_id(dk);
                let cid = emit_sym_shape(out, s.child, slot + di * cs, cnt);
                format(out, "fa", rid, " += hash_mix(perm_val_hash(c", dk, ", pi) * 31 ^ sh", cid, ");\n");
            }
            format(out, "let sh", rid, ": u64 = hash_mix(hash_mix((V_FUN as! u64) + 101) ^ fa", rid, ") | 1;\n");
            return rid;
        }
        prog.append("\nfn hook_sym_fp(st: i64[:]) -> u64 {\nif sym_ord_mode != 0 || sym_use_1wl { return sym_fp(st); }\nif sym_perms.len == 0 { return 0; }\nvar best: u64 = 0;\nfor pi in -1..sym_perms.len {\nvar h: u64 = 17;\n");
        for v in 0..nv {
            let rid = emit_sym_shape(prog, vinfo[v].shape, vinfo[v].slot, sym_fn_cnt);
            format(prog, "h = hash_mix(h ^ sh", rid, ");\n");
        }
        prog.append("let fp = h | 1;\nif pi < 0 || fp < best { best = fp; }\n}\nreturn hash_mix(best) | 1;\n}\n");
    } else {
        prog.append("\nfn hook_sym_fp(st: i64[:]) -> u64 { return sym_fp(st); }\n");
    }
    for i in 0..action_constraints.len {
        begin_fn(str("gen_ac", i), " -> bool", defs[action_constraints[i]].body);
        g_assigned = g_all;
        g_in_prop = true;
        let ak, ax = gx(defs[action_constraints[i]].body, -1);
        g.append("return ");
        wbool(ak, ax);
        g.append(";\n");
        end_fn();
    }
    g_in_prop = false;
    prog.append("\nfn hook_action_constraint() -> bool {\n");
    for i in 0..action_constraints.len { format(prog, "if !gen_ac", i, "() { return false; }\n"); }
    prog.append("return true;\n}\n");
    if postcondition_def >= 0 {
        begin_fn("gen_post", " -> bool", defs[postcondition_def].body);
        g_assigned = vm_zero();
        let pk, px = gx(defs[postcondition_def].body, -1);
        g.append("return ");
        wbool(pk, px);
        g.append(";\n");
        end_fn();
        prog.append("\nfn hook_postcondition() -> bool { return gen_post(); }\n");
    } else {
        prog.append("\nfn hook_postcondition() -> bool { return true; }\n");
    }

    // properties [A]_v: holds when v is unchanged or A holds. A known-true Next on the left
    // of ⇒ is dropped: every step the search checks is a step of Next.
    for i in 0..props.len {
        let bn = defs[props[i]].body;
        begin_fn(str("gen_prop", i), " -> bool", bn);
        g_assigned = g_all;
        g_in_prop = true;
        let uk, ux = gunchanged(unchanged_info(bn), -1, bn);
        g.append("if ");
        wbool(uk, ux);
        g.append(" { return true; }\n");
        var a = nodes[bn].a;
        // Next => R with Next the spec's own: R
        if nodes[a].k == N_IMPLIES {
            let l = nodes[a].a;
            if nodes[l].k == N_DEF && nodes[next_n].k == N_DEF && nodes[l].a == nodes[next_n].a { a = nodes[a].b; }
        }
        let ak, ax = gx(a, -1);
        g.append("return ");
        wbool(ak, ax);
        g.append(";\n");
        end_fn();
    }
    g_in_prop = false;
    prog.append("\nfn hook_prop() -> i64 {\n");
    for i in 0..props.len { format(prog, "if !gen_prop", i, "() { return ", i, "; }\n"); }
    prog.append("return -1;\n}\n");

    // temporal property instances (live.goose, front.goose load_temporal): bits 2c and 2c+1 of the state's bits are "sub"
    // and "mark"; fairness instances: bit i of a step is A_i (kind 2: the step breaks [~A]_v); engine.goose adds the
    // "changes a variable" of A_v. The names a ∀ bound are constants here: the environment of an instance is copied.
    for c in 0..lps.len {
        let lp = lps[c];
        let ge = genv_of(lp.env);
        for k in 0..2 {
            let node = if k == 0 { lp.pn } else { lp.qn };
            if node < 0 { continue; }
            emit_state_pred(str("gen_live", c, "_", k), node, ge);
        }
    }
    prog.append("\nfn hook_sbits_word(w: i64) -> u64 {\nvar b: u64 = 0;\n");
    let n_swords = max(1, (2 * lps.len + 63) / 64);
    for w in 0..n_swords {
        let c0 = w * 32;
        let c1 = min(lps.len, c0 + 32);
        format(prog, "if w == ", w, " {\n");
        for c in c0..c1 {
            let lo: u64 = (1 as u64) << ((2 * (c - c0)) as! u64);
            let hi: u64 = (1 as u64) << ((2 * (c - c0) + 1) as! u64);
            if lps[c].kind == 0 {
                format(prog, "if gen_live", c, "_0() { b |= ", lo, "; }\n");
                format(prog, "if !gen_live", c, "_1() { b |= ", hi, "; }\n");
            } else if lps[c].kind == 1 {
                format(prog, "if !gen_live", c, "_1() { b |= ", lo, "; if gen_live", c, "_0() { b |= ", hi, "; } }\n");
            } else {
                format(prog, "if !gen_live", c, "_1() { b |= ", lo, "; }\n");
            }
        }
        prog.append("return b;\n}\n");
    }
    prog.append("return 0;\n}\nfn hook_sbits() -> u64 { return hook_sbits_word(0); }\n");

    // Atomic proposition hooks for CTL / General LTL / DTMC
    for i in 0..ap_preds.len {
        emit_state_pred(str("gen_ap", i), ap_preds[i].node, genv_of(ap_preds[i].env));
    }
    prog.append("\nfn hook_apbits_word(w: i64) -> u64 {\nvar b: u64 = 0;\n");
    let n_apwords = (ap_preds.len + 63) / 64;
    for w in 0..n_apwords {
        let a0 = w * 64;
        let a1 = min(ap_preds.len, a0 + 64);
        format(prog, "if w == ", w, " {\n");
        for i in a0..a1 {
            let bit: u64 = (1 as u64) << ((i - a0) as! u64);
            format(prog, "if gen_ap", i, "() { b |= ", bit, "; }\n");
        }
        prog.append("return b;\n}\n");
    }
    prog.append("return 0;\n}\n");
    for i in 0..lfs.len {
        begin_fn(str("gen_fair", i), " -> bool", lfs[i].an);
        g_assigned = g_all;
        g_in_prop = true;
        if lfs[i].sub_u >= 0 {
            let uk, ux = gunchanged(lfs[i].sub_u, genv_of(lfs[i].env), lfs[i].an);
            g.append("if "); wbool(uk, ux); g.append(" { return ");
            g.append(if lfs[i].kind == 2 || lfs[i].kind == 4 { "true" } else { "false" });
            g.append("; }\n");
        } else {
            let user_ns = if user_nv > 0 && user_nv < nv { vinfo[user_nv].slot } else { ns };
            format(g, "var _chg = false;\nfor _v in 0..", user_ns, " { if nxt[_v] != cur[_v] { _chg = true; break; } }\nif !_chg { return ");
            g.append(if lfs[i].kind == 2 || lfs[i].kind == 4 { "true" } else { "false" });
            g.append("; }\n");
        }
        let fk, fx = gx(lfs[i].an, genv_of(lfs[i].env));
        g.append("return ");
        wbool(fk, fx);
        g.append(";\n");
        end_fn();
    }
    g_in_prop = false;
    prog.append("\nfn hook_ebits() -> u64 {\nvar b: u64 = 0;\n");
    for i in 0..lfs.len {
        let bit: u64 = (1 as u64) << (i as! u64);
        format(prog, "if gen_fair", i, "() != ", if lfs[i].kind == 2 || lfs[i].kind == 4 { "true" } else { "false" }, " { b |= ", bit, "; }\n");
    }
    prog.append("return b;\n}\n");

    // names
    prog.append("\nfn hook_var_name(v: i64) -> const u8[:] {\nmatch v {\n");
    for v in 0..nv { format(prog, v, " => \"", name_text(var_names[v]), "\",\n"); }
    prog.append("_ => \"\",\n}\n}\n");
    prog.append("\nfn hook_rule_name(kind: i64, i: i64) -> const u8[:] {\nif kind == 3 {\nreturn match i {\n");
    for i in 0..sometimes_defs.len { format(prog, i, " => \"", name_text(defs[sometimes_defs[i]].name), "\",\n"); }
    prog.append("_ => \"\",\n};\n}\nif kind == 1 {\nreturn match i {\n");
    for i in 0..invariants.len { format(prog, i, " => \"", name_text(defs[invariants[i]].name), "\",\n"); }
    for i in 0..init_preds.len { format(prog, INIT_PRED + i, " => \"", name_text(defs[init_preds[i]].name), "\",\n"); }
    prog.append("_ => \"\",\n};\n}\nreturn match i {\n");
    for i in 0..props.len { format(prog, i, " => \"", name_text(defs[props[i]].name), "\",\n"); }
    prog.append("_ => \"\",\n};\n}\n");

    // the constants, replayed in id order so that every c<id> is the id it names
    var head: u8[>..<] = [];
    head.append("// Generated by tla2goose from ");
    head.append(spec);
    head.append(". Do not edit.\n\nimport std;\nimport os;\nimport vals;\nimport engine;\nimport live;\n\n");
    var rank: i64 = 0;
    var rank_of: i64[>..] = [];
    for v in 0..used.len {
        rank_of.push(rank);
        if used[v] { rank += 1; }
    }
    // a name c<id> only for the ids the code names (the elements of a constant set need none): a
    // model with 31k constant values wrote 31k of these lines
    var named: bool[>..] = [];
    named.resize(used.len, false);
    // marks x for every whole word c<x> of t
    fn scan_names(t: const u8[:], named: bool[>..]&) {
        var i: i64 = 0;
        while i < t.len {
            if !is_id_char(t[i]) { i += 1; continue; }
            var j = i + 1;
            while j < t.len && is_id_char(t[j]) { j += 1; }
            if t[i] == 'c' && j > i + 1 {
                var x: i64 = 0;
                var digits = true;
                for q in i + 1..j {
                    if t[q] < '0' || t[q] > '9' { digits = false; break; }
                    x = x * 10 + ((t[q] as i64) - 48);
                }
                if digits && x < named.len { named[x] = true; }
            }
            i = j;
        }
    }
    scan_names(prog, named);
    if sym_ps >= 0 && sym_ps < named.len { named[sym_ps] = true; }
    for v in 0..used.len { if used[v] && named[v] { format(head, "let c", v, " = ", rank_of[v], ";\n"); } }
    // the values as data for rt_setup_table (vals.goose), in string pieces of about 4 KB
    head.append("\nfn setup_values() {\nvar d: u8[>..<] = [];\nd.append(\"");
    var first: i64 = 0;
    for v in 0..3 { if v < used.len && used[v] { first += 1; } }
    var piece: i64 = 0;
    fn put_byte(out: u8[>..<]&, c: u8, piece: i64&) {
        if piece >= 4000 { out.append("\");\nd.append(\""); piece = 0; }
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); piece += 2; }
        else if c == '\n' { out.append("\\n"); piece += 2; }
        else if c == '\r' { out.append("\\r"); piece += 2; }
        else if c == '\t' { out.append("\\t"); piece += 2; }
        else { out.push(c); piece += 1; }
    }
    fn put_text(out: u8[>..<]&, t: const u8[:], piece: i64&) { for c in t { put_byte(out, c, piece); } }
    for v in 3..used.len {
        if !used[v] { continue; }
        let kd = vk(v);
        if kd == V_INT {
            put_text(head, str("I", vint(v), " "), piece);
        } else if kd == V_STR || kd == V_MVAL {
            let vo = voff(v);
            let vl = vlen(v);
            put_text(head, str(if kd == V_MVAL { "M" } else { "S" }, vl, ":"), piece);
            for j in vo..vo + vl { put_byte(head, sbytes[j], piece); }
        } else {
            put_text(head, str(if kd == V_SET { "E" } else { "F" }, vlen(v), " "), piece);
            for i in 0..vlen(v) { put_text(head, str(rank_of[velem(v, i)], " "), piece); }
        }
    }
    format(head, "\");\nrt_setup_table(d, ", first, ");\n");
    head.append("}\n");
    head.append("\nfn checker_main() {\n");
    if !check_deadlock { head.append("check_deadlock = false;\n"); }
    head.append("let av = args();\nv_false = intern(V_BOOL, 0, 0);\nv_true = intern(V_BOOL, 1, 0);\nv_empty = mk_set(tmp.len);\nsetup_values();\n");
    if sym_ps >= 0 { format(head, "let sym_err = sym_load(c", sym_ps, ");\nif sym_err.len > 0 { print(sym_err); exit(2); }\n"); }
    format(head, "nv = ", ns, ";\nfor v in 0..nv { cur.push(-1); nxt.push(-1); }\n");
    for s in 0..ns { raw_slot_mark.push(false); slot_w.push(if tier >= 2 { idbits } else { 32 }); }
    for v in 0..nv { mark_raw(vinfo[v].shape, vinfo[v].slot); }
    for s in 0..ns { if raw_slot_mark[s] { head.append("raw_slot.push(true);\n"); } else { head.append("raw_slot.push(false);\n"); } }
    for s in 0..ns { format(head, "slot_bits.push(", slot_w[s], ");\n"); }
    // `53C-TLA-FIX-TURBO`: infer tight `slot_radices` from static `TypeOK`/`Init` domains so `cpu_bm_try_init()`
    // activates the <=28b 1-bit exact bitmap in compiled checkers (self-heals via `cpu_bm_disable_and_backfill` if exceeded!).
    var t2_rad: i64[>..] = [];
    t2_rad.resize(ns, 0);
    for s in 0..ns { if raw_slot_mark[s] && slot_w[s] > 0 && slot_w[s] <= 26 { t2_rad[s] = (1 as! i64) << (slot_w[s] as! u64); } }
    recursive fn infer_t2_rad(n: i64) {
        if n < 0 { return; }
        let nd .= nodes[n];
        if nd.k == N_AND { for i in 0..nd.n { infer_t2_rad(kid(n, i)); } return; }
        if nd.k == N_DEF && !defs[nd.a].is_rec { infer_t2_rad(defs[nd.a].body); return; }
        if nd.k == N_IN {
            let v = var_of(nd.a);
            if v >= 0 && v < nv && shapes[vinfo[v].shape].kind == SH_ATOM && is_static(nd.b, -1) && small_static_set(nd.b) {
                let dset = fold(nd.b, -1);
                if vk(dset) == V_SET && vlen(dset) > 0 {
                    var mx: i64 = 0;
                    var has_unranked = false;
                    for j in 0..vlen(dset) {
                        let ev = velem(dset, j);
                        if ev < rank_of.len && used[ev] {
                            let rk = rank_of[ev];
                            if rk + 1 > mx { mx = rk + 1; }
                        } else {
                            has_unranked = true;
                        }
                    }
                    if has_unranked {
                        let est = rank + vlen(dset) + 8;
                        if est > mx { mx = est; }
                    }
                    let sl = vinfo[v].slot;
                    if mx > 0 && (t2_rad[sl] == 0 || mx < t2_rad[sl]) { t2_rad[sl] = mx; }
                }
            }
        }
    }
    for inv_d in invariants { infer_t2_rad(defs[inv_d].body); }
    infer_t2_rad(init_n);
    var all_rad_ok = ns > 0;
    for s in 0..ns { if t2_rad[s] <= 0 { all_rad_ok = false; break; } }
    if all_rad_ok {
        for s in 0..ns { format(head, "slot_radices.push(", t2_rad[s], ");\n"); }
    }
    format(head, "live_checks = ", lps.len, ";\nlive_words = ", max(1, (2 * lps.len + 63) / 64),
           ";\nlive_fair = ", lfs.len, ";\nlive_naps = ", ap_preds.len, ";\nlive_ap_words = ", (ap_preds.len + 63) / 64,
           ";\nsometimes_count = ", sometimes_defs.len, ";\nsometimes_hit = 0;\n");
    for c in 0..lps.len {
        format(head, "live_kind.push(", lps[c].kind, ");\nlive_prop_bit.push(",
               if lps[c].kind == 3 { (1 as u64) << (lps[c].pn as! u64) } else { 0 as u64 }, ");\n");
    }
    for i in 0..lfs.len {
        let bit: u64 = (1 as u64) << (i as! u64);
        let target: const u8[:] = if lfs[i].kind == 0 { "live_wf" } else if lfs[i].kind == 1 { "live_sf" }
                                  else if lfs[i].kind == 2 { "live_forbid" } else { "live_act_ev" };
        format(head, target, " |= ", bit, ";\n");
    }
    fn append_escaped_str(dst: u8[>..<]&, s: const u8[:]) {
        for ch in s {
            if ch == '\\' || ch == '"' { dst.push('\\'); dst.push(ch); }
            else if ch == '\n' { dst.append("\\n"); }
            else if ch == '\r' { dst.append("\\r"); }
            else if ch == '\t' { dst.append("\\t"); }
            else { dst.push(ch); }
        }
    }
    for cp in icond_props {
        let lbl = il_labels[cp.label_off..cp.label_off + cp.label_len];
        let bit: u64 = (1 as u64) << (cp.bad_bit_idx as! u64);
        head.append("{ let lo, ll = live_add_label(\"");
        append_escaped_str(head, lbl);
        format(head, "\"); live_cond_props.push(LiveCondProp { init_ap: ", cp.init_ap, ", bad_bit: ", bit, ", label_off: lo, label_len: ll }); }\n");
    }
    for nd in il_nodes { format(head, "ltl_nodes.push(LtlNode { k: ", nd.k, ", a: ", nd.a, ", b: ", nd.b, " });\n"); }
    for c in ic_props {
        let lbl = il_labels[c.label_off..c.label_off + c.label_len];
        head.append("{ let lo, ll = live_add_label(\"");
        append_escaped_str(head, lbl);
        format(head, "\"); live_ctls.push(LiveCtl { kind: ", c.kind, ", p_ap: ", c.p_ap, ", q_ap: ", c.q_ap, ", label_off: lo, label_len: ll }); }\n");
    }
    for l in il_props {
        let lbl = il_labels[l.label_off..l.label_off + l.label_len];
        head.append("{ let lo, ll = live_add_label(\"");
        append_escaped_str(head, lbl);
        format(head, "\"); live_ltls.push(LiveLtl { root: ", l.root, ", has_next: ", if l.has_next { "true" } else { "false" }, ", label_off: lo, label_len: ll }); }\n");
    }
    for wp in iwp_props {
        let lbl = il_labels[wp.label_off..wp.label_off + wp.label_len];
        head.append("{ let lo, ll = live_add_label(\"");
        append_escaped_str(head, lbl);
        format(head, "\"); live_while_plus.push(LiveWhilePlus { f_root: ", wp.f_root, ", g_root: ", wp.g_root, ", has_next: ", if wp.has_next { "true" } else { "false" }, ", label_off: lo, label_len: ll }); }\n");
    }
    for pr in ip_props {
        let lbl = il_labels[pr.label_off..pr.label_off + pr.label_len];
        head.append("{ let lo, ll = live_add_label(\"");
        append_escaped_str(head, lbl);
        format(head, "\"); live_probs.push(LiveProb { bound_steps: ", pr.bound_steps, ", targ_ap: ", pr.targ_ap, ", op: ", pr.op, ", threshold: ", pr.threshold, ", label_off: lo, label_len: ll }); }\n");
    }
    head.append("tool_name_buf.clear(); tool_name_buf.append(\"tla2goose\");\n");
    head.append("spec_label_buf.clear(); spec_label_buf.append(\"");
    append_escaped_str(head, spec);
    head.append("\");\n");
    head.append("inv_nxt_direct = true;\ntrust_assigned = true;\nfor v in 0..nv { chk.push(-1); }\n");
    if tla_int32 { head.append("tla_int32 = true;\n"); }
    head.append("var workers: i64 = 0;\nvar trace_arg: i64 = -1;\nvar ai: i64 = 1;\nwhile ai < av.len {\n    if (av[ai] == \"--workers\" || av[ai] == \"-workers\" || av[ai] == \"-w\") && ai + 1 < av.len {\n        if av[ai + 1] == \"auto\" { let ht = hardware_threads(); workers = if ht > 1 { ht } else { 1 }; } else { let w, ok = parse_int(av[ai + 1]); if !ok || w < 0 { print(\"--workers takes a count\"); exit(2); } workers = w; }\n        ai += 2; continue;\n    }\n    if av[ai] == \"--no-deadlock\" { check_deadlock = false; ai += 1; continue; }\n    if av[ai] == \"--int32\" { tla_int32 = true; ai += 1; continue; }\n    if av[ai] == \"--exact\" { exact_mode = true; ai += 1; continue; }\n    if av[ai] == \"--por\" { por_mode = true; ai += 1; continue; }\n    if av[ai] == \"--coverage\" { coverage_mode = true; ai += 1; continue; }\n    if av[ai] == \"--check-coverage\" { coverage_mode = true; check_coverage = true; ai += 1; continue; }\n    if av[ai] == \"--symmetry-mode\" && ai + 1 < av.len { let m = av[ai + 1]; sym_ord_mode = if m == \"monotonic\" { 1 } else if m == \"ordinal\" { 2 } else if m == \"full\" { 0 } else { print(\"unknown --symmetry-mode\"); exit(2); 0 }; ai += 2; continue; }\n    if av[ai].len >= 16 && av[ai][..16] == \"--symmetry-mode=\" { let m = av[ai][16..]; sym_ord_mode = if m == \"monotonic\" { 1 } else if m == \"ordinal\" { 2 } else if m == \"full\" { 0 } else { print(\"unknown --symmetry-mode\"); exit(2); 0 }; ai += 1; continue; }\n    if av[ai] == \"--emit-test\" && ai + 1 < av.len { emit_test_path.clear(); emit_test_path.append(av[ai + 1]); ai += 2; continue; }\n    if av[ai] == \"--trace\" && ai + 1 < av.len { trace_arg = ai + 1; ai += 2; continue; }\n    if av[ai] == \"--trace-max-stutter\" && ai + 1 < av.len { let ms, ok = parse_int(av[ai + 1]); if !ok || ms < 1 { print(\"--trace-max-stutter takes a positive integer\"); exit(2); } trace_max_stutter = ms; ai += 2; continue; }\n    if av[ai] == \"--format\" && ai + 1 < av.len {\n        let f = av[ai + 1]; output_format = if f == \"json\" { 1 } else if f == \"sarif\" { 2 } else { 0 }; ai += 2; continue;\n    }\n    if av[ai].len >= 9 && av[ai][..9] == \"--format=\" {\n        let f = av[ai][9..]; output_format = if f == \"json\" { 1 } else if f == \"sarif\" { 2 } else { 0 }; ai += 1; continue;\n    }\n    ai += 1;\n}\n");
    // Compile-time M12/M13 static soundness gates baked into compiled checker so `--symmetry-mode=monotonic|ordinal`
    // can NEVER bypass M12/M13 refusal at runtime!
    let t2_has_live = lps.len > 0 || ic_props.len > 0 || il_props.len > 0 || iwp_props.len > 0
        || ip_props.len > 0 || icond_props.len > 0 || lfs.len > 0 || iee_props.len > 0;
    var t2_vint_sym = false;
    if sym_ps >= 0 {
        for pi in 0..vlen(sym_ps) {
            let p = velem(sym_ps, pi);
            let pm = vlen(p) / 2;
            for j in 0..pm { if vk(velem(p, 2 * j)) == V_INT { t2_vint_sym = true; break; } }
            if t2_vint_sym { break; }
        }
    }
    for sm in 1..3 {
        let bad = if t2_has_live { 6 } else if t2_vint_sym { 5 } else { sym_check_m12_reason(sm) };
        if bad != 0 {
            let msg = sym_m12_reason_msg(sm, bad);
            let rule: const u8[:] = if bad == 6 { "tla/symmetry/unsound_liveness" } else { "tla/symmetry/unsound_mode" };
            format(head, "if sym_ord_mode == ", sm, " { let msg = \"");
            append_escaped_str(head, msg[..]);
            format(head, "\"; if output_format == 0 { eprint(\"Error: \", msg, \"\\n\"); } emit_verdict_and_exit(false, \"", rule, "\", msg, 2); }\n");
        }
    }
    head.append("if trace_arg > 0 { validate_trace_v2(av[trace_arg]); return; }\n");
    head.append("let t0 = clock();\nsearch(workers);\nif output_format == 0 {\n    print(\"values interned: \", vh.len);\n    print(\"search \", ((t_end - t0) * 1000.0) as! i64, \" ms\");\n}\n}\n");
    emit(head);
    emit(prog);
    emit("\nfn main() { checker_main(); }\n");   // the root file's text defines the entry
}
