// The interpreter: evaluation of resolved nodes over value ids, and the action walker
// (successors from a continuation stack). Shared by tlc.goose and the compiler, which
// uses eval to fold constants.

import std;
import vals;
import front;

// ---------------------------------------------------------------- temporal part of a model
// One instance of a temporal property: kind 0 is □P ⇒ ◇□Q, 1 is P ~> Q (also □(P ⇒ ◇Q)), 2 is ◇Q; env binds the
// names of the ∀ it came from.
struct LProp { kind: i64, pn: i64, qn: i64, env: i64, def: i64 }
// One fairness conjunct instance: 0 is WF_v(A), 1 is SF_v(A), 2 is ◇□[¬A]_v (a step of A is not in the cycle).
// `sub_node` holds the resolved subscript expression `v` (for static audit); `sub_u` holds its `unchanged_info` index.
struct LFair { kind: i64, an: i64, env: i64, sub_node: i64 = -1, sub_u: i64 = -1 }
// Atomic state propositions for CTL, general LTL Büchi tableau, and DTMC probabilistic queries.
struct APred { node: i64, env: i64 }
struct ILtlNode { k: i64, a: i64, b: i64 }   // k: 0=TRUE,1=FALSE,2=AP,3=NAP,4=AND,5=OR,6=X,7=U,8=R
struct ILtlProp { root: i64, has_next: bool, label_off: i64, label_len: i64 }
struct ICtlProp { kind: i64, p_ap: i64, q_ap: i64, label_off: i64, label_len: i64 }
struct IProbProp { bound_steps: i64, targ_ap: i64, op: i64, threshold: f64, label_off: i64, label_len: i64 }
struct ICondProp { init_ap: i64, bad_bit_idx: i64, label_off: i64, label_len: i64 }
struct IWhilePlus { f_root: i64, g_root: i64, has_next: bool, label_off: i64, label_len: i64 }
struct IEeProp { body: i64, h0: i64, hn: i64, env: i64, def: i64, label_off: i64, label_len: i64 }
var lps: LProp[>..] = [];
var lfs: LFair[>..] = [];
var ap_preds: APred[>..] = [];
var il_nodes: ILtlNode[>..] = [];
var il_props: ILtlProp[>..] = [];
var ic_props: ICtlProp[>..] = [];
var ip_props: IProbProp[>..] = [];
var icond_props: ICondProp[>..] = [];
var iwp_props: IWhilePlus[>..] = [];
var iee_props: IEeProp[>..] = [];
var iee_hvars: i64[>..] = [];
var il_labels: u8[>..] = [];

// ---------------------------------------------------------------- evaluation
const MAX_EVAL_DEPTH: i64 = 1024;
var eval_depth: i64 = 0;

struct EnvE { name: i64, val: i64, up: i64, run: i64 = 0 }
var envs: EnvE[>..<] = [];

// CP-199: Flat-frame O(1) lexical env indexing (`run` tracks contiguous stack suffix depth).
fn bind(name: i64, val: i64, up: i64) -> i64 {
    let idx = envs.len;
    let r = if up == idx - 1 && up >= 0 { envs[up].run + 1 } else { 0 };
    envs.push(EnvE { name: name, val: val, up: up, run: r });
    return idx;
}
fn lookup(hops: i64, env: i64) -> i64 {
    let r0 = envs[env].run;
    if hops <= r0 { return envs[env - hops].val; }
    var e = envs[env - r0].up;
    var rem = hops - r0 - 1;
    while rem > 0 {
        let r = envs[e].run;
        if rem <= r { return envs[e - rem].val; }
        e = envs[e - r].up;
        rem -= r + 1;
    }
    return envs[e].val;
}

var primed = false;          // evaluating e' for an expression e: variables read nxt

fn bool_of(v: i64, ln: i64) -> bool {
    if v == v_true { return true; }
    if v != v_false { fail(ln, "not a boolean"); }
    return false;
}
fn int_of(v: i64, ln: i64) -> i64 {
    if vk(v) != V_INT { fail(ln, "not an integer"); }
    return vint(v);
}

// `53C-TLA-FIX-TURBO`: `stlaplus` Quick unboxed integer & boolean fast paths (0 `mk_int`/`intern` boxing on hot arithmetic/comparisons)
// + `Once` (`cur_ver`-stamped) 1-slot memo for pure 0-arg unprimed `N_DEF`s.
var def_once_ok: i8[>..] = [];    // 0=uncomputed, 1=cacheable, -1=not cacheable
var def_once_ver: i64[>..] = [];
var def_once_val: i64[>..] = [];

recursive fn def_once_scan(n: i64, depth: i64 = 24) -> bool {
    if n < 0 { return true; }
    if depth <= 0 { return false; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_PRIME || k == N_ENABLED || k == N_UNCHANGED { return false; }
    if k == N_SUBST { return def_once_scan(nd.a, depth - 1); }
    if k == N_BUILTIN && (nd.a == B_PRINT || nd.a == B_PRINTT || nd.a == B_ASSERT || nd.a == B_RANDOMELEM) { return false; }
    if k == N_DEF { return !defs[nd.a].is_rec && def_once_scan(defs[nd.a].body, depth - 1); }
    if k == N_APPLY {
        for i in 0..nd.n { if !def_once_scan(kid(n, i), depth - 1) { return false; } }
        return !defs[nd.a].is_rec && def_once_scan(defs[nd.a].body, depth - 1);
    }
    if !node_raw_kids(n) {
        for i in 0..nd.n { if !def_once_scan(kid(n, i), depth - 1) { return false; } }
    }
    if a_ref(n) && !def_once_scan(nd.a, depth - 1) { return false; }
    if b_ref(k) && nd.b >= 0 && !def_once_scan(nd.b, depth - 1) { return false; }
    if k == N_IF && nd.c >= 0 && !def_once_scan(nd.c, depth - 1) { return false; }
    return true;
}

recursive fn eval_i64(n: i64, env: i64) -> i64, bool {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_NUM { return vint(nd.a), true; }
    if k == N_CONSTV {
        if vk(nd.a) == V_INT { return vint(nd.a), true; }
        return 0, false;
    }
    if k == N_VAR {
        let v = if initmode || primed { nxt[nd.a] } else { cur[nd.a] };
        if v >= 0 && vk(v) == V_INT { return vint(v), true; }
        return 0, false;
    }
    if k == N_PRIME {
        let t = nd.a;
        if nodes[t].k == N_VAR {
            let v = nxt[nodes[t].a];
            if v >= 0 && vk(v) == V_INT { return vint(v), true; }
        }
        return 0, false;
    }
    if k == N_BOUND || k == N_AT {
        if env < 0 { return 0, false; }
        let v = lookup(nd.b, env);
        if vk(v) == V_INT { return vint(v), true; }
        return 0, false;
    }
    if k == N_PLUS || k == N_MINUS || k == N_STAR {
        let a, ok1 = eval_i64(nd.a, env);
        if !ok1 { return 0, false; }
        let b, ok2 = eval_i64(nd.b, env);
        if !ok2 { return 0, false; }
        var r: i64 = 0;
        var ok = false;
        if k == N_PLUS { r, ok = rt_add(a, b, tla_int32); }
        else if k == N_MINUS { r, ok = rt_sub(a, b, tla_int32); }
        else { r, ok = rt_mul(a, b, tla_int32); }
        if !ok { fail(nd.line, if tla_int32 { "integer overflow (--int32 range)" } else { "64-bit integer overflow" }); }
        return r, true;
    }
    if k == N_DEF && !defs[nd.a].is_rec {
        return eval_i64(defs[nd.a].body, -1);
    }
    return 0, false;
}

// Pure closed-constant integer evaluator (never reads `cur[]`, `nxt[]`, or `envs[]`).
fn static_eval_i64(n: i64) -> i64, bool {
    if n < 0 { return 0, false; }
    let k = nodes[n].k;
    if k != N_NUM && k != N_CONSTV && nodes[n].isk != 1 { return 0, false; }
    return eval_i64(n, -1);
}

// Soundness & OOM guard: true iff `s` is a small static set (`<= 4096` elems) safe to materialize via `eval(s, -1)`
// during radix inference or auto-symmetry discovery (blocks giant `1..1000000000`, `SUBSET`, or `FUNCSET` explosions!).
recursive fn small_static_set(s: i64, depth: i64 = 8) -> bool {
    if s < 0 || depth <= 0 || nodes[s].isk != 1 || infinite_set(s) { return false; }
    let nd .= nodes[s];
    let k = nd.k;
    if k == N_CONSTV { return vk(nd.a) == V_SET && vlen(nd.a) <= 4096; }
    if k == N_SETENUM { return nd.n <= 4096; }
    if k == N_DOTDOT {
        let a, ok1 = eval_i64(nd.a, -1);
        let b, ok2 = eval_i64(nd.b, -1);
        return ok1 && ok2 && b >= a && ((b as! u64) - (a as! u64)) <= 4095;
    }
    if k == N_DEF { return !defs[nd.a].is_rec && small_static_set(defs[nd.a].body, depth - 1); }
    if k == N_CUP || k == N_CAP || k == N_SETMINUS {
        return small_static_set(nd.a, depth - 1) && small_static_set(nd.b, depth - 1);
    }
    return false;
}

recursive fn eval(n: i64, env: i64) -> i64 {
    if nodes[n].isk == 1 {
        let c = nodes[n].cache;
        if c >= 0 { return c; }
        let v = eval_raw(n, env);
        nodes[n].cache = v as! i32;
        return v;
    }
    return eval_raw(n, env);
}

recursive fn eval_bool(n: i64, env: i64) -> bool {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_AND {
        for i in 0..nd.n { if !eval_bool(kid(n, i), env) { return false; } }
        return true;
    }
    if k == N_OR {
        for i in 0..nd.n { if eval_bool(kid(n, i), env) { return true; } }
        return false;
    }
    if k == N_NOT { return !eval_bool(nd.a, env); }
    if k == N_IMPLIES { return !eval_bool(nd.a, env) || eval_bool(nd.b, env); }
    if k == N_EQUIV { return eval_bool(nd.a, env) == eval_bool(nd.b, env); }
    if k == N_LT || k == N_LE || k == N_GT || k == N_GE {
        let a, ok1 = eval_i64(nd.a, env);
        if ok1 {
            let b, ok2 = eval_i64(nd.b, env);
            if ok2 {
                return if k == N_LT { a < b } else if k == N_LE { a <= b } else if k == N_GT { a > b } else { a >= b };
            }
        }
    } else if k == N_EQ || k == N_NEQ {
        let a, ok1 = eval_i64(nd.a, env);
        if ok1 {
            let b, ok2 = eval_i64(nd.b, env);
            if ok2 { return (a == b) == (k == N_EQ); }
        }
    }
    return bool_of(eval(n, env), nd.line);
}

// Is the set expression one that cannot be built (Nat, Int, STRING, Seq(S), a record set or SUBSET over one)?
recursive fn infinite_set(s: i64) -> bool {
    let k = nodes[s].k;
    if k == N_NAT || k == N_INTSET || k == N_REALSET || k == N_STRSET || k == N_SEQSET { return true; }
    if k == N_DEF { return infinite_set(defs[nodes[s].a].body); }
    if k == N_SUBSET { return infinite_set(nodes[s].a); }
    if k == N_RECSET { for i in 0..nodes[s].n { if infinite_set(nodes[kid(s, i)].b) { return true; } } }
    return false;
}

// Strictly infinite sets (never empty or singleton, unlike `Seq({})` or `[a : {}, b : Nat]`).
recursive fn strictly_infinite_set(s: i64) -> bool {
    let k = nodes[s].k;
    if k == N_NAT || k == N_INTSET || k == N_REALSET || k == N_STRSET { return true; }
    if k == N_DEF { return strictly_infinite_set(defs[nodes[s].a].body); }
    if k == N_SUBSET { return strictly_infinite_set(nodes[s].a); }
    return false;
}

// Membership without building the set where the set is large or infinite.
recursive fn member(x: i64, s: i64, env: i64) -> bool {
    let k = nodes[s].k;
    let ln = nodes[s].line;
    if k == N_NAT { return vk(x) == V_INT && vint(x) >= 0; }
    if k == N_INTSET { return vk(x) == V_INT; }
    if k == N_STRSET { return vk(x) == V_STR; }
    if k == N_DOTDOT {
        let a = int_of(eval(nodes[s].a, env), ln);
        let b = int_of(eval(nodes[s].b, env), ln);
        return vk(x) == V_INT && vint(x) >= a && vint(x) <= b;
    }
    if k == N_SUBSET {
        if vk(x) != V_SET { return false; }
        for i in 0..vlen(x) { if !member(velem(x, i), nodes[s].a, env) { return false; } }
        return true;
    }
    if k == N_RECSET {
        // a record with exactly these fields, each in its set
        if vk(x) != V_FUN || vlen(x) != 2 * nodes[s].n { return false; }
        for i in 0..nodes[s].n {
            let f = kid(s, i);
            let v = fun_at(x, nodes[f].a);
            if v < 0 || !member(v, nodes[f].b, env) { return false; }
        }
        return true;
    }
    if k == N_SUBST { return member(x, nodes[s].a, -1); }
    if k == N_DEF { return member(x, defs[nodes[s].a].body, -1); }
    if k == N_SEQSET {
        // a sequence: a function on 1..n with values in the set
        if vk(x) != V_FUN { return false; }
        let n = vlen(x) / 2;
        for i in 0..n {
            let key = velem(x, 2 * i);
            if vk(key) != V_INT || vint(key) < 1 || vint(key) > n { return false; }
            if !member(velem(x, 2 * i + 1), nodes[s].a, env) { return false; }
        }
        return true;
    }
    if k == N_SETMINUS { return member(x, nodes[s].a, env) && !member(x, nodes[s].b, env); }
    if k == N_CUP { return member(x, nodes[s].a, env) || member(x, nodes[s].b, env); }
    if k == N_CAP { return member(x, nodes[s].a, env) && member(x, nodes[s].b, env); }
    if k == N_FUNCSET {
        if vk(x) != V_FUN { return false; }
        let dom = eval(nodes[s].a, env);
        if vlen(dom) * 2 != vlen(x) { return false; }
        for i in 0..vlen(dom) {
            if velem(x, 2 * i) != velem(dom, i) { return false; }
            if !member(velem(x, 2 * i + 1), nodes[s].b, env) { return false; }
        }
        return true;
    }
    let sv = eval(s, env);
    if vk(sv) != V_SET { fail(ln, "\\in on a non-set"); }
    return set_has(sv, x);
}

// Shared level-guard checker for `ExistsPlan` (reused by `each_binding`, `each_binding_exists_planned`, `act_exists`, `act_exists_planned`).
fn exists_check_guards(p: const ExistsPlan&, lvl: i64, env: i64, npad: i64) -> bool {
    var any_g = false;
    for ci in 0..p.m { if p.conj_lvl[ci] == lvl { any_g = true; break; } }
    if !any_g { return true; }
    let em = envs.len;
    var pe = env;
    for _ in 0..npad { pe = bind(-99, v_false, pe); }
    var ok = true;
    for ci in 0..p.m {
        if p.conj_lvl[ci] == lvl && !eval_bool(p.conjs[ci], pe) { ok = false; break; }
    }
    envs.resize(em);
    return ok;
}

// Enumerates the binders kid(n, i..) and does the node's job for each binding.
// Returns true to stop early (a witness for ∃, a counterexample for ∀).
recursive fn each_binding_exists_planned(n: i64, i: i64, env: i64, p: const ExistsPlan&) -> bool {
    let nb = p.nb;
    if i == nb {
        for ci in 0..p.m {
            if p.conj_lvl[ci] == nb {
                if !eval_bool(p.conjs[ci], env) { return false; }
            }
        }
        return true;
    }
    let b = kid(n, i);
    let ln = nodes[b].line;
    let npad = p.after_slots[i];
    let inv = p.inv_rhs[i];
    if inv >= 0 && nodes[b].c == 0 {
        let dom_n = nodes[b].b;
        var is_dd = false;
        var lo: i64 = 0;
        var hi: i64 = -1;
        var sv: i64 = -1;
        if nodes[dom_n].k == N_DOTDOT {
            is_dd = true;
            lo = int_of(eval(nodes[dom_n].a, env), ln);
            hi = int_of(eval(nodes[dom_n].b, env), ln);
            if lo > hi { return false; }
        } else {
            sv = eval(dom_n, env);
            if vk(sv) != V_SET { fail(ln, "binder over a non-set"); }
            if vlen(sv) == 0 { return false; }
        }
        let em = envs.len;
        var pe = env;
        for _ in 0..npad + 1 { pe = bind(-99, v_false, pe); }
        let val = eval(inv, pe);
        envs.resize(em);
        let in_dom = if is_dd { vk(val) == V_INT && vint(val) >= lo && vint(val) <= hi } else { set_has(sv, val) };
        if !in_dom { return false; }
        let e = bind(nodes[b].a, val, env);
        var stop = false;
        if exists_check_guards(p, i, e, npad) { stop = each_binding_exists_planned(n, i + 1, e, p); }
        envs.pop();
        return stop;
    }
    let dom_n = nodes[b].b;
    if nodes[b].c == 0 && nodes[dom_n].k == N_DOTDOT {
        let lo = int_of(eval(nodes[dom_n].a, env), ln);
        let hi = int_of(eval(nodes[dom_n].b, env), ln);
        if lo > hi { return false; }
        var iv = lo;
        loop {
            let e = bind(nodes[b].a, mk_int(iv), env);
            var stop = false;
            if exists_check_guards(p, i, e, npad) { stop = each_binding_exists_planned(n, i + 1, e, p); }
            envs.pop();
            if stop { return true; }
            if iv == hi { break; }
            iv += 1;
        }
        return false;
    }
    let s = eval(dom_n, env);
    if vk(s) != V_SET { fail(ln, "binder over a non-set"); }
    if nodes[b].c == 1 {
        let arity = nodes[b].n;
        for j in 0..vlen(s) {
            let tup = velem(s, j);
            if vk(tup) != V_FUN || vlen(tup) / 2 != arity { fail(ln, "tuple binder arity mismatch"); }
            var e = bind(-9, tup, env);
            for t in 0..arity {
                let cv = fun_at(tup, mk_int(t + 1));
                if cv < 0 { fail(ln, "tuple binder arity mismatch"); }
                e = bind(kid(b, t), cv, e);
            }
            var stop = false;
            if exists_check_guards(p, i, e, npad) { stop = each_binding_exists_planned(n, i + 1, e, p); }
            envs.resize(envs.len - (1 + arity));
            if stop { return true; }
        }
        return false;
    }
    for j in 0..vlen(s) {
        let e = bind(nodes[b].a, velem(s, j), env);
        var stop = false;
        if exists_check_guards(p, i, e, npad) { stop = each_binding_exists_planned(n, i + 1, e, p); }
        envs.pop();
        if stop { return true; }
    }
    return false;
}

recursive fn each_binding(n: i64, i: i64, env: i64) -> bool {
    let k = nodes[n].k;
    if i == 0 && k == N_EXISTS && nodes[n].n >= 1 && nodes[n].n <= 32 && nodes[n].a >= 0 && nodes[nodes[n].a].k == N_AND {
        var ep = ExistsPlan {};
        if plan_exists(n, vm_zero(), false, ep) {
            if !exists_check_guards(ep, -1, env, ep.total_slots) { return false; }
            return each_binding_exists_planned(n, 0, env, ep);
        }
    }
    if i == nodes[n].n {
        if k == N_EXISTS { return eval_bool(nodes[n].a, env); }
        if k == N_FORALL { return !eval_bool(nodes[n].a, env); }
        if k == N_SETMAP { tmp.push(eval(nodes[n].a, env)); return false; }
        // N_FUNC: single binder (or tuple binder) -> scalar/tuple key; multiple binders -> tuple key
        let nb = nodes[n].n;
        var key: i64 = 0;
        if nb == 1 {
            let b0 = kid(n, 0);
            if nodes[b0].c == 1 {
                // Skip past the destructured component bindings to the whole tuple value
                var e = env;
                for _ in 0..nodes[b0].n { e = envs[e].up; }
                key = envs[e].val;
            } else {
                key = envs[env].val;
            }
        } else {
            // Collect nb binder values from envs in order 1..nb
            let kmark = tmp.len;
            var e = env;
            var idx = nb - 1;
            while idx >= 0 {
                let bi = kid(n, idx);
                if nodes[bi].c == 1 {
                    for _ in 0..nodes[bi].n { e = envs[e].up; }
                }
                tmp.push(mk_int(idx + 1));
                tmp.push(envs[e].val);
                e = envs[e].up;
                idx -= 1;
            }
            key = mk_fun(kmark);
        }
        tmp.push(key);
        tmp.push(eval(nodes[n].a, env));
        return false;
    }
    let b = kid(n, i);
    let s = eval(nodes[b].b, env);
    if vk(s) != V_SET { fail(nodes[b].line, "binder over a non-set"); }
    if nodes[b].c == 1 {
        let arity = nodes[b].n;
        for j in 0..vlen(s) {
            let tup = velem(s, j);
            if vk(tup) != V_FUN || vlen(tup) / 2 != arity { fail(nodes[b].line, "tuple binder arity mismatch"); }
            var e = bind(-9, tup, env);
            for t in 0..arity {
                let cv = fun_at(tup, mk_int(t + 1));
                if cv < 0 { fail(nodes[b].line, "tuple binder arity mismatch"); }
                e = bind(kid(b, t), cv, e);
            }
            let stop = each_binding(n, i + 1, e);
            envs.resize(envs.len - (1 + arity));
            if stop { return true; }
        }
        return false;
    }
    for j in 0..vlen(s) {
        let e = bind(nodes[b].a, velem(s, j), env);
        let stop = each_binding(n, i + 1, e);
        envs.pop();
        if stop { return true; }
    }
    return false;
}

// Odometer over a record set's fields, pushing each record id to tmp.
recursive fn recset(n: i64, env: i64) -> i64 {
    let nf = nodes[n].n;
    let mark = tmp.len;
    // tmp[mark..mark+nf] field sets, [mark+nf..mark+2nf] counters
    for i in 0..nf { tmp.push(eval(nodes[kid(n, i)].b, env)); }
    for i in 0..nf { tmp.push(0); if vlen(tmp[mark + i]) == 0 { tmp.resize(mark); return v_empty; } }
    let out = tmp.len;
    loop {
        let rm = tmp.len;
        for i in 0..nf {
            tmp.push(nodes[kid(n, i)].a);
            tmp.push(velem(tmp[mark + i], tmp[mark + nf + i]));
        }
        let r = mk_fun(rm);
        tmp.push(r);
        var i = nf - 1;
        loop {
            if i < 0 { break; }
            tmp[mark + nf + i] += 1;
            if tmp[mark + nf + i] < vlen(tmp[mark + i]) { break; }
            tmp[mark + nf + i] = 0;
            i -= 1;
        }
        if i < 0 { break; }
    }
    // move the records down over the counters
    let cnt = tmp.len - out;
    for j in 0..cnt { tmp[mark + j] = tmp[out + j]; }
    tmp.resize(mark + cnt);
    return mk_set(mark);
}

// Every function from the set a to the set b (an odometer, like recset).
recursive fn funcset(n: i64, env: i64) -> i64 {
    let dom = eval(nodes[n].a, env);
    let rng = eval(nodes[n].b, env);
    if vk(dom) != V_SET || vk(rng) != V_SET { fail(nodes[n].line, "[S -> T] of a non-set"); }
    let nd = vlen(dom);
    let nr = vlen(rng);
    if nd > 0 && nr == 0 { return v_empty; }
    var size: i64 = 1;
    for i in 0..nd { size *= nr; if size > 1000000 { fail(nodes[n].line, "[S -> T] too large to enumerate"); } }
    let mark = tmp.len;
    for i in 0..nd { tmp.push(0); }
    let out = tmp.len;
    loop {
        let fm = tmp.len;
        for i in 0..nd { tmp.push(velem(dom, i)); tmp.push(velem(rng, tmp[mark + i])); }
        let f = mk_fun(fm);
        tmp.push(f);
        var i = nd - 1;
        loop {
            if i < 0 { break; }
            tmp[mark + i] += 1;
            if tmp[mark + i] < nr { break; }
            tmp[mark + i] = 0;
            i -= 1;
        }
        if i < 0 { break; }
    }
    let cnt = tmp.len - out;
    for j in 0..cnt { tmp[mark + j] = tmp[out + j]; }
    tmp.resize(mark + cnt);
    return mk_set(mark);
}

// f with the value at path kid(ex, i..) replaced; @ is the old value there.
recursive fn except_path(f: i64, ex: i64, i: i64, env: i64) -> i64 {
    let ln = nodes[ex].line;
    if vk(f) != V_FUN { fail(ln, "EXCEPT on a non-function"); }
    let key = eval(kid(ex, i), env);
    let old = fun_at(f, key);
    if old < 0 { fail(ln, "EXCEPT outside the domain"); }
    var nv2: i64 = 0;
    if i + 1 == nodes[ex].n {
        let e = bind(AT_NAME, old, env);
        nv2 = eval(nodes[ex].b, e);
        envs.pop();
    } else {
        nv2 = except_path(old, ex, i + 1, env);
    }
    return fun_with(f, key, nv2);
}

recursive fn eval_primed(n: i64, env: i64) -> i64 {
    let save = primed;
    primed = true;
    let v = eval(n, env);
    primed = save;
    return v;
}

recursive fn eval_raw(n: i64, env: i64) -> i64 {
    let nd .= nodes[n];
    let k = nd.k;
    let ln = nd.line;
    match k {
        N_NUM, N_CONSTV => { return nd.a; },
        N_BOUND, N_AT => { return lookup(nd.b, env); },
        N_VAR => {
            let v = if initmode || primed { nxt[nd.a] } else { cur[nd.a] };
            if v < 0 { fail(ln, "variable read before it is assigned"); }
            return v;
        },
        N_PRIME => {
            // x' reads nxt; e' (an expression, or a substituted variable) is e evaluated on nxt
            var t = nd.a;
            var e2 = env;
            while nodes[t].k == N_SUBST { t = nodes[t].a; e2 = -1; }
            if nodes[t].k == N_VAR {
                let v = nxt[nodes[t].a];
                if v < 0 { fail(ln, "primed variable read before it is assigned"); }
                return v;
            }
            return eval_primed(t, e2);
        },
        N_SUBST => { return eval(nd.a, -1); },
        N_DEF => {
            let did = nd.a;
            if !initmode && !primed && cur_ver > 0 && did < defs.len {
                if def_once_ok.len <= did {
                    def_once_ok.resize(defs.len, 0);
                    def_once_ver.resize(defs.len, -1);
                    def_once_val.resize(defs.len, 0);
                }
                if def_once_ok[did] == 0 {
                    def_once_ok[did] = if !defs[did].is_rec && def_once_scan(defs[did].body) { 1 } else { -1 };
                }
                if def_once_ok[did] == 1 {
                    if def_once_ver[did] == cur_ver { return def_once_val[did]; }
                    if eval_depth >= MAX_EVAL_DEPTH { fail(ln, "recursion depth exceeded (1024)"); }
                    eval_depth += 1;
                    let v = eval(defs[did].body, -1);
                    eval_depth -= 1;
                    def_once_ver[did] = cur_ver;
                    def_once_val[did] = v;
                    return v;
                }
            }
            if eval_depth >= MAX_EVAL_DEPTH { fail(ln, "recursion depth exceeded (1024)"); }
            eval_depth += 1;
            let v = eval(defs[did].body, -1);
            eval_depth -= 1;
            return v;
        },
        N_APPLY => {
            if eval_depth >= MAX_EVAL_DEPTH { fail(ln, "recursion depth exceeded (1024)"); }
            let d = defs[nd.a];
            var e: i64 = -1;
            for i in 0..d.np { e = bind(params[d.p0 + i], eval(kid(n, i), env), e); }
            eval_depth += 1;
            let v = eval(d.body, e);
            eval_depth -= 1;
            envs.resize(envs.len - d.np);
            return v;
        },
        N_BUILTIN => {
            // CP-199: O(1) `match nd.a` jump-table dispatch (replaces linear `if nd.a == B_*` chain!).
            match nd.a {
                B_ISFINITESET => {
                    let arg = kid(n, 0);
                    if infinite_set(arg) { return v_false; }
                    let x = eval(arg, env);
                    return mk_bool(vk(x) == V_SET);
                },
                B_QUANTIFY => {
                    let setv = eval(kid(n, 0), env);
                    if vk(setv) != V_SET { fail(ln, "Quantify first argument must be a set"); }
                    let op = kid(n, 1);
                    let okind = nodes[op].k;
                    var cnt: i64 = 0;
                    for j in 0..vlen(setv) {
                        let el = velem(setv, j);
                        var sat = false;
                        if okind == N_LAMBDA {
                            if nodes[op].n != 1 { fail(ln, "Quantify LAMBDA must take 1 parameter"); }
                            let e1 = bind(kid(op, 0), el, env);
                            sat = eval_bool(nodes[op].a, e1);
                            envs.resize(envs.len - 1);
                        } else if okind == N_DEF {
                            let d .= defs[nodes[op].a];
                            if d.np != 1 { fail(ln, "Quantify predicate must take 1 argument"); }
                            let e1 = bind(params[d.p0], el, -1);
                            sat = eval_bool(d.body, e1);
                            envs.resize(envs.len - 1);
                        } else {
                            fail(ln, "Quantify second argument must be a 1-arg predicate or LAMBDA");
                        }
                        if sat { cnt += 1; }
                    }
                    return mk_int(cnt);
                },
                B_FOLDSET, B_FOLDLEFT, B_FOLDRIGHT, B_REDUCESET, B_APAFOLDSET, B_APAFOLDSEQL, B_FOLDFUNCTIONONSET, B_FOLDFUNCTION => {
                    let op = kid(n, 0);
                    let okind = nodes[op].k;
                    fn apply2(op_n: i64, ok_k: i64, va: i64, vb: i64, cur_env: i64, fln: i64) -> i64 {
                        if ok_k == N_LAMBDA {
                            if nodes[op_n].n != 2 { fail(fln, "Fold LAMBDA must take 2 parameters"); }
                            let e1 = bind(kid(op_n, 0), va, cur_env);
                            let e2 = bind(kid(op_n, 1), vb, e1);
                            let r = eval(nodes[op_n].a, e2);
                            envs.resize(envs.len - 2);
                            return r;
                        }
                        if ok_k == N_DEF {
                            let d .= defs[nodes[op_n].a];
                            if d.np != 2 { fail(fln, "Fold operator must take 2 arguments"); }
                            let e1 = bind(params[d.p0], va, -1);
                            let e2 = bind(params[d.p0 + 1], vb, e1);
                            let r = eval(d.body, e2);
                            envs.resize(envs.len - 2);
                            return r;
                        }
                        fail(fln, "Fold first argument must be a 2-arg operator or LAMBDA");
                        return 0;
                    }
                    if nd.a == B_FOLDFUNCTIONONSET {
                        var acc = eval(kid(n, 1), env);
                        let fv = eval(kid(n, 2), env);
                        let setv = eval(kid(n, 3), env);
                        if vk(fv) != V_FUN { fail(ln, "FoldFunctionOnSet third argument must be a function"); }
                        if vk(setv) != V_SET { fail(ln, "FoldFunctionOnSet fourth argument must be a set"); }
                        for j in 0..vlen(setv) {
                            let y = fun_at(fv, velem(setv, j));
                            if y < 0 { fail(ln, "FoldFunctionOnSet element not in DOMAIN f"); }
                            acc = apply2(op, okind, y, acc, env, ln);
                        }
                        return acc;
                    }
                    if nd.a == B_FOLDFUNCTION {
                        var acc = eval(kid(n, 1), env);
                        let fv = eval(kid(n, 2), env);
                        if vk(fv) != V_FUN { fail(ln, "FoldFunction third argument must be a function"); }
                        let npairs = vlen(fv) / 2;
                        for j in 0..npairs {
                            acc = apply2(op, okind, velem(fv, 2 * j + 1), acc, env, ln);
                        }
                        return acc;
                    }
                    if nd.a == B_FOLDSET {
                        var acc = eval(kid(n, 1), env);
                        let setv = eval(kid(n, 2), env);
                        if vk(setv) != V_SET { fail(ln, "FoldSet third argument must be a set"); }
                        for j in 0..vlen(setv) { acc = apply2(op, okind, velem(setv, j), acc, env, ln); }
                        return acc;
                    }
                    if nd.a == B_APAFOLDSET {
                        var acc = eval(kid(n, 1), env);
                        let setv = eval(kid(n, 2), env);
                        if vk(setv) != V_SET { fail(ln, "ApaFoldSet third argument must be a set"); }
                        for j in 0..vlen(setv) { acc = apply2(op, okind, acc, velem(setv, j), env, ln); }
                        return acc;
                    }
                    if nd.a == B_REDUCESET {
                        let setv = eval(kid(n, 1), env);
                        var acc = eval(kid(n, 2), env);
                        if vk(setv) != V_SET { fail(ln, "ReduceSet second argument must be a set"); }
                        for j in 0..vlen(setv) { acc = apply2(op, okind, velem(setv, j), acc, env, ln); }
                        return acc;
                    }
                    if nd.a == B_FOLDLEFT || nd.a == B_APAFOLDSEQL {
                        var acc = eval(kid(n, 1), env);
                        let seqv = eval(kid(n, 2), env);
                        if vk(seqv) != V_FUN { fail(ln, "FoldLeft third argument must be a sequence"); }
                        let nlen = vlen(seqv) / 2;
                        for j in 1..nlen + 1 {
                            let el = fun_at(seqv, mk_int(j));
                            if el < 0 { fail(ln, "FoldLeft over non-sequence"); }
                            acc = apply2(op, okind, acc, el, env, ln);
                        }
                        return acc;
                    }
                    let seqv = eval(kid(n, 1), env);
                    var acc = eval(kid(n, 2), env);
                    if vk(seqv) != V_FUN { fail(ln, "FoldRight second argument must be a sequence"); }
                    var j = vlen(seqv) / 2;
                    while j >= 1 {
                        let el = fun_at(seqv, mk_int(j));
                        if el < 0 { fail(ln, "FoldRight over non-sequence"); }
                        acc = apply2(op, okind, el, acc, env, ln);
                        j -= 1;
                    }
                    return acc;
                },
                _ => {},
            }
            let x = eval(kid(n, 0), env);
            match nd.a {
                B_CARD => { if vk(x) != V_SET { fail(ln, "Cardinality of a non-set"); } return mk_int(vlen(x)); },
                B_TOSTRING => { return to_string(x); },
                B_PRINT => {
                    let v = eval(kid(n, 1), env);
                    let om = outb.len;
                    fmt(x);
                    outb.append("  ");
                    fmt(v);
                    print(outb[om..]);
                    outb.resize(om);
                    return v;
                },
                B_PRINTT => {
                    let om = outb.len;
                    fmt(x);
                    print(outb[om..]);
                    outb.resize(om);
                    return v_true;
                },
                B_ASSERT => {
                    if !bool_of(x, ln) {
                        let msg = eval(kid(n, 1), env);
                        let om = outb.len;
                        fmt(msg);
                        let err_txt = str("Assertion failed: ", outb[om..]);
                        outb.resize(om);
                        fail(ln, err_txt);
                    }
                    return v_true;
                },
                B_RANDOMELEM => {
                    if vk(x) != V_SET || vlen(x) == 0 { fail(ln, "RandomElement of empty or non-set"); }
                    let idx = (sim_next_u64() % (vlen(x) as! u64)) as! i64;
                    return velem(x, idx);
                },
                B_PERMUTATIONS => {
                    if vk(x) != V_SET { fail(ln, "Permutations of a non-set"); }
                    let m = vlen(x);
                    if m > 8 { fail(ln, "Permutations of a set of more than 8 elements"); }
                    if m == 0 {
                        let ef = mk_fun(tmp.len);
                        let mark = tmp.len;
                        tmp.push(ef);
                        return mk_set(mark);
                    }
                    var p: i64[>..] = [];
                    var c: i64[>..] = [];
                    var out: i64[>..] = [];
                    for j in 0..m { p.push(velem(x, j)); c.push(0); }
                    let fm0 = tmp.len;
                    for j in 0..m { tmp.push(velem(x, j)); tmp.push(p[j]); }
                    out.push(mk_fun(fm0));
                    var i: i64 = 0;
                    while i < m {
                        if c[i] < i {
                            let sw = if (i & 1) == 0 { 0 } else { c[i] };
                            let t = p[sw]; p[sw] = p[i]; p[i] = t;
                            let fm = tmp.len;
                            for j in 0..m { tmp.push(velem(x, j)); tmp.push(p[j]); }
                            out.push(mk_fun(fm));
                            c[i] += 1;
                            i = 0;
                        } else {
                            c[i] = 0;
                            i += 1;
                        }
                    }
                    let mark = tmp.len;
                    for f in out { tmp.push(f); }
                    return mk_set(mark);
                },
                B_SORTSEQ => {
                    if vk(x) != V_FUN { fail(ln, "SortSeq of a non-sequence"); }
                    let cmp = kid(n, 1);
                    let ck = nodes[cmp].k;
                    let nlen = vlen(x) / 2;
                    let base = tmp.len;
                    for j in 1..nlen + 1 {
                        let elem = fun_at(x, mk_int(j));
                        if elem < 0 { fail(ln, "SortSeq: non-contiguous sequence"); }
                        tmp.push(elem);
                    }
                    for i in 1..nlen {
                        let key = tmp[base + i];
                        var j = i - 1;
                        while j >= 0 {
                            var less = false;
                            if ck == N_LAMBDA {
                                if nodes[cmp].n != 2 { fail(ln, "SortSeq LAMBDA must take 2 parameters"); }
                                let e1 = bind(kid(cmp, 0), key, env);
                                let e2 = bind(kid(cmp, 1), tmp[base + j], e1);
                                less = eval_bool(nodes[cmp].a, e2);
                                envs.resize(envs.len - 2);
                            } else if ck == N_DEF {
                                let d .= defs[nodes[cmp].a];
                                if d.np != 2 { fail(ln, "SortSeq comparator must take 2 arguments"); }
                                let e1 = bind(params[d.p0], key, -1);
                                let e2 = bind(params[d.p0 + 1], tmp[base + j], e1);
                                less = eval_bool(d.body, e2);
                                envs.resize(envs.len - 2);
                            } else {
                                fail(ln, "SortSeq second argument must be LAMBDA or 2-arg operator");
                            }
                            if !less { break; }
                            tmp[base + j + 1] = tmp[base + j];
                            j -= 1;
                        }
                        tmp[base + j + 1] = key;
                    }
                    let mark = tmp.len;
                    for i in 0..nlen {
                        tmp.push(mk_int(i + 1));
                        tmp.push(tmp[base + i]);
                    }
                    let res = mk_fun(mark);
                    tmp.resize(base);
                    return res;
                },
                B_ISABAG => { return rt_is_a_bag(x); },
                B_BAGTOS => { let r = rt_bag_to_set(x); if r < 0 { fail(ln, "BagToSet of a non-bag"); } return r; },
                B_STOBAG => { let r = rt_set_to_bag(x); if r < 0 { fail(ln, "SetToBag of a non-set"); } return r; },
                B_BAGIN => { let r = rt_bag_in(x, eval(kid(n, 1), env)); if r < 0 { fail(ln, "BagIn of a non-bag"); } return r; },
                B_COPIESIN => { let r = rt_copies_in(x, eval(kid(n, 1), env)); if r < 0 { fail(ln, "CopiesIn of a non-bag"); } return r; },
                B_BAGCARD => {
                    let r = rt_bag_card(x);
                    if r == -3 { fail(ln, "64-bit integer overflow in BagCardinality"); }
                    if r < 0 { fail(ln, "BagCardinality of a non-bag"); }
                    return r;
                },
                B_BAGUNION => {
                    let r = rt_bag_union(x);
                    if r == -3 { fail(ln, "64-bit integer overflow in BagUnion"); }
                    if r < 0 { fail(ln, "BagUnion of a non-set/non-bag"); }
                    return r;
                },
                B_SUBBAG => {
                    let r = rt_subbag(x);
                    if r == -2 { fail(ln, "SubBag too large to enumerate"); }
                    if r < 0 { fail(ln, "SubBag of a non-bag"); }
                    return r;
                },
                B_APPEND => {
                    if vk(x) != V_FUN { fail(ln, "Append to a non-sequence"); }
                    return seq_append(x, eval(kid(n, 1), env));
                },
                B_HEAD => {
                    let v = rt_seq_head(x);
                    if v < 0 { fail(ln, "Head of an empty or non-sequence"); }
                    return v;
                },
                B_TAIL => {
                    let v = rt_seq_tail(x);
                    if v < 0 { fail(ln, "Tail of an empty or non-sequence"); }
                    return v;
                },
                B_SUBSEQ => {
                    if vk(x) != V_FUN { fail(ln, "SubSeq of a non-sequence"); }
                    let lo = eval(kid(n, 1), env);
                    let hi = eval(kid(n, 2), env);
                    if vk(lo) != V_INT || vk(hi) != V_INT { fail(ln, "SubSeq indices must be integers"); }
                    let v = rt_seq_subseq(x, vint(lo), vint(hi));
                    if v < 0 { fail(ln, "SubSeq index out of bounds"); }
                    return v;
                },
                B_SELECTSEQ => {
                    if vk(x) != V_FUN { fail(ln, "SelectSeq of a non-sequence"); }
                    let pred = kid(n, 1);
                    let pk = nodes[pred].k;
                    let nlen = vlen(x) / 2;
                    let mark = tmp.len;
                    var idx: i64 = 1;
                    for j in 1..nlen + 1 {
                        let elem = fun_at(x, mk_int(j));
                        if elem < 0 { fail(ln, "SelectSeq: non-contiguous sequence"); }
                        var keep = false;
                        if pk == N_LAMBDA {
                            if nodes[pred].n != 1 { fail(ln, "SelectSeq LAMBDA must take 1 parameter"); }
                            let e = bind(kid(pred, 0), elem, env);
                            keep = eval_bool(nodes[pred].a, e);
                            envs.pop();
                        } else if pk == N_DEF {
                            let d .= defs[nodes[pred].a];
                            if d.np != 1 { fail(ln, "SelectSeq test operator must take 1 argument"); }
                            let e = bind(params[d.p0], elem, -1);
                            keep = eval_bool(d.body, e);
                            envs.pop();
                        } else {
                            fail(ln, "SelectSeq second argument must be LAMBDA or 1-arg operator");
                        }
                        if keep {
                            tmp.push(mk_int(idx));
                            tmp.push(elem);
                            idx += 1;
                        }
                    }
                    return mk_fun(mark);
                },
                B_MAX, B_MIN => {
                    let r = rt_cm_minmax(x, nd.a == B_MAX);
                    if r == -2 { fail(ln, "Max/Min of empty set"); }
                    if r < 0 { fail(ln, "FiniteSetsExt Max/Min requires a set of integers"); }
                    return r;
                },
                B_SUM => {
                    let r = rt_cm_sum(x, tla_int32);
                    if r == -3 { fail(ln, "integer overflow in Sum"); }
                    if r < 0 { fail(ln, "FiniteSetsExt Sum requires a set of integers"); }
                    return r;
                },
                B_FRONT => {
                    let r = rt_cm_front(x);
                    if r == -2 { fail(ln, "Front of empty sequence"); }
                    if r < 0 { fail(ln, "Front of a non-sequence"); }
                    return r;
                },
                B_LAST => {
                    let r = rt_cm_last(x);
                    if r == -2 { fail(ln, "Last of empty sequence"); }
                    if r < 0 { fail(ln, "Last of a non-sequence"); }
                    return r;
                },
                B_CONS => {
                    let r = rt_cm_cons(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "Cons onto a non-sequence"); }
                    return r;
                },
                B_REVERSE => {
                    let r = rt_cm_reverse(x);
                    if r < 0 { fail(ln, "Reverse of a non-sequence"); }
                    return r;
                },
                B_RANGE, B_TOSET => {
                    let r = rt_cm_range(x);
                    if r < 0 { fail(ln, "Range/ToSet of a non-function/sequence"); }
                    return r;
                },
                B_REMOVEAT => {
                    let r = rt_cm_remove_at(x, eval(kid(n, 1), env));
                    if r == -2 { fail(ln, "RemoveAt index out of bounds"); }
                    if r < 0 { fail(ln, "RemoveAt of a non-sequence"); }
                    return r;
                },
                B_INSERTAT => {
                    let r = rt_cm_insert_at(x, eval(kid(n, 1), env), eval(kid(n, 2), env));
                    if r == -2 { fail(ln, "InsertAt index out of bounds"); }
                    if r < 0 { fail(ln, "InsertAt of a non-sequence"); }
                    return r;
                },
                B_RESTRICT => {
                    let r = rt_cm_restrict(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "Restrict requires (function, set)"); }
                    return r;
                },
                B_ISINJECTIVE => {
                    let r = rt_cm_is_injective(x);
                    if r < 0 { fail(ln, "IsInjective of a non-function"); }
                    return r;
                },
                B_TLCNOOP, B_APAEXPAND, B_APACONSTCARD, B_APASKOLEM => { return x; },
                B_BAGADD => {
                    let r = rt_cm_bag_add(x, eval(kid(n, 1), env));
                    if r == -3 { fail(ln, "64-bit integer overflow in BagAdd"); }
                    if r < 0 { fail(ln, "BagAdd of a non-bag"); }
                    return r;
                },
                B_BAGREMOVE => {
                    let r = rt_cm_bag_remove(x, eval(kid(n, 1), env), false);
                    if r < 0 { fail(ln, "BagRemove of a non-bag"); }
                    return r;
                },
                B_BAGREMOVEALL => {
                    let r = rt_cm_bag_remove(x, eval(kid(n, 1), env), true);
                    if r < 0 { fail(ln, "BagRemoveAll of a non-bag"); }
                    return r;
                },
                B_SUMBAG => {
                    let r = rt_cm_sum_bag(x);
                    if r == -3 { fail(ln, "64-bit integer overflow in SumBag"); }
                    if r < 0 { fail(ln, "SumBag requires a bag of integers"); }
                    return r;
                },
                B_KSUBSETS => {
                    let r = rt_cm_ksubsets(x, eval(kid(n, 1), env));
                    if r == -2 { fail(ln, "Ksubsets set too large (> 24 elements)"); }
                    if r < 0 { fail(ln, "Ksubsets requires (set, int)"); }
                    return r;
                },
                B_SNOC => {
                    let r = rt_cm_snoc(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "Snoc of a non-sequence"); }
                    return r;
                },
                B_ISPREFIX => {
                    let r = rt_cm_is_prefix(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "IsPrefix requires two sequences"); }
                    return r;
                },
                B_ISSUFFIX => {
                    let r = rt_cm_is_suffix(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "IsSuffix requires two sequences"); }
                    return r;
                },
                B_REMOVE => {
                    let r = rt_cm_remove_val(x, eval(kid(n, 1), env));
                    if r < 0 { fail(ln, "Remove of a non-sequence"); }
                    return r;
                },
                B_REPLACEAT => {
                    let r = rt_cm_replace_at(x, eval(kid(n, 1), env), eval(kid(n, 2), env));
                    if r == -2 { fail(ln, "ReplaceAt index out of bounds"); }
                    if r < 0 { fail(ln, "ReplaceAt of a non-sequence"); }
                    return r;
                },
                B_SETTOS => {
                    let r = rt_cm_set_to_seq(x);
                    if r < 0 { fail(ln, "SetToSeq of a non-set"); }
                    return r;
                },
                B_APAGEN => { return mk_int(0); },
                B_APAGUESS => {
                    if vk(x) != V_SET || vlen(x) == 0 { fail(ln, "Guess of empty or non-set"); }
                    return velem(x, 0);
                },
                B_APASETASFUN => {
                    if vk(x) != V_SET { fail(ln, "SetAsFun of a non-set"); }
                    let mark = tmp.len;
                    for j in 0..vlen(x) {
                        let pr = velem(x, j);
                        if vk(pr) != V_FUN || vlen(pr) != 4 { fail(ln, "SetAsFun requires a set of pairs <<k, v>>"); }
                        let kv = fun_at(pr, mk_int(1));
                        let vv = fun_at(pr, mk_int(2));
                        if kv < 0 || vv < 0 { fail(ln, "SetAsFun pair missing index 1 or 2"); }
                        tmp.push(kv);
                        tmp.push(vv);
                    }
                    return mk_fun(mark);
                },
                _ => {
                    if vk(x) == V_STR { return mk_int(vlen(x)); }
                    if vk(x) != V_FUN { fail(ln, "Len of a non-sequence"); }
                    return mk_int(vlen(x) / 2);
                },
            }
        },
        N_AND => {
            for i in 0..nd.n { if !eval_bool(kid(n, i), env) { return v_false; } }
            return v_true;
        },
        N_OR => {
            for i in 0..nd.n { if eval_bool(kid(n, i), env) { return v_true; } }
            return v_false;
        },
        N_NOT => { return mk_bool(!eval_bool(nd.a, env)); },
        N_IMPLIES => { return mk_bool(!eval_bool(nd.a, env) || eval_bool(nd.b, env)); },
        N_EQUIV => { return mk_bool(eval_bool(nd.a, env) == eval_bool(nd.b, env)); },
        N_CASE => {
            for i in 0..nd.n {
                let arm = nodes[kid(n, i)];
                if arm.a < 0 || eval_bool(arm.a, env) { return eval(arm.b, env); }
            }
            fail(ln, "no CASE arm applies");
        },
        N_CHOOSE => {
            // shortcut: the match with the smallest structural hash: the same on every
            // thread and every run, but not TLC's order when several values match
            let b = nodes[nd.a];
            if b.c == 2 {
                // Unbounded sentinel idiom: `CHOOSE x : x \notin S` -> synthesize a fresh model value.
                var k_try: i64 = 0;
                while k_try < 1024 {
                    let cand = mk_mval(str("__sentinel_", k_try));
                    let e = bind(b.a, cand, env);
                    let ok = eval_bool(nd.b, e);
                    envs.pop();
                    if ok { return cand; }
                    k_try += 1;
                }
                fail(ln, "unbounded CHOOSE found no sentinel");
            }
            let s = eval(b.b, env);
            if vk(s) != V_SET { fail(ln, "CHOOSE over a non-set"); }
            var best: i64 = -1;
            var best_h: u64 = 0;
            for j in 0..vlen(s) {
                let x = velem(s, j);
                var ok = false;
                if b.c == 1 {
                    if vk(x) != V_FUN || vlen(x) != b.n * 2 { fail(ln, "tuple binder over non-tuple"); }
                    let save_e = envs.len;
                    var e = bind(-9, x, env);
                    for ti in 0..b.n {
                        let el = fun_at(x, mk_int(ti + 1));
                        if el < 0 { fail(ln, "tuple binder element missing"); }
                        e = bind(kid(nd.a, ti), el, e);
                    }
                    ok = eval_bool(nd.b, e);
                    envs.resize(save_e);
                } else {
                    let e = bind(b.a, x, env);
                    ok = eval_bool(nd.b, e);
                    envs.pop();
                }
                if !ok { continue; }
                let h = struct_hash(x);
                if best < 0 || h < best_h { best = x; best_h = h; }
            }
            if best < 0 { fail(ln, "CHOOSE found nothing"); }
            return best;
        },
        N_SUBSET => {
            let r = rt_powerset(eval(nd.a, env));
            if r == -1 { fail(ln, "SUBSET of a non-set"); }
            if r == -2 { fail(ln, "SUBSET of a set of more than 20 elements"); }
            return r;
        },
        N_UNION => {
            let r = rt_union(eval(nd.a, env));
            if r == -1 { fail(ln, "UNION of a non-set"); }
            if r == -2 { fail(ln, "UNION of a set of non-sets"); }
            return r;
        },
        N_DOMAIN => {
            let r = rt_domain(eval(nd.a, env));
            if r < 0 { fail(ln, "DOMAIN of a non-function"); }
            return r;
        },
        N_EQ, N_NEQ => {
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != vk(b) && vk(a) != V_MVAL && vk(b) != V_MVAL { fail(ln, "comparing values of different kinds"); }
            return mk_bool((a == b) == (k == N_EQ));
        },
        N_IN => { return mk_bool(member(eval(nd.a, env), nd.b, env)); },
        N_NOTIN => { return mk_bool(!member(eval(nd.a, env), nd.b, env)); },
        N_SUBEQ => {
            let a = eval(nd.a, env);
            if infinite_set(nd.b) {
                if vk(a) != V_SET { fail(ln, "\\subseteq on a non-set"); }
                for j in 0..vlen(a) { if !member(velem(a, j), nd.b, env) { return v_false; } }
                return v_true;
            }
            let b = eval(nd.b, env);
            if vk(a) != V_SET || vk(b) != V_SET { fail(ln, "\\subseteq on a non-set"); }
            return mk_bool(subseteq(a, b));
        },
        N_PSUBSET => {
            let a = eval(nd.a, env);
            if strictly_infinite_set(nd.b) {
                if vk(a) != V_SET { fail(ln, "\\subset on a non-set"); }
                // Every finite set is a proper subset of a strictly infinite set iff all its elements belong to it.
                for j in 0..vlen(a) { if !member(velem(a, j), nd.b, env) { return v_false; } }
                return v_true;
            }
            if infinite_set(nd.b) { fail(ln, "\\subset against potentially finite Seq/RecSet not supported"); }
            let b = eval(nd.b, env);
            if vk(a) != V_SET || vk(b) != V_SET { fail(ln, "\\subset on a non-set"); }
            return mk_bool(a != b && subseteq(a, b));
        },
        N_PSUPSET => {
            if strictly_infinite_set(nd.a) {
                let b = eval(nd.b, env);
                if vk(b) != V_SET { fail(ln, "\\supset on a non-set"); }
                for j in 0..vlen(b) { if !member(velem(b, j), nd.a, env) { return v_false; } }
                return v_true;
            }
            if infinite_set(nd.a) { fail(ln, "\\supset against potentially finite Seq/RecSet not supported"); }
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_SET || vk(b) != V_SET { fail(ln, "\\supset on a non-set"); }
            return mk_bool(a != b && subseteq(b, a));
        },
        N_SUPSETEQ => {
            if infinite_set(nd.a) {
                let b = eval(nd.b, env);
                if vk(b) != V_SET { fail(ln, "\\supseteq on a non-set"); }
                for j in 0..vlen(b) { if !member(velem(b, j), nd.a, env) { return v_false; } }
                return v_true;
            }
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_SET || vk(b) != V_SET { fail(ln, "\\supseteq on a non-set"); }
            return mk_bool(subseteq(b, a));
        },
        N_CUP, N_CAP, N_SETMINUS => {
            if k != N_CAP && nodes[nd.b].k == N_SETENUM && nodes[nd.b].n == 1 {
                let a1 = eval(nd.a, env);
                if vk(a1) != V_SET { fail(ln, "set operator on a non-set"); }
                return set_with(a1, eval(kid(nd.b, 0), env), k == N_CUP);
            }
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_SET || vk(b) != V_SET { fail(ln, "set operator on a non-set"); }
            return set_op(a, b, if k == N_CUP { 0 } else if k == N_CAP { 1 } else { 2 });
        },
        N_LT, N_GT, N_LE, N_GE, N_PLUS, N_MINUS, N_STAR, N_DIV, N_POW, N_DOTDOT, N_MOD => {
            let a = int_of(eval(nd.a, env), ln);
            let b = int_of(eval(nd.b, env), ln);
            match k {
                N_LT => { return mk_bool(a < b); },
                N_GT => { return mk_bool(a > b); },
                N_LE => { return mk_bool(a <= b); },
                N_GE => { return mk_bool(a >= b); },
                N_MOD => {
                    if b <= 0 { fail(ln, "% by a number that is not positive"); }
                    let r = a % b;
                    return mk_int(if r < 0 { r + b } else { r });
                },
                N_DIV => {
                    if nd.c == 1 {
                        fail(ln, "real division '/' is unsupported in explicit integer BFS (use \\div for integer floor division)");
                    }
                    let q, err = rt_div(a, b, tla_int32);
                    if err == -1 { fail(ln, "\\div by zero"); }
                    if err == -2 { fail(ln, "integer overflow in \\div"); }
                    return mk_int(q);
                },
                N_POW => {
                    let res, err = rt_pow(a, b, tla_int32);
                    if err == -1 { fail(ln, "negative exponent in ^"); }
                    if err == -2 { fail(ln, "integer overflow in ^"); }
                    return mk_int(res);
                },
                N_PLUS, N_MINUS, N_STAR => {
                    var r: i64 = 0;
                    var ok = false;
                    if k == N_PLUS { r, ok = rt_add(a, b, tla_int32); }
                    else if k == N_MINUS { r, ok = rt_sub(a, b, tla_int32); }
                    else { r, ok = rt_mul(a, b, tla_int32); }
                    if !ok { fail(ln, if tla_int32 { "integer overflow (--int32 range)" } else { "64-bit integer overflow" }); }
                    return mk_int(r);
                },
                _ => { return rt_range(a, b); },
            }
        },
        N_BAGADD, N_BAGSUB => {
            let r = rt_bag_op(eval(nd.a, env), eval(nd.b, env), k == N_BAGADD);
            if r == -3 { fail(ln, "64-bit integer overflow in bag operator"); }
            if r < 0 { fail(ln, "bag operator requires bags"); }
            return r;
        },
        N_SQSUBEQ => {
            let r = rt_bag_sqsubseteq(eval(nd.a, env), eval(nd.b, env));
            if r < 0 { fail(ln, "\\sqsubseteq requires bags"); }
            return r;
        },
        N_COLONGT => { return rt_colongt(eval(nd.a, env), eval(nd.b, env)); },
        N_ATAT => {
            let r = rt_atat(eval(nd.a, env), eval(nd.b, env));
            if r < 0 { fail(ln, "@@ requires functions"); }
            return r;
        },
        N_CIRC => {
            let r = rt_circ(eval(nd.a, env), eval(nd.b, env));
            if r < 0 { fail(ln, "\\o: requires two strings or two sequences"); }
            return r;
        },
        N_IF => { return if eval_bool(nd.a, env) { eval(nd.b, env) } else { eval(nd.c, env) }; },
        N_SETENUM => {
            let mark = tmp.len;
            for i in 0..nd.n { tmp.push(eval(kid(n, i), env)); }
            return mk_set(mark);
        },
        N_CROSS => {
            // every tuple of the sets (kept on tmp: no local vector across eval's recursion), the last coordinate changing fastest
            let sm = tmp.len;
            var total: i64 = 1;
            for i in 0..nd.n {
                let s = eval(kid(n, i), env);
                if vk(s) != V_SET { fail(ln, "× of a non-set"); }
                tmp.push(s);
                let slen = vlen(s);
                if slen == 0 {
                    total = 0;
                } else if total > 0 {
                    let nt, ok_m = rt_mul(total, slen, false);
                    if !ok_m || nt > 16777216 { fail(ln, "Cartesian product too large (overflow)"); }
                    total = nt;
                }
            }
            let mark = tmp.len;
            for t in 0..total {
                var rest = t;
                let fm = tmp.len;
                var i = nd.n - 1;
                while i >= 0 {
                    let s = tmp[sm + i];
                    let m = vlen(s);
                    tmp.push(mk_int(i + 1));
                    tmp.push(velem(s, rest % m));
                    rest /= m;
                    i -= 1;
                }
                let tup = mk_fun(fm);
                tmp.push(tup);
            }
            let r = mk_set(mark);
            tmp.resize(sm);
            return r;
        },
        N_SETMAP => {
            let mark = tmp.len;
            each_binding(n, 0, env);
            return mk_set(mark);
        },
        N_FUNC => {
            let mark = tmp.len;
            each_binding(n, 0, env);
            return mk_fun(mark);
        },
        N_SETFILTER => {
            let b = nodes[nd.a];
            let s = eval(b.b, env);
            if vk(s) != V_SET { fail(ln, "filter over a non-set"); }
            let mark = tmp.len;
            for j in 0..vlen(s) {
                let x = velem(s, j);
                var keep = false;
                if b.c == 1 {
                    if vk(x) != V_FUN || vlen(x) != b.n * 2 { fail(ln, "tuple filter binder over non-tuple"); }
                    let save_e = envs.len;
                    var e = bind(-9, x, env);
                    for ti in 0..b.n {
                        let el = fun_at(x, mk_int(ti + 1));
                        if el < 0 { fail(ln, "tuple filter element missing"); }
                        e = bind(kid(nd.a, ti), el, e);
                    }
                    keep = eval_bool(nd.b, e);
                    envs.resize(save_e);
                } else {
                    let e = bind(b.a, x, env);
                    keep = eval_bool(nd.b, e);
                    envs.pop();
                }
                if keep { tmp.push(x); }
            }
            return mk_set(mark);
        },
        N_EXISTS => { return mk_bool(each_binding(n, 0, env)); },
        N_FORALL => { return mk_bool(!each_binding(n, 0, env)); },
        N_REC => {
            let mark = tmp.len;
            for i in 0..nd.n {
                let f = kid(n, i);
                tmp.push(nodes[f].a);
                tmp.push(eval(nodes[f].b, env));
            }
            return mk_fun(mark);
        },
        N_RECSET => { return recset(n, env); },
        N_TUPLE => {
            let mark = tmp.len;
            for i in 0..nd.n { tmp.push(mk_int(i + 1)); tmp.push(eval(kid(n, i), env)); }
            return mk_fun(mark);
        },
        N_DOTF, N_INDEX => {
            let f = eval(nd.a, env);
            let x = if k == N_DOTF { nd.b } else { eval(nd.b, env) };
            if vk(f) != V_FUN { fail(ln, "application of a non-function"); }
            let r = fun_at(f, x);
            if r < 0 { fail(ln, "argument outside the domain"); }
            return r;
        },
        N_EXCEPT => {
            var f = eval(nd.a, env);
            for i in 0..nd.n { f = except_path(f, kid(n, i), 0, env); }
            return f;
        },
        N_FUNCSET => { return funcset(n, env); },
        N_SEQSET => { fail(ln, "Seq(S) is infinite"); },
        N_NAT => { fail(ln, "Nat is infinite"); },
        N_INTSET => { fail(ln, "Int is infinite"); },
        N_REALSET => { fail(ln, "Real is infinite (use tla2goose --prove for Z3 QF_LRA)"); },
        N_STRSET => { fail(ln, "STRING is infinite"); },
        N_ENABLED => { return mk_bool(enabled_hook(nd.a, env)); },
        N_UNCHANGED => { return mk_bool(unchanged_holds(unchanged_info(n), env)); },
        N_NAME => { fail(ln, str("unknown name ", name_text(nd.a))); },
        _ => { fail(ln, "cannot evaluate this (temporal operator?)"); },
    }
}

// An UNCHANGED argument (or a [A]_v subscript), split once into a 256-bit VMask index
// (`umasks[ulist[u]]`) and a list of expressions: ulist[u] = mask idx, ulist[u+1] = count, then nodes.
var ulist: i64[>..] = [];
var umasks: VMask[>..] = [];
var umask = vm_zero();
// Through definitions and substitutions the parts are closed (no bound names):
// such an expression is stored as -(node + 1) and evaluated with env -1.
recursive fn unchanged_walk(n: i64, closed: bool) {
    let k = nodes[n].k;
    if nodes[n].isk == 1 { return; }
    if k == N_VAR { vm_set(umask, nodes[n].a); return; }
    if k == N_TUPLE { for i in 0..nodes[n].n { unchanged_walk(kid(n, i), closed); } return; }
    if k == N_SUBST { unchanged_walk(nodes[n].a, true); return; }
    if k == N_DEF { unchanged_walk(defs[nodes[n].a].body, true); return; }
    tmp.push(if closed { -(n + 1) } else { n });
}
// Computed once per UNCHANGED or [A]_v node, kept in its (otherwise unused) cache.
fn unchanged_info(n: i64) -> i64 {
    if nodes[n].cache < 0 {
        let sub = if nodes[n].k == N_BOXACT { nodes[n].b } else { nodes[n].a };
        umask = vm_zero();
        let mark = tmp.len;
        unchanged_walk(sub, false);
        let midx = umasks.len;
        umasks.push(umask);
        nodes[n].cache = ulist.len as! i32;
        ulist.push(midx);
        ulist.push(tmp.len - mark);
        for i in mark..tmp.len { ulist.push(tmp[i]); }
        tmp.resize(mark);
    }
    return nodes[n].cache;
}
// With every variable assigned: does the step leave the argument unchanged?
recursive fn unchanged_holds(u: i64, env: i64) -> bool {
    let m = umasks[ulist[u]];
    for v in 0..nv {
        if !vm_has(m, v) { continue; }
        if nxt[v] < 0 { fail(0, "UNCHANGED of an unassigned variable"); }
        if nxt[v] != cur[v] { return false; }
    }
    for i in 0..ulist[u + 1] {
        let x = ulist[u + 2 + i];
        let e = if x < 0 { -x - 1 } else { x };
        let e_env = if x < 0 { -1 } else { env };
        if eval(e, e_env) != eval_primed(e, e_env) { return false; }
    }
    return true;
}

// ENABLED is the action walker's (tlc.goose); the compiler defines enabled_hook itself.
struct Cont { n: i64, env: i64, inv: i64 = -1 }
// The variable an action assigns with `x' = e` or `x' ∈ S` (or `x = e` in
// Init), following instance substitutions to a state variable, or -1.
fn assign_target(n: i64) -> i64 {
    let x = nodes[n];
    if x.k == N_PRIME {
        var t = x.a;
        while nodes[t].k == N_SUBST { t = nodes[t].a; }
        if nodes[t].k == N_VAR { return nodes[t].a; }
        return -1;
    }
    if initmode {
        var t = n;
        while nodes[t].k == N_SUBST { t = nodes[t].a; }
        if nodes[t].k == N_VAR { return nodes[t].a; }
    }
    return -1;
}

// Shared M9 Kahn topological sort for unordered `N_AND` (used identically by BOTH `tlc.goose` AND `tla2goose.goose`!):
// Handles `N_APPLY`, `N_SUBST`, `N_TC`, infinite-set membership filters (`x' \in Nat` waits for `x' = y'`), and arbitrary `cn`!
recursive fn act_writes_mask(n: i64, depth: i64 = 16) -> VMask {
    if n < 0 || depth <= 0 { return vm_zero(); }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_EQ {
        let v = assign_target(nd.a);
        if v >= 0 { var m = vm_zero(); vm_set(m, v); return m; }
        return vm_zero();
    }
    if k == N_IN {
        // Infinite-set membership (`x' \in Nat`) is a filter, NOT an enumerable generator — never hoist before `x' = e`!
        if infinite_set(nd.b) { return vm_zero(); }
        let v = assign_target(nd.a);
        if v >= 0 { var m = vm_zero(); vm_set(m, v); return m; }
        return vm_zero();
    }
    if k == N_UNCHANGED { return read_mask(nd.a); }
    if k == N_SUBST { return act_writes_mask(nd.a, depth - 1); }
    if k == N_TC { return act_writes_mask(nd.a, depth - 1); }
    if k == N_DEF { return if defs[nd.a].is_rec { vm_zero() } else { act_writes_mask(defs[nd.a].body, depth - 1) }; }
    if k == N_APPLY {
        let d = defs[nd.a];
        var m = if d.is_rec { vm_zero() } else { act_writes_mask(d.body, depth - 1) };
        for i in 0..nd.n {
            let kn = kid(n, i);
            m = vm_or(m, prime_mask(kn));
            if d.is_rec || (i < d.np && param_is_primed(d.body, params[d.p0 + i], 16)) {
                m = vm_or(m, read_mask(kn));
            }
        }
        return m;
    }
    if k == N_EXISTS { return act_writes_mask(nd.a, depth - 1); }
    if k == N_IF { return vm_or(act_writes_mask(nd.b, depth - 1), act_writes_mask(nd.c, depth - 1)); }
    if k == N_AND || k == N_OR {
        var m = vm_zero();
        for i in 0..nd.n { m = vm_or(m, act_writes_mask(kid(n, i), depth - 1)); }
        return m;
    }
    return vm_zero();
}

fn act_reads_primed_mask(n: i64) -> VMask {
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_EQ {
        let v = assign_target(nd.a);
        if v >= 0 { return if initmode { read_mask(nd.b) } else { prime_mask(nd.b) }; }
    }
    if k == N_IN {
        let v = assign_target(nd.a);
        if v >= 0 {
            if infinite_set(nd.b) {
                return if initmode { vm_or(read_mask(nd.a), read_mask(nd.b)) } else { vm_or(prime_mask(nd.a), prime_mask(nd.b)) };
            }
            return if initmode { read_mask(nd.b) } else { prime_mask(nd.b) };
        }
    }
    if k == N_UNCHANGED { return vm_zero(); }
    return if initmode { read_mask(n) } else { prime_mask(n) };
}

// Flattens nested `N_AND` trees into a fixed stack buffer (up to 32 conjuncts, 0 heap allocs!).
// Returns total count (`> 32` signals caller to fall back to dynamic `flatten_and`).
recursive fn flatten_and_fast(n: i64, out: i64[:], cnt: i64&, depth: i64 = 64) {
    if n >= 0 && depth > 0 && nodes[n].k == N_AND {
        for i in 0..nodes[n].n {
            flatten_and_fast(kid(n, i), out, cnt, depth - 1);
            if cnt > out.len { return; }
        }
        return;
    }
    if cnt < out.len { out[cnt] = n; }
    cnt += 1;
}

// Flattens nested `N_AND` trees (e.g. inline `A /\ B /\ C /\ D`) so Kahn sort sees all conjuncts at once!
recursive fn flatten_and(n: i64, out: i64[>..]&, depth: i64 = 64) {
    if n >= 0 && depth > 0 && nodes[n].k == N_AND {
        for i in 0..nodes[n].n { flatten_and(kid(n, i), out, depth - 1); }
        return;
    }
    out.push(n);
}

// Zero-heap-alloc stack fast path for `<= 32` flattened conjuncts (covers 99.99% of `N_AND` calls in `tlc`!).
// Returns: 0 = no reorder needed, 1 = reordered into `ord[0..cn]`, -1 = `cn > 32` (use dynamic `kahn_order_and`).
fn kahn_order_and_fast(n: i64, flat: i64[:], ord: i64[:], out_cn: i64&) -> i64 {
    var cn: i64 = 0;
    flatten_and_fast(n, flat, cn);
    out_cn = cn;
    if cn > flat.len { return -1; }
    if cn <= 1 { return 0; }
    var wm: VMask[32] = [vm_zero(); 32];
    var rm: VMask[32] = [vm_zero(); 32];
    var seen_w = vm_zero();
    for k in 0..cn {
        let ci = flat[k];
        let raw_w = act_writes_mask(ci);
        let dup_w = vm_and(raw_w, seen_w);
        wm[k] = vm_andnot(raw_w, seen_w);
        rm[k] = vm_or(act_reads_primed_mask(ci), dup_w);
        seen_w = vm_or(seen_w, wm[k]);
    }
    var need_kahn = false;
    var all_w = vm_zero();
    var i = cn - 1;
    while i >= 0 {
        if vm_any(vm_and(rm[i], all_w)) { need_kahn = true; }
        all_w = vm_or(all_w, wm[i]);
        i -= 1;
    }
    if !need_kahn { return 0; }
    var pure_g: bool[32] = [false; 32];
    var used: bool[32] = [false; 32];
    for j in 0..cn { pure_g[j] = !vm_any(wm[j]) && !vm_any(rm[j]); }
    for step in 0..cn {
        var pick: i64 = -1;
        for j in 0..cn {
            if used[j] { continue; }
            var blocked = false;
            for p in 0..cn {
                if used[p] || p == j { continue; }
                if (p < j && pure_g[p]) || vm_any(vm_and(rm[j], wm[p])) {
                    blocked = true;
                    break;
                }
            }
            if !blocked { pick = j; break; }
        }
        if pick < 0 {
            for j in 0..cn { if !used[j] { pick = j; break; } }
        }
        used[pick] = true;
        ord[step] = pick;
    }
    return 1;
}

// Computes Kahn topological order of a flat conjunct list `ns` into `ord`. Returns true iff reordering is needed.
fn kahn_order_nodes(ns: const i64[:], ord: i64[>..]&) -> bool {
    let cn = ns.len;
    if cn <= 1 { return false; }
    var wm: VMask[>..] = [];
    var rm: VMask[>..] = [];
    wm.resize(cn, vm_zero());
    rm.resize(cn, vm_zero());
    var seen_w = vm_zero();
    for k in 0..cn {
        let ci = ns[k];
        let raw_w = act_writes_mask(ci);
        let dup_w = vm_and(raw_w, seen_w);
        wm[k] = vm_andnot(raw_w, seen_w);
        rm[k] = vm_or(act_reads_primed_mask(ci), dup_w);
        seen_w = vm_or(seen_w, wm[k]);
    }
    var need_kahn = false;
    var all_w = vm_zero();
    var i = cn - 1;
    while i >= 0 {
        if vm_any(vm_and(rm[i], all_w)) { need_kahn = true; }
        all_w = vm_or(all_w, wm[i]);
        i -= 1;
    }
    if !need_kahn { return false; }
    var pure_g: bool[>..] = [];
    var used: bool[>..] = [];
    pure_g.resize(cn, false);
    used.resize(cn, false);
    for j in 0..cn { pure_g[j] = !vm_any(wm[j]) && !vm_any(rm[j]); }
    ord.clear();
    for _ in 0..cn {
        var pick: i64 = -1;
        for j in 0..cn {
            if used[j] { continue; }
            var blocked = false;
            for p in 0..cn {
                if used[p] || p == j { continue; }
                if (p < j && pure_g[p]) || vm_any(vm_and(rm[j], wm[p])) {
                    blocked = true;
                    break;
                }
            }
            if !blocked { pick = j; break; }
        }
        if pick < 0 {
            for j in 0..cn { if !used[j] { pick = j; break; } }
        }
        used[pick] = true;
        ord.push(pick);
    }
    return true;
}

// Flattens `N_AND` node `n` into `flat` and computes Kahn order `ord`. Returns true iff reordering is needed.
fn kahn_order_and(n: i64, flat: i64[>..]&, ord: i64[>..]&) -> bool {
    flat.clear();
    flatten_and(n, flat);
    return kahn_order_nodes(flat[..], ord);
}

// ---------------------------------------------------------------- Stage 53B-TLA-PROLOG: Shared Goal-Reordering,
// Multi-Binder `\E` Pushdown/Inversion, Scalar `N_DOTDOT` Narrowing, & SWI-Prolog JITI Analyzers.

var jiti_ast_gen: i64 = 0;

fn expr_safe_int_cap() -> i64 { return if tla_int32 { 10000 } else { 100000000 }; }

fn vm_is_subset(sub: VMask, sup: VMask) -> bool {
    return !vm_any(vm_andnot(sub, sup));
}

// Conservative totality, assignment, & type-safety classifier (98/2 fail-closed soundness proof):
//   0 = unsafe (may fail/throw), 1 = safe_any, 2 = safe_bool, 3 = safe_small_int, 4 = safe_int.
// `cur_int` tracks small-int vars in `cur[]`; `nxt_int` tracks small-int vars in `nxt[]`;
// `assigned` tracks variables currently assigned in `nxt[]` (required for `N_VAR` in `initmode` and `N_PRIME`).
recursive fn expr_safe_kind(n: i64, cur_int: VMask, nxt_int: VMask, assigned: VMask, int_bmask: u64, depth: i64 = 12) -> i64 {
    if n < 0 || depth <= 0 { return 0; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_NUM {
        let v = vint(nd.a);
        let cap = expr_safe_int_cap();
        return if v >= -cap && v <= cap { 3 } else { 4 };
    }
    if k == N_CONSTV {
        let kd = vk(nd.a);
        if kd == V_INT {
            let v = vint(nd.a);
            let cap = expr_safe_int_cap();
            return if v >= -cap && v <= cap { 3 } else { 4 };
        }
        if kd == V_BOOL { return 2; }
        return 1;
    }
    if k == N_VAR {
        if initmode {
            if !vm_has(assigned, nd.a) { return 0; }
            return if vm_has(nxt_int, nd.a) { 3 } else { 1 };
        }
        return if vm_has(cur_int, nd.a) { 3 } else { 1 };
    }
    if k == N_PRIME {
        var t = nd.a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        if t >= 0 && nodes[t].k == N_VAR {
            let v = nodes[t].a;
            if !vm_has(assigned, v) { return 0; }
            return if vm_has(nxt_int, v) { 3 } else { 1 };
        }
        return 0;
    }
    if k == N_BOUND {
        if nd.b >= 0 && nd.b < 64 && ((int_bmask >> (nd.b as! u64)) & 1) != 0 { return 3; }
        return 1;
    }
    if k == N_SUBST { return expr_safe_kind(nd.a, cur_int, nxt_int, assigned, 0, depth - 1); }
    if k == N_DEF { return if defs[nd.a].is_rec { 0 } else { expr_safe_kind(defs[nd.a].body, cur_int, nxt_int, assigned, 0, depth - 1) }; }
    if k == N_PLUS || k == N_MINUS || k == N_STAR {
        let ak = expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        let bk = expr_safe_kind(nd.b, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        return if ak == 3 && bk == 3 { 4 } else { 0 };
    }
    if k == N_EQ || k == N_NEQ {
        let ak = expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        let bk = expr_safe_kind(nd.b, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        return if (ak >= 3 && bk >= 3) || (ak == 2 && bk == 2) { 2 } else { 0 };
    }
    if k == N_LT || k == N_LE || k == N_GT || k == N_GE {
        let ak = expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        let bk = expr_safe_kind(nd.b, cur_int, nxt_int, assigned, int_bmask, depth - 1);
        return if ak >= 3 && bk >= 3 { 2 } else { 0 };
    }
    if k == N_NOT { return if expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, depth - 1) == 2 { 2 } else { 0 }; }
    if k == N_AND || k == N_OR {
        for i in 0..nd.n { if expr_safe_kind(kid(n, i), cur_int, nxt_int, assigned, int_bmask, depth - 1) != 2 { return 0; } }
        return 2;
    }
    if k == N_IN || k == N_NOTIN {
        if expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, depth - 1) < 1 { return 0; }
        return if set_is_known_valid(nd.b, cur_int, nxt_int, assigned, int_bmask, 8) { 2 } else { 0 };
    }
    return 0;
}

// True iff set expression `s` is proved to evaluate to a valid V_SET without throwing (pure AST/cache, never calls eval!).
recursive fn set_is_known_valid(s: i64, cur_int: VMask, nxt_int: VMask, assigned: VMask, int_bmask: u64, depth: i64 = 8) -> bool {
    if s < 0 || depth <= 0 { return false; }
    let nd .= nodes[s];
    if nd.k == N_DOTDOT {
        return expr_safe_kind(nd.a, cur_int, nxt_int, assigned, int_bmask, 8) >= 3
            && expr_safe_kind(nd.b, cur_int, nxt_int, assigned, int_bmask, 8) >= 3;
    }
    if nd.k == N_CONSTV { return vk(nd.a) == V_SET; }
    if nd.isk == 1 && nd.cache >= 0 { return vk(nd.cache) == V_SET; }
    if nd.k == N_SETENUM {
        for i in 0..nd.n { if expr_safe_kind(kid(s, i), cur_int, nxt_int, assigned, int_bmask, 8) < 1 { return false; } }
        return true;
    }
    if nd.k == N_SUBST { return set_is_known_valid(nd.a, cur_int, nxt_int, assigned, 0, depth - 1); }
    if nd.k == N_DEF { return !defs[nd.a].is_rec && set_is_known_valid(defs[nd.a].body, cur_int, nxt_int, assigned, 0, depth - 1); }
    return false;
}

fn dotdot_is_small_int(s: i64, cur_int: VMask, nxt_int: VMask, assigned: VMask, int_bmask: u64) -> bool {
    if s < 0 || nodes[s].k != N_DOTDOT { return false; }
    return expr_safe_kind(nodes[s].a, cur_int, nxt_int, assigned, int_bmask, 8) == 3
        && expr_safe_kind(nodes[s].b, cur_int, nxt_int, assigned, int_bmask, 8) == 3;
}

// True iff conjunct `cn` inside an action/Init `N_AND` cannot throw a runtime error (including type errors on non-bools!).
fn conj_is_error_free(cn: i64, cur_int: VMask, nxt_int: VMask, assigned: VMask, int_bmask: u64 = 0) -> bool {
    let nd .= nodes[cn];
    if nd.k == N_IN {
        let v = assign_target(nd.a);
        if v >= 0 && !vm_has(assigned, v) { return set_is_known_valid(nd.b, cur_int, nxt_int, assigned, int_bmask, 8); }
    }
    if nd.k == N_EQ {
        let v = assign_target(nd.a);
        if v >= 0 && !vm_has(assigned, v) { return expr_safe_kind(nd.b, cur_int, nxt_int, assigned, int_bmask, 12) >= 1; }
    }
    return expr_safe_kind(cn, cur_int, nxt_int, assigned, int_bmask, 12) == 2;
}

fn conj_update_int_mask(cn: i64, cur_int: VMask, nxt_int: VMask, assigned: VMask) -> VMask {
    var out = nxt_int;
    if nodes[cn].k == N_IN {
        let v = assign_target(nodes[cn].a);
        if v >= 0 && !vm_has(assigned, v) && dotdot_is_small_int(nodes[cn].b, cur_int, nxt_int, assigned, 0) {
            vm_set(out, v);
        }
    }
    return out;
}

// Fixed-size stack plan for `N_AND` (`<= 32` conjuncts, 0 heap allocs!).
struct AndPlan {
    m: i64 = 0,
    nodes: i64[32] = [0; 32],
    inv: i64[32] = [-1; 32],
}

// `53C-TLA-FIX-TURBO`: Direct-mapped memo cache for `plan_and_conjs_fast` (kills 54x `N_AND` regression!).
const AND_PC_SIZE: i64 = 4096;
struct AndPlanCacheEnt {
    node: i64 = -1,
    init: bool = false,
    asgn: VMask = VMask {},
    nint: VMask = VMask {},
    res: i64 = 0,
    plan: AndPlan = AndPlan {},
}
var and_pc: AndPlanCacheEnt[>..] = [];

fn vm_hash(a: VMask) -> u64 {
    return a.w[0] * 0x9e3779b97f4a7c15 ^ a.w[1] * 0xbf58476d1ce4e5b9 ^ a.w[2] * 0x94d049bb133111eb ^ a.w[3] * 0x517cc1b727220a95;
}

// Unified core `N_AND` planner over flat slice `seq[0..cn]` using caller-owned scratch slices
// (stack arrays for `cn <= 32` fast path, dynamic buffers for `> 32` fallback — 0 duplication, 0 fast-path allocs).
fn plan_and_slice_core(seq: const i64[:], did_kahn: bool, pre_assigned: VMask, pre_nxt_int: VMask,
                       inv_rhs: i64[:], skip: bool[:], pre_asgn: VMask[:], pre_nint: VMask[:],
                       out_nodes: i64[:], out_inv: i64[:], out_m: i64&) -> bool {
    let cn = seq.len;
    var did_opt = did_kahn;
    var assigned = pre_assigned;
    var nxt_int = pre_nxt_int;
    for i in 0..cn {
        if skip[i] { continue; }
        let ci = seq[i];
        if nodes[ci].k == N_IN {
            let v = assign_target(nodes[ci].a);
            if v >= 0 && !infinite_set(nodes[ci].b) && !vm_has(assigned, v) {
                var found_j: i64 = -1;
                var found_rhs: i64 = -1;
                for j in i + 1..cn {
                    if skip[j] { continue; }
                    let cj = seq[j];
                    if nodes[cj].k != N_EQ { continue; }
                    var rhs: i64 = -1;
                    var reversed = false;
                    if assign_target(nodes[cj].a) == v { rhs = nodes[cj].b; }
                    else if assign_target(nodes[cj].b) == v { rhs = nodes[cj].a; reversed = true; }
                    if rhs < 0 { continue; }
                    let r_reads = if initmode { read_mask(rhs) } else { prime_mask(rhs) };
                    if vm_has(r_reads, v) || !vm_is_subset(r_reads, assigned) { continue; }
                    if expr_safe_kind(rhs, vm_zero(), nxt_int, assigned, 0, 12) < 1 { continue; }
                    var gap_asgn = assigned;
                    var gap_nint = conj_update_int_mask(ci, vm_zero(), nxt_int, assigned);
                    vm_set(gap_asgn, v);
                    if reversed && expr_safe_kind(cj, vm_zero(), gap_nint, gap_asgn, 0, 12) != 2 { continue; }
                    var gap_ok = true;
                    for k in i + 1..j {
                        if skip[k] { continue; }
                        let ck = seq[k];
                        if vm_has(act_writes_mask(ck), v) || !conj_is_error_free(ck, vm_zero(), gap_nint, gap_asgn, 0) {
                            gap_ok = false;
                            break;
                        }
                        gap_nint = conj_update_int_mask(ck, vm_zero(), gap_nint, gap_asgn);
                        gap_asgn = vm_or(gap_asgn, act_writes_mask(ck));
                    }
                    if gap_ok { found_j = j; found_rhs = rhs; break; }
                }
                if found_j >= 0 {
                    inv_rhs[i] = found_rhs;
                    skip[found_j] = true;
                    did_opt = true;
                }
            }
        }
        nxt_int = conj_update_int_mask(ci, vm_zero(), nxt_int, assigned);
        assigned = vm_or(assigned, act_writes_mask(ci));
    }
    var m: i64 = 0;
    for i in 0..cn {
        if !skip[i] {
            out_nodes[m] = seq[i];
            out_inv[m] = inv_rhs[i];
            m += 1;
        }
    }
    pre_asgn[0] = pre_assigned;
    pre_nint[0] = pre_nxt_int;
    for i in 0..m {
        pre_nint[i + 1] = conj_update_int_mask(out_nodes[i], vm_zero(), pre_nint[i], pre_asgn[i]);
        pre_asgn[i + 1] = vm_or(pre_asgn[i], act_writes_mask(out_nodes[i]));
    }
    var j: i64 = 1;
    while j < m {
        let cj = out_nodes[j];
        if out_inv[j] < 0 && !vm_any(act_writes_mask(cj))
            && expr_safe_kind(cj, vm_zero(), pre_nint[j], pre_asgn[j], 0, 12) == 2 {
            let rm = act_reads_primed_mask(cj);
            var target: i64 = j;
            var k = j - 1;
            while k >= 0 {
                let ck = out_nodes[k];
                if vm_any(vm_and(rm, act_writes_mask(ck))) { break; }
                if !conj_is_error_free(ck, vm_zero(), pre_nint[k], pre_asgn[k], 0) { break; }
                if expr_safe_kind(cj, vm_zero(), pre_nint[k], pre_asgn[k], 0, 12) != 2 { break; }
                target = k;
                k -= 1;
            }
            if target < j {
                var p = j;
                while p > target {
                    out_nodes[p] = out_nodes[p - 1];
                    out_inv[p] = out_inv[p - 1];
                    p -= 1;
                }
                out_nodes[target] = cj;
                out_inv[target] = -1;
                for r in target..j + 1 {
                    pre_nint[r + 1] = conj_update_int_mask(out_nodes[r], vm_zero(), pre_nint[r], pre_asgn[r]);
                    pre_asgn[r + 1] = vm_or(pre_asgn[r], act_writes_mask(out_nodes[r]));
                }
                did_opt = true;
            }
        }
        j += 1;
    }
    out_m = m;
    return did_opt;
}

fn plan_and_slice_fast(seq: const i64[:], did_kahn: bool, pre_assigned: VMask, pre_nxt_int: VMask,
                       out_nodes: i64[:], out_inv: i64[:], out_m: i64&) -> bool {
    var inv_rhs: i64[32] = [-1; 32];
    var skip: bool[32] = [false; 32];
    var pre_asgn: VMask[33] = [VMask {}; 33];
    var pre_nint: VMask[33] = [VMask {}; 33];
    return plan_and_slice_core(seq, did_kahn, pre_assigned, pre_nxt_int,
        inv_rhs[..], skip[..], pre_asgn[..], pre_nint[..], out_nodes, out_inv, out_m);
}

fn plan_and_slice(seq: const i64[:], did_kahn: bool, pre_assigned: VMask, pre_nxt_int: VMask,
                  out_nodes: i64[:], out_inv: i64[:], out_m: i64&) -> bool {
    let cn = seq.len;
    var inv_rhs: i64[>..] = [];
    var skip: bool[>..] = [];
    var pre_asgn: VMask[>..] = [];
    var pre_nint: VMask[>..] = [];
    inv_rhs.resize(cn, -1);
    skip.resize(cn, false);
    pre_asgn.resize(cn + 1, vm_zero());
    pre_nint.resize(cn + 1, vm_zero());
    return plan_and_slice_core(seq, did_kahn, pre_assigned, pre_nxt_int,
        inv_rhs[..], skip[..], pre_asgn[..], pre_nint[..], out_nodes, out_inv, out_m);
}

// Fast stack-only `N_AND` planner (`<= 32` conjuncts, reuses `kahn_order_and_fast`):
// returns `0` = unchanged, `1` = planned in `out`, `-1` = `> 32` conjuncts (use dynamic `plan_and_conjs`).
fn plan_and_conjs_fast(n: i64, pre_assigned: VMask, pre_nxt_int: VMask, out: AndPlan&) -> i64 {
    if and_pc.len == 0 { and_pc.resize(AND_PC_SIZE, AndPlanCacheEnt {}); }
    let h = hash_mix(((n as! u64) * 0x9e3779b97f4a7c15) ^ (if initmode { 1 } else { 0 }) ^ vm_hash(pre_assigned) ^ (vm_hash(pre_nxt_int) * 31));
    let slot = (h & ((AND_PC_SIZE - 1) as! u64)) as! i64;
    let ent .= and_pc[slot];
    if ent.node == n && ent.init == initmode && vm_eq(ent.asgn, pre_assigned) && vm_eq(ent.nint, pre_nxt_int) {
        if ent.res == 1 { out = ent.plan; }
        return ent.res;
    }
    var flat_s: i64[32] = [0; 32];
    var ord_s: i64[32] = [0; 32];
    var cn: i64 = 0;
    let kr = kahn_order_and_fast(n, flat_s[..], ord_s[..], cn);
    var res: i64 = 0;
    if kr < 0 {
        res = -1;
    } else if cn > 1 {
        var seq_s: i64[32] = [0; 32];
        if kr == 1 {
            for i in 0..cn { seq_s[i] = flat_s[ord_s[i]]; }
        } else {
            for i in 0..cn { seq_s[i] = flat_s[i]; }
        }
        var interesting = kr == 1;
        if !interesting {
            for i in 0..cn {
                let ck = nodes[seq_s[i]].k;
                if ck == N_IN || (i > 0 && !vm_any(act_writes_mask(seq_s[i]))) { interesting = true; break; }
            }
        }
        if interesting {
            var m: i64 = 0;
            if plan_and_slice_fast(seq_s[0..cn], kr == 1, pre_assigned, pre_nxt_int, out.nodes[..], out.inv[..], m) {
                out.m = m;
                res = 1;
            }
        }
    }
    and_pc[slot] = AndPlanCacheEnt { node: n, init: initmode, asgn: pre_assigned, nint: pre_nxt_int, res: res, plan: if res == 1 { out } else { AndPlan {} } };
    return res;
}

// Dynamic fallback `N_AND` planner for `> 32` conjuncts.
fn plan_and_conjs(n: i64, pre_assigned: VMask, pre_nxt_int: VMask, out_nodes: i64[>..]&, out_inv: i64[>..]&) -> bool {
    var flat: i64[>..] = [];
    var ord: i64[>..] = [];
    let did_kahn = kahn_order_and(n, flat, ord);
    let cn = flat.len;
    if cn <= 1 { return false; }
    var seq: i64[>..] = [];
    if did_kahn {
        for i in 0..cn { seq.push(flat[ord[i]]); }
    } else {
        for i in 0..cn { seq.push(flat[i]); }
    }
    out_nodes.resize(cn, 0);
    out_inv.resize(cn, -1);
    var m: i64 = 0;
    if !plan_and_slice(seq[..], did_kahn, pre_assigned, pre_nxt_int, out_nodes[..], out_inv[..], m) {
        out_nodes.clear();
        out_inv.clear();
        return false;
    }
    out_nodes.resize(m);
    out_inv.resize(m);
    return true;
}

// Bitmask of slots `0..total_slots-1` of an enclosing `\E` referenced by node `n`.
// Returns `0xFFFFFFFFFFFFFFFF` on overflow or depth cutoff (conservative fail-closed).
recursive fn expr_binder_mask(n: i64, total_slots: i64, inner_depth: i64 = 0, depth: i64 = 24) -> u64 {
    if n < 0 { return 0; }
    if depth <= 0 { return 0xFFFFFFFFFFFFFFFF; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_BOUND || k == N_AT {
        if nd.b < inner_depth { return 0; }
        let rel = nd.b - inner_depth;
        if rel >= total_slots { return 0; }
        if rel >= 63 { return 0xFFFFFFFFFFFFFFFF; }
        return (1 as u64) << (rel as! u64);
    }
    if k == N_DEF || k == N_SUBST { return 0; }
    if k == N_APPLY {
        var m: u64 = 0;
        for i in 0..nd.n { m |= expr_binder_mask(kid(n, i), total_slots, inner_depth, depth - 1); }
        return m;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        var m: u64 = 0;
        var sh: i64 = 0;
        for i in 0..nd.n {
            let b = kid(n, i);
            m |= expr_binder_mask(nodes[b].b, total_slots, inner_depth + sh, depth - 1);
            sh += if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        }
        m |= expr_binder_mask(nd.a, total_slots, inner_depth + sh, depth - 1);
        return m;
    }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nd.a;
        var m: u64 = if nodes[b].c != 2 { expr_binder_mask(nodes[b].b, total_slots, inner_depth, depth - 1) } else { 0 };
        let sh = if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        m |= expr_binder_mask(nd.b, total_slots, inner_depth + sh, depth - 1);
        return m;
    }
    if k == N_EXCEPT {
        var m = expr_binder_mask(nd.a, total_slots, inner_depth, depth - 1);
        for i in 0..nd.n {
            let ex = kid(n, i);
            for j in 0..nodes[ex].n { m |= expr_binder_mask(kid(ex, j), total_slots, inner_depth, depth - 1); }
            m |= expr_binder_mask(nodes[ex].b, total_slots, inner_depth + 1, depth - 1);
        }
        return m;
    }
    if k == N_LAMBDA { return expr_binder_mask(nd.a, total_slots, inner_depth + nd.n, depth - 1); }
    var m: u64 = 0;
    if !node_raw_kids(n) {
        for i in 0..nd.n { m |= expr_binder_mask(kid(n, i), total_slots, inner_depth, depth - 1); }
    }
    if a_ref(n) { m |= expr_binder_mask(nd.a, total_slots, inner_depth, depth - 1); }
    if b_ref(k) && nd.b >= 0 { m |= expr_binder_mask(nd.b, total_slots, inner_depth, depth - 1); }
    if k == N_IF { m |= expr_binder_mask(nd.c, total_slots, inner_depth, depth - 1); }
    return m;
}

// Multi-binder `\E` plan (zero-alloc fixed-size stack struct): early guard pushdown + scalar binder equality inversion.
// `conj_lvl[c]`: `-2` = consumed by binder inversion, `-1..nb-1` = pushed guard checked after binder `lvl`, `nb` = leaf.
struct ExistsPlan {
    nb: i64 = 0,
    m: i64 = 0,
    total_slots: i64 = 0,
    after_slots: i64[32] = [0; 32],
    inv_rhs: i64[32] = [-1; 32],
    conjs: i64[32] = [0; 32],
    conj_lvl: i64[32] = [0; 32],
}

const EX_PC_SIZE: i64 = 2048;
struct ExistsPlanCacheEnt {
    node: i64 = -1,
    act: bool = false,
    init: bool = false,
    asgn: VMask = VMask {},
    ok: bool = false,
    plan: ExistsPlan = ExistsPlan {},
}
var ex_pc: ExistsPlanCacheEnt[>..] = [];

fn plan_cache_clear() {
    and_pc.clear();
    ex_pc.clear();
    def_once_ok.clear();
    def_once_ver.clear();
    def_once_val.clear();
}

fn plan_exists(n: i64, pre_assigned: VMask, action_mode: bool, out: ExistsPlan&) -> bool {
    let nb = nodes[n].n;
    if nb < 1 || nb > 32 || nodes[n].a < 0 || nodes[nodes[n].a].k != N_AND { return false; }
    if ex_pc.len == 0 { ex_pc.resize(EX_PC_SIZE, ExistsPlanCacheEnt {}); }
    let h = hash_mix(((n as! u64) * 0xbf58476d1ce4e5b9) ^ (if action_mode { 2 } else { 0 }) ^ (if initmode { 1 } else { 0 }) ^ vm_hash(pre_assigned));
    let slot = (h & ((EX_PC_SIZE - 1) as! u64)) as! i64;
    let ent .= ex_pc[slot];
    if ent.node == n && ent.act == action_mode && ent.init == initmode && vm_eq(ent.asgn, pre_assigned) {
        if ent.ok { out = ent.plan; }
        return ent.ok;
    }
    let ok = plan_exists_compute(n, pre_assigned, action_mode, out);
    ex_pc[slot] = ExistsPlanCacheEnt { node: n, act: action_mode, init: initmode, asgn: pre_assigned, ok: ok, plan: if ok { out } else { ExistsPlan {} } };
    return ok;
}

fn plan_exists_compute(n: i64, pre_assigned: VMask, action_mode: bool, out: ExistsPlan&) -> bool {
    let nb = nodes[n].n;
    if nb < 1 || nb > 32 || nodes[n].a < 0 || nodes[nodes[n].a].k != N_AND { return false; }
    var w: i64[32] = [0; 32];
    var total: i64 = 0;
    for i in 0..nb {
        let b = kid(n, i);
        let wi = if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        w[i] = wi;
        total += wi;
    }
    if total > 62 { return false; }
    var cn: i64 = 0;
    flatten_and_fast(nodes[n].a, out.conjs[..], cn);
    if cn < 1 || cn > 32 { return false; }
    out.nb = nb;
    out.m = cn;
    out.total_slots = total;
    var rem = total;
    for i in 0..nb {
        rem -= w[i];
        out.after_slots[i] = rem;
        out.inv_rhs[i] = -1;
    }
    for c in 0..cn { out.conj_lvl[c] = nb; }

    // Track scalar `N_DOTDOT` binders proved to be small ints + whether each domain is a proved valid set.
    var int_bmask: u64 = 0;
    var dom_valid: bool[32] = [false; 32];
    for i in 0..nb {
        let b = kid(n, i);
        let s = nodes[b].b;
        let sh = (out.after_slots[i] + w[i]) as! u64;
        let dom_int_bm = int_bmask >> sh;
        dom_valid[i] = set_is_known_valid(s, vm_zero(), vm_zero(), pre_assigned, dom_int_bm, 8);
        if nodes[b].c == 0 && dotdot_is_small_int(s, vm_zero(), vm_zero(), pre_assigned, dom_int_bm) {
            int_bmask |= (1 as u64) << (out.after_slots[i] as! u64);
        }
    }
    var inner_valid_from: bool[33] = [true; 33];
    var ri = nb - 1;
    while ri >= 0 {
        inner_valid_from[ri] = dom_valid[ri] && inner_valid_from[ri + 1];
        ri -= 1;
    }

    var did_opt = false;
    // Pass 1: Early pure-guard pushdown (`lvl < nb - 1`) for `safe_bool` conjuncts.
    for c in 0..cn {
        let cnode = out.conjs[c];
        if action_mode {
            if vm_any(act_writes_mask(cnode)) { continue; }
            if initmode {
                if !vm_is_subset(read_mask(cnode), pre_assigned) { continue; }
            } else {
                if vm_any(prime_mask(cnode)) { continue; }
            }
        }
        if expr_safe_kind(cnode, vm_zero(), vm_zero(), pre_assigned, int_bmask, 12) != 2 { continue; }
        let bm = expr_binder_mask(cnode, total);
        if bm == 0xFFFFFFFFFFFFFFFF { continue; }
        var lvl: i64 = nb - 1;
        if bm == 0 {
            lvl = -1;
        } else {
            for i in 0..nb {
                let inner_mask: u64 = if out.after_slots[i] == 0 { 0 } else { ((1 as u64) << (out.after_slots[i] as! u64)) - 1 };
                if (bm & inner_mask) == 0 { lvl = i; break; }
            }
        }
        if lvl >= nb - 1 { continue; }
        if !inner_valid_from[lvl + 1] { continue; }
        var earlier_ok = true;
        for c2 in 0..c {
            if out.conj_lvl[c2] > lvl {
                let ok2 = if action_mode { conj_is_error_free(out.conjs[c2], vm_zero(), vm_zero(), pre_assigned, int_bmask) }
                          else { expr_safe_kind(out.conjs[c2], vm_zero(), vm_zero(), pre_assigned, int_bmask, 12) == 2 };
                if !ok2 { earlier_ok = false; break; }
            }
        }
        if earlier_ok {
            out.conj_lvl[c] = lvl;
            did_opt = true;
        }
    }

    // Pass 2: Scalar binder equality inversion (`b_i = e` or `e = b_i` where `e` uses only binders `< i`).
    for i in 0..nb {
        let b = kid(n, i);
        if nodes[b].c != 0 { continue; }
        if !inner_valid_from[i + 1] { continue; }
        let slot_i = out.after_slots[i];
        let forbid_mask: u64 = ((1 as u64) << ((slot_i + 1) as! u64)) - 1;
        for c in 0..cn {
            if out.conj_lvl[c] != nb && out.conj_lvl[c] != i { continue; }
            let cnode = out.conjs[c];
            if nodes[cnode].k != N_EQ { continue; }
            var rhs: i64 = -1;
            if nodes[nodes[cnode].a].k == N_BOUND && nodes[nodes[cnode].a].b == slot_i { rhs = nodes[cnode].b; }
            else if nodes[nodes[cnode].b].k == N_BOUND && nodes[nodes[cnode].b].b == slot_i { rhs = nodes[cnode].a; }
            if rhs < 0 { continue; }
            let rbm = expr_binder_mask(rhs, total);
            if rbm == 0xFFFFFFFFFFFFFFFF || (rbm & forbid_mask) != 0 { continue; }
            if action_mode {
                if initmode {
                    if !vm_is_subset(read_mask(rhs), pre_assigned) { continue; }
                } else {
                    if vm_any(prime_mask(rhs)) { continue; }
                }
            }
            if expr_safe_kind(cnode, vm_zero(), vm_zero(), pre_assigned, int_bmask, 12) != 2 { continue; }
            var earlier_ok = true;
            for c2 in 0..c {
                if out.conj_lvl[c2] >= i {
                    let ok2 = if action_mode { conj_is_error_free(out.conjs[c2], vm_zero(), vm_zero(), pre_assigned, int_bmask) }
                              else { expr_safe_kind(out.conjs[c2], vm_zero(), vm_zero(), pre_assigned, int_bmask, 12) == 2 };
                    if !ok2 { earlier_ok = false; break; }
                }
            }
            if earlier_ok {
                out.inv_rhs[i] = rhs;
                out.conj_lvl[c] = -2;
                did_opt = true;
                break;
            }
        }
    }
    return did_opt;
}

// Extract a safe scalar bound on variable `v` from comparison node `cn`.
// Returns `op` in `{1:<, 2:<=, 3:>, 4:>=, 5:=}` and `rhs` (other side), or `0, -1`.
fn extract_var_bound(cn: i64, v: i64, assigned: VMask, cur_int: VMask, nxt_int: VMask) -> i64, i64 {
    let nd .= nodes[cn];
    let k = nd.k;
    if k != N_LT && k != N_LE && k != N_GT && k != N_GE && k != N_EQ { return 0, -1; }
    var op: i64 = 0;
    var rhs: i64 = -1;
    if assign_target(nd.a) == v {
        rhs = nd.b;
        op = if k == N_LT { 1 } else if k == N_LE { 2 } else if k == N_GT { 3 } else if k == N_GE { 4 } else { 5 };
    } else if assign_target(nd.b) == v {
        rhs = nd.a;
        op = if k == N_LT { 3 } else if k == N_LE { 4 } else if k == N_GT { 1 } else if k == N_GE { 2 } else { 5 };
    } else {
        return 0, -1;
    }
    let rm = if initmode { read_mask(rhs) } else { prime_mask(rhs) };
    if vm_has(rm, v) || !vm_is_subset(rm, assigned) { return 0, -1; }
    if expr_safe_kind(rhs, cur_int, nxt_int, assigned, 0, 12) < 3 { return 0, -1; }
    return op, rhs;
}

fn is_const_node(n: i64) -> bool {
    if n < 0 { return false; }
    let k = nodes[n].k;
    return k == N_NUM || k == N_CONSTV || nodes[n].isk == 1;
}

// SWI-Prolog JITI `Next` multi-action switch analyzer (`>= 4` indexed actions sharing `N_VAR(disc_v) = Const`).
// Returns `(disc_v, key_kind)` where `disc_v >= 0` (or `-1`) and `key_kind` is the homogeneous non-V_MVAL `vk()` (or `-1` if all V_MVAL).
fn analyze_jiti_next(val_keys: i64[>..]&, val_off: i64[>..]&, val_acts: i64[>..]&, defaults: i64[>..]&) -> i64, i64 {
    val_keys.clear();
    val_off.clear();
    val_acts.clear();
    defaults.clear();
    let na = act_nodes.len;
    if na < 4 || nv <= 0 { return -1, -1; }

    var act_v: i64[>..] = [];
    var act_cv: i64[>..] = [];
    var act_off: i64[>..] = [];
    var var_hits: i64[>..] = [];
    var_hits.resize(nv, 0);
    act_off.push(0);
    var conjs: i64[>..] = [];
    for a in 0..na {
        var cur_n = act_nodes[a];
        var d: i64 = 0;
        while d < 8 && cur_n >= 0 {
            if nodes[cur_n].k == N_DEF && !defs[nodes[cur_n].a].is_rec { cur_n = defs[nodes[cur_n].a].body; d += 1; }
            else if nodes[cur_n].k == N_SUBST { cur_n = nodes[cur_n].a; d += 1; }
            else { break; }
        }
        conjs.clear();
        if cur_n >= 0 { flatten_and(cur_n, conjs); }
        let start = act_v.len;
        for ci in 0..conjs.len {
            let cn = conjs[ci];
            if nodes[cn].k == N_EQ {
                var vn: i64 = -1;
                var kn: i64 = -1;
                var ta = nodes[cn].a;
                while ta >= 0 && nodes[ta].k == N_SUBST { ta = nodes[ta].a; }
                var tb = nodes[cn].b;
                while tb >= 0 && nodes[tb].k == N_SUBST { tb = nodes[tb].a; }
                if ta >= 0 && nodes[ta].k == N_VAR && is_const_node(tb) { vn = nodes[ta].a; kn = tb; }
                else if tb >= 0 && nodes[tb].k == N_VAR && is_const_node(ta) { vn = nodes[tb].a; kn = ta; }
                if vn >= 0 && vn < nv && !infinite_set(kn) && expr_safe_kind(kn, vm_zero(), vm_zero(), vm_zero(), 0, 8) >= 1 {
                    var seen = false;
                    for si in start..act_v.len { if act_v[si] == vn { seen = true; break; } }
                    if !seen {
                        let cv = eval(kn, -1);
                        act_v.push(vn);
                        act_cv.push(cv);
                        var_hits[vn] += 1;
                    }
                }
            }
            if expr_safe_kind(cn, vm_zero(), vm_zero(), vm_zero(), 0, 8) != 2 { break; }
        }
        act_off.push(act_v.len);
    }

    var best_v: i64 = -1;
    var best_kind: i64 = -1;
    var best_hits: i64 = 3;
    for v in 0..nv {
        if var_hits[v] > best_hits {
            var uniq: i64[>..] = [];
            var k0: i64 = -1;
            var mixed = false;
            for a in 0..na {
                for si in act_off[a]..act_off[a + 1] {
                    if act_v[si] == v {
                        let cv = act_cv[si];
                        let kd = vk(cv);
                        if kd != V_MVAL {
                            if k0 < 0 { k0 = kd; }
                            else if k0 != kd { mixed = true; break; }
                        }
                        var dup = false;
                        for uv in uniq { if uv == cv { dup = true; break; } }
                        if !dup { uniq.push(cv); }
                        break;
                    }
                }
                if mixed { break; }
            }
            if !mixed && uniq.len >= 2 { best_hits = var_hits[v]; best_v = v; best_kind = k0; }
        }
    }
    if best_v < 0 { return -1, -1; }

    var a_val: i64[>..] = [];
    a_val.resize(na, -1);
    for a in 0..na {
        var found: i64 = -1;
        for si in act_off[a]..act_off[a + 1] {
            if act_v[si] == best_v { found = act_cv[si]; break; }
        }
        a_val[a] = found;
        if found < 0 {
            defaults.push(a);
        } else {
            var dup = false;
            for kv in val_keys { if kv == found { dup = true; break; } }
            if !dup { val_keys.push(found); }
        }
    }
    val_off.push(0);
    for ki in 0..val_keys.len {
        let kv = val_keys[ki];
        for a in 0..na {
            if a_val[a] == kv { val_acts.push(a); }
        }
        val_off.push(val_acts.len);
    }
    return best_v, best_kind;
}


// ---------------------------------------------------------------- the temporal part, after load_model
// The ∀ binders of a specification or property over constant sets, one instance of the body for each choice (the
// binding stays on the environment stack, below everything that is evaluated later).
// mode 0 reads the fairness of the specification into lfs, mode 1 the properties of the definition d into lps.
recursive fn expand_bind(n: i64, bi: i64, env: i64, mode: i64, d: i64) {
    if bi == nodes[n].n { expand_temporal(nodes[n].a, env, mode, d); return; }
    let b = kid(n, bi);
    let dom = eval(nodes[b].b, env);
    if vk(dom) != V_SET { fail(nodes[b].line, "binder over a non-set"); }
    if nodes[b].c == 1 {
        let m = nodes[b].n;
        for j in 0..vlen(dom) {
            let tup = velem(dom, j);
            if vk(tup) != V_FUN || vlen(tup) / 2 != m { fail(nodes[b].line, "tuple binder over a non-tuple"); }
            var e = bind(-9, tup, env);
            for k in 0..m {
                let cv = fun_at(tup, mk_int(k + 1));
                if cv < 0 { fail(nodes[b].line, "tuple binder over a non-tuple"); }
                e = bind(kid(b, k), cv, e);
            }
            expand_bind(n, bi + 1, e, mode, d);
        }
    } else {
        for j in 0..vlen(dom) { expand_bind(n, bi + 1, bind(nodes[b].a, velem(dom, j), env), mode, d); }
    }
}

var accept_spec_ltl: bool = false;
var ispec_ltls: i64[>..] = [];

recursive fn expand_temporal(n: i64, env: i64, mode: i64, d: i64) {
    let k = nodes[n].k;
    let ln = nodes[n].line;
    if k == N_AND { for i in 0..nodes[n].n { expand_temporal(kid(n, i), env, mode, d); } return; }
    if k == N_DEF && (has_temporal_top(n) || (mode == 1 && has_temporal(n))) { expand_temporal(defs[nodes[n].a].body, env, mode, d); return; }
    if k == N_FORALL && (has_temporal_top(nodes[n].a) || (mode == 1 && has_temporal(n))) { expand_bind(n, 0, env, mode, d); return; }
    if mode == 0 {
        // a conjunct of the specification: Init and □[Next]_v were read by load_model
        if k == N_BOXACT || !has_temporal_top(n) { return; }
        if k == N_TEMPORAL && nodes[n].c == 3 {
            let wn = name_text(nodes[n].b);
            if nodes[n].n != 1 || !(starts_with(wn, "WF_") || starts_with(wn, "SF_")) { fail(ln, str("unsupported fairness: ", wn)); }
            if !override_unfair {
                let su = if nodes[n].a >= 0 { unchanged_info(n) } else { -1 };
                lfs.push(LFair { kind: if starts_with(wn, "SF_") { 1 } else { 0 }, an: kid(n, 0), env: env, sub_node: nodes[n].a, sub_u: su });
            }
            return;
        }
        if k == N_TEMPORAL && nodes[n].c == 2 {   // ◇□[¬A]_v
            let b1 = nodes[n].a;
            if nodes[b1].k == N_BOXACT {   // <>[][~A]_v is parsed with the box and the brackets as one node
                lfs.push(LFair { kind: 2, an: nodes[b1].a, env: env, sub_node: nodes[b1].b, sub_u: unchanged_info(b1) });
                return;
            }
            if nodes[b1].k == N_TEMPORAL && nodes[b1].c == 1 && nodes[nodes[b1].a].k == N_BOXACT {
                let ba = nodes[b1].a;
                lfs.push(LFair { kind: 2, an: nodes[ba].a, env: env, sub_node: nodes[ba].b, sub_u: unchanged_info(ba) });
                return;
            }
        }
        if accept_spec_ltl {
            ispec_ltls.push(compile_tla_ltl(n, env, ln));
            return;
        }
        fail(ln, "unsupported temporal formula in the specification: only WF_v(A), SF_v(A) and <>[][~A]_v");
    }
    // a conjunct of a refinement property (Abs!Spec): [][A]_v is a step property, <><<A>>_v is action-eventually (M7),
    // InitCond => [][A]_v is a conditional step property (M8), and a formula without temporal ops is checked at Init.
    if k == N_BOXACT {
        if nodes[n].c == 1 {
            // M7: `<><<A>>_v` — violated iff a fair behavior avoids all `<<A>>_v` steps (`A /\ v' # v`).
            let fi = lfs.len;
            lfs.push(LFair { kind: 3, an: nodes[n].a, env: env, sub_node: nodes[n].b, sub_u: unchanged_info(n) });
            lps.push(LProp { kind: 3, pn: fi, qn: -1, env: env, def: d });
            return;
        }
        // TLC names such a failure by its place: line, col (not tracked: 1) to line, col of module M
        let ls = ln & 1048575;
        defs.push(Def { name: synth_name(str("line ", ls, ", col 1 to line ", ls, ", col 1 of module ", module_of_line(ln))), p0: 0, np: 0, body: n });
        props.push(defs.len - 1);
        return;
    }
    if k == N_IMPLIES && !has_temporal(nodes[n].a) && !vm_any(prime_mask(nodes[n].a)) && nodes[nodes[n].b].k == N_BOXACT && nodes[nodes[n].b].c == 0 {
        // M8: `InitCond => [][A]_v` — gate step property strictly on initial states satisfying `InitCond`!
        let bx = nodes[n].b;
        let init_ap = ap_add(nodes[n].a, env);
        let fi = lfs.len;
        lfs.push(LFair { kind: 4, an: nodes[bx].a, env: env, sub_node: nodes[bx].b, sub_u: unchanged_info(bx) });
        let loff = il_labels.len;
        let dnm = name_text(defs[d].name);
        il_labels.append(dnm);
        icond_props.push(ICondProp { init_ap: init_ap, bad_bit_idx: fi, label_off: loff, label_len: dnm.len });
        return;
    }
    if k == N_WHILE_PLUS {
        // Lamport §16.2.4 full 2-clause `F -+-> G`: Clause A (`F => G` via Büchi) + Clause B (`C(F)`/`C(G)` +1 latch w/ exact n=0).
        let fr = compile_tla_ltl(nodes[n].a, env, ln);
        let gr = compile_tla_ltl(nodes[n].b, env, ln);
        let loff = il_labels.len;
        let dnm = name_text(defs[d].name);
        il_labels.append(dnm);
        iwp_props.push(IWhilePlus { f_root: fr, g_root: gr, has_next: il_uses_next(fr) || il_uses_next(gr), label_off: loff, label_len: dnm.len });
        return;
    }
    if k == N_EE {
        // `PAC`-backed arbitrary-size `\EE` safety refinement (`T5a`, fail-closed on liveness!).
        let h0 = iee_hvars.len;
        for i in 0..nodes[n].n { iee_hvars.push(kid(n, i)); }
        let loff = il_labels.len;
        let dnm = name_text(defs[d].name);
        il_labels.append(dnm);
        iee_props.push(IEeProp { body: nodes[n].a, h0: h0, hn: nodes[n].n, env: env, def: d, label_off: loff, label_len: dnm.len });
        return;
    }
    if !has_temporal(n) {
        if env >= 0 { fail(ln, "a state predicate under a forall in a property"); }
        defs.push(Def { name: if k == N_DEF { defs[nodes[n].a].name } else { defs[d].name }, p0: 0, np: 0, body: n });
        init_preds.push(defs.len - 1);
        return;
    }
    let l = nodes[n].a;
    let r = nodes[n].b;
    if k == N_IMPLIES && nodes[l].k == N_TEMPORAL && nodes[l].c == 1 && nodes[r].k == N_TEMPORAL && nodes[r].c == 2
        && nodes[nodes[r].a].k == N_TEMPORAL && nodes[nodes[r].a].c == 1
        && !has_temporal(nodes[l].a) && !has_temporal(nodes[nodes[r].a].a) {
        lps.push(LProp { kind: 0, pn: nodes[l].a, qn: nodes[nodes[r].a].a, env: env, def: d });
        return;
    }
    if k == N_LEADSTO && !has_temporal(l) && !has_temporal(r) { lps.push(LProp { kind: 1, pn: l, qn: r, env: env, def: d }); return; }
    if k == N_TEMPORAL && nodes[n].c == 1 && nodes[l].k == N_IMPLIES && nodes[nodes[l].b].k == N_TEMPORAL && nodes[nodes[l].b].c == 2
        && !has_temporal(nodes[l].a) && !has_temporal(nodes[nodes[l].b].a) {
        lps.push(LProp { kind: 1, pn: nodes[l].a, qn: nodes[nodes[l].b].a, env: env, def: d });
        return;
    }
    if k == N_TEMPORAL && nodes[n].c == 2 && !has_temporal(l) { lps.push(LProp { kind: 2, pn: -1, qn: l, env: env, def: d }); return; }
    // General LTL formula: compile directly into GPVW Büchi tableau NNF AST!
    let root = compile_tla_ltl(n, env, ln);
    let loff = il_labels.len;
    let dnm = name_text(defs[d].name);
    il_labels.append(dnm);
    il_props.push(ILtlProp { root: root, has_next: il_uses_next(root), label_off: loff, label_len: dnm.len });
}

fn ap_add(node: i64, env: i64) -> i64 {
    for i in 0..ap_preds.len {
        if ap_preds[i].node == node && ap_preds[i].env == env { return i; }
    }
    ap_preds.push(APred { node: node, env: env });
    return ap_preds.len - 1;
}

fn il_mk(k: i64, a: i64, b: i64) -> i64 {
    for i in 0..il_nodes.len {
        let nd = il_nodes[i];
        if nd.k == k && nd.a == a && nd.b == b { return i; }
    }
    il_nodes.push(ILtlNode { k: k, a: a, b: b });
    return il_nodes.len - 1;
}

recursive fn il_neg(id: i64) -> i64 {
    let nd = il_nodes[id];
    return match nd.k {
        0 => il_mk(1, 0, 0),
        1 => il_mk(0, 0, 0),
        2 => il_mk(3, nd.a, 0),
        3 => il_mk(2, nd.a, 0),
        4 => il_mk(5, il_neg(nd.a), il_neg(nd.b)),
        5 => il_mk(4, il_neg(nd.a), il_neg(nd.b)),
        6 => il_mk(6, il_neg(nd.a), 0),
        7 => il_mk(8, il_neg(nd.a), il_neg(nd.b)),
        9 => il_mk(10, nd.a, 0),
        10 => il_mk(9, nd.a, 0),
        _ => il_mk(7, il_neg(nd.a), il_neg(nd.b)),
    };
}

fn il_dia(a: i64) -> i64 { return il_mk(7, il_mk(0, 0, 0), a); }
fn il_box(a: i64) -> i64 { return il_mk(8, il_mk(1, 0, 0), a); }
fn il_weak_u(a: i64, b: i64) -> i64 { return il_mk(8, b, il_mk(5, a, b)); }

recursive fn il_uses_next(id: i64) -> bool {
    let nd = il_nodes[id];
    if nd.k == 6 { return true; }
    if nd.k == 4 || nd.k == 5 || nd.k == 7 || nd.k == 8 { return il_uses_next(nd.a) || il_uses_next(nd.b); }
    return false;
}

// Constant-fold state-free boolean leaves & short-circuiting boolean identities (`FALSE /\ P`, `TRUE \/ P`, `~TRUE/FALSE`)
// so Lamport §16.2.4 Clause B exact `n = 0` satisfiability never mistakes `(FALSE /\ P)` for a satisfiable opaque AP!
recursive fn compile_state_const_bool(n: i64, env: i64) -> i64 {
    let nd = nodes[n];
    let k = nd.k;
    if k == N_CONSTV {
        if nd.a == v_true { return 1; }
        if nd.a == v_false { return 0; }
        return -1;
    }
    if nd.isk == 1 {
        let bv = eval(n, -1);
        if bv == v_true { return 1; }
        if bv == v_false { return 0; }
        return -1;
    }
    if k == N_DEF { return if defs[nd.a].is_rec { -1 } else { compile_state_const_bool(defs[nd.a].body, -1) }; }
    if k == N_SUBST { return compile_state_const_bool(nd.a, -1); }
    if k == N_NOT {
        let c = compile_state_const_bool(nd.a, env);
        return if c == 1 { 0 } else if c == 0 { 1 } else { -1 };
    }
    if k == N_AND {
        var all_t = true;
        for i in 0..nd.n {
            let c = compile_state_const_bool(kid(n, i), env);
            if c == 0 { return 0; }
            if c != 1 { all_t = false; }
        }
        return if all_t { 1 } else { -1 };
    }
    if k == N_OR {
        var all_f = true;
        for i in 0..nd.n {
            let c = compile_state_const_bool(kid(n, i), env);
            if c == 1 { return 1; }
            if c != 0 { all_f = false; }
        }
        return if all_f { 0 } else { -1 };
    }
    if k == N_IMPLIES {
        let ca = compile_state_const_bool(nd.a, env);
        let cb = compile_state_const_bool(nd.b, env);
        if ca == 0 || cb == 1 { return 1; }
        if ca == 1 && cb == 0 { return 0; }
        return -1;
    }
    return -1;
}

recursive fn compile_tla_ltl(n: i64, env: i64, ln: i64) -> i64 {
    if !has_temporal(n) {
        if vm_any(prime_mask(n)) {
            fail(ln, "primed action predicate inside LTL / -+-> is unsupported (wrap action in [][A]_v or <><<A>>_v)");
        }
        let cb = compile_state_const_bool(n, env);
        if cb == 1 { return il_mk(0, 0, 0); }
        if cb == 0 { return il_mk(1, 0, 0); }
        return il_mk(2, ap_add(n, env), 0);
    }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_DEF { return compile_tla_ltl(defs[nd.a].body, -1, ln); }
    if k == N_SUBST { return compile_tla_ltl(nd.a, -1, ln); }
    if k == N_WHILE_PLUS { fail(ln, "nested -+-> inside LTL formula is unsupported; place F -+-> G at top level or inside /\\"); }
    if k == N_EE { fail(ln, "nested \\EE inside LTL formula is unsupported; place \\EE at top level or inside /\\"); }
    if k == N_NOT { return il_neg(compile_tla_ltl(nd.a, env, ln)); }
    if k == N_AND {
        var acc = compile_tla_ltl(kid(n, 0), env, ln);
        for i in 1..nd.n { acc = il_mk(4, acc, compile_tla_ltl(kid(n, i), env, ln)); }
        return acc;
    }
    if k == N_OR {
        var acc = compile_tla_ltl(kid(n, 0), env, ln);
        for i in 1..nd.n { acc = il_mk(5, acc, compile_tla_ltl(kid(n, i), env, ln)); }
        return acc;
    }
    if k == N_IMPLIES {
        return il_mk(5, il_neg(compile_tla_ltl(nd.a, env, ln)), compile_tla_ltl(nd.b, env, ln));
    }
    if k == N_EQUIV {
        let a = compile_tla_ltl(nd.a, env, ln);
        let b = compile_tla_ltl(nd.b, env, ln);
        return il_mk(4, il_mk(5, il_neg(a), b), il_mk(5, il_neg(b), a));
    }
    if k == N_LEADSTO {
        let a = compile_tla_ltl(nd.a, env, ln);
        let b = compile_tla_ltl(nd.b, env, ln);
        return il_box(il_mk(5, il_neg(a), il_dia(b)));
    }
    if k == N_TEMPORAL && nd.c == 1 { return il_box(compile_tla_ltl(nd.a, env, ln)); }
    if k == N_TEMPORAL && nd.c == 2 { return il_dia(compile_tla_ltl(nd.a, env, ln)); }
    if k == N_BOXACT {
        let fi = lfs.len;
        if fi >= 64 { fail(ln, "more than 64 fairness/action-AP instances"); }
        if nd.c == 1 {
            // `<><<A>>_v`: bit `fi` set iff edge satisfies `<<A>>_v` (`A /\ v' # v`).
            lfs.push(LFair { kind: 3, an: nd.a, env: env, sub_node: nd.b, sub_u: unchanged_info(n) });
            return il_dia(il_mk(9, fi, 0));
        }
        // `[][A]_v`: bit `fi` set iff edge VIOLATES `[A]_v` (`v' # v /\ ~A`), so `G(~bit_fi)`.
        lfs.push(LFair { kind: 4, an: nd.a, env: env, sub_node: nd.b, sub_u: unchanged_info(n) });
        return il_box(il_mk(10, fi, 0));
    }
    fail(ln, "unsupported temporal operator in LTL formula");
    return il_mk(0, 0, 0);
}

// Recursive-descent parser for `\* @ltl <formula>` supporting G/[], F/<>, X, U, W, R, ~>, =>, /\, \/, !/~, ( ), and TLA+ predicate names.
var ltl_p: i64 = 0;
var ltl_s: u8[>..] = [];

fn ltl_ws() {
    while ltl_p < ltl_s.len && (ltl_s[ltl_p] == ' ' || ltl_s[ltl_p] == '\t' || ltl_s[ltl_p] == '\r') { ltl_p += 1; }
}
fn ltl_eat(tok: const u8[:]) -> bool {
    ltl_ws();
    if ltl_p + tok.len > ltl_s.len { return false; }
    if ltl_s[ltl_p..ltl_p + tok.len] != tok { return false; }
    // Ensure word operators don't match identifier prefixes
    if is_id_char(tok[tok.len - 1]) && ltl_p + tok.len < ltl_s.len && is_id_char(ltl_s[ltl_p + tok.len]) { return false; }
    ltl_p += tok.len;
    return true;
}

recursive fn ltl_parse_impl() -> i64 {
    let a = ltl_parse_or();
    if ltl_eat("~>") { let b = ltl_parse_impl(); return il_box(il_mk(5, il_neg(a), il_dia(b))); }
    if ltl_eat("=>") { let b = ltl_parse_impl(); return il_mk(5, il_neg(a), b); }
    return a;
}
recursive fn ltl_parse_or() -> i64 {
    var a = ltl_parse_and();
    while ltl_eat("\\/") || ltl_eat("||") { a = il_mk(5, a, ltl_parse_and()); }
    return a;
}
recursive fn ltl_parse_and() -> i64 {
    var a = ltl_parse_until();
    while ltl_eat("/\\") || ltl_eat("&&") { a = il_mk(4, a, ltl_parse_until()); }
    return a;
}
recursive fn ltl_parse_until() -> i64 {
    let a = ltl_parse_unary();
    if ltl_eat("U") { return il_mk(7, a, ltl_parse_until()); }
    if ltl_eat("W") { return il_weak_u(a, ltl_parse_until()); }
    if ltl_eat("R") { return il_mk(8, a, ltl_parse_until()); }
    return a;
}
recursive fn ltl_parse_unary() -> i64 {
    if ltl_eat("[]") || ltl_eat("G") { return il_box(ltl_parse_unary()); }
    if ltl_eat("<>") || ltl_eat("F") { return il_dia(ltl_parse_unary()); }
    if ltl_eat("X") { return il_mk(6, ltl_parse_unary(), 0); }
    if ltl_eat("~") || ltl_eat("!") { return il_neg(ltl_parse_unary()); }
    if ltl_eat("(") {
        let e = ltl_parse_impl();
        if !ltl_eat(")") { fail(0, "@ltl: missing ')'"); }
        return e;
    }
    if ltl_eat("TRUE") || ltl_eat("true") { return il_mk(0, 0, 0); }
    if ltl_eat("FALSE") || ltl_eat("false") { return il_mk(1, 0, 0); }
    ltl_ws();
    let st = ltl_p;
    while ltl_p < ltl_s.len && is_id_char(ltl_s[ltl_p]) { ltl_p += 1; }
    if ltl_p == st { fail(0, str("@ltl: unexpected token at: ", ltl_s[st..])); }
    let nm = name_id_str(ltl_s[st..ltl_p]);
    let d = def_in(root_inst, nm);
    if d < 0 || defs[d].np != 0 { fail(0, str("@ltl: undefined or parameterized predicate ", ltl_s[st..ltl_p])); }
    return il_mk(2, ap_add(defs[d].body, -1), 0);
}

// Does the formula contain a temporal operator (through definitions, to a depth that a RECURSIVE
// operator cannot exhaust: a temporal formula is not recursive)?
fn has_temporal(n: i64) -> bool { return has_temporal_d(n, 64); }
recursive fn has_temporal_d(n: i64, depth: i64) -> bool {
    if depth == 0 { return false; }
    let k = nodes[n].k;
    if k == N_TEMPORAL || k == N_BOXACT || k == N_LEADSTO || k == N_WHILE_PLUS || k == N_EE { return true; }
    if k == N_DEF || k == N_APPLY { return has_temporal_d(defs[nodes[n].a].body, depth - 1); }
    for i in 0..nodes[n].n { if has_temporal_d(kid(n, i), depth) { return true; } }
    if a_ref(n) && has_temporal_d(nodes[n].a, depth) { return true; }
    if b_ref(k) && has_temporal_d(nodes[n].b, depth) { return true; }
    if k == N_IF && has_temporal_d(nodes[n].c, depth) { return true; }
    return false;
}

// The fairness conjuncts and temporal properties as instances (lfs, lps), and the step properties
// and initial-state predicates of a refinement property (props, init_preds). Runs once.
var temporal_loaded = false;
fn load_temporal() {
    if temporal_loaded { return; }
    temporal_loaded = true;
    lps.clear();
    lfs.clear();
    init_preds.clear();
    ap_preds.clear();
    il_nodes.clear();
    il_props.clear();
    ispec_ltls.clear();
    plan_cache_clear();
    ic_props.clear();
    ip_props.clear();
    icond_props.clear();
    iwp_props.clear();
    iee_props.clear();
    iee_hvars.clear();
    il_labels.clear();
    if spec_def >= 0 { expand_temporal(defs[spec_def].body, -1, 0, -1); }
    for d in tprops { expand_temporal(defs[d].body, -1, 1, d); }
    if lfs.len > 64 { fail(0, "more than 64 fairness instances"); }
    // Register @ctl queries
    for cs in ctl_specs {
        let pap = ap_add(defs[cs.p_def].body, -1);
        let qap = if cs.q_def >= 0 { ap_add(defs[cs.q_def].body, -1) } else { -1 };
        let kw = match cs.kind {
            0 => "EF", 1 => "AF", 2 => "AGEF", 3 => "AG", 4 => "EG", 5 => "EU", 6 => "AU", _ => "EF_fair",
        };
        let loff = il_labels.len;
        if cs.q_def >= 0 { format(il_labels, kw, "(", name_text(cs.p_name), ", ", name_text(cs.q_name), ")"); }
        else { format(il_labels, kw, "(", name_text(cs.p_name), ")"); }
        ic_props.push(ICtlProp { kind: cs.kind, p_ap: pap, q_ap: qap, label_off: loff, label_len: il_labels.len - loff });
    }
    // Register @ltl formulas (including top-level `F -+-> G` Lamport §16.2.4 2-clause while-plus!)
    for ls in ltl_text_specs {
        let txt = ltl_text_buf[ls.off..ls.off + ls.len];
        ltl_s.clear();
        ltl_s.append(txt);
        ltl_p = 0;
        let lhs = ltl_parse_impl();
        let loff = il_labels.len;
        il_labels.append(txt);
        if ltl_eat("-+->") {
            let rhs = ltl_parse_impl();
            ltl_ws();
            if ltl_p != ltl_s.len { fail(0, str("@ltl: trailing tokens: ", ltl_s[ltl_p..])); }
            iwp_props.push(IWhilePlus { f_root: lhs, g_root: rhs, has_next: il_uses_next(lhs) || il_uses_next(rhs), label_off: loff, label_len: txt.len });
        } else {
            ltl_ws();
            if ltl_p != ltl_s.len { fail(0, str("@ltl: trailing tokens: ", ltl_s[ltl_p..])); }
            il_props.push(ILtlProp { root: lhs, has_next: il_uses_next(lhs), label_off: loff, label_len: txt.len });
        }
    }
    // Register @prob queries
    for ps in prob_specs {
        let tap = ap_add(defs[ps.targ_def].body, -1);
        let op_s = match ps.op { 0 => "<", 1 => "<=", 2 => ">", _ => ">=" };
        let loff = il_labels.len;
        if ps.bound_steps < 0 { format(il_labels, "P(<> ", name_text(ps.targ_name), ") ", op_s, " ", ps.threshold); }
        else { format(il_labels, "P(<> <= ", ps.bound_steps, " ", name_text(ps.targ_name), ") ", op_s, " ", ps.threshold); }
        ip_props.push(IProbProp { bound_steps: ps.bound_steps, targ_ap: tap, op: ps.op, threshold: ps.threshold, label_off: loff, label_len: il_labels.len - loff });
    }
}

// ---------------------------------------------------------------- Shared M12 Static Soundness Verifier (`tlc` + `tla2goose`)
var m12_seen_defs: bool[>..] = [];

fn m12_reset_walk() {
    m12_seen_defs.clear();
    m12_seen_defs.resize(defs.len, false);
}

fn m12_visit_def(d: i64) -> bool {
    if d < 0 || d >= defs.len { return false; }
    if m12_seen_defs.len <= d { m12_seen_defs.resize(defs.len, false); }
    if m12_seen_defs[d] { return false; }
    m12_seen_defs[d] = true;
    return true;
}

fn is_size_expr(n: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    return nd.k == N_BUILTIN && (nd.a == B_CARD || nd.a == B_LEN || nd.a == B_BAGCARD);
}

recursive fn val_has_int(v: i64) -> bool {
    let k = vk(v);
    if k == V_INT { return true; }
    if k == V_SET || k == V_FUN {
        for i in 0..vlen(v) { if val_has_int(velem(v, i)) { return true; } }
    }
    return false;
}

fn is_int_const_node(n: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    if nd.k == N_NUM || nd.k == N_DOTDOT { return true; }
    if nd.k == N_CONSTV { return val_has_int(nd.a); }
    if nd.isk == 1 && !infinite_set(n) {
        let _, ok = eval_i64(n, -1);
        if ok { return true; }
        if small_static_set(n) { return val_has_int(eval(n, -1)); }
    }
    return false;
}

// Returns true iff `n` is a difference `a - b` of two non-constant expressions (shift-invariant under `-min`).
fn is_m12_diff(n: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    return nd.k == N_MINUS && nd.isk == 0 && !is_int_const_node(nd.a) && !is_int_const_node(nd.b);
}

// Shared M12 comparison validator for `<,<=,>,>=` and (outside Init) `=, #`:
// exempts pure size-vs-const/size (`Cardinality(s) < 2`) and under monotonic `-min` pure diff comparisons `(x-y) op c`.
recursive fn m12_scan_cmp(nd: Node, in_init: bool, sym_mode: i64, bad_reason: i64&) -> bool {
    let sa = is_size_expr(nd.a);
    let sb = is_size_expr(nd.b);
    let ca = is_int_const_node(nd.a);
    let cb = is_int_const_node(nd.b);
    if (sa && (cb || sb)) || (sb && (ca || sa)) {
        if sa { m12_scan_rec(kid(nd.a, 0), in_init, sym_mode, bad_reason); }
        if sb { m12_scan_rec(kid(nd.b, 0), in_init, sym_mode, bad_reason); }
        return true;
    }
    if sym_mode == 1 {
        let da = is_m12_diff(nd.a);
        let db = is_m12_diff(nd.b);
        if (da && (cb || db)) || (db && (ca || da)) {
            if da {
                m12_scan_rec(nodes[nd.a].a, in_init, sym_mode, bad_reason);
                m12_scan_rec(nodes[nd.a].b, in_init, sym_mode, bad_reason);
            }
            if db {
                m12_scan_rec(nodes[nd.b].a, in_init, sym_mode, bad_reason);
                m12_scan_rec(nodes[nd.b].b, in_init, sym_mode, bad_reason);
            }
            return true;
        }
    }
    if ca || cb || sa || sb { bad_reason = 2; return true; }
    return false;
}

// `bad_reason`: 0=ok, 1=arithmetic, 2=literal/constant/index comparison, 3=symmetry-breaking builtin, 4=sequence/tuple/bag operator
recursive fn m12_scan_rec(n: i64, in_init: bool, sym_mode: i64, bad_reason: i64&) {
    if n < 0 || bad_reason != 0 { return; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_CHOOSE || (k == N_BUILTIN && (nd.a == B_TOSTRING || nd.a == B_SORTSEQ || nd.a == B_RANDOMELEM)) {
        bad_reason = 3;
        return;
    }
    // P0 M12 soundness: ban sequences/tuples/bags whose domain indices `1..Len(s)` or bag counts are shifted by `ordinal_collect_ints`!
    if k == N_TUPLE || k == N_SEQSET || k == N_BAGADD || k == N_BAGSUB || k == N_SQSUBEQ || k == N_CIRC {
        bad_reason = 4;
        return;
    }
    if k == N_BUILTIN && (nd.a == B_LEN || nd.a == B_HEAD || nd.a == B_TAIL || nd.a == B_APPEND || nd.a == B_SUBSEQ ||
       nd.a == B_SELECTSEQ || nd.a == B_FRONT || nd.a == B_LAST || nd.a == B_CONS || nd.a == B_REVERSE ||
       nd.a == B_REMOVEAT || nd.a == B_INSERTAT || nd.a == B_SNOC || nd.a == B_ISPREFIX || nd.a == B_ISSUFFIX ||
       nd.a == B_REMOVE || nd.a == B_REPLACEAT || nd.a == B_SETTOS || nd.a == B_ISABAG || nd.a == B_BAGTOS ||
       nd.a == B_STOBAG || nd.a == B_BAGIN || nd.a == B_BAGCARD || nd.a == B_BAGUNION || nd.a == B_SUBBAG ||
       nd.a == B_BAGADD || nd.a == B_BAGREMOVE || nd.a == B_BAGREMOVEALL) {
        bad_reason = 4;
        return;
    }
    // Reject non-unit-covariant aggregate/count builtins (shift-unsafe under both monotonic & ordinal!).
    if k == N_BUILTIN && nd.isk == 0 && (nd.a == B_SUM || nd.a == B_SUMBAG || nd.a == B_COPIESIN ||
       nd.a == B_QUANTIFY || nd.a == B_FOLDSET || nd.a == B_FOLDLEFT || nd.a == B_FOLDRIGHT ||
       nd.a == B_REDUCESET || nd.a == B_APAFOLDSET || nd.a == B_APAFOLDSEQL || nd.a == B_FOLDFUNCTIONONSET || nd.a == B_FOLDFUNCTION) {
        bad_reason = 1;
        return;
    }
    if (k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV || k == N_MOD || k == N_POW) && nd.isk == 0 {
        if sym_mode == 1 {
            // `-min` monotonic transposition (tlaplus#854): shift-covariant `x + c`, `c + x`, and `x - c` are sound!
            let ca = is_int_const_node(nd.a);
            let cb = is_int_const_node(nd.b);
            if k == N_PLUS && ca != cb {
                m12_scan_rec(if ca { nd.b } else { nd.a }, in_init, sym_mode, bad_reason);
                return;
            }
            if k == N_MINUS && !ca && cb {
                m12_scan_rec(nd.a, in_init, sym_mode, bad_reason);
                return;
            }
        }
        bad_reason = 1;
        return;
    }
    if k == N_LT || k == N_LE || k == N_GT || k == N_GE {
        if m12_scan_cmp(nd, in_init, sym_mode, bad_reason) { return; }
    }
    if !in_init {
        if is_size_expr(n) { bad_reason = 2; return; }
        if k == N_NUM || k == N_DOTDOT || k == N_NAT || (k == N_CONSTV && val_has_int(nd.a)) {
            bad_reason = 2;
            return;
        }
        if k == N_EQ || k == N_NEQ {
            if m12_scan_cmp(nd, in_init, sym_mode, bad_reason) { return; }
        }
        if (k == N_IN || k == N_NOTIN) && (is_int_const_node(nd.a) || is_int_const_node(nd.b)) {
            bad_reason = 2;
            return;
        }
        if k == N_INDEX && is_int_const_node(nd.b) {
            bad_reason = 2;
            return;
        }
    }
    if k == N_SUBST { m12_scan_rec(nd.a, in_init, sym_mode, bad_reason); return; }
    if k == N_DEF {
        if !in_init && is_int_const_node(n) { bad_reason = 2; return; }
        if m12_visit_def(nd.a) { m12_scan_rec(defs[nd.a].body, in_init, sym_mode, bad_reason); }
        return;
    }
    if k == N_APPLY {
        for i in 0..nd.n { m12_scan_rec(kid(n, i), in_init, sym_mode, bad_reason); }
        if m12_visit_def(nd.a) { m12_scan_rec(defs[nd.a].body, in_init, sym_mode, bad_reason); }
        return;
    }
    if !node_raw_kids(n) {
        for i in 0..nd.n { m12_scan_rec(kid(n, i), in_init, sym_mode, bad_reason); }
    }
    if a_ref(n) { m12_scan_rec(nd.a, in_init, sym_mode, bad_reason); }
    if b_ref(k) && nd.b >= 0 { m12_scan_rec(nd.b, in_init, sym_mode, bad_reason); }
    if k == N_IF && nd.c >= 0 { m12_scan_rec(nd.c, in_init, sym_mode, bad_reason); }
}

// Evaluates M12 static soundness for `sym_mode` (`1` = monotonic `-min`, `2` = ordinal). Returns 0 if sound, 1..4 if refused.
fn sym_check_m12_reason(sym_mode: i64) -> i64 {
    if sym_mode == 0 { return 0; }
    var bad_reason: i64 = 0;
    m12_reset_walk(); m12_scan_rec(init_n, true, sym_mode, bad_reason);
    m12_reset_walk(); m12_scan_rec(next_n, false, sym_mode, bad_reason);
    for d in invariants { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in props { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in tprops { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in constraints { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in action_constraints { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in sometimes_defs { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    for d in init_preds { m12_reset_walk(); m12_scan_rec(defs[d].body, false, sym_mode, bad_reason); }
    if postcondition_def >= 0 { m12_reset_walk(); m12_scan_rec(defs[postcondition_def].body, false, sym_mode, bad_reason); }
    if view_def >= 0 { m12_reset_walk(); m12_scan_rec(defs[view_def].body, false, sym_mode, bad_reason); }
    if symmetry_def >= 0 { m12_reset_walk(); m12_scan_rec(defs[symmetry_def].body, false, sym_mode, bad_reason); }
    for ap in ap_preds { m12_reset_walk(); m12_scan_rec(ap.node, false, sym_mode, bad_reason); }
    return bad_reason;
}

fn sym_m12_reason_msg(sym_mode: i64, bad_reason: i64) -> u8[>..] {
    let mname: const u8[:] = if sym_mode == 1 { "monotonic" } else { "ordinal" };
    let why: const u8[:] = if bad_reason == 1 { "arithmetic operator" }
                           else if bad_reason == 2 { "literal/constant/index comparison" }
                           else if bad_reason == 4 { "sequence/tuple/bag operator" }
                           else if bad_reason == 5 { "integer SYMMETRY permutation (Permutations over V_INT)" }
                           else if bad_reason == 6 { "temporal/liveness property (M13 fail-closed)" }
                           else { "symmetry-breaking operator (CHOOSE/ToString/SortSeq/RandomElement)" };
    return str("Symmetry mode '", mname, "' refused (M12): spec uses ", why, ".");
}
