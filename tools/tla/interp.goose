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

recursive fn eval_bool(n: i64, env: i64) -> bool { bool_of(eval(n, env), nodes[n].line) }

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

// Enumerates the binders kid(n, i..) and does the node's job for each binding.
// Returns true to stop early (a witness for ∃, a counterexample for ∀).
recursive fn each_binding(n: i64, i: i64, env: i64) -> bool {
    let k = nodes[n].k;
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
            if eval_depth >= MAX_EVAL_DEPTH { fail(ln, "recursion depth exceeded (1024)"); }
            eval_depth += 1;
            let v = eval(defs[nd.a].body, -1);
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
                B_FOLDSET, B_FOLDLEFT, B_FOLDRIGHT, B_REDUCESET, B_APAFOLDSET, B_APAFOLDSEQL => {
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
struct Cont { n: i64, env: i64 }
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
    var need_kahn = false;
    var all_w = vm_zero();
    var i = cn - 1;
    while i >= 0 {
        let ci = flat[i];
        wm[i] = act_writes_mask(ci);
        rm[i] = act_reads_primed_mask(ci);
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
    var need_kahn = false;
    var all_w = vm_zero();
    var i = cn - 1;
    while i >= 0 {
        let ci = ns[i];
        wm[i] = act_writes_mask(ci);
        rm[i] = act_reads_primed_mask(ci);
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
