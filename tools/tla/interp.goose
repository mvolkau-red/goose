// The interpreter: evaluation of resolved nodes over value ids, and the action walker
// (successors from a continuation stack). Shared by tlc.goose and the compiler, which
// uses eval to fold constants.

import std;
import vals;
import front;
import state;

// ---------------------------------------------------------------- temporal part of a model
// One instance of a temporal property: kind 0 is □P ⇒ ◇□Q, 1 is P ~> Q (also □(P ⇒ ◇Q)), 2 is ◇Q; env binds the
// names of the ∀ it came from.
struct LProp { kind: i64, pn: i64, qn: i64, env: i64, def: i64 }
// One fairness conjunct instance: 0 is WF_v(A), 1 is SF_v(A), 2 is ◇□[¬A]_v (a step of A is not in the cycle).
struct LFair { kind: i64, an: i64, env: i64 }
var lps: LProp[>..] = [];
var lfs: LFair[>..] = [];

// ---------------------------------------------------------------- evaluation
struct EnvE { name: i64, val: i64, up: i64 }
var envs: EnvE[>..<] = [];

fn bind(name: i64, val: i64, up: i64) -> i64 {
    envs.push(EnvE { name: name, val: val, up: up });
    return envs.len - 1;
}
fn lookup(hops: i64, env: i64) -> i64 {
    var e = env;
    for i in 0..hops { e = envs[e].up; }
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
    return vh[v].off;
}

recursive fn eval(n: i64, env: i64) -> i64 {
    if nodes[n].isk == 1 {
        let c = nodes[n].cache;
        if c >= 0 { return c; }
        let v = eval_raw(n, env);
        nodes[n].cache = v;
        return v;
    }
    return eval_raw(n, env);
}

recursive fn eval_bool(n: i64, env: i64) -> bool { bool_of(eval(n, env), nodes[n].line) }

// Is the set expression one that cannot be built (Nat, Int, STRING, Seq(S), a record set or SUBSET over one)?
recursive fn infinite_set(s: i64) -> bool {
    let k = nodes[s].k;
    if k == N_NAT || k == N_INTSET || k == N_STRSET || k == N_SEQSET { return true; }
    if k == N_DEF { return infinite_set(defs[nodes[s].a].body); }
    if k == N_SUBSET { return infinite_set(nodes[s].a); }
    if k == N_RECSET { for i in 0..nodes[s].n { if infinite_set(nodes[kid(s, i)].b) { return true; } } }
    return false;
}

// Membership without building the set where the set is large or infinite.
recursive fn member(x: i64, s: i64, env: i64) -> bool {
    let k = nodes[s].k;
    let ln = nodes[s].line;
    if k == N_NAT { return vk(x) == V_INT && vh[x].off >= 0; }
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
            if vk(key) != V_INT || vh[key].off < 1 || vh[key].off > n { return false; }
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
    let mark = tmp.len;
    for j in 0..vlen(f) / 2 {
        let kk = velem(f, 2 * j);
        tmp.push(kk);
        tmp.push(if kk == key { nv2 } else { velem(f, 2 * j + 1) });
    }
    return mk_fun(mark);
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
        N_DEF => { return eval(defs[nd.a].body, -1); },
        N_APPLY => {
            let d = defs[nd.a];
            var e: i64 = -1;
            for i in 0..d.np { e = bind(params[d.p0 + i], eval(kid(n, i), env), e); }
            let v = eval(d.body, e);
            envs.resize(envs.len - d.np);
            return v;
        },
        N_BUILTIN => {
            if nd.a == B_ISFINITESET {
                let arg = kid(n, 0);
                if infinite_set(arg) { return v_false; }
                let x = eval(arg, env);
                return mk_bool(vk(x) == V_SET);
            }
            let x = eval(kid(n, 0), env);
            if nd.a == B_CARD { if vk(x) != V_SET { fail(ln, "Cardinality of a non-set"); } return mk_int(vlen(x)); }
            if nd.a == B_TOSTRING {
                if vk(x) == V_STR { return x; }
                let off = sbytes.len;
                if vk(x) == V_INT { format(sbytes, vh[x].off); }
                else {   // any other value as the text TLC would print (a tuple prints as a function: injective all the same)
                    let om = outb.len;
                    fmt(x);
                    for j in om..outb.len { sbytes.push(outb[j]); }
                    outb.resize(om);
                }
                return intern(V_STR, off, sbytes.len - off);
            }
            if nd.a == B_PRINT {
                let v = eval(kid(n, 1), env);
                let om = outb.len;
                fmt(x);
                outb.append("  ");
                fmt(v);
                print(outb[om..]);
                outb.resize(om);
                return v;
            }
            if nd.a == B_PRINTT {
                let om = outb.len;
                fmt(x);
                print(outb[om..]);
                outb.resize(om);
                return v_true;
            }
            if nd.a == B_ASSERT {
                let msg = eval(kid(n, 1), env);
                if !bool_of(x, ln) {
                    let om = outb.len;
                    fmt(msg);
                    let err_txt = str("Assertion failed: ", outb[om..]);
                    outb.resize(om);
                    fail(ln, err_txt);
                }
                return v_true;
            }
            if nd.a == B_RANDOMELEM {
                if vk(x) != V_SET || vlen(x) == 0 { fail(ln, "RandomElement of empty or non-set"); }
                let idx = (sim_next_u64() % (vlen(x) as! u64)) as! i64;
                return velem(x, idx);
            }
            if nd.a == B_PERMUTATIONS {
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
            }
            if nd.a == B_SORTSEQ {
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
                // Stable insertion sort on tmp[base..base+nlen] (balanced across eval_bool)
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
            }
            if nd.a == B_ISABAG {
                if vk(x) != V_FUN { return v_false; }
                for j in 0..vlen(x) / 2 {
                    let v = velem(x, 2 * j + 1);
                    if vk(v) != V_INT || vh[v].off <= 0 { return v_false; }
                }
                return v_true;
            }
            if nd.a == B_BAGTOS {
                if vk(x) != V_FUN { fail(ln, "BagToSet of a non-bag"); }
                let mark = tmp.len;
                for j in 0..vlen(x) / 2 { tmp.push(velem(x, 2 * j)); }
                return mk_set(mark);
            }
            if nd.a == B_STOBAG {
                if vk(x) != V_SET { fail(ln, "SetToBag of a non-set"); }
                let one = mk_int(1);
                let mark = tmp.len;
                for j in 0..vlen(x) {
                    tmp.push(velem(x, j));
                    tmp.push(one);
                }
                return mk_fun(mark);
            }
            if nd.a == B_BAGIN {
                let b = eval(kid(n, 1), env);
                if vk(b) != V_FUN { fail(ln, "BagIn of a non-bag"); }
                return mk_bool(fun_at(b, x) >= 0);
            }
            if nd.a == B_COPIESIN {
                let b = eval(kid(n, 1), env);
                if vk(b) != V_FUN { fail(ln, "CopiesIn of a non-bag"); }
                let v = fun_at(b, x);
                return if v < 0 { mk_int(0) } else { v };
            }
            if nd.a == B_BAGCARD {
                if vk(x) != V_FUN { fail(ln, "BagCardinality of a non-bag"); }
                var sum: i64 = 0;
                for j in 0..vlen(x) / 2 { sum += int_of(velem(x, 2 * j + 1), ln); }
                return mk_int(sum);
            }
            if nd.a == B_BAGUNION {
                if vk(x) != V_SET { fail(ln, "BagUnion of a non-set"); }
                var ks: i64[>..] = [];
                var cs: i64[>..] = [];
                for j in 0..vlen(x) {
                    let b = velem(x, j);
                    if vk(b) != V_FUN { fail(ln, "BagUnion element is not a bag"); }
                    for i in 0..vlen(b) / 2 {
                        let k0 = velem(b, 2 * i);
                        let c0 = int_of(velem(b, 2 * i + 1), ln);
                        var found = false;
                        for q in 0..ks.len {
                            if ks[q] == k0 { cs[q] += c0; found = true; break; }
                        }
                        if !found { ks.push(k0); cs.push(c0); }
                    }
                }
                let mark = tmp.len;
                for q in 0..ks.len {
                    if cs[q] > 0 { tmp.push(ks[q]); tmp.push(mk_int(cs[q])); }
                }
                return mk_fun(mark);
            }
            if nd.a == B_SUBBAG {
                if vk(x) != V_FUN { fail(ln, "SubBag of a non-bag"); }
                let nb = vlen(x) / 2;
                var lim: i64[>..] = [];
                var cnt: i64[>..] = [];
                var total: i64 = 1;
                for j in 0..nb {
                    let c0 = int_of(velem(x, 2 * j + 1), ln);
                    if c0 < 0 { fail(ln, "SubBag of a non-bag"); }
                    lim.push(c0);
                    cnt.push(0);
                    total *= (c0 + 1);
                    if total > 1000000 { fail(ln, "SubBag too large to enumerate"); }
                }
                var out: i64[>..] = [];
                loop {
                    let fm = tmp.len;
                    for j in 0..nb {
                        if cnt[j] > 0 { tmp.push(velem(x, 2 * j)); tmp.push(mk_int(cnt[j])); }
                    }
                    out.push(mk_fun(fm));
                    var i = nb - 1;
                    while i >= 0 {
                        cnt[i] += 1;
                        if cnt[i] <= lim[i] { break; }
                        cnt[i] = 0;
                        i -= 1;
                    }
                    if i < 0 { break; }
                }
                let mark = tmp.len;
                for b in out { tmp.push(b); }
                return mk_set(mark);
            }
            if nd.a == B_APPEND {
                if vk(x) != V_FUN { fail(ln, "Append to a non-sequence"); }
                let y = eval(kid(n, 1), env);
                let mark = tmp.len;
                for j in 0..vlen(x) { tmp.push(velem(x, j)); }
                tmp.push(mk_int(vlen(x) / 2 + 1));
                tmp.push(y);
                return mk_fun(mark);
            }
            if nd.a == B_HEAD {
                if vk(x) != V_FUN || vlen(x) == 0 { fail(ln, "Head of an empty or non-sequence"); }
                let v = fun_at(x, mk_int(1));
                if v < 0 { fail(ln, "Head: key 1 not in sequence"); }
                return v;
            }
            if nd.a == B_TAIL {
                if vk(x) != V_FUN || vlen(x) == 0 { fail(ln, "Tail of an empty or non-sequence"); }
                let nlen = vlen(x) / 2;
                let mark = tmp.len;
                for j in 2..nlen + 1 {
                    let v = fun_at(x, mk_int(j));
                    if v < 0 { fail(ln, "Tail: non-contiguous sequence"); }
                    tmp.push(mk_int(j - 1));
                    tmp.push(v);
                }
                return mk_fun(mark);
            }
            if nd.a == B_SUBSEQ {
                if vk(x) != V_FUN { fail(ln, "SubSeq of a non-sequence"); }
                let lo = eval(kid(n, 1), env);
                let hi = eval(kid(n, 2), env);
                if vk(lo) != V_INT || vk(hi) != V_INT { fail(ln, "SubSeq indices must be integers"); }
                let m = vh[lo].off;
                let h = vh[hi].off;
                let mark = tmp.len;
                var idx: i64 = 1;
                var j = m;
                while j <= h {
                    let v = fun_at(x, mk_int(j));
                    if v < 0 { fail(ln, "SubSeq index out of bounds"); }
                    tmp.push(mk_int(idx));
                    tmp.push(v);
                    idx += 1;
                    j += 1;
                }
                return mk_fun(mark);
            }
            if nd.a == B_SELECTSEQ {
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
            }
            if vk(x) == V_STR { return mk_int(vlen(x)); }
            if vk(x) != V_FUN { fail(ln, "Len of a non-sequence"); }
            return mk_int(vlen(x) / 2);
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
            let s = eval(b.b, env);
            if vk(s) != V_SET { fail(ln, "CHOOSE over a non-set"); }
            var best: i64 = -1;
            var best_h: u64 = 0;
            for j in 0..vlen(s) {
                let x = velem(s, j);
                let e = bind(b.a, x, env);
                let ok = eval_bool(nd.b, e);
                envs.pop();
                if !ok { continue; }
                let h = struct_hash(x);
                if best < 0 || h < best_h { best = x; best_h = h; }
            }
            if best < 0 { fail(ln, "CHOOSE found nothing"); }
            return best;
        },
        N_SUBSET => {
            // every subset, the element ids in order so that mk_set has nothing to sort
            let s = eval(nd.a, env);
            if vk(s) != V_SET { fail(ln, "SUBSET of a non-set"); }
            let c = vlen(s);
            if c > 20 { fail(ln, "SUBSET of a set of more than 20 elements"); }
            let mark = tmp.len;
            for m in 0..(1 << c) {
                let sm = tmp.len;
                for j in 0..c { if (m >> j) & 1 == 1 { tmp.push(velem(s, j)); } }
                let sub = mk_set(sm);
                tmp.push(sub);
            }
            return mk_set(mark);
        },
        N_UNION => {
            let s = eval(nd.a, env);
            if vk(s) != V_SET { fail(ln, "UNION of a non-set"); }
            let mark = tmp.len;
            for j in 0..vlen(s) {
                let x = velem(s, j);
                if vk(x) != V_SET { fail(ln, "UNION of a set of non-sets"); }
                for i in 0..vlen(x) { tmp.push(velem(x, i)); }
            }
            return mk_set(mark);
        },
        N_DOMAIN => {
            let f = eval(nd.a, env);
            if vk(f) != V_FUN { fail(ln, "DOMAIN of a non-function"); }
            let mark = tmp.len;
            for j in 0..vlen(f) / 2 { tmp.push(velem(f, 2 * j)); }
            return mk_set(mark);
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
                    if b == 0 { fail(ln, "\\div by zero"); }
                    var q = a / b;
                    if (a % b) != 0 && ((a < 0) != (b < 0)) { q -= 1; }
                    if q < -2147483648 || q > 2147483647 { fail(ln, "integer overflow (TLC's range is 32-bit)"); }
                    return mk_int(q);
                },
                N_POW => {
                    if b < 0 { fail(ln, "negative exponent in ^"); }
                    var res: i64 = 1;
                    var base = a;
                    var exp = b;
                    while exp > 0 {
                        if (exp & 1) != 0 {
                            res *= base;
                            if res < -2147483648 || res > 2147483647 { fail(ln, "integer overflow in ^"); }
                        }
                        exp >>= 1;
                        if exp > 0 {
                            base *= base;
                            if base < -2147483648 || base > 2147483647 { fail(ln, "integer overflow in ^"); }
                        }
                    }
                    return mk_int(res);
                },
                N_PLUS, N_MINUS, N_STAR => {
                    let r = if k == N_PLUS { a + b } else if k == N_MINUS { a - b } else { a * b };
                    if r < -2147483648 || r > 2147483647 { fail(ln, "integer overflow (TLC's range is 32-bit)"); }
                    return mk_int(r);
                },
                _ => {
                    let mark = tmp.len;
                    var x = a;
                    while x <= b { tmp.push(mk_int(x)); x += 1; }
                    return mk_set(mark);
                },
            }
        },
        N_BAGADD, N_BAGSUB => {
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_FUN || vk(b) != V_FUN { fail(ln, "bag operator requires bags"); }
            let na = vlen(a) / 2;
            let nb = vlen(b) / 2;
            let mark = tmp.len;
            var i: i64 = 0;
            var j: i64 = 0;
            while i < na || j < nb {
                let ka = if i < na { velem(a, 2 * i) } else { 9223372036854775807 };
                let kb = if j < nb { velem(b, 2 * j) } else { 9223372036854775807 };
                if ka == kb {
                    let ca = int_of(velem(a, 2 * i + 1), ln);
                    let cb = int_of(velem(b, 2 * j + 1), ln);
                    let c = if k == N_BAGADD { ca + cb } else { ca - cb };
                    if c > 0 { tmp.push(ka); tmp.push(mk_int(c)); }
                    i += 1; j += 1;
                } else if ka < kb {
                    tmp.push(ka);
                    tmp.push(velem(a, 2 * i + 1));
                    i += 1;
                } else {
                    if k == N_BAGADD {
                        tmp.push(kb);
                        tmp.push(velem(b, 2 * j + 1));
                    }
                    j += 1;
                }
            }
            return mk_fun(mark);
        },
        N_SQSUBEQ => {
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_FUN || vk(b) != V_FUN { fail(ln, "\\sqsubseteq requires bags"); }
            for i in 0..vlen(a) / 2 {
                let ka = velem(a, 2 * i);
                let ca = int_of(velem(a, 2 * i + 1), ln);
                let vb = fun_at(b, ka);
                if vb < 0 || ca > int_of(vb, ln) { return v_false; }
            }
            return v_true;
        },
        N_COLONGT => {
            let k = eval(nd.a, env);
            let v = eval(nd.b, env);
            let mark = tmp.len;
            tmp.push(k);
            tmp.push(v);
            return mk_fun(mark);
        },
        N_ATAT => {
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) != V_FUN || vk(b) != V_FUN { fail(ln, "@@ requires functions"); }
            let mark = tmp.len;
            for j in 0..vlen(a) / 2 {
                tmp.push(velem(a, 2 * j));
                tmp.push(velem(a, 2 * j + 1));
            }
            for j in 0..vlen(b) / 2 {
                let k = velem(b, 2 * j);
                if fun_at(a, k) < 0 {
                    tmp.push(k);
                    tmp.push(velem(b, 2 * j + 1));
                }
            }
            return mk_fun(mark);
        },
        N_CIRC => {
            let a = eval(nd.a, env);
            let b = eval(nd.b, env);
            if vk(a) == V_STR && vk(b) == V_STR {
                let off = sbytes.len;
                let ao = vh[a].off;
                for j in ao..ao + vh[a].len { sbytes.push(sbytes[j]); }
                let bo = vh[b].off;
                for j in bo..bo + vh[b].len { sbytes.push(sbytes[j]); }
                return intern(V_STR, off, sbytes.len - off);
            }
            if vk(a) == V_FUN && vk(b) == V_FUN {
                let na = vlen(a) / 2;
                let nb = vlen(b) / 2;
                let mark = tmp.len;
                for j in 1..na + 1 {
                    let v = fun_at(a, mk_int(j));
                    if v < 0 { fail(ln, "\\o: non-sequence left operand"); }
                    tmp.push(mk_int(j));
                    tmp.push(v);
                }
                for j in 1..nb + 1 {
                    let v = fun_at(b, mk_int(j));
                    if v < 0 { fail(ln, "\\o: non-sequence right operand"); }
                    tmp.push(mk_int(na + j));
                    tmp.push(v);
                }
                return mk_fun(mark);
            }
            fail(ln, "\\o: requires two strings or two sequences");
            return v_false;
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
                total *= vh[s].len;
            }
            let mark = tmp.len;
            for t in 0..total {
                var rest = t;
                let fm = tmp.len;
                var i = nd.n - 1;
                while i >= 0 {
                    let s = tmp[sm + i];
                    let m = vh[s].len;
                    tmp.push(mk_int(i + 1));
                    tmp.push(words[vh[s].off + rest % m]);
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
                let e = bind(b.a, x, env);
                let keep = eval_bool(nd.b, e);
                envs.pop();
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
        N_STRSET => { fail(ln, "STRING is infinite"); },
        N_ENABLED => { return mk_bool(enabled_hook(nd.a, env)); },
        N_UNCHANGED => { return mk_bool(unchanged_holds(unchanged_info(n), env)); },
        N_NAME => { fail(ln, str("unknown name ", name_text(nd.a))); },
        _ => { fail(ln, "cannot evaluate this (temporal operator?)"); },
    }
}

// An UNCHANGED argument (or a [A]_v subscript), split once into a mask of
// state variables and a list of expressions (instance substitutions such as
// [k ∈ K ↦ Attempt(k)]): ulist[u] = mask, ulist[u+1] = count, then the nodes.
// Constant expressions are dropped: they never change.
var ulist: i64[>..] = [];
var umask: u64 = 0;
// Through definitions and substitutions the parts are closed (no bound names):
// such an expression is stored as -(node + 1) and evaluated with env -1.
recursive fn unchanged_walk(n: i64, closed: bool) {
    let k = nodes[n].k;
    if nodes[n].isk == 1 { return; }
    if k == N_VAR { umask |= 1 << (nodes[n].a as! u64); return; }
    if k == N_TUPLE { for i in 0..nodes[n].n { unchanged_walk(kid(n, i), closed); } return; }
    if k == N_SUBST { unchanged_walk(nodes[n].a, true); return; }
    if k == N_DEF { unchanged_walk(defs[nodes[n].a].body, true); return; }
    tmp.push(if closed { -(n + 1) } else { n });
}
// Computed once per UNCHANGED or [A]_v node, kept in its (otherwise unused) cache.
fn unchanged_info(n: i64) -> i64 {
    if nodes[n].cache < 0 {
        let sub = if nodes[n].k == N_BOXACT { nodes[n].b } else { nodes[n].a };
        umask = 0;
        let mark = tmp.len;
        unchanged_walk(sub, false);
        nodes[n].cache = ulist.len;
        ulist.push(umask as! i64);
        ulist.push(tmp.len - mark);
        for i in mark..tmp.len { ulist.push(tmp[i]); }
        tmp.resize(mark);
    }
    return nodes[n].cache;
}
// With every variable assigned: does the step leave the argument unchanged?
recursive fn unchanged_holds(u: i64, env: i64) -> bool {
    let m = ulist[u] as! u64;
    for v in 0..nv {
        if (m >> (v as! u64)) & 1 == 0 { continue; }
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

// ENABLED is the action walker's (act.goose); the compiler defines enabled_hook itself.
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


// ---------------------------------------------------------------- the temporal part, after load_model
// The ∀ binders of a specification or property over constant sets, one instance of the body for each choice (the
// binding stays on the environment stack, below everything that is evaluated later).
// mode 0 reads the fairness of the specification into lfs, mode 1 the properties of the definition d into lps.
recursive fn expand_bind(n: i64, bi: i64, env: i64, mode: i64, d: i64) {
    if bi == nodes[n].n { expand_temporal(nodes[n].a, env, mode, d); return; }
    let b = kid(n, bi);
    let dom = eval(nodes[b].b, env);
    if vk(dom) != V_SET { fail(nodes[b].line, "binder over a non-set"); }
    for j in 0..vlen(dom) { expand_bind(n, bi + 1, bind(nodes[b].a, velem(dom, j), env), mode, d); }
}

recursive fn expand_temporal(n: i64, env: i64, mode: i64, d: i64) {
    let k = nodes[n].k;
    let ln = nodes[n].line;
    if k == N_AND { for i in 0..nodes[n].n { expand_temporal(kid(n, i), env, mode, d); } return; }
    if k == N_DEF && (has_temporal_top(n) || (mode == 1 && has_temporal(n))) { expand_temporal(defs[nodes[n].a].body, -1, mode, d); return; }
    if k == N_FORALL && (has_temporal_top(nodes[n].a) || (mode == 1 && has_temporal(n))) { expand_bind(n, 0, env, mode, d); return; }
    if mode == 0 {
        // a conjunct of the specification: Init and □[Next]_v were read by load_model
        if k == N_BOXACT || !has_temporal_top(n) { return; }
        if k == N_TEMPORAL && nodes[n].c == 3 {
            let wn = name_text(nodes[n].b);
            if nodes[n].n != 1 || !(starts_with(wn, "WF_") || starts_with(wn, "SF_")) { fail(ln, str("unsupported fairness: ", wn)); }
            lfs.push(LFair { kind: if starts_with(wn, "SF_") { 1 } else { 0 }, an: kid(n, 0), env: env });
            return;
        }
        if k == N_TEMPORAL && nodes[n].c == 2 {   // ◇□[¬A]_v
            let b1 = nodes[n].a;
            if nodes[b1].k == N_BOXACT {   // <>[][~A]_v is parsed with the box and the brackets as one node
                lfs.push(LFair { kind: 2, an: nodes[b1].a, env: env });
                return;
            }
            if nodes[b1].k == N_TEMPORAL && nodes[b1].c == 1 && nodes[nodes[b1].a].k == N_BOXACT {
                lfs.push(LFair { kind: 2, an: nodes[nodes[b1].a].a, env: env });
                return;
            }
        }
        fail(ln, "unsupported temporal formula in the specification: only WF_v(A), SF_v(A) and <>[][~A]_v");
    }
    // a conjunct of a refinement property (Abs!Spec): [][A]_v is a step property, and a formula
    // without temporal operators is asked of the initial states
    if k == N_BOXACT {
        // TLC names such a failure by its place: line, col (not tracked: 1) to line, col of module M
        let ls = ln & 1048575;
        defs.push(Def { name: synth_name(str("line ", ls, ", col 1 to line ", ls, ", col 1 of module ", module_of_line(ln))), p0: 0, np: 0, body: n });
        props.push(defs.len - 1);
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
        && nodes[nodes[r].a].k == N_TEMPORAL && nodes[nodes[r].a].c == 1 {
        lps.push(LProp { kind: 0, pn: nodes[l].a, qn: nodes[nodes[r].a].a, env: env, def: d });
        return;
    }
    if k == N_LEADSTO { lps.push(LProp { kind: 1, pn: l, qn: r, env: env, def: d }); return; }
    if k == N_TEMPORAL && nodes[n].c == 1 && nodes[l].k == N_IMPLIES && nodes[nodes[l].b].k == N_TEMPORAL && nodes[nodes[l].b].c == 2 {
        lps.push(LProp { kind: 1, pn: nodes[l].a, qn: nodes[nodes[l].b].a, env: env, def: d });
        return;
    }
    if k == N_TEMPORAL && nodes[n].c == 2 { lps.push(LProp { kind: 2, pn: -1, qn: l, env: env, def: d }); return; }
    fail(ln, str("only [][A]_v, []P => <>[]Q, P ~> Q, []<>... as []<>(P => <>Q), <>Q properties (and a forall over constant sets of them): ", name_text(defs[d].name)));
}

// Does the formula contain a temporal operator (through definitions, to a depth that a RECURSIVE
// operator cannot exhaust: a temporal formula is not recursive)?
fn has_temporal(n: i64) -> bool { return has_temporal_d(n, 64); }
recursive fn has_temporal_d(n: i64, depth: i64) -> bool {
    if depth == 0 { return false; }
    let k = nodes[n].k;
    if k == N_TEMPORAL || k == N_BOXACT || k == N_LEADSTO { return true; }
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
    if spec_def >= 0 { expand_temporal(defs[spec_def].body, -1, 0, -1); }
    for d in tprops { expand_temporal(defs[d].body, -1, 1, d); }
    if lfs.len > 32 { fail(0, "more than 32 fairness instances"); }
    if lps.len > 32 { fail(0, "more than 32 temporal property instances"); }
}
