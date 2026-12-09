// The action walker of the interpreter: successors from a continuation stack. It calls the
// engine's emit(), so only tlc.goose has it; the compiler uses the evaluator alone.

import std;
import vals;
import front;
import interp;
import engine;

fn unassigned_mask() -> u64 {
    var m: u64 = 0;
    for v in 0..nv { if nxt[v] < 0 { m |= 1 << (v as! u64); } }
    return m;
}

// ---------------------------------------------------------------- actions
var kst: Cont[>..<] = [];
var kbase: i64 = 0;
var enabled_mode = false;
var enabled_hit = false;

recursive fn enabled(n: i64, env: i64) -> bool {
    let save_base = kbase;
    let save_mode = enabled_mode;
    let save_hit = enabled_hit;
    let mark = tmp.len;
    let save_init = initmode;
    for v in 0..nv { tmp.push(nxt[v]); nxt[v] = -1; }
    if save_init {
        // in Init (an Init that is a predicate, such as an inductive invariant) the values assigned
        // so far are the state ENABLED is asked about: they become the current state
        for v in 0..nv { tmp.push(cur[v]); cur[v] = tmp[mark + v]; }
        cur_ver += 1;
        initmode = false;
    }
    kbase = kst.len;
    enabled_mode = true;
    enabled_hit = false;
    act(n, env);
    let hit = enabled_hit;
    if save_init {
        for v in 0..nv { cur[v] = tmp[mark + nv + v]; }
        cur_ver += 1;
        initmode = true;
    }
    for v in 0..nv { nxt[v] = tmp[mark + v]; }
    tmp.resize(mark);
    kbase = save_base;
    enabled_mode = save_mode;
    enabled_hit = save_hit;
    return hit;
}

// Runs the pending conjuncts; with none left the successor is complete.
recursive fn cont() {
    if vio_kind != 0 { return; }
    if kst.len == kbase {
        if enabled_mode { enabled_hit = true; } else { emit(); }
        return;
    }
    let c = kst.pop();
    act(c.n, c.env);
    kst.push(c);
}

recursive fn act(n: i64, env: i64) {
    if enabled_mode && enabled_hit { return; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_AND {
        let mark = kst.len;
        var i = nd.n - 1;
        while i >= 1 { kst.push(Cont { n: kid(n, i), env: env }); i -= 1; }
        act(kid(n, 0), env);
        kst.resize(mark);
        return;
    }
    if k == N_OR { for i in 0..nd.n { act(kid(n, i), env); } return; }
    if k == N_EXISTS { act_exists(n, 0, env); return; }
    if k == N_IF { if eval_bool(nd.a, env) { act(nd.b, env); } else { act(nd.c, env); } return; }
    if k == N_DEF { act(defs[nd.a].body, -1); return; }
    if k == N_APPLY {
        let d = defs[nd.a];
        var e: i64 = -1;
        for i in 0..d.np { e = bind(params[d.p0 + i], eval(kid(n, i), env), e); }
        act(d.body, e);
        envs.resize(envs.len - d.np);
        return;
    }
    if k == N_EQ {
        let v = assign_target(nd.a);
        if v >= 0 {
            let x = eval(nd.b, env);
            if nxt[v] < 0 {
                nxt[v] = x;
                cont();
                nxt[v] = -1;
            } else if nxt[v] == x {
                cont();
            }
            return;
        }
    }
    if k == N_IN {
        let v = assign_target(nd.a);
        if v >= 0 && nxt[v] < 0 {
            let s = eval(nd.b, env);
            if vk(s) != V_SET { fail(nd.line, "x' in S over a non-set"); }
            for j in 0..vlen(s) {
                nxt[v] = velem(s, j);
                cont();
            }
            nxt[v] = -1;
            return;
        }
    }
    if k == N_UNCHANGED {
        let u = unchanged_info(n);
        let m = ulist[u] as! u64;
        for v in 0..nv {
            if (m >> (v as! u64)) & 1 == 1 && nxt[v] >= 0 && nxt[v] != cur[v] { return; }
        }
        // assign the unassigned ones, remember which, and undo after
        var set: u64 = 0;
        for v in 0..nv {
            if (m >> (v as! u64)) & 1 == 1 && nxt[v] < 0 { nxt[v] = cur[v]; set |= 1 << (v as! u64); }
        }
        var ok = true;
        for i in 0..ulist[u + 1] {
            let x = ulist[u + 2 + i];
            let e = if x < 0 { -x - 1 } else { x };
            let e_env = if x < 0 { -1 } else { env };
            if enabled_mode && (read_mask(e) & unassigned_mask()) != 0 { continue; }   // see below
            if eval(e, e_env) != eval_primed(e, e_env) { ok = false; break; }
        }
        if ok { cont(); }
        for v in 0..nv { if (set >> (v as! u64)) & 1 == 1 { nxt[v] = -1; } }
        return;
    }
    // shortcut: under ENABLED, a conjunct that reads a primed variable no
    // conjunct has assigned yet (an instance variable substituted by an
    // expression cannot be assigned) is taken as satisfiable; exact ENABLED
    // would solve for it. It can only make ENABLED true more often, matching TLC.
    if enabled_mode && (prime_mask(n) & unassigned_mask()) != 0 { cont(); return; }
    if eval_bool(n, env) { cont(); }
}

recursive fn act_exists(n: i64, i: i64, env: i64) {
    if i == nodes[n].n { act(nodes[n].a, env); return; }
    let b = kid(n, i);
    let s = eval(nodes[b].b, env);
    if vk(s) != V_SET { fail(nodes[b].line, "binder over a non-set"); }
    let emark = envs.len;
    if nodes[b].c == 1 {
        let m = nodes[b].n;
        for j in 0..vlen(s) {
            let tup = velem(s, j);
            if vk(tup) != V_FUN || vlen(tup) / 2 != m { fail(nodes[b].line, "tuple binder over a non-tuple"); }
            var e = bind(-9, tup, env);
            for k in 0..m {
                let cv = fun_at(tup, mk_int(k + 1));
                if cv < 0 { fail(nodes[b].line, "tuple binder over a non-tuple"); }
                e = bind(kid(b, k), cv, e);
            }
            act_exists(n, i + 1, e);
            envs.resize(emark);
        }
    } else {
        for j in 0..vlen(s) {
            let e = bind(nodes[b].a, velem(s, j), env);
            act_exists(n, i + 1, e);
            envs.resize(emark);
        }
    }
}

fn enabled_hook(n: i64, env: i64) -> bool { return enabled(n, env); }
