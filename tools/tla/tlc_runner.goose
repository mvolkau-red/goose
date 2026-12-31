// A small explicit-state TLA+ model checker (a TLC subset) in Goose.
//
//   tlc [--workers N] [--trace file.jsonl] [--ast Name] <Spec.tla> [Spec.cfg] [libdir ...]  |  tlc --selftest
//
// Pipeline: lex every module into one token array (char columns, so junction
// lists line up with Unicode operators), parse to a flat node pool, build one
// instance per module use (INSTANCE ... WITH substitutions become links to the
// parent's expressions), resolve names, mark constant subexpressions (evaluated
// once, then cached), then breadth-first search, one level at a time, inline or
// on worker threads. Every value is hash-consed into a value table, so a value
// is a u32 id: equality is ==, a set is a sorted id run, a state is NV ids.
// Successors come from a continuation stack walked by `act` (TLC's
// getNextStates with an explicit list of pending conjuncts).

#import checks;
#check #run checks::must_use();
import std, os;
import vals, front, interp, engine, live, audit_ops, pp_tla, types;
import gfork_tla.ee_pac;

// ---------------------------------------------------------------- actions
// Successors from a continuation stack (TLC's getNextStates with pending conjuncts).
fn unassigned_mask() -> VMask {
    var m = vm_zero();
    for v in 0..nv { if nxt[v] < 0 { vm_set(m, v); } }
    return m;
}

fn assigned_mask() -> VMask {
    var m = vm_zero();
    for v in 0..nv { if nxt[v] >= 0 { vm_set(m, v); } }
    return m;
}

fn runtime_int_vars() -> VMask, VMask {
    var cm = vm_zero();
    var nm = vm_zero();
    let cap = expr_safe_int_cap();
    for v in 0..nv {
        let cv = cur[v];
        if cv >= 0 && vk(cv) == V_INT {
            let iv = vint(cv);
            if iv >= -cap && iv <= cap { vm_set(cm, v); }
        }
        let xv = nxt[v];
        if xv >= 0 && vk(xv) == V_INT {
            let iv = vint(xv);
            if iv >= -cap && iv <= cap { vm_set(nm, v); }
        }
    }
    return cm, nm;
}

var jiti_cached_next: i64 = -1;
var jiti_cached_na: i64 = -1;
var jiti_cached_gen: i64 = -1;
var jiti_disc_v: i64 = -1;
var jiti_key_kind: i64 = -1;
var jiti_val_keys: i64[>..] = [];
var jiti_val_off: i64[>..] = [];
var jiti_val_acts: i64[>..] = [];
var jiti_defaults: i64[>..] = [];
var jiti_ht_cap: i64 = 0;
var jiti_ht_keys: i64[>..] = [];
var jiti_ht_idx: i64[>..] = [];

fn jiti_ensure_ready() {
    if jiti_cached_next == next_n && jiti_cached_na == act_nodes.len && jiti_cached_gen == jiti_ast_gen { return; }
    jiti_cached_next = next_n;
    jiti_cached_na = act_nodes.len;
    jiti_cached_gen = jiti_ast_gen;
    jiti_ht_cap = 0;
    jiti_ht_keys.clear();
    jiti_ht_idx.clear();
    jiti_disc_v, jiti_key_kind = analyze_jiti_next(jiti_val_keys, jiti_val_off, jiti_val_acts, jiti_defaults);
    if jiti_disc_v < 0 { return; }
    var cap: i64 = 16;
    while cap < jiti_val_keys.len * 2 { cap *= 2; }
    jiti_ht_cap = cap;
    jiti_ht_keys.resize(cap, -1);
    jiti_ht_idx.resize(cap, -1);
    let mask = cap - 1;
    for ki in 0..jiti_val_keys.len {
        let kv = jiti_val_keys[ki];
        var slot = ((hash_mix(kv as! u64) as! i64) & mask);
        while jiti_ht_keys[slot] >= 0 { slot = (slot + 1) & mask; }
        jiti_ht_keys[slot] = kv;
        jiti_ht_idx[slot] = ki;
    }
}

fn jiti_lookup(kv: i64) -> i64 {
    if jiti_ht_cap <= 0 || kv < 0 { return -1; }
    let mask = jiti_ht_cap - 1;
    var slot = ((hash_mix(kv as! u64) as! i64) & mask);
    while jiti_ht_keys[slot] >= 0 {
        if jiti_ht_keys[slot] == kv { return jiti_ht_idx[slot]; }
        slot = (slot + 1) & mask;
    }
    return -1;
}
var kst: Cont[>..<] = [];
var kbase: i64 = 0;
var act_depth: i64 = 0;
var enabled_mode = false;
var enabled_hit = false;
var tc_collect_mode = false;
var tc_buf: i64[>..] = [];
var tc_saved: i64[>..] = [];
var tc_vis: i64[>..] = [];
var tc_vis_h: u64[>..] = [];
var tc_q: i64[>..] = [];
var tc_merged: i64[>..] = [];
var tc_buck_gen: i64 = 0;
var tc_buck_stamp: i64[8192] = [0; 8192];
var tc_buck_head: i32[8192] = [-1; 8192];
var tc_next_slot: i32[4096] = [-1; 4096];

recursive fn enabled_hook(n: i64, env: i64) -> bool {
    let save_base = kbase;
    let save_mode = enabled_mode;
    let save_hit = enabled_hit;
    let mark = tmp.len;
    let save_init = initmode;
    for v in 0..nv { tmp.push(nxt[v]); nxt[v] = -1; }
    if save_init {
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

recursive fn cont() {
    if vio_kind != 0 { return; }
    if kst.len == kbase {
        if tc_collect_mode {
            // Preserve `-1` for unassigned vars (never silently freeze to `cur[v]` — fixes M10 partial actions & M11!).
            for v in 0..nv { tc_buf.push(nxt[v]); }
            return;
        }
        if enabled_mode { enabled_hit = true; } else { emit(); }
        return;
    }
    let c = kst.pop();
    if c.inv >= 0 { act_in_inverted(c.n, c.inv, c.env); } else { act(c.n, c.env); }
    kst.push(c);
}

// Execute `v \in S` inverted with `v = rhs` (or `rhs = v`): validates S is a non-empty V_SET before evaluating rhs.
recursive fn act_in_inverted(n: i64, rhs: i64, env: i64) {
    if enabled_mode && enabled_hit { return; }
    let nd .= nodes[n];
    let v = assign_target(nd.a);
    if v < 0 { act(n, env); return; }
    if nxt[v] >= 0 {
        if member(nxt[v], nd.b, env) && nxt[v] == eval(rhs, env) { cont(); }
        return;
    }
    let s_n = nd.b;
    if nodes[s_n].k == N_DOTDOT {
        let lo = int_of(eval(nodes[s_n].a, env), nd.line);
        let hi = int_of(eval(nodes[s_n].b, env), nd.line);
        if lo > hi { return; }
        let val = eval(rhs, env);
        if vk(val) != V_INT || vint(val) < lo || vint(val) > hi { return; }
        nxt[v] = val;
        cont();
        nxt[v] = -1;
        return;
    }
    let s = eval(s_n, env);
    if vk(s) != V_SET { fail(nd.line, "x' in S over a non-set"); }
    if vlen(s) == 0 { return; }
    let val = eval(rhs, env);
    if !set_has(s, val) { return; }
    nxt[v] = val;
    cont();
    nxt[v] = -1;
}

recursive fn act(n: i64, env: i64) {
    if enabled_mode && enabled_hit { return; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_AND {
        let mark = kst.len;
        var first_k: i64 = -1;
        var first_inv: i64 = -1;
        let am = assigned_mask();
        let _, nm = runtime_int_vars();
        var ap = AndPlan {};
        let pr = plan_and_conjs_fast(n, am, nm, ap);
        if pr == 1 {
            var oi = ap.m - 1;
            while oi >= 1 { kst.push(Cont { n: ap.nodes[oi], env: env, inv: ap.inv[oi] }); oi -= 1; }
            first_k = ap.nodes[0];
            first_inv = ap.inv[0];
        } else if pr < 0 {
            var p_nodes: i64[>..] = [];
            var p_inv: i64[>..] = [];
            if plan_and_conjs(n, am, nm, p_nodes, p_inv) {
                var oi = p_nodes.len - 1;
                while oi >= 1 { kst.push(Cont { n: p_nodes[oi], env: env, inv: p_inv[oi] }); oi -= 1; }
                first_k = p_nodes[0];
                first_inv = p_inv[0];
            }
        }
        if first_k >= 0 {
            if first_inv >= 0 { act_in_inverted(first_k, first_inv, env); } else { act(first_k, env); }
            kst.resize(mark);
            return;
        }
        var i = nd.n - 1;
        while i >= 1 { kst.push(Cont { n: kid(n, i), env: env, inv: -1 }); i -= 1; }
        act(kid(n, 0), env);
        kst.resize(mark);
        return;
    }
    if k == N_TC {
        // M10: `A^+` (1-or-more steps of action A from cur). Preserves unassigned vars (`-1`) for partial actions!
        if nv <= 0 {
            if enabled_hook(nd.a, env) { cont(); }
            return;
        }
        // Fast path for standalone `ENABLED(A^+)` ONLY when no outer conjuncts AND no `nxt[v]` already constrained!
        if enabled_mode && kst.len == kbase {
            var any_assigned = false;
            for v in 0..nv { if nxt[v] >= 0 { any_assigned = true; break; } }
            if !any_assigned {
                act(nd.a, env);
                return;
            }
        }
        let save_base = kbase;
        let save_en = enabled_mode;
        let save_hit = enabled_hit;
        let save_tc = tc_collect_mode;
        let save_init = initmode;
        let save_buf = tc_buf.len;
        let sm = tc_saved.len;
        let vm = tc_vis.len;
        let hm = tc_vis_h.len;
        let qm = tc_q.len;
        for v in 0..nv { tc_saved.push(cur[v]); }
        for v in 0..nv { tc_saved.push(nxt[v]); }
        // Seed queue with "no vars assigned yet" (`-1` across all slots); `cur[v]` resolves `-1` to `tc_saved[sm + v]`.
        for _ in 0..nv { tc_q.push(-1); }
        var qh = qm;
        var tc_cnt: i64 = 0;
        let max_tc_states: i64 = 4096;
        var tc_aborted = false;
        tc_buck_gen += 1;
        var my_gen = tc_buck_gen;
        while qh < tc_q.len && !tc_aborted {
            let q_off = qh;
            for v in 0..nv {
                let qv = tc_q[q_off + v];
                cur[v] = if qv >= 0 { qv } else { tc_saved[sm + v] };
                nxt[v] = -1;
            }
            qh += nv;
            cur_ver += 1;
            initmode = false;
            kbase = kst.len;
            enabled_mode = false;
            enabled_hit = false;
            tc_collect_mode = true;
            let b0 = tc_buf.len;
            act(nd.a, env);
            let b1 = tc_buf.len;
            if tc_buck_gen != my_gen {
                // Nested `N_TC` ran inside `act`: rebuild O(1) bucket index from `tc_vis_h[hm..hm+tc_cnt]`.
                tc_buck_gen += 1;
                my_gen = tc_buck_gen;
                for si in 0..tc_cnt {
                    let bk = (tc_vis_h[hm + si] & 8191) as! i64;
                    let prev_h: i32 = if tc_buck_stamp[bk] == my_gen { tc_buck_head[bk] } else { -1 };
                    tc_next_slot[si] = prev_h;
                    tc_buck_head[bk] = si as! i32;
                    tc_buck_stamp[bk] = my_gen;
                }
            }
            if tc_merged.len < nv { tc_merged.resize(nv, -1); }
            var bi = b0;
            while bi < b1 {
                var h: u64 = 0x9e3779b97f4a7c15;
                for v in 0..nv {
                    let mv = if tc_buf[bi + v] >= 0 { tc_buf[bi + v] } else { tc_q[q_off + v] };
                    tc_merged[v] = mv;
                    h = hash_mix(h ^ ((mv + 2) as! u64));
                }
                let bk = (h & 8191) as! i64;
                var seen = false;
                var head: i64 = if tc_buck_stamp[bk] == my_gen { tc_buck_head[bk] } else { -1 };
                while head >= 0 {
                    if tc_vis_h[hm + head] == h {
                        let vo = vm + head * nv;
                        var eq = true;
                        for v in 0..nv { if tc_vis[vo + v] != tc_merged[v] { eq = false; break; } }
                        if eq { seen = true; break; }
                    }
                    head = tc_next_slot[head];
                }
                if !seen {
                    if tc_cnt >= max_tc_states {
                        let msg = "A^+ transitive closure exceeded 4096-state cap (fail-closed)";
                        if output_format == 0 { print("error: ", msg); }
                        emit_verdict_and_exit(false, "tla/tc/cap_exceeded", msg, 2);
                        tc_aborted = true;
                        break;
                    }
                    let slot = tc_cnt;
                    tc_cnt += 1;
                    let prev_h: i32 = if tc_buck_stamp[bk] == my_gen { tc_buck_head[bk] } else { -1 };
                    tc_next_slot[slot] = prev_h;
                    tc_buck_head[bk] = slot as! i32;
                    tc_buck_stamp[bk] = my_gen;
                    tc_vis_h.push(h);
                    for v in 0..nv { tc_vis.push(tc_merged[v]); tc_q.push(tc_merged[v]); }
                }
                bi += nv;
            }
            tc_buf.resize(b0);
        }
        tc_buf.resize(save_buf);
        tc_q.resize(qm);
        for v in 0..nv { cur[v] = tc_saved[sm + v]; }
        cur_ver += 1;
        kbase = save_base;
        enabled_mode = save_en;
        enabled_hit = save_hit;
        tc_collect_mode = save_tc;
        initmode = save_init;
        var vi = vm;
        let vend = tc_vis.len;
        while vi < vend && !tc_aborted {
            if enabled_mode && enabled_hit { break; }
            var compat = true;
            for v in 0..nv {
                let sv = tc_saved[sm + nv + v];
                let tv = tc_vis[vi + v];
                if sv >= 0 && tv >= 0 && sv != tv { compat = false; break; }
            }
            if compat {
                for v in 0..nv {
                    let tv = tc_vis[vi + v];
                    nxt[v] = if tv >= 0 { tv } else { tc_saved[sm + nv + v] };
                }
                cont();
            }
            vi += nv;
        }
        for v in 0..nv { nxt[v] = tc_saved[sm + nv + v]; }
        tc_vis.resize(vm);
        tc_vis_h.resize(hm);
        tc_saved.resize(sm);
        return;
    }
    if k == N_OR { for i in 0..nd.n { act(kid(n, i), env); } return; }
    if k == N_EXISTS { act_exists(n, 0, env); return; }
    if k == N_IF { if eval_bool(nd.a, env) { act(nd.b, env); } else { act(nd.c, env); } return; }
    if k == N_DEF {
        if act_depth >= MAX_EVAL_DEPTH { fail(nd.line, "action recursion depth exceeded (1024)"); }
        act_depth += 1;
        act(defs[nd.a].body, -1);
        act_depth -= 1;
        return;
    }
    if k == N_APPLY {
        if act_depth >= MAX_EVAL_DEPTH { fail(nd.line, "action recursion depth exceeded (1024)"); }
        let d = defs[nd.a];
        var e: i64 = -1;
        for i in 0..d.np { e = bind(params[d.p0 + i], eval(kid(n, i), env), e); }
        act_depth += 1;
        act(d.body, e);
        act_depth -= 1;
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
            if nodes[nd.b].k == N_DOTDOT {
                var lo = int_of(eval(nodes[nd.b].a, env), nd.line);
                var hi = int_of(eval(nodes[nd.b].b, env), nd.line);
                if lo > hi { return; }
                // Entry-time scalar interval narrowing against safe ground bounds on the top of `kst`.
                let am = assigned_mask();
                let cm, nm = runtime_int_vars();
                var scan_asgn = am;
                var scan_nint = nm;
                vm_set(scan_asgn, v);
                if dotdot_is_small_int(nd.b, cm, nm, am, 0) { vm_set(scan_nint, v); }
                var ki = kst.len - 1;
                var empty_rng = false;
                while ki >= kbase {
                    let c = kst[ki];
                    if c.inv < 0 {
                        let op, rhs = extract_var_bound(c.n, v, am, cm, nm);
                        if op > 0 {
                            let rv = int_of(eval(rhs, c.env), nd.line);
                            if op == 1 {
                                if rv == TLA_I64_MIN { empty_rng = true; break; }
                                if rv - 1 < hi { hi = rv - 1; }
                            } else if op == 2 {
                                if rv < hi { hi = rv; }
                            } else if op == 3 {
                                if rv == TLA_I64_MAX { empty_rng = true; break; }
                                if rv + 1 > lo { lo = rv + 1; }
                            } else if op == 4 {
                                if rv > lo { lo = rv; }
                            } else {
                                if rv > lo { lo = rv; }
                                if rv < hi { hi = rv; }
                            }
                            if lo > hi { empty_rng = true; break; }
                        }
                    }
                    if !conj_is_error_free(c.n, cm, scan_nint, scan_asgn, 0) { break; }
                    scan_nint = conj_update_int_mask(c.n, cm, scan_nint, scan_asgn);
                    scan_asgn = vm_or(scan_asgn, act_writes_mask(c.n));
                    ki -= 1;
                }
                if empty_rng || lo > hi { return; }
                var iv = lo;
                loop {
                    nxt[v] = mk_int(iv);
                    cont();
                    if (enabled_mode && enabled_hit) || vio_kind != 0 || iv == hi { break; }
                    iv += 1;
                }
                nxt[v] = -1;
                return;
            }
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
        let m = umasks[ulist[u]];
        for v in 0..nv {
            if vm_has(m, v) && nxt[v] >= 0 && nxt[v] != cur[v] { return; }
        }
        var set = vm_zero();
        for v in 0..nv {
            if vm_has(m, v) && nxt[v] < 0 { nxt[v] = cur[v]; vm_set(set, v); }
        }
        var ok = true;
        for i in 0..ulist[u + 1] {
            let x = ulist[u + 2 + i];
            let e = if x < 0 { -x - 1 } else { x };
            let e_env = if x < 0 { -1 } else { env };
            if enabled_mode && vm_any(vm_and(read_mask(e), unassigned_mask())) { continue; }
            if eval(e, e_env) != eval_primed(e, e_env) { ok = false; break; }
        }
        if ok { cont(); }
        for v in 0..nv { if vm_has(set, v) { nxt[v] = -1; } }
        return;
    }
    // shortcut: under ENABLED, a conjunct reading an unassigned primed variable is taken as satisfiable (matches TLC).
    if enabled_mode && vm_any(vm_and(prime_mask(n), unassigned_mask())) { cont(); return; }
    if eval_bool(n, env) { cont(); }
}

recursive fn act_exists_planned(n: i64, i: i64, env: i64, p: const ExistsPlan&) {
    if enabled_mode && enabled_hit { return; }
    let nb = p.nb;
    if i == nb {
        var leaf: i64[32] = [0; 32];
        var nl: i64 = 0;
        for ci in 0..p.m {
            if p.conj_lvl[ci] == nb { leaf[nl] = p.conjs[ci]; nl += 1; }
        }
        if nl == 0 { cont(); return; }
        let mark = kst.len;
        var first_r: i64 = leaf[0];
        if nl > 1 {
            var ord: i64[>..] = [];
            if kahn_order_nodes(leaf[0..nl], ord) {
                var oi = nl - 1;
                while oi >= 1 { kst.push(Cont { n: leaf[ord[oi]], env: env, inv: -1 }); oi -= 1; }
                first_r = leaf[ord[0]];
            } else {
                var oi = nl - 1;
                while oi >= 1 { kst.push(Cont { n: leaf[oi], env: env, inv: -1 }); oi -= 1; }
            }
        }
        act(first_r, env);
        kst.resize(mark);
        return;
    }
    let b = kid(n, i);
    let ln = nodes[b].line;
    let npad = p.after_slots[i];
    let emark = envs.len;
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
            if lo > hi { return; }
        } else {
            sv = eval(dom_n, env);
            if vk(sv) != V_SET { fail(ln, "binder over a non-set"); }
            if vlen(sv) == 0 { return; }
        }
        var pe = env;
        for _ in 0..npad + 1 { pe = bind(-99, v_false, pe); }
        let val = eval(inv, pe);
        envs.resize(emark);
        let in_dom = if is_dd { vk(val) == V_INT && vint(val) >= lo && vint(val) <= hi } else { set_has(sv, val) };
        if !in_dom { return; }
        let e = bind(nodes[b].a, val, env);
        if exists_check_guards(p, i, e, npad) { act_exists_planned(n, i + 1, e, p); }
        envs.resize(emark);
        return;
    }
    let dom_n = nodes[b].b;
    if nodes[b].c == 0 && nodes[dom_n].k == N_DOTDOT {
        let lo = int_of(eval(nodes[dom_n].a, env), ln);
        let hi = int_of(eval(nodes[dom_n].b, env), ln);
        if lo > hi { return; }
        var iv = lo;
        loop {
            let e = bind(nodes[b].a, mk_int(iv), env);
            if exists_check_guards(p, i, e, npad) { act_exists_planned(n, i + 1, e, p); }
            envs.resize(emark);
            if (enabled_mode && enabled_hit) || vio_kind != 0 || iv == hi { break; }
            iv += 1;
        }
        return;
    }
    let s = eval(dom_n, env);
    if vk(s) != V_SET { fail(ln, "binder over a non-set"); }
    if nodes[b].c == 1 {
        let m = nodes[b].n;
        for j in 0..vlen(s) {
            let tup = velem(s, j);
            if vk(tup) != V_FUN || vlen(tup) / 2 != m { fail(ln, "tuple binder over a non-tuple"); }
            var e = bind(-9, tup, env);
            for k in 0..m {
                let cv = fun_at(tup, mk_int(k + 1));
                if cv < 0 { fail(ln, "tuple binder over a non-tuple"); }
                e = bind(kid(b, k), cv, e);
            }
            if exists_check_guards(p, i, e, npad) { act_exists_planned(n, i + 1, e, p); }
            envs.resize(emark);
            if (enabled_mode && enabled_hit) || vio_kind != 0 { break; }
        }
    } else {
        for j in 0..vlen(s) {
            let e = bind(nodes[b].a, velem(s, j), env);
            if exists_check_guards(p, i, e, npad) { act_exists_planned(n, i + 1, e, p); }
            envs.resize(emark);
            if (enabled_mode && enabled_hit) || vio_kind != 0 { break; }
        }
    }
}

recursive fn act_exists(n: i64, i: i64, env: i64) {
    if i == 0 && nodes[n].n >= 1 && nodes[n].n <= 32 && nodes[n].a >= 0 && nodes[nodes[n].a].k == N_AND {
        var ep = ExistsPlan {};
        if plan_exists(n, assigned_mask(), true, ep) {
            if !exists_check_guards(ep, -1, env, ep.total_slots) { return; }
            act_exists_planned(n, 0, env, ep);
            return;
        }
    }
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

// The resolved node tree of a definition, one node per line (for the report).
fn kind_name(k: i64) -> const u8[:] {
    match k {
        N_NUM => "Num", N_CONSTV => "Const", N_NAME => "Name?", N_BOUND => "Bound", N_VAR => "Var",
        N_DEF => "Def", N_APPLY => "Apply", N_BUILTIN => "Builtin", N_PRIME => "Prime", N_AND => "And",
        N_OR => "Or", N_NOT => "Not", N_IMPLIES => "Implies", N_EQ => "Eq", N_NEQ => "Neq", N_IN => "In",
        N_NOTIN => "NotIn", N_SUBEQ => "SubsetEq", N_CUP => "Union", N_CAP => "Intersect",
        N_SETMINUS => "SetMinus", N_SETENUM => "SetEnum", N_SETMAP => "SetMap", N_SETFILTER => "SetFilter",
        N_EXISTS => "Exists", N_FORALL => "Forall", N_FUNC => "Func", N_FUNCSET => "FuncSet",
        N_REC => "Record", N_DOTF => "Field", N_INDEX => "Index", N_EXCEPT => "Except", N_EXC => "ExceptAt",
        N_AT => "At", N_TUPLE => "Tuple", N_UNCHANGED => "Unchanged", N_ENABLED => "Enabled",
        N_BOXACT => "BoxAction", N_BINDER => "Binder", N_IF => "If",
        _ => "Other",
    }
}
recursive fn dump(n: i64, depth: i64) {
    let nd .= nodes[n];
    outb.clear();
    for i in 0..depth { outb.append("  "); }
    format(outb, "#", n, " ", kind_name(nd.k));
    if nd.k == N_VAR { format(outb, " ", var_slot_name(nd.a), " (slot ", nd.a, ")"); }
    if nd.k == N_BOUND || (nd.k == N_BINDER && nd.c == 0) { format(outb, " ", name_text(nd.a)); }
    if nd.k == N_BINDER && nd.c == 1 { outb.append(" <<...>>"); }
    if nd.k == N_DEF || nd.k == N_APPLY { format(outb, " ", name_text(defs[nd.a].name)); }
    if nd.k == N_CONSTV || nd.k == N_NUM { outb.append(" "); fmt(nd.a); }
    if nd.isk == 1 { outb.append("   [constant, cached]"); }
    print(outb);
    let k = nd.k;
    if k == N_VAR || k == N_BOUND || k == N_CONSTV || k == N_NUM || k == N_DEF || k == N_AT || k == N_NAT { return; }
    if k == N_BINDER { if nd.b >= 0 { dump(nd.b, depth + 1); } return; }
    if k == N_UNCHANGED || k == N_PRIME || k == N_NOT || k == N_ENABLED || k == N_EE { dump(nd.a, depth + 1); return; }
    if k == N_AND || k == N_OR || k == N_SETENUM || k == N_TUPLE || k == N_APPLY || k == N_BUILTIN || k == N_REC {
        for i in 0..nd.n { dump(kid(n, i), depth + 1); }
        return;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC || k == N_EXCEPT {
        for i in 0..nd.n { dump(kid(n, i), depth + 1); }
        dump(nd.a, depth + 1);
        return;
    }
    if k == N_EXC { dump(nd.a, depth + 1); dump(nd.b, depth + 1); return; }
    if k == N_DOTF { dump(nd.a, depth + 1); return; }
    if k == N_IF { dump(nd.a, depth + 1); dump(nd.b, depth + 1); dump(nd.c, depth + 1); return; }
    dump(nd.a, depth + 1);
    dump(nd.b, depth + 1);
}


// ---------------------------------------------------------------- the engine's hooks
fn hook_init() { act(init_n, -1); }
fn hook_next() {
    if ghost_next_nodes.len == 0 && act_nodes.len >= 4 {
        jiti_ensure_ready();
        if jiti_disc_v >= 0 {
            let dv = cur[jiti_disc_v];
            let ki = jiti_lookup(dv);
            if ki >= 0 {
                for idx in jiti_val_off[ki]..jiti_val_off[ki + 1] {
                    act(act_nodes[jiti_val_acts[idx]], -1);
                    if vio_kind != 0 { return; }
                }
            } else if jiti_key_kind >= 0 && dv >= 0 && vk(dv) != jiti_key_kind && vk(dv) != V_MVAL {
                act(next_n, -1);
                return;
            }
            for da in jiti_defaults {
                act(act_nodes[da], -1);
                if vio_kind != 0 { return; }
            }
            return;
        }
    }
    act(next_n, -1);
}
fn hook_next_action(a: i64) {
    if a < 0 || a >= act_nodes.len { act(next_n, -1); return; }
    if ghost_next_nodes.len == 0 { act(act_nodes[a], -1); return; }
    let mark = kst.len;
    var i = ghost_next_nodes.len - 1;
    while i >= 0 { kst.push(Cont { n: ghost_next_nodes[i], env: -1, inv: -1 }); i -= 1; }
    act(act_nodes[a], -1);
    kst.resize(mark);
}
fn hook_var_name(v: i64) -> const u8[:] { name_text(var_names[v]) }
fn hook_nvars() -> i64 { nv }
fn hook_user_nvars() -> i64 { user_nv }
fn hook_has_view_or_sym() -> bool { return view_def >= 0 || sym_perms.len > 0 || sym_ord_mode != 0 || sym_use_1wl; }
fn hook_nactions() -> i64 { return act_nodes.len; }
fn hook_action_name(a: i64) -> const u8[:] { return name_text(act_name_ids[a]); }
fn hook_action_weight(a: i64) -> f64 { return if a >= 0 && a < act_weights.len { act_weights[a] } else { 1.0 }; }
fn hook_action_comp(a: i64) -> i64 { return if a >= 0 && a < act_comp.len { act_comp[a] } else { 0 }; }
fn hook_comp_ample(cid: i64) -> bool { return cid >= 0 && cid < comp_ample.len && comp_ample[cid]; }
fn hook_ncomps() -> i64 { return num_act_comps; }

// Temporal properties (live.goose): bits 2c and 2c+1 of property instance c, on the state in cur: "sub" and "mark".
recursive fn hook_sbits_word(w: i64) -> u64 {
    var b: u64 = 0;
    let c0 = w * 32;
    let c1 = min(lps.len, c0 + 32);
    for c in c0..c1 {
        let p = lps[c];
        var sub = false;
        var mark = false;
        if p.kind == 0 { sub = eval_bool(p.pn, p.env); mark = !eval_bool(p.qn, p.env); }
        else if p.kind == 1 { sub = !eval_bool(p.qn, p.env); mark = sub && eval_bool(p.pn, p.env); }
        else if p.kind == 3 { sub = true; }
        else { sub = !eval_bool(p.qn, p.env); }
        let lo = (c - c0) * 2;
        if sub { b |= (1 as u64) << (lo as! u64); }
        if mark { b |= (1 as u64) << ((lo + 1) as! u64); }
    }
    return b;
}
recursive fn hook_sbits() -> u64 { return hook_sbits_word(0); }

recursive fn hook_apbits_word(w: i64) -> u64 {
    var b: u64 = 0;
    let a0 = w * 64;
    let a1 = min(ap_preds.len, a0 + 64);
    for i in a0..a1 {
        if eval_bool(ap_preds[i].node, ap_preds[i].env) {
            b |= (1 as u64) << ((i - a0) as! u64);
        }
    }
    return b;
}
// Bit i: the step cur -> nxt takes the fairness action i AND changes its subscript `v` (`v' # v`).
recursive fn hook_ebits() -> u64 {
    var b: u64 = 0;
    for i in 0..lfs.len {
        let lf = lfs[i];
        var v_changed = false;
        if lf.sub_u >= 0 {
            v_changed = !unchanged_holds(lf.sub_u, lf.env);
        } else {
            let unv = if user_nv > 0 && user_nv <= nv { user_nv } else { nv };
            for v in 0..unv { if nxt[v] != cur[v] { v_changed = true; break; } }
        }
        if lf.kind == 4 {
            if v_changed && !eval_bool(lf.an, lf.env) { b |= (1 as u64) << (i as! u64); }
        } else if v_changed && (eval_bool(lf.an, lf.env) != (lf.kind == 2)) {
            b |= (1 as u64) << (i as! u64);
        }
    }
    return b;
}
fn hook_var_value(v: i64, st: i64[:]) -> i64 { st[v] }
fn hook_rule_name(kind: i64, i: i64) -> const u8[:] {
    var d: i64 = -1;
    if kind == 3 {
        if i >= 0 && i < sometimes_defs.len { d = sometimes_defs[i]; }
    } else if kind == 1 && i >= INIT_PRED {
        if i - INIT_PRED < init_preds.len { d = init_preds[i - INIT_PRED]; }
    } else if i >= 0 && i < defs.len {
        d = i;
    }
    if d < 0 || d >= defs.len { return ""; }
    if defs[d].body >= 0 {
        let ln = nodes[defs[d].body].line & 1048575;
        if ln > 0 { verdict_line = ln; }
    }
    return name_text(defs[d].name);
}

recursive fn hook_sometimes() -> u64 {
    var b: u64 = 0;
    for i in 0..sometimes_defs.len {
        if i < 64 && ((sometimes_hit >> (i as! u64)) & 1) == 0 {
            if eval_bool(defs[sometimes_defs[i]].body, -1) { b |= (1 as u64) << (i as! u64); }
        }
    }
    return b;
}

recursive fn hook_action_constraint() -> bool {
    for d in action_constraints { if !eval_bool(defs[d].body, -1) { return false; } }
    return true;
}

recursive fn hook_postcondition() -> bool {
    if postcondition_def < 0 { return true; }
    return eval_bool(defs[postcondition_def].body, -1);
}

recursive fn hook_inv() -> i64 {
    for d in invariants { if !eval_bool(defs[d].body, -1) { return d; } }
    if cur_index < 0 {   // the initial states only
        for i in 0..init_preds.len { if !eval_bool(defs[init_preds[i]].body, -1) { return INIT_PRED + i; } }
    }
    return -1;
}

recursive fn hook_constraint() -> bool {
    if constraints.len == 0 { return true; }
    sav.clear();
    for v in 0..nv { sav.push(cur[v]); cur[v] = nxt[v]; nxt[v] = -1; }
    cur_ver += 1;
    let save_init = initmode;
    initmode = false;
    var ok = true;
    for d in constraints { if !eval_bool(defs[d].body, -1) { ok = false; break; } }
    initmode = save_init;
    for v in 0..nv { nxt[v] = cur[v]; cur[v] = sav[v]; }
    cur_ver += 1;
    return ok;
}

recursive fn hook_view() -> u64 {
    if view_def < 0 { return 0; }
    sav.clear();
    for v in 0..nv { sav.push(cur[v]); cur[v] = nxt[v]; nxt[v] = -1; }
    cur_ver += 1;
    let save_init = initmode;
    initmode = false;
    let v = eval(defs[view_def].body, -1);
    initmode = save_init;
    for v2 in 0..nv { nxt[v2] = cur[v2]; cur[v2] = sav[v2]; }
    cur_ver += 1;
    return struct_hash(v) | 1;
}

fn hook_sym_fp(st: i64[:]) -> u64 { return sym_fp(st); }

recursive fn hook_alias(row: i64[:]) -> bool {
    if alias_def < 0 { return false; }
    var sv: i64[>..] = [];
    for v in 0..nv { sv.push(cur[v]); cur[v] = row[v]; nxt[v] = -1; }
    cur_ver += 1;
    let save_init = initmode;
    initmode = false;
    let av = eval(defs[alias_def].body, -1);
    initmode = save_init;
    for v in 0..nv { cur[v] = sv[v]; }
    cur_ver += 1;
    print_alias_val(av);
    return true;
}

recursive fn hook_prop() -> i64 {
    for d in props {
        let bn = defs[d].body;
        // [A]_v holds on a step that leaves v unchanged
        if !unchanged_holds(unchanged_info(bn), -1) && !eval_bool(nodes[bn].a, -1) { return d; }
    }
    return -1;
}

// ---------------------------------------------------------------- driver
// Property check of the value layer against bitmasks: random subsets of a
// 12-element universe, built in random order with duplicates.
fn selftest() {
    var seed: u64 = 12345;
    fn rnd() -> u64 { seed = hash_mix(seed + 1); return seed; }
    var elems: i64[>..] = [];
    for i in 0..12 { elems.push(mk_str(str("e", i))); }
    fn set_of(mask: u64) -> i64 {
        let mark = tmp.len;
        for r in 0..30 {                       // random order, with repeats
            let i = (rnd() % 12) as! i64;
            if (mask >> (i as! u64)) & 1 == 1 { tmp.push(elems[i]); }
        }
        for i in 0..12 { if (mask >> (i as! u64)) & 1 == 1 { tmp.push(elems[i]); } }
        return mk_set(mark);
    }
    for t in 0..5000 {
        let ma = rnd() & 4095;
        let mb = rnd() & 4095;
        let a = set_of(ma);
        let b = set_of(mb);
        assert(a == set_of(ma));               // canonical: same set, same id
        assert((a == b) == (ma == mb));
        assert(set_op(a, b, 0) == set_of(ma | mb));
        assert(set_op(a, b, 1) == set_of(ma & mb));
        assert(set_op(a, b, 2) == set_of(ma & ~mb));
        assert(subseteq(a, b) == ((ma & ~mb) == 0));
        for i in 0..12 { assert(set_has(a, elems[i]) == ((ma >> (i as! u64)) & 1 == 1)); }
        assert(vlen(a) == popcount(ma));
    }
    // functions: key order does not matter, EXCEPT-style rebuild is canonical
    let mark = tmp.len;
    tmp.push(elems[3]); tmp.push(mk_int(1));
    tmp.push(elems[1]); tmp.push(mk_int(2));
    let f = mk_fun(mark);
    tmp.push(elems[1]); tmp.push(mk_int(2));
    tmp.push(elems[3]); tmp.push(mk_int(1));
    assert(f == mk_fun(mark));
    assert(fun_at(f, elems[3]) == mk_int(1) && fun_at(f, elems[0]) == -1);
    // Exact seen-set collision immunity: two distinct states forced onto identical 64-bit fp must NOT merge!
    nv = 2;
    slot_bits.clear();
    slot_bits.push(16);
    slot_bits.push(16);
    pack_init();
    sts.clear();
    stab.clear();
    stab_n = 0;
    nstates = 0;
    exact_collisions = 0;
    let s1: i64[] = [1, 2];
    let s2: i64[] = [1, 3];
    let forced_fp: u64 = 0xdeadbeef12345679;
    assert(!exact_probe_or_add(stab, stab_n, forced_fp, s1, nstates));
    pack_push(s1); nstates += 1;
    assert(exact_probe_or_add(stab, stab_n, forced_fp, s1, nstates));       // same state -> hit
    assert(!exact_probe_or_add(stab, stab_n, forced_fp, s2, nstates));      // colliding fp, distinct state -> distinct!
    pack_push(s2); nstates += 1;
    assert(exact_probe_or_add(stab, stab_n, forced_fp, s2, nstates));
    assert(nstates == 2 && exact_collisions >= 1);
    print("selftest ok: ", vh.len, " values, exact collision check passed");
}

fn wire_live_tables() {
    live_checks = lps.len;
    live_words = max(1, (2 * live_checks + 63) / 64);
    live_fair = lfs.len;
    live_naps = ap_preds.len;
    live_ap_words = (live_naps + 63) / 64;
    sometimes_count = sometimes_defs.len;
    sometimes_hit = 0;
    live_kind.clear();
    live_prop_bit.clear();
    for p in lps {
        live_kind.push(p.kind);
        live_prop_bit.push(if p.kind == 3 { (1 as u64) << (p.pn as! u64) } else { 0 });
    }
    live_wf = 0; live_sf = 0; live_forbid = 0; live_act_ev = 0;
    for i in 0..lfs.len {
        let bit = (1 as u64) << (i as! u64);
        if lfs[i].kind == 0 { live_wf |= bit; }
        else if lfs[i].kind == 1 { live_sf |= bit; }
        else if lfs[i].kind == 2 { live_forbid |= bit; }
        else { live_act_ev |= bit; }
    }
    live_cond_props.clear();
    for cp in icond_props {
        let lo, ll = live_add_label(il_labels[cp.label_off..cp.label_off + cp.label_len]);
        live_cond_props.push(LiveCondProp { init_ap: cp.init_ap, bad_bit: (1 as u64) << (cp.bad_bit_idx as! u64), label_off: lo, label_len: ll });
    }
    ltl_nodes.clear();
    for nd in il_nodes { ltl_nodes.push(LtlNode { k: nd.k, a: nd.a, b: nd.b }); }
    live_ctls.clear();
    for c in ic_props {
        let lo, ll = live_add_label(il_labels[c.label_off..c.label_off + c.label_len]);
        live_ctls.push(LiveCtl { kind: c.kind, p_ap: c.p_ap, q_ap: c.q_ap, label_off: lo, label_len: ll });
    }
    live_ltls.clear();
    for l in il_props {
        let lo, ll = live_add_label(il_labels[l.label_off..l.label_off + l.label_len]);
        live_ltls.push(LiveLtl { root: l.root, has_next: l.has_next, label_off: lo, label_len: ll });
    }
    live_spec_ltls.clear();
    for sl in ispec_ltls { live_spec_ltls.push(sl); }
    live_while_plus.clear();
    for wp in iwp_props {
        let lo, ll = live_add_label(il_labels[wp.label_off..wp.label_off + wp.label_len]);
        live_while_plus.push(LiveWhilePlus { f_root: wp.f_root, g_root: wp.g_root, has_next: wp.has_next, label_off: lo, label_len: ll });
    }
    if iee_props.len > 0 { live_force_graph = true; }
    live_probs.clear();
    for pr in ip_props {
        let lo, ll = live_add_label(il_labels[pr.label_off..pr.label_off + pr.label_len]);
        live_probs.push(LiveProb { bound_steps: pr.bound_steps, targ_ap: pr.targ_ap, op: pr.op, threshold: pr.threshold, label_off: lo, label_len: ll });
    }
}

// ---------------------------------------------------------------- Stage 52A-2: M12, M13 (`G_prop`), & `PAC`-Backed `\EE`
// M12: Static soundness gate for `--symmetry-mode=monotonic|ordinal` (shared analyzer in `interp.goose`!).
fn sym_check_m12_static(sym_mode: i64) {
    if sym_mode == 0 { return; }
    var bad_reason = sym_check_m12_reason(sym_mode);
    // P0 M12 soundness: refuse combining `Permutations(V_INT)` with `monotonic`/`ordinal` (`ordinal_val_hash` skips `V_INT` perm lookup!).
    if bad_reason == 0 && sym_perms.len > 0 {
        for p in sym_perms {
            let m = vlen(p) / 2;
            for i in 0..m {
                if vk(velem(p, 2 * i)) == V_INT { bad_reason = 5; break; }
            }
            if bad_reason != 0 { break; }
        }
    }
    if bad_reason != 0 {
        let msg = sym_m12_reason_msg(sym_mode, bad_reason);
        if output_format == 0 { eprint("Error: ", msg, "\n"); }
        emit_verdict_and_exit(false, "tla/symmetry/unsound_mode", msg[..], 2);
    }
    sym_ord_mode = sym_mode;
}

recursive fn sym_collect_consts_rec(n: i64, env: i64, local_depth: i64, out: i64[>..]&, sym_break: bool&) {
    if n < 0 { return; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_CHOOSE || (k == N_BUILTIN && (nd.a == B_TOSTRING || nd.a == B_SORTSEQ || nd.a == B_RANDOMELEM)) {
        sym_break = true;
    }
    if k == N_CONSTV || k == N_NUM { out.push(nd.a); return; }
    if k == N_BOUND {
        if env >= 0 && nd.b >= local_depth { out.push(lookup(nd.b - local_depth, env)); }
        return;
    }
    if k == N_SUBST { sym_collect_consts_rec(nd.a, -1, 0, out, sym_break); return; }
    if k == N_DEF {
        if nd.isk == 1 && !infinite_set(n) { out.push(eval(n, -1)); return; }
        if walk_visit_def(nd.a) { sym_collect_consts_rec(defs[nd.a].body, -1, 0, out, sym_break); }
        return;
    }
    if k == N_APPLY {
        for i in 0..nd.n { sym_collect_consts_rec(kid(n, i), env, local_depth, out, sym_break); }
        if walk_visit_def(nd.a) { sym_collect_consts_rec(defs[nd.a].body, -1, 0, out, sym_break); }
        return;
    }
    if nd.isk == 1 && !infinite_set(n) {
        out.push(eval(n, -1));
        return;
    }
    if k == N_DOTF {
        out.push(nd.b);
        sym_collect_consts_rec(nd.a, env, local_depth, out, sym_break);
        return;
    }
    if k == N_FIELD {
        out.push(nd.a);
        sym_collect_consts_rec(nd.b, env, local_depth, out, sym_break);
        return;
    }
    if k == N_EXISTS || k == N_FORALL || k == N_SETMAP || k == N_FUNC {
        var ld = local_depth;
        for i in 0..nd.n {
            let b = kid(n, i);
            sym_collect_consts_rec(nodes[b].b, env, ld, out, sym_break);
            ld += if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 };
        }
        sym_collect_consts_rec(nd.a, env, ld, out, sym_break);
        return;
    }
    if k == N_SETFILTER || k == N_CHOOSE {
        let b = nd.a;
        if nodes[b].b >= 0 { sym_collect_consts_rec(nodes[b].b, env, local_depth, out, sym_break); }
        let ld = local_depth + (if nodes[b].c == 1 { 1 + nodes[b].n } else { 1 });
        sym_collect_consts_rec(nd.b, env, ld, out, sym_break);
        return;
    }
    if k == N_LAMBDA {
        sym_collect_consts_rec(nd.a, env, local_depth + nd.n, out, sym_break);
        return;
    }
    if k == N_EXCEPT {
        sym_collect_consts_rec(nd.a, env, local_depth, out, sym_break);
        for i in 0..nd.n {
            let ex = kid(n, i);
            for j in 0..nodes[ex].n { sym_collect_consts_rec(kid(ex, j), env, local_depth, out, sym_break); }
            sym_collect_consts_rec(nodes[ex].b, env, local_depth + 1, out, sym_break);
        }
        return;
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { sym_collect_consts_rec(kid(n, i), env, local_depth, out, sym_break); }
    }
    if a_ref(n) { sym_collect_consts_rec(nd.a, env, local_depth, out, sym_break); }
    if b_ref(k) && nd.b >= 0 { sym_collect_consts_rec(nd.b, env, local_depth, out, sym_break); }
    if k == N_IF && nd.c >= 0 { sym_collect_consts_rec(nd.c, env, local_depth, out, sym_break); }
}

// M13: Filters `sym_perms` to the exact Emerson-Sistla stabilizer subgroup `G_prop` and fail-closes
// (in text, JSON, AND SARIF!) whenever fairness actions are not `G_prop`-closed or `\EE` runs under symmetry.
fn sym_apply_gprop_and_check_fairness() {
    if !live_need_graph() { return; }
    if iee_props.len > 0 && (sym_ord_mode != 0 || sym_perms.len > 0 || sym_use_1wl) {
        let msg = "SYMMETRY / ordinal reduction is refused under \\EE refinement (quotient graph collapses visible steps into stuttering).";
        if output_format == 0 { eprint("Error: ", msg, "\n"); }
        emit_verdict_and_exit(false, "tla/symmetry/unsound_liveness", msg, 2);
    }
    if sym_ord_mode != 0 && (live_checks > 0 || live_ctls.len > 0 || live_ltls.len > 0 || live_while_plus.len > 0 || live_probs.len > 0 || live_cond_props.len > 0 || live_fair > 0) {
        let msg = "Symmetry ordinal/monotonic mode is refused under temporal/liveness properties (M13 fail-closed).";
        if output_format == 0 { eprint("Error: ", msg, "\n"); }
        emit_verdict_and_exit(false, "tla/symmetry/unsound_liveness", msg, 2);
    }
    if sym_perms.len == 0 && !sym_use_1wl { return; }
    var prop_consts: i64[>..] = [];
    var prop_break = false;
    for lp in lps {
        if lp.pn >= 0 && lp.kind != 3 { walk_reset(); sym_collect_consts_rec(lp.pn, lp.env, 0, prop_consts, prop_break); }
        if lp.qn >= 0 { walk_reset(); sym_collect_consts_rec(lp.qn, lp.env, 0, prop_consts, prop_break); }
    }
    for ap in ap_preds {
        walk_reset();
        sym_collect_consts_rec(ap.node, ap.env, 0, prop_consts, prop_break);
    }
    // M7/M8 (`lfs.kind >= 3`) belong to checked properties, NOT fairness assumptions — pin them in `G_prop`!
    for lf in lfs {
        if lf.kind >= 3 {
            walk_reset(); sym_collect_consts_rec(lf.an, lf.env, 0, prop_consts, prop_break);
            if lf.sub_node >= 0 { walk_reset(); sym_collect_consts_rec(lf.sub_node, lf.env, 0, prop_consts, prop_break); }
        }
    }
    let _ = sym_filter_stabilizer(prop_consts[..]);
    if sym_perms.len == 0 && !sym_use_1wl { return; } // Reduced cleanly to exact search (`G_prop = {id}`)!
    if prop_break {
        let msg = "SYMMETRY reduction refused (M13): temporal property uses symmetry-breaking operator (CHOOSE/ToString/SortSeq).";
        if output_format == 0 { eprint("Error: ", msg, "\n"); }
        emit_verdict_and_exit(false, "tla/symmetry/unsound_liveness", msg, 2);
    }
    var fair_consts: i64[>..] = [];
    var fair_break = false;
    for lf in lfs {
        if lf.kind <= 2 {
            walk_reset(); sym_collect_consts_rec(lf.an, lf.env, 0, fair_consts, fair_break);
            if lf.sub_node >= 0 { walk_reset(); sym_collect_consts_rec(lf.sub_node, lf.env, 0, fair_consts, fair_break); }
        }
    }
    if fair_break || !sym_is_closed_for_vals(fair_consts[..]) {
        let msg = "SYMMETRY reduction refused (M13): fairness actions are not closed under G_prop stabilizer.";
        if output_format == 0 { eprint("Error: ", msg, "\n"); }
        emit_verdict_and_exit(false, "tla/symmetry/unsound_liveness", msg, 2);
    }
}

var ee_def_old: i64[>..] = [];
var ee_def_new: i64[>..] = [];

// Clone an AST under `\EE h : Spec`, expanding any 0-arg `N_DEF` or cloning any parameterized `N_APPLY`
// whose body references a hidden variable's concrete slot (`old_slots`) or unresolved name (`h_names`)
// and remapping to `new_slots` so inline, named, AND parameterized `\EE` helpers bind cleanly!
recursive fn ee_rebind_ast(n: i64, old_slots: const i64[:], h_names: const i64[:], new_slots: const i64[:], depth: i64 = 24) -> i64 {
    if n < 0 { return n; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_VAR {
        for i in 0..old_slots.len {
            if old_slots[i] >= 0 && nd.a == old_slots[i] {
                return node(N_VAR, new_slots[i], 0, nd.line);
            }
        }
        return clone(n);
    }
    if k == N_NAME {
        for i in 0..h_names.len {
            if nd.a == h_names[i] {
                return node(N_VAR, new_slots[i], 0, nd.line);
            }
        }
        return clone(n);
    }
    if k == N_DEF && defs[nd.a].np == 0 && !defs[nd.a].is_rec && depth > 0 {
        let rm = vm_or(read_mask(defs[nd.a].body), prime_mask(defs[nd.a].body));
        var needs = false;
        for os in old_slots { if os >= 0 && vm_has(rm, os) { needs = true; break; } }
        if !needs {
            for hn in h_names { if ast_mentions_name(defs[nd.a].body, hn) { needs = true; break; } }
        }
        if needs { return ee_rebind_ast(defs[nd.a].body, old_slots, h_names, new_slots, depth - 1); }
        return clone(n);
    }
    if k == N_APPLY && !defs[nd.a].is_rec && depth > 0 {
        let rm = vm_or(read_mask(defs[nd.a].body), prime_mask(defs[nd.a].body));
        var needs = false;
        for os in old_slots { if os >= 0 && vm_has(rm, os) { needs = true; break; } }
        if !needs {
            for hn in h_names { if ast_mentions_name(defs[nd.a].body, hn) { needs = true; break; } }
        }
        var target_def: i64 = nd.a;
        if needs {
            var found: i64 = -1;
            for j in 0..ee_def_old.len { if ee_def_old[j] == nd.a { found = ee_def_new[j]; break; } }
            if found >= 0 {
                target_def = found;
            } else {
                let nb = ee_rebind_ast(defs[nd.a].body, old_slots, h_names, new_slots, depth - 1);
                var dc = defs[nd.a];
                dc.body = nb;
                target_def = defs.len;
                defs.push(dc);
                ee_def_old.push(nd.a);
                ee_def_new.push(target_def);
            }
        }
        let mark = pstk.len;
        for i in 0..nd.n { pstk.push(ee_rebind_ast(kid(n, i), old_slots, h_names, new_slots, depth)); }
        return node_kids(N_APPLY, target_def, mark, nd.line);
    }
    if k == N_SUBST { return ee_rebind_ast(nd.a, old_slots, h_names, new_slots, depth - 1); }
    let mark = pstk.len;
    if !node_raw_kids(n) {
        for i in 0..nd.n { pstk.push(ee_rebind_ast(kid(n, i), old_slots, h_names, new_slots, depth)); }
    } else {
        for i in 0..nd.n { pstk.push(kid(n, i)); }
    }
    let r = node_kids(k, if a_ref(n) { ee_rebind_ast(nd.a, old_slots, h_names, new_slots, depth) } else { nd.a }, mark, nd.line);
    nodes[r].b = (if b_ref(k) && nd.b >= 0 { ee_rebind_ast(nd.b, old_slots, h_names, new_slots, depth) } else { nd.b }) as! i32;
    nodes[r].c = (if k == N_IF && nd.c >= 0 { ee_rebind_ast(nd.c, old_slots, h_names, new_slots, depth) } else { nd.c }) as! i32;
    return r;
}

recursive fn ee_unpack_spec(n: i64, abs_inits: i64[>..]&, abs_nexts: i64[>..]&, extra_hvars: i64[>..]&, has_live: bool&, depth: i64 = 32) {
    if n < 0 || depth <= 0 { has_live = true; return; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_EE {
        for i in 0..nd.n { extra_hvars.push(kid(n, i)); }
        ee_unpack_spec(nd.a, abs_inits, abs_nexts, extra_hvars, has_live, depth - 1);
        return;
    }
    if k == N_AND {
        for i in 0..nd.n { ee_unpack_spec(kid(n, i), abs_inits, abs_nexts, extra_hvars, has_live, depth - 1); }
        return;
    }
    if k == N_SUBST {
        ee_unpack_spec(nd.a, abs_inits, abs_nexts, extra_hvars, has_live, depth - 1);
        return;
    }
    if k == N_DEF && defs[nd.a].np == 0 {
        ee_unpack_spec(defs[nd.a].body, abs_inits, abs_nexts, extra_hvars, has_live, depth - 1);
        return;
    }
    if k == N_BOXACT && nd.c == 0 {
        abs_nexts.push(n);
        return;
    }
    if !has_temporal(n) && !vm_any(prime_mask(n)) {
        abs_inits.push(n);
        return;
    }
    // Any WF/SF/<>/~>/-+-> inside `\EE` triggers fail-closed liveness refusal (`reason_code = 3`)!
    has_live = true;
}

fn ee_proj_val(row: const i64[:], vars_idx: const i64[:]) -> i64 {
    if vars_idx.len == 0 { return 0; }
    if vars_idx.len == 1 { return row[vars_idx[0]]; }
    let mark = tmp.len;
    for i in 0..vars_idx.len { tmp.push(mk_int(i + 1)); tmp.push(row[vars_idx[i]]); }
    return mk_fun(mark);
}

fn run_ee_props() {
    if iee_props.len == 0 { return; }
    live_build();
    let conc_nv = nv;
    let c_n = nstates;
    var c_inits: i64[>..] = [];
    for s in 0..n_init { c_inits.push(s); }
    var c_dst: i64[>..] = [];
    c_dst.resize(g_dst.len, 0);
    for e in 0..g_dst.len { c_dst[e] = g_dst[e]; }

    var urow: u32[>..] = [];
    var row_i64: i64[>..] = [];
    row_i64.resize(conc_nv, -1);

    for ep in iee_props {
        let lbl = il_labels[ep.label_off..ep.label_off + ep.label_len];
        var h_slots: i64[>..] = [];
        for hi in 0..ep.hn { h_slots.push(iee_hvars[ep.h0 + hi]); }
        var abs_inits: i64[>..] = [];
        var abs_nexts: i64[>..] = [];
        var extra_hvars: i64[>..] = [];
        var has_live = false;
        // Collect all hidden slots (outer + nested \EE) and rebind N_DEF hidden-var references before unpacking!
        ee_unpack_spec(ep.body, abs_inits, abs_nexts, extra_hvars, has_live);
        for eh in extra_hvars { h_slots.push(eh); }
        var old_slots: i64[>..] = [];
        var h_names: i64[>..] = [];
        for hs in h_slots {
            let hidx = hs - conc_nv;
            let hnm = if hidx >= 0 && hidx < ee_hidden_names.len { ee_hidden_names[hidx] } else { -1 };
            h_names.push(hnm);
            var os: i64 = -1;
            if hnm >= 0 {
                for v, vi in var_names { if v == hnm { os = vi; break; } }
            }
            old_slots.push(os);
        }
        ee_def_old.clear();
        ee_def_new.clear();
        let body_rebound = ee_rebind_ast(ep.body, old_slots[..], h_names[..], h_slots[..]);
        abs_inits.clear();
        abs_nexts.clear();
        extra_hvars.clear();
        has_live = false;
        ee_unpack_spec(body_rebound, abs_inits, abs_nexts, extra_hvars, has_live);
        if has_live {
            let msg = str("\\EE property ", lbl, " refused (reason_code=3): liveness/temporal operators inside \\EE are fail-closed.");
            if output_format == 0 { eprint("Error: ", msg, "\n"); }
            emit_verdict_and_exit(false, "tla/ee/liveness_refused", msg, 2);
            return;
        }
        if abs_inits.len == 0 {
            let msg = str("\\EE property ", lbl, " refused: abstract specification requires an Init predicate.");
            if output_format == 0 { eprint("Error: ", msg, "\n"); }
            emit_verdict_and_exit(false, "tla/ee/missing_init", msg, 2);
            return;
        }
        if abs_nexts.len != 1 {
            let msg = str("\\EE property ", lbl, " refused: abstract specification requires exactly one [][Next]_v action conjunct.");
            if output_format == 0 { eprint("Error: ", msg, "\n"); }
            emit_verdict_and_exit(false, "tla/ee/unsupported_next", msg, 2);
            return;
        }
        // Visible vars = concrete vars referenced by `body_rebound`; abs_vars = vis_vars ++ h_slots.
        let used = vm_or(read_mask(body_rebound), prime_mask(body_rebound));
        var vis_vars: i64[>..] = [];
        for v in 0..conc_nv { if vm_has(used, v) { vis_vars.push(v); } }
        var abs_vars: i64[>..] = [];
        for v in vis_vars { abs_vars.push(v); }
        for hs in h_slots { abs_vars.push(hs); }
        // Verify `[][NextA]_sub` subscript covers all `abs_vars` (so stuttering never leaves hidden vars unconstrained!).
        let sub_rm = read_mask(nodes[abs_nexts[0]].b);
        for v in abs_vars {
            if !vm_has(sub_rm, v) {
                let msg = str("\\EE property ", lbl, " refused: [][Next]_sub subscript omits variable ", var_slot_name(v), ".");
                if output_format == 0 { eprint("Error: ", msg, "\n"); }
                emit_verdict_and_exit(false, "tla/ee/incomplete_subscript", msg, 2);
                return;
            }
        }

        // Build concrete visible projections `c_proj[0..c_n]`.
        var c_proj: i64[>..] = [];
        c_proj.resize(c_n, 0);
        for s in 0..c_n {
            urow.clear();
            unpack_into(s, 1, urow);
            for v in 0..conc_nv { row_i64[v] = urow[v]; }
            c_proj[s] = ee_proj_val(row_i64[..], vis_vars[..]);
        }

        // Abstract BFS over `abs_vars` using `act()` + `tc_collect_mode = true`.
        let total_nv = conc_nv + ee_hidden_count;
        nv = total_nv;
        while cur.len < total_nv { cur.push(-1); nxt.push(-1); }

        var a_tups: i64[>..] = []; // canonical tuple value ID for each abstract state `a_id`
        var a_vis: i64[>..] = [];
        var a_inits: i64[>..] = [];
        var a_off: i64[>..] = [];
        var a_dst: i64[>..] = [];
        var a_ht_cap: i64 = 256;
        var a_ht_k: i64[>..] = []; a_ht_k.resize(a_ht_cap, -1);
        var a_ht_v: i64[>..] = []; a_ht_v.resize(a_ht_cap, -1);

        fn abs_intern(tup_v: i64, vis_v: i64) -> i64 {
            if (a_tups.len + 1) * 10 >= a_ht_cap * 7 {
                a_ht_cap *= 2;
                a_ht_k.clear(); a_ht_k.resize(a_ht_cap, -1);
                a_ht_v.clear(); a_ht_v.resize(a_ht_cap, -1);
                let mask = (a_ht_cap - 1) as! u64;
                for i in 0..a_tups.len {
                    var p = (hash_mix(a_tups[i] as! u64) & mask) as! i64;
                    while a_ht_k[p] >= 0 { p = (((p + 1) as! u64) & mask) as! i64; }
                    a_ht_k[p] = a_tups[i];
                    a_ht_v[p] = i;
                }
            }
            let mask = (a_ht_cap - 1) as! u64;
            var p = (hash_mix(tup_v as! u64) & mask) as! i64;
            while a_ht_k[p] >= 0 {
                if a_ht_k[p] == tup_v { return a_ht_v[p]; }
                p = (((p + 1) as! u64) & mask) as! i64;
            }
            let id = a_tups.len;
            a_ht_k[p] = tup_v;
            a_ht_v[p] = id;
            a_tups.push(tup_v);
            a_vis.push(vis_v);
            return id;
        }

        // Collect abstract initial states (Kahn-ordered so `x = h /\ h = 0` works in any order!).
        {
            let b0 = tc_buf.len;
            let save_base = kbase; let save_tc = tc_collect_mode; let save_en = enabled_mode;
            let save_init = initmode;
            kbase = kst.len; tc_collect_mode = true; enabled_mode = false; initmode = true;
            for v in 0..total_nv { cur[v] = -1; nxt[v] = -1; }
            var ord: i64[>..] = [];
            let reord = kahn_order_nodes(abs_inits[..], ord);
            if reord {
                var ii = ord.len - 1;
                while ii >= 1 { kst.push(Cont { n: abs_inits[ord[ii]], env: ep.env, inv: -1 }); ii -= 1; }
                act(abs_inits[ord[0]], ep.env);
            } else {
                var ii = abs_inits.len - 1;
                while ii >= 1 { kst.push(Cont { n: abs_inits[ii], env: ep.env, inv: -1 }); ii -= 1; }
                act(abs_inits[0], ep.env);
            }
            kst.resize(kbase);
            tc_collect_mode = save_tc; enabled_mode = save_en; kbase = save_base; initmode = save_init;
            var bi = b0;
            while bi + total_nv <= tc_buf.len {
                var ok_all = true;
                let mark = tmp.len;
                for i in 0..abs_vars.len {
                    let vv = tc_buf[bi + abs_vars[i]];
                    if vv < 0 { ok_all = false; break; }
                    tmp.push(mk_int(i + 1));
                    tmp.push(vv);
                }
                if !ok_all {
                    tmp.resize(mark);
                    nv = conc_nv;
                    tc_buf.resize(b0);
                    let msg = str("\\EE property ", lbl, " abstract Init leaves a variable unassigned.");
                    if output_format == 0 { eprint("Error: ", msg, "\n"); }
                    emit_verdict_and_exit(false, "tla/ee/unassigned_init", msg, 2);
                    return;
                }
                let atup = mk_fun(mark);
                let avis = ee_proj_val(tc_buf[bi..bi + total_nv], vis_vars[..]);
                let aid = abs_intern(atup, avis);
                var dup_i = false;
                for x in a_inits { if x == aid { dup_i = true; break; } }
                if !dup_i { a_inits.push(aid); }
                bi += total_nv;
            }
            tc_buf.resize(b0);
        }

        // Abstract BFS over `[][NextA]_sub` transitions (capped at 1,000,000 abstract states).
        var ah: i64 = 0;
        while ah < a_tups.len {
            a_off.push(a_dst.len);
            let atup = a_tups[ah];
            for v in 0..total_nv { cur[v] = -1; nxt[v] = -1; }
            for i in 0..abs_vars.len {
                cur[abs_vars[i]] = fun_at(atup, mk_int(i + 1));
            }
            cur_ver += 1;
            let b0 = tc_buf.len;
            let save_base = kbase; let save_tc = tc_collect_mode; let save_en = enabled_mode;
            let save_init = initmode;
            kbase = kst.len; tc_collect_mode = true; enabled_mode = false; initmode = false;
            act(nodes[abs_nexts[0]].a, ep.env);
            kst.resize(kbase);
            tc_collect_mode = save_tc; enabled_mode = save_en; kbase = save_base; initmode = save_init;
            let e_start = a_dst.len;
            var bi = b0;
            while bi + total_nv <= tc_buf.len {
                var ok_all = true;
                let mark = tmp.len;
                for i in 0..abs_vars.len {
                    let vv = tc_buf[bi + abs_vars[i]];
                    if vv < 0 { ok_all = false; break; }
                    tmp.push(mk_int(i + 1));
                    tmp.push(vv);
                }
                if !ok_all {
                    tmp.resize(mark);
                    nv = conc_nv;
                    tc_buf.resize(b0);
                    let msg = str("\\EE property ", lbl, " abstract Next leaves a variable unassigned.");
                    if output_format == 0 { eprint("Error: ", msg, "\n"); }
                    emit_verdict_and_exit(false, "tla/ee/unassigned_next", msg, 2);
                    return;
                }
                let atup2 = mk_fun(mark);
                let avis2 = ee_proj_val(tc_buf[bi..bi + total_nv], vis_vars[..]);
                let aid2 = abs_intern(atup2, avis2);
                var dup_e = false;
                for ei in e_start..a_dst.len { if a_dst[ei] == aid2 { dup_e = true; break; } }
                if !dup_e { a_dst.push(aid2); }
                if a_tups.len > 1000000 {
                    nv = conc_nv;
                    tc_buf.resize(b0);
                    emit_verdict_and_exit(false, "tla/ee/state_limit", "\\EE abstract state space exceeded 1,000,000 states.", 2);
                    return;
                }
                bi += total_nv;
            }
            tc_buf.resize(b0);
            ah += 1;
        }
        a_off.push(a_dst.len);
        nv = conc_nv;

        let res = ee_pac::check_ee_safety_refinement(
            c_n, c_inits[..], g_off[..], c_dst[..], c_proj[..],
            a_tups.len, a_inits[..], a_off[..], a_dst[..], a_vis[..], false
        );
        if !res.refined {
            let rule: const u8[:] = if res.reason_code == 1 { "tla/ee/init_no_witness" }
                                    else if res.reason_code == 2 { "tla/ee/step_no_witness" }
                                    else if res.reason_code == 3 { "tla/ee/liveness_refused" }
                                    else { "tla/ee/error" };
            let msg = if res.reason_code == 1 {
                str("\\EE property ", lbl, " violated: concrete initial state ", res.bad_conc_state, " has no hidden witness.")
            } else if res.reason_code == 2 {
                str("\\EE property ", lbl, " violated: concrete step ", res.bad_conc_state, " -> ", res.bad_conc_next, " has no hidden witness.")
            } else {
                str("\\EE property ", lbl, " failed (reason_code=", res.reason_code, ").")
            };
            if output_format == 0 {
                print("Error: ", msg);
                if res.bad_conc_state >= 0 && res.bad_conc_state < c_n { print("State 1:"); print_state(res.bad_conc_state); }
                if res.bad_conc_next >= 0 && res.bad_conc_next < c_n { print("State 2:"); print_state(res.bad_conc_next); }
            }
            emit_verdict_and_exit(false, rule, msg, if res.reason_code <= 2 { 12 } else { 2 });
            return;
        }
    }
}

fn parse_sym_mode(sm: const u8[:]) -> i64 {
    if sm == "full" { return 0; }
    if sm == "monotonic" { return 1; }
    if sm == "ordinal" { return 2; }
    print("unknown --symmetry-mode value: ", sm, " (expected full, monotonic, or ordinal)");
    exit(2);
    return 0;
}

fn parse_format_arg(s: const u8[:]) -> i64 {
    if s == "json" { return 1; }
    if s == "sarif" { return 2; }
    if s == "text" { return 0; }
    print("--format must be text, json, or sarif");
    exit(2);
}

fn tlc_main_argv(av: u8[:][:]) {
    tool_name_buf.clear();
    tool_name_buf.append("tlc");
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    if av.len == 2 && av[1] == "--selftest" { selftest(); run_parser_selftest(); return; }
    if av.len == 2 && av[1] == "--parser-selftest" { run_parser_selftest(); return; }
    if av.len >= 2 && (av[1] == "-h" || av[1] == "--help") {
        print("usage: tlc [options] Spec.tla [Spec.cfg] [libdir ...]");
        print("  --workers N|auto       Parallel BFS workers");
        print("  --exact                Exact state comparison (0 hash-collision risk)");
        print("  --por                  Partial-order reduction");
        print("  --no-deadlock          Disable deadlock checking");
        print("  --coverage             Report action coverage (exit 0)");
        print("  --check-coverage       Fail (exit 12) if any action never fires");
        print("  --check-machine-closed Abadi-Lamport machine-closed fairness check");
        print("  --symmetry-mode M      full | monotonic | ordinal (M12 static soundness gate)");
        print("  --auto-symmetry        Zero-annotation TLX auto-symmetry & 1-WL orbit canon");
        print("  --mode M               bfs | hunt | qd-hunt");
        print("  --max-states N         State budget cap (INCONCLUSIVE exit 13)");
        print("  --format F             text | json | sarif");
        print("  --trace file.jsonl     Validate execution trace against Spec.tla");
        print("  --dump-graph dot|mermaid  Dump state graph (with action edge labels)");
        print("  --audit-json           Emit fast static+BFS audit JSON");
        print("  --selftest             Run built-in engine & parser self-tests");
        return;
    }
    // --ast Name: also print the resolved node tree of definition Name
    var a0: i64 = 1;
    var ast_arg: i64 = -1;
    var trace_arg: i64 = -1;
    var workers: i64 = 0;
    var do_sim = false;
    var sim_seed: u64 = 42;
    var sim_depth: i64 = 100;
    var sim_traces: i64 = 1000;
    var cli_no_deadlock = false;
    var eval_expr_arg: i64 = -1;
    var state_json_arg: i64 = -1;
    var stdin_jsonl = false;
    var step_state_arg: i64 = -1;
    var blame_inv_arg: i64 = -1;
    var reach_pred_arg: i64 = -1;
    var dump_graph_arg: i64 = -1;
    var audit_json_mode = false;
    var init_core_mode = false;
    var list_mutants_mode = false;
    var list_mutants_all_mode = false;
    var mutant_id: i64 = -1;
    var mutant_batch_csv: u8[>..] = [];
    var load_sts_path: u8[>..] = [];
    var probe_mutant_id: i64 = -1;
    var probe_mutant_batch_csv: u8[>..] = [];
    var skeleton_json_mode = false;
    var infer_types_mode = false;
    var emit_typeok_mode = false;
    var emit_apalache_types_mode = false;
    var session_stdio_mode = false;
    var sym_mode: i64 = 0; // 0=full, 1=monotonic (M12), 2=ordinal (M12)
    var auto_sym_mode = false; // 53C-TLA-AUTO-SYM: zero-annotation TLX auto-symmetry & 1-WL orbit canon
    var partial_retain_var: u8[>..] = [];
    loop {
        if av.len > a0 + 1 && av[a0] == "--ast" { ast_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--trace" { trace_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 && av[a0] == "--trace-coverage" { trace_coverage_mode = true; a0 += 1; continue; }
        if av.len > a0 + 1 && av[a0] == "--trace-max-stutter" {
            let ms, ok = parse_int(av[a0 + 1]);
            if !ok || ms < 1 { print("--trace-max-stutter takes a positive integer"); exit(2); }
            trace_max_stutter = ms;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--emit-test" { emit_test_path.clear(); emit_test_path.append(av[a0 + 1]); a0 += 2; continue; }
        if av.len > a0 && (av[a0] == "--no-deadlock" || av[a0] == "-deadlock") { cli_no_deadlock = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--int32" { tla_int32 = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--exact" { exact_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--por" { por_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--coverage" { coverage_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--check-coverage" { coverage_mode = true; check_coverage = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--unfair" { override_unfair = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--audit-json" { audit_json_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--init-core" { init_core_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--list-mutants" { list_mutants_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--list-mutants-all" { list_mutants_all_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--skeleton-json" { skeleton_json_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--infer-types" { infer_types_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--emit-typeok" { infer_types_mode = true; emit_typeok_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--emit-apalache-types" { infer_types_mode = true; emit_apalache_types_mode = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--check-machine-closed" { live_check_mc = true; a0 += 1; continue; }
        if av.len > a0 && av[a0] == "--auto-symmetry" { auto_sym_mode = true; a0 += 1; continue; }
        if av.len > a0 && starts_with(av[a0], "--symmetry-mode=") {
            sym_mode = parse_sym_mode(av[a0][16..]);
            a0 += 1;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--symmetry-mode" {
            sym_mode = parse_sym_mode(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 && av[a0] == "--session-stdio" { session_stdio_mode = true; a0 += 1; continue; }
        if av.len > a0 + 1 && av[a0] == "--mutant-batch" {
            mutant_batch_csv.clear();
            mutant_batch_csv.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--probe-mutant-batch" {
            probe_mutant_batch_csv.clear();
            probe_mutant_batch_csv.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--mutant-id" {
            let mid, ok = parse_int(av[a0 + 1]);
            if !ok || mid < 0 { print("--mutant-id takes a non-negative integer"); exit(2); }
            mutant_id = mid;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--save-sts" {
            save_sts_path.clear();
            save_sts_path.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--load-sts" {
            load_sts_path.clear();
            load_sts_path.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--probe-mutant" {
            let pid_m, ok = parse_int(av[a0 + 1]);
            if !ok || pid_m < 0 { print("--probe-mutant takes a non-negative integer"); exit(2); }
            probe_mutant_id = pid_m;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--partial-retain-var" {
            partial_retain_var.clear();
            partial_retain_var.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 && starts_with(av[a0], "--mode=") {
            let mv = av[a0][7..];
            if mv == "hunt" { hunt_mode = true; qd_hunt_mode = false; }
            else if mv == "qd-hunt" { hunt_mode = true; qd_hunt_mode = true; }
            else if mv == "bfs" { hunt_mode = false; qd_hunt_mode = false; }
            else { print("unknown --mode value: ", mv, " (expected bfs, hunt, or qd-hunt)"); exit(2); }
            a0 += 1;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--mode" {
            let mv = av[a0 + 1];
            if mv == "hunt" { hunt_mode = true; qd_hunt_mode = false; }
            else if mv == "qd-hunt" { hunt_mode = true; qd_hunt_mode = true; }
            else if mv == "bfs" { hunt_mode = false; qd_hunt_mode = false; }
            else { print("unknown --mode value: ", mv, " (expected bfs, hunt, or qd-hunt)"); exit(2); }
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--beam-width" {
            let bw, ok = parse_int(av[a0 + 1]);
            if !ok || bw <= 0 { print("--beam-width takes a positive integer"); exit(2); }
            hunt_beam_width = bw;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--max-states" {
            let ms, ok = parse_int(av[a0 + 1]);
            if !ok || ms <= 0 { print("--max-states takes a positive integer"); exit(2); }
            max_states_limit = ms;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--override" {
            if cli_overrides.len > 0 { cli_overrides.push('\n'); }
            cli_overrides.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--lib" {
            if libs_text.len > 0 { libs_text.push('\n'); }
            libs_text.append(av[a0 + 1]);
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--eval-expr" { eval_expr_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--state" { state_json_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 && av[a0] == "--stdin-jsonl" { stdin_jsonl = true; a0 += 1; continue; }
        if av.len > a0 + 1 && av[a0] == "--step-state" { step_state_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--blame-inv" { blame_inv_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--reach-pred" { reach_pred_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--dump-graph" { dump_graph_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--format" { output_format = parse_format_arg(av[a0 + 1]); a0 += 2; continue; }
        if av.len > a0 && starts_with(av[a0], "--format=") { output_format = parse_format_arg(av[a0][9..]); a0 += 1; continue; }
        if av.len > a0 && (av[a0] == "--simulate" || av[a0] == "-simulate") { do_sim = true; a0 += 1; continue; }
        if av.len > a0 + 1 && (av[a0] == "--seed" || av[a0] == "-seed") {
            let sd, ok = parse_int(av[a0 + 1]);
            if !ok { print("--seed takes an integer"); exit(2); }
            sim_seed = sd as! u64;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && (av[a0] == "--depth" || av[a0] == "-depth") {
            let dp, ok = parse_int(av[a0 + 1]);
            if !ok || dp <= 0 { print("--depth takes a positive integer"); exit(2); }
            sim_depth = dp;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && av[a0] == "--traces" {
            let tr, ok = parse_int(av[a0 + 1]);
            if !ok || tr <= 0 { print("--traces takes a positive integer"); exit(2); }
            sim_traces = tr;
            a0 += 2;
            continue;
        }
        if av.len > a0 + 1 && (av[a0] == "--workers" || av[a0] == "-workers" || av[a0] == "-w") {
            if av[a0 + 1] == "auto" {
                let ht = hardware_threads();
                workers = if ht > 1 { ht } else { 1 };
            } else {
                let w, ok = parse_int(av[a0 + 1]);
                if !ok || w < 0 { print("--workers takes a count"); exit(2); }
                workers = w;
            }
            a0 += 2;
            continue;
        }
        if av.len > a0 && (av[a0] == "-h" || av[a0] == "--help") {
            print("usage: tlc [options] Spec.tla [Spec.cfg] [libdir ...]");
            return;
        }
        if av.len > a0 && av[a0].len > 0 && av[a0][0] == '-' {
            eprint("tlc: unknown option '", av[a0], "' (use --help)\n");
            exit(2);
        }
        break;
    }
    if trace_arg > 0 {
        if av.len < a0 + 1 { print("usage: tlc --trace file.jsonl Spec.tla [Spec.cfg] [libdir ...]"); exit(2); }
        spec_label_buf.clear(); spec_label_buf.append(av[a0]);
        var cfg_path: u8[>..] = [];
        var lib_from = a0 + 1;
        if av.len >= a0 + 2 && av[a0 + 1].len >= 4 && av[a0 + 1][av[a0 + 1].len - 4..] == ".cfg" {
            cfg_path.append(av[a0 + 1]);
            lib_from = a0 + 2;
        } else {
            let sp = av[a0];
            if sp.len >= 4 && sp[sp.len - 4..] == ".tla" {
                var guess: u8[>..] = [];
                guess.append(sp[..sp.len - 4]);
                guess.append(".cfg");
                if file_exists(guess) { cfg_path.append(guess); }
            }
        }
        for i in lib_from..av.len {
        if av[i].len > 0 && av[i][0] == '-' {
            eprint("tlc: unknown option '", av[i], "' (use --help)\n");
            exit(2);
        }
        if libs_text.len > 0 { libs_text.push('\n'); }
        libs_text.append(av[i]);
    }
        load_model(av[a0], cfg_path);
        validate_trace_v2(av[trace_arg]);
        return;
    }
    if av.len < a0 + 1 { print("usage: tlc [--exact] [--por] [--coverage] [--format=text|json|sarif] [--ast Name] [--workers N] [--trace file.jsonl] Spec.tla [Spec.cfg] [libdir ...] | tlc --selftest"); exit(2); }
    spec_label_buf.clear(); spec_label_buf.append(av[a0]);
    var cfg_path: u8[>..] = [];
    var lib_from = a0 + 1;
    if av.len >= a0 + 2 && av[a0 + 1].len >= 4 && av[a0 + 1][av[a0 + 1].len - 4..] == ".cfg" {
        cfg_path.append(av[a0 + 1]);
        lib_from = a0 + 2;
    } else {
        let sp = av[a0];
        if sp.len >= 4 && sp[sp.len - 4..] == ".tla" {
            var guess: u8[>..] = [];
            guess.append(sp[..sp.len - 4]);
            guess.append(".cfg");
            if file_exists(guess) { cfg_path.append(guess); }
        }
    }
    let t_start = clock();
    for i in lib_from..av.len {
        if av[i].len > 0 && av[i][0] == '-' {
            eprint("tlc: unknown option '", av[i], "' (use --help)\n");
            exit(2);
        }
        if libs_text.len > 0 { libs_text.push('\n'); }
        libs_text.append(av[i]);
    }
    load_model(av[a0], cfg_path);
    if cli_no_deadlock { check_deadlock = false; }
    sym_perms.clear();
    if symmetry_def >= 0 {
        let ps = eval(defs[symmetry_def].body, -1);
        if vk(ps) != V_SET { fail(nodes[defs[symmetry_def].body].line, "SYMMETRY must evaluate to a set of permutations"); }
        for i in 0..vlen(ps) {
            let p = velem(ps, i);
            if vk(p) != V_FUN { fail(nodes[defs[symmetry_def].body].line, "SYMMETRY element is not a function"); }
        }
        let err = sym_load(ps);
        if err.len > 0 { fail(nodes[defs[symmetry_def].body].line, err); }
    }
    accept_spec_ltl = live_check_mc;
    load_temporal();
    wire_live_tables();
    // `53C-TLA-AUTO-SYM`: Zero-annotation TLX auto-symmetry discovery (S_N model values, equality-only int sets,
    // cyclic Z_N rings, product groups, + M13 liveness stabilizer G_prop!) with 1-WL canonicalization for |G| > 24.
    if auto_sym_mode && symmetry_def < 0 && sym_perms.len == 0 && !sym_use_1wl {
        var adefs: i64[>..] = [];
        var avals: i64[>..] = [];
        var akinds: i64[>..] = [];
        discover_auto_symmetry(adefs, avals, akinds);
        if avals.len > 0 {
            // Collect any constants pinned by temporal/liveness properties or fairness (M13 G_prop stabilizer!).
            var pinned: i64[>..] = [];
            var lbreak = false;
            if live_need_graph() {
                for p in lps {
                    if p.pn >= 0 && p.kind != 3 { walk_reset(); sym_collect_consts_rec(p.pn, p.env, 0, pinned, lbreak); }
                    if p.qn >= 0 { walk_reset(); sym_collect_consts_rec(p.qn, p.env, 0, pinned, lbreak); }
                }
                for ap in ap_preds { walk_reset(); sym_collect_consts_rec(ap.node, ap.env, 0, pinned, lbreak); }
                for lf in lfs {
                    walk_reset(); sym_collect_consts_rec(lf.an, lf.env, 0, pinned, lbreak);
                    if lf.sub_node >= 0 { walk_reset(); sym_collect_consts_rec(lf.sub_node, lf.env, 0, pinned, lbreak); }
                }
            }
            if !lbreak {
                var total_ord: i64 = 1;
                var has_cyclic = false;
                var gflat: i64[>..] = [];
                var goff: i64[>..] = [];
                goff.push(0);
                let perm_sets_m = tmp.len;
                for gi in 0..avals.len {
                    let s = avals[gi];
                    let kd = akinds[gi];
                    if kd == 2 {
                        // Cyclic Z_N ring: if any atom is pinned under liveness, only identity fixes it -> skip ring!
                        var ring_pinned = false;
                        for pi in 0..vlen(s) {
                            let a = velem(s, pi);
                            for pv in pinned { if pv != s && val_mentions_atom(pv, a) { ring_pinned = true; break; } }
                            if ring_pinned { break; }
                        }
                        if ring_pinned { continue; }
                        has_cyclic = true;
                        let rn = vlen(s);
                        if total_ord <= 4096 { total_ord *= rn; }
                        for rot in 0..rn {
                            let fm = tmp.len;
                            for j in 0..rn {
                                tmp.push(mk_int(j));
                                tmp.push(mk_int((j + rot) % rn));
                            }
                            tmp.push(mk_fun(fm));
                        }
                    } else {
                        // Full S_N (stabilizer of `pinned` in S_N is exact S_{N - |pinned|} on unpinned atoms!).
                        var free_a: i64[>..] = [];
                        for ei in 0..vlen(s) {
                            let a = velem(s, ei);
                            var is_p = false;
                            for pv in pinned { if pv != s && val_mentions_atom(pv, a) { is_p = true; break; } }
                            if !is_p { free_a.push(a); }
                        }
                        if free_a.len < 2 { continue; }
                        for a in free_a { gflat.push(a); }
                        goff.push(gflat.len);
                        for k in 2..free_a.len + 1 {
                            if total_ord <= 1000000 { total_ord *= k; }
                        }
                    }
                }
                let n_cyc_perms = tmp.len - perm_sets_m;
                if !has_cyclic && total_ord > 24 && gflat.len >= 2 {
                    // Direct 1-WL orbit canonicalizer without enumerating N! permutations!
                    tmp.resize(perm_sets_m);
                    sym_load_1wl_groups(gflat[..], goff[..]);
                } else if (n_cyc_perms > 0 || gflat.len >= 2) && total_ord <= 4096 {
                    // Materialize small product group (<= 24 or cyclic Z_N) into `sym_perms` (uses staged prefix pruning!).
                    for gi in 0..goff.len - 1 {
                        let lo = goff[gi];
                        let hi = goff[gi + 1];
                        let k = hi - lo;
                        var p_ord: i64[>..] = [];
                        for j in 0..k { p_ord.push(j); }
                        loop {
                            let fm = tmp.len;
                            for j in 0..k {
                                tmp.push(gflat[lo + j]);
                                tmp.push(gflat[lo + p_ord[j]]);
                            }
                            tmp.push(mk_fun(fm));
                            // Next lexicographic permutation of `p_ord[0..k]`
                            var pi = k - 2;
                            while pi >= 0 && p_ord[pi] >= p_ord[pi + 1] { pi -= 1; }
                            if pi < 0 { break; }
                            var pj = k - 1;
                            while p_ord[pj] <= p_ord[pi] { pj -= 1; }
                            let tv = p_ord[pi]; p_ord[pi] = p_ord[pj]; p_ord[pj] = tv;
                            var l = pi + 1; var r = k - 1;
                            while l < r { let t2 = p_ord[l]; p_ord[l] = p_ord[r]; p_ord[r] = t2; l += 1; r -= 1; }
                        }
                    }
                    let all_ps = mk_set(perm_sets_m);
                    let _ = sym_load(all_ps);
                } else {
                    tmp.resize(perm_sets_m);
                }
            }
        }
    }
    if eval_expr_arg > 0 {
        let st_s = if state_json_arg > 0 { av[state_json_arg] } else { "" };
        run_eval_cmd(av[eval_expr_arg], st_s, stdin_jsonl);
        return;
    }
    if step_state_arg > 0 {
        run_step_cmd(av[step_state_arg]);
        return;
    }
    if blame_inv_arg > 0 {
        let st_s = if state_json_arg > 0 { av[state_json_arg] } else { "" };
        run_blame_cmd(av[blame_inv_arg], st_s);
        return;
    }
    if reach_pred_arg > 0 {
        run_reach_cmd(av[reach_pred_arg]);
        return;
    }
    if dump_graph_arg > 0 {
        run_dump_graph(av[dump_graph_arg]);
        return;
    }
    if list_mutants_all_mode {
        run_list_mutants_json(2048);
        return;
    }
    if list_mutants_mode {
        run_list_mutants_json(128);
        return;
    }
    if audit_json_mode {
        run_fast_audit_json();
        return;
    }
    if init_core_mode {
        run_init_core_json();
        return;
    }
    if skeleton_json_mode {
        run_skeleton_json();
        return;
    }
    if infer_types_mode {
        infer_module_types();
        var out_t: u8[>..] = [];
        if emit_typeok_mode { emit_inferred_typeok(out_t); }
        else if emit_apalache_types_mode { emit_inferred_apalache_types(out_t); }
        else { emit_inferred_types_json("INFERRED_STATIC", out_t); }
        print(out_t);
        return;
    }
    if session_stdio_mode {
        run_session_stdio();
        return;
    }
    if mutant_batch_csv.len > 0 {
        run_mutant_batch_inproc(mutant_batch_csv[..]);
        return;
    }
    // 53B-TLA-CPU1: Zero-copy interpreter failing_invariant() when state predicates have no primes.
    var st_pred_has_prime = false;
    for d in invariants { if vm_any(prime_mask(defs[d].body)) { st_pred_has_prime = true; } }
    for d in init_preds { if vm_any(prime_mask(defs[d].body)) { st_pred_has_prime = true; } }
    for d in sometimes_defs { if vm_any(prime_mask(defs[d].body)) { st_pred_has_prime = true; } }
    for p in lps {
        if (p.pn >= 0 && vm_any(prime_mask(p.pn))) || (p.qn >= 0 && vm_any(prime_mask(p.qn))) { st_pred_has_prime = true; }
    }
    for ap in ap_preds { if vm_any(prime_mask(ap.node)) { st_pred_has_prime = true; } }
    inv_nxt_direct = !st_pred_has_prime;
    if probe_mutant_batch_csv.len > 0 {
        por_mode = false;
        if load_sts_path.len > 0 {
            if !load_sts_snapshot(load_sts_path[..]) {
                eprint("error: failed to load tla_sts1 snapshot: ", load_sts_path);
                exit(2);
            }
        } else {
            suppress_pass_verdict = true;
            output_format = 1;
            exact_mode = true;
            search(0);
            suppress_pass_verdict = false;
        }
        run_probe_mutant_batch_on_sts(probe_mutant_batch_csv[..]);
        return;
    }
    if probe_mutant_id >= 0 {
        por_mode = false;
        if load_sts_path.len > 0 {
            if !load_sts_snapshot(load_sts_path[..]) {
                eprint("error: failed to load tla_sts1 snapshot: ", load_sts_path);
                exit(2);
            }
        } else {
            suppress_pass_verdict = true;
            output_format = 1;
            exact_mode = true;
            search(0);
            suppress_pass_verdict = false;
        }
        run_probe_mutant_on_sts(probe_mutant_id);
        return;
    }
    if load_sts_path.len > 0 {
        // Soundness (CP-167): fail closed when action PROPERTIES, temporal/CTL/prob liveness, or post-fault
        // reachability are active — snapshot scan checks state invariants & @sometimes only!
        if props.len > 0 || live_need_graph() || track_post_fault {
            eprint("error: --load-sts cannot skip BFS when PROPERTIES, temporal/CTL/prob, or @sometimes_after_fault are active");
            exit(2);
        }
        if !load_sts_snapshot(load_sts_path[..]) {
            eprint("error: failed to load tla_sts1 snapshot: ", load_sts_path);
            exit(2);
        }
        t_parse = clock();
        t_init = t_parse;
        scan_invariants_from_snapshot();
        return;
    }
    if partial_retain_var.len > 0 {
        por_mode = false;
        if !synthesize_and_apply_partial_retain(partial_retain_var[..]) {
            eprint("mutant skipped: no primed assignment found for var ", partial_retain_var);
            exit(2);
        }
    }
    if mutant_id >= 0 {
        por_mode = false;
        var ms: MutantSite[>..] = [];
        collect_all_mutants(ms, 2048);
        if mutant_id >= ms.len { eprint("error: --mutant-id out of range (", mutant_id, " >= ", ms.len, ")"); exit(2); }
        apply_mutant_site(ms[mutant_id]);
    }
    sym_check_m12_static(sym_mode);
    sym_apply_gprop_and_check_fairness();
    // `53C-TLA-FIX-TURBO`: wire `slot_radices` from static `TypeOK`/`Init` domains so `cpu_bm_try_init()`
    // activates the <=28b 1-bit exact bitmap in `tlc` (self-heals via `cpu_bm_disable_and_backfill` if exceeded!).
    slot_radices.clear();
    if nv > 0 && !hook_has_view_or_sym() {
        var inf_r: i64[>..] = [];
        inf_r.resize(nv, 0);
        recursive fn infer_tlc_rad(n: i64) {
            if n < 0 { return; }
            let nd .= nodes[n];
            if nd.k == N_AND { for i in 0..nd.n { infer_tlc_rad(kid(n, i)); } return; }
            if nd.k == N_DEF && !defs[nd.a].is_rec { infer_tlc_rad(defs[nd.a].body); return; }
            if nd.k == N_IN && nodes[nd.a].k == N_VAR && small_static_set(nd.b) {
                let v = nodes[nd.a].a;
                if v >= 0 && v < nv {
                    let dset = eval(nd.b, -1);
                    if vk(dset) == V_SET && vlen(dset) > 0 {
                        var mx: i64 = 0;
                        for j in 0..vlen(dset) {
                            let id = velem(dset, j);
                            if id >= mx { mx = id + 1; }
                        }
                        if mx > 0 && (inf_r[v] == 0 || mx < inf_r[v]) { inf_r[v] = mx; }
                    }
                }
            }
        }
        for inv_d in invariants { infer_tlc_rad(defs[inv_d].body); }
        infer_tlc_rad(init_n);
        var all_ok = true;
        for v in 0..nv { if inf_r[v] <= 0 { all_ok = false; break; } }
        if all_ok {
            for v in 0..nv { slot_radices.push(inf_r[v]); }
        }
    }
    if ast_arg > 0 { let d = def_named(av[ast_arg]); dump(defs[d].body, 0); }
    t_parse = clock();   // the end of loading; the search takes it from here
    if do_sim {
        simulate(sim_seed, sim_depth, sim_traces);
    } else if hunt_mode {
        search_hunt();
    } else {
        // M11, `possibly_fair`, `-+->`, & `\EE`: defer `live_check()` + `finish_search_after_live` until exact
        // `g_enab_true` AND `PAC`-backed `\EE` safety refinement complete!
        var has_fair_ctl = false;
        for q in live_ctls { if q.kind == CTL_EF_FAIR { has_fair_ctl = true; break; } }
        let defer_enab_true = (live_check_mc || has_fair_ctl || live_while_plus.len > 0 || live_forbid != 0) && (live_wf | live_sf) != 0;
        let defer_post = defer_enab_true || iee_props.len > 0;
        if defer_post { live_defer_check = true; }
        search(workers);
        if defer_post {
            live_defer_check = false;
            live_build();
            if defer_enab_true {
                let wf_sf = live_wf | live_sf;
                g_enab_true.clear();
                g_enab_true.resize(nstates, 0);
                var urow: u32[>..] = [];
                for s in 0..nstates {
                    var en_s = g_enab[s];
                    urow.clear();
                    unpack_into(s, 1, urow);
                    for v in 0..nv { cur[v] = urow[v]; nxt[v] = -1; }
                    cur_ver += 1;
                    initmode = false;
                    for fi in 0..lfs.len {
                        let bit = (1 as u64) << (fi as! u64);
                        if (wf_sf & bit) == 0 || (en_s & bit) != 0 { continue; }
                        let b0 = tc_buf.len;
                        let save_base = kbase; let save_tc = tc_collect_mode; let save_en = enabled_mode;
                        kbase = kst.len; tc_collect_mode = true; enabled_mode = false;
                        for v in 0..nv { nxt[v] = -1; }
                        act(lfs[fi].an, lfs[fi].env);
                        tc_collect_mode = save_tc; enabled_mode = save_en; kbase = save_base;
                        var has_changed_step = false;
                        var bi = b0;
                        while nv > 0 && bi + nv <= tc_buf.len {
                            for v in 0..nv { nxt[v] = tc_buf[bi + v]; }
                            var vc = false;
                            let su = lfs[fi].sub_u;
                            if su >= 0 {
                                let um = umasks[ulist[su]];
                                var all_sub_assigned = true;
                                for v in 0..nv {
                                    if !vm_has(um, v) { continue; }
                                    if nxt[v] < 0 { vc = true; all_sub_assigned = false; break; }
                                    if nxt[v] != cur[v] { vc = true; break; }
                                }
                                if !vc && all_sub_assigned && ulist[su + 1] > 0 {
                                    // Only check variables actually referenced by non-var subscript expressions!
                                    var expr_vars = vm_zero();
                                    for ej in 0..ulist[su + 1] {
                                        let ex = ulist[su + 2 + ej];
                                        let en = if ex < 0 { -ex - 1 } else { ex };
                                        expr_vars = vm_or(expr_vars, read_mask(en));
                                    }
                                    var any_unassigned = false;
                                    for v in 0..nv { if vm_has(expr_vars, v) && nxt[v] < 0 { any_unassigned = true; break; } }
                                    if any_unassigned { vc = true; }
                                    else { vc = !unchanged_holds(su, lfs[fi].env); }
                                }
                            } else {
                                let unv = if user_nv > 0 && user_nv <= nv { user_nv } else { nv };
                                for v in 0..unv {
                                    if nxt[v] < 0 || nxt[v] != cur[v] { vc = true; break; }
                                }
                            }
                            if vc { has_changed_step = true; break; }
                            bi += nv;
                        }
                        tc_buf.resize(b0);
                        if has_changed_step { en_s |= bit; }
                    }
                    g_enab_true[s] = en_s;
                }
            }
            live_check();
            if !(batch_capture_exit && batch_exit_code >= 0) {
                run_ee_props();
            }
            if !(batch_capture_exit && batch_exit_code >= 0) {
                finish_search_after_live(final_depth);
            }
        }
    }
    if output_format == 0 {
        print("values interned: ", vh.len, ", nodes: ", nodes.len, ", tokens: ", toks.len, ", source bytes: ", src.len);
        fn us(a: f64, b: f64) -> i64 { ((b - a) * 1000000.0) as! i64 }
        print("spans us: read+lex ", us(t_start, t_lex), ", parse ", us(t_lex, t_parsed), ", resolve ", us(t_parsed, t_resolved),
              ", constants ", us(t_resolved, t_marked), ", assume ", us(t_marked, t_assumed), ", cfg ", us(t_assumed, t_parse),
              ", init ", us(t_parse, t_init), ", search ", us(t_init, t_end));
        print("parse ", ((t_parse - t_start) * 1000.0) as! i64, " ms, search ", ((t_end - t_parse) * 1000.0) as! i64, " ms");
    }
}
