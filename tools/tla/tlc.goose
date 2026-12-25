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

// ---------------------------------------------------------------- actions
// Successors from a continuation stack (TLC's getNextStates with pending conjuncts).
fn unassigned_mask() -> VMask {
    var m = vm_zero();
    for v in 0..nv { if nxt[v] < 0 { vm_set(m, v); } }
    return m;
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
    act(c.n, c.env);
    kst.push(c);
}

recursive fn act(n: i64, env: i64) {
    if enabled_mode && enabled_hit { return; }
    let nd .= nodes[n];
    let k = nd.k;
    if k == N_AND {
        let mark = kst.len;
        var first_k: i64 = -1;
        {
            var flat_s: i64[32] = [0; 32];
            var ord_s: i64[32] = [0; 32];
            var cn: i64 = 0;
            let kr = kahn_order_and_fast(n, flat_s[..], ord_s[..], cn);
            if kr == 1 {
                var oi = cn - 1;
                while oi >= 1 { kst.push(Cont { n: flat_s[ord_s[oi]], env: env }); oi -= 1; }
                first_k = flat_s[ord_s[0]];
            } else if kr < 0 {
                var flat: i64[>..] = [];
                var ord: i64[>..] = [];
                if kahn_order_and(n, flat, ord) {
                    var oi = ord.len - 1;
                    while oi >= 1 { kst.push(Cont { n: flat[ord[oi]], env: env }); oi -= 1; }
                    first_k = flat[ord[0]];
                }
            }
        }
        if first_k >= 0 {
            act(first_k, env);
            kst.resize(mark);
            return;
        }
        var i = nd.n - 1;
        while i >= 1 { kst.push(Cont { n: kid(n, i), env: env }); i -= 1; }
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
    if nd.k == N_VAR { format(outb, " ", name_text(var_names[nd.a]), " (slot ", nd.a, ")"); }
    if nd.k == N_BOUND || (nd.k == N_BINDER && nd.c == 0) { format(outb, " ", name_text(nd.a)); }
    if nd.k == N_BINDER && nd.c == 1 { outb.append(" <<...>>"); }
    if nd.k == N_DEF || nd.k == N_APPLY { format(outb, " ", name_text(defs[nd.a].name)); }
    if nd.k == N_CONSTV || nd.k == N_NUM { outb.append(" "); fmt(nd.a); }
    if nd.isk == 1 { outb.append("   [constant, cached]"); }
    print(outb);
    let k = nd.k;
    if k == N_VAR || k == N_BOUND || k == N_CONSTV || k == N_NUM || k == N_DEF || k == N_AT || k == N_NAT { return; }
    if k == N_BINDER { if nd.b >= 0 { dump(nd.b, depth + 1); } return; }
    if k == N_UNCHANGED || k == N_PRIME || k == N_NOT || k == N_ENABLED { dump(nd.a, depth + 1); return; }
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
fn hook_next() { act(next_n, -1); }
fn hook_next_action(a: i64) {
    if a < 0 || a >= act_nodes.len { act(next_n, -1); return; }
    if ghost_next_nodes.len == 0 { act(act_nodes[a], -1); return; }
    let mark = kst.len;
    var i = ghost_next_nodes.len - 1;
    while i >= 0 { kst.push(Cont { n: ghost_next_nodes[i], env: -1 }); i -= 1; }
    act(act_nodes[a], -1);
    kst.resize(mark);
}
fn hook_var_name(v: i64) -> const u8[:] { name_text(var_names[v]) }
fn hook_nvars() -> i64 { nv }
fn hook_user_nvars() -> i64 { user_nv }
fn hook_has_view_or_sym() -> bool { return view_def >= 0 || sym_perms.len > 0; }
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
    if kind == 3 { d = sometimes_defs[i]; }
    else if kind == 1 && i >= INIT_PRED { d = init_preds[i - INIT_PRED]; }
    else { d = i; }
    if d >= 0 && d < defs.len && defs[d].body >= 0 {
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
    live_probs.clear();
    for pr in ip_props {
        let lo, ll = live_add_label(il_labels[pr.label_off..pr.label_off + pr.label_len]);
        live_probs.push(LiveProb { bound_steps: pr.bound_steps, targ_ap: pr.targ_ap, op: pr.op, threshold: pr.threshold, label_off: lo, label_len: ll });
    }
}

fn parse_format_arg(s: const u8[:]) -> i64 {
    if s == "json" { return 1; }
    if s == "sarif" { return 2; }
    if s == "text" { return 0; }
    print("--format must be text, json, or sarif");
    exit(2);
}

fn main() {
    let av = args();
    tool_name_buf.clear();
    tool_name_buf.append("tlc");
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    if av.len == 2 && av[1] == "--selftest" { selftest(); run_parser_selftest(); return; }
    if av.len == 2 && av[1] == "--parser-selftest" { run_parser_selftest(); return; }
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
        for i in lib_from..av.len { if libs_text.len > 0 { libs_text.push('\n'); } libs_text.append(av[i]); }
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
    for i in lib_from..av.len { if libs_text.len > 0 { libs_text.push('\n'); } libs_text.append(av[i]); }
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
    load_temporal();
    wire_live_tables();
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
    if symmetry_def >= 0 && live_need_graph() && output_format == 0 {
        eprint("Warning: SYMMETRY reduction is unsound under temporal/CTL/prob properties; results may be incomplete.\n");
    }
    if ast_arg > 0 { let d = def_named(av[ast_arg]); dump(defs[d].body, 0); }
    t_parse = clock();   // the end of loading; the search takes it from here
    if do_sim {
        simulate(sim_seed, sim_depth, sim_traces);
    } else if hunt_mode {
        search_hunt();
    } else {
        // M11 & `possibly_fair`: defer `live_check()` until exact `g_enab_true` (`ENABLED(<<A>>_v)` over ALL states,
        // without freezing unconstrained vars and without escapable-orphan false positives!) is computed!
        var has_fair_ctl = false;
        for q in live_ctls { if q.kind == CTL_EF_FAIR { has_fair_ctl = true; break; } }
        let defer_enab_true = (live_check_mc || has_fair_ctl) && (live_wf | live_sf) != 0;
        if defer_enab_true { live_defer_check = true; }
        search(workers);
        if defer_enab_true {
            live_defer_check = false;
            live_build();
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
            live_check();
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
