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
import std, os, json;
import vals, front, interp, engine;

// ---------------------------------------------------------------- actions
// Successors from a continuation stack (TLC's getNextStates with pending conjuncts).
fn unassigned_mask() -> u64 {
    var m: u64 = 0;
    for v in 0..nv { if nxt[v] < 0 { m |= 1 << (v as! u64); } }
    return m;
}

var kst: Cont[>..<] = [];
var kbase: i64 = 0;
var enabled_mode = false;
var enabled_hit = false;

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
        var set: u64 = 0;
        for v in 0..nv {
            if (m >> (v as! u64)) & 1 == 1 && nxt[v] < 0 { nxt[v] = cur[v]; set |= 1 << (v as! u64); }
        }
        var ok = true;
        for i in 0..ulist[u + 1] {
            let x = ulist[u + 2 + i];
            let e = if x < 0 { -x - 1 } else { x };
            let e_env = if x < 0 { -1 } else { env };
            if enabled_mode && (read_mask(e) & unassigned_mask()) != 0 { continue; }
            if eval(e, e_env) != eval_primed(e, e_env) { ok = false; break; }
        }
        if ok { cont(); }
        for v in 0..nv { if (set >> (v as! u64)) & 1 == 1 { nxt[v] = -1; } }
        return;
    }
    // shortcut: under ENABLED, a conjunct reading an unassigned primed variable is taken as satisfiable (matches TLC).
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
    if k == N_BINDER { dump(nd.b, depth + 1); return; }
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
fn hook_var_name(v: i64) -> const u8[:] { name_text(var_names[v]) }
fn hook_nvars() -> i64 { nv }
// Temporal properties (live.goose): bits 2c and 2c+1 of property instance c, on the state in cur: "sub" and "mark".
recursive fn hook_sbits() -> u64 {
    var b: u64 = 0;
    for c in 0..lps.len {
        let p = lps[c];
        var sub = false;
        var mark = false;
        if p.kind == 0 { sub = eval_bool(p.pn, p.env); mark = !eval_bool(p.qn, p.env); }
        else if p.kind == 1 { sub = !eval_bool(p.qn, p.env); mark = sub && eval_bool(p.pn, p.env); }
        else { sub = !eval_bool(p.qn, p.env); }
        if sub { b |= (1 as u64) << ((2 * c) as! u64); }
        if mark { b |= (1 as u64) << ((2 * c + 1) as! u64); }
    }
    return b;
}
// Bit i: the step cur -> nxt takes the fairness action i (kind 2: breaks [~A]_v); the engine adds "changes a variable".
recursive fn hook_ebits() -> u64 {
    var b: u64 = 0;
    for i in 0..lfs.len { if eval_bool(lfs[i].an, lfs[i].env) != (lfs[i].kind == 2) { b |= (1 as u64) << (i as! u64); } }
    return b;
}
fn hook_var_value(v: i64, st: i64[:]) -> i64 { st[v] }
fn hook_rule_name(kind: i64, i: i64) -> const u8[:] {
    if kind == 3 { return name_text(defs[sometimes_defs[i]].name); }
    if kind == 1 && i >= INIT_PRED { return name_text(defs[init_preds[i - INIT_PRED]].name); }
    return name_text(defs[i].name);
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
    if vk(av) == V_FUN {
        for j in 0..vlen(av) / 2 {
            let kf = velem(av, 2 * j);
            let vf = velem(av, 2 * j + 1);
            outb.clear();
            fmt(vf);
            if vk(kf) == V_STR {
                print("/\\ ", sbytes[vh[kf].off..vh[kf].off + vh[kf].len], " = ", outb);
            } else {
                var kb: u8[>..] = [];
                let om = outb.len;
                fmt(kf);
                kb.append(outb[om..]);
                outb.resize(om);
                print("/\\ ", kb, " = ", outb);
            }
        }
    } else {
        outb.clear();
        fmt(av);
        print("/\\ ALIAS = ", outb);
    }
    return true;
}

// ---------------------------------------------------------------- JSONL trace validator
// Converts one JSON value via `stdlib/json` into an interned TLA+ value id
// (supports `{"$mval":"A"}`, `{"$set":[...]}`, arrays -> 1-indexed sequences, objects -> records).
recursive fn jread_val(r: json::Reader&, scratch: u8[>..]&) -> i64 {
    let c = json::peek(r);
    if c == '"' {
        scratch.clear();
        return mk_str(json::read_string(r, scratch));
    }
    if c == 't' || c == 'f' { return mk_bool(json::read_bool(r)); }
    if c == '-' || (c >= '0' && c <= '9') { return mk_int(json::read_int(r)); }
    if c == '[' {
        let mark = tmp.len;
        var idx: i64 = 1;
        json::each_element(r) {
            let v = jread_val(r, scratch);
            tmp.push(mk_int(idx));
            tmp.push(v);
            idx += 1;
        };
        return mk_fun(mark);
    }
    if c == '{' {
        let mark = tmp.len;
        var special: i64 = -1;
        var count: i64 = 0;
        json::each_member(r) { key =>
            if count == 0 && key == "$mval" {
                scratch.clear();
                special = mk_mval(json::read_string(r, scratch));
            } else if count == 0 && key == "$set" {
                let smark = tmp.len;
                json::each_element(r) { tmp.push(jread_val(r, scratch)); };
                special = mk_set(smark);
            } else {
                let kk = mk_str(key);
                let v = jread_val(r, scratch);
                tmp.push(kk);
                tmp.push(v);
            }
            count += 1;
        };
        if special >= 0 {
            if count != 1 { json::fail(r, "extra field in $mval/$set"); }
            return special;
        }
        return mk_fun(mark);
    }
    json::fail(r, "unexpected token");
    return v_false;
}

fn validate_trace(trace_path: const u8[:]) {
    var content: u8[>..] = [];
    if !read_file(trace_path, content) {
        print("trace error: cannot read ", trace_path);
        exit(1);
    }
    trace_mode = true;
    trace_target.resize(nv, -1);
    var prev: i64[>..] = [];
    prev.resize(nv, -1);
    var scratch: u8[>..] = [];
    var step: i64 = 0;
    var pos0: i64 = 0;
    while pos0 < content.len {
        let rel = find_byte(content[pos0..], '\n');
        let eol = if rel < 0 { content.len } else { pos0 + rel };
        let line = content[pos0..eol];
        pos0 = if eol < content.len { eol + 1 } else { eol };
        var r = json::reader(line);
        if json::peek(r) == 0 { continue; }
        let rec = jread_val(r, scratch);
        if !json::finish(r) { fail(0, str("trace ", json::message(r))); }
        if vk(rec) != V_FUN {
            print("trace error at step ", step, ": each line must be a JSON object");
            exit(1);
        }
        for v in 0..nv {
            let val = fun_at(rec, mk_str(name_text(var_names[v])));
            if val < 0 {
                print("trace error at step ", step, ": missing variable ", name_text(var_names[v]));
                exit(1);
            }
            trace_target[v] = val;
        }
        // Check invariants on this state
        for v in 0..nv { cur[v] = trace_target[v]; nxt[v] = -1; }
        cur_ver += 1;
        initmode = false;
        let bad_inv = hook_inv();
        if bad_inv >= 0 {
            print("trace violation at step ", step, ": invariant ", name_text(defs[bad_inv].name), " failed");
            exit(1);
        }
        if step == 0 {
            for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
            trace_matched = false;
            initmode = true;
            hook_init();
            initmode = false;
            if !trace_matched {
                print("trace violation at step 0: initial state does not satisfy Init");
                exit(1);
            }
        } else {
            var stutter = true;
            for v in 0..nv { if prev[v] != trace_target[v] { stutter = false; break; } }
            if !stutter {
                for v in 0..nv { cur[v] = prev[v]; nxt[v] = -1; }
                cur_ver += 1;
                trace_matched = false;
                initmode = false;
                hook_next();
                if !trace_matched {
                    print("trace violation at step ", step, ": transition not allowed by Next");
                    exit(1);
                }
            }
        }
        for v in 0..nv { prev[v] = trace_target[v]; }
        step += 1;
    }
    if step == 0 {
        print("trace error: empty trace file ", trace_path);
        exit(1);
    }
    print("trace ok: ", step, " states validated");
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
    print("selftest ok: ", vh.len, " values");
}

fn main() {
    let av = args();
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);
    if av.len == 2 && av[1] == "--selftest" { selftest(); return; }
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
    loop {
        if av.len > a0 + 1 && av[a0] == "--ast" { ast_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--trace" { trace_arg = a0 + 1; a0 += 2; continue; }
        if av.len > a0 + 1 && av[a0] == "--emit-test" { emit_test_path.clear(); emit_test_path.append(av[a0 + 1]); a0 += 2; continue; }
        if av.len > a0 && (av[a0] == "--no-deadlock" || av[a0] == "-deadlock") { cli_no_deadlock = true; a0 += 1; continue; }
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
        if av.len > a0 + 1 && (av[a0] == "--workers" || av[a0] == "-workers") {
            if av[a0 + 1] == "auto" {
                workers = 4;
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
        var cfg_path: u8[>..] = [];
        var lib_from = a0 + 1;
        if av.len >= a0 + 2 && av[a0 + 1].len >= 4 && av[a0 + 1][av[a0 + 1].len - 4..] == ".cfg" {
            cfg_path.append(av[a0 + 1]);
            lib_from = a0 + 2;
        } else {
            // Auto-discover <Spec>.cfg beside <Spec>.tla if present.
            let sp = av[a0];
            if sp.len >= 4 && sp[sp.len - 4..] == ".tla" {
                var guess: u8[>..] = [];
                guess.append(sp[..sp.len - 4]);
                guess.append(".cfg");
                if file_exists(guess) { cfg_path.append(guess); }
            }
        }
        for i in lib_from..av.len { libs_text.append(av[i]); libs_text.push(' '); }
        load_model(av[a0], cfg_path);
        validate_trace(av[trace_arg]);
        return;
    }
    if av.len < a0 + 2 { print("usage: tlc [--ast Name] [--workers N] [--trace file.jsonl] Spec.tla [Spec.cfg] [libdir ...] | tlc --selftest"); exit(2); }
    let t_start = clock();
    for i in a0 + 2..av.len { libs_text.append(av[i]); libs_text.push(' '); }
    load_model(av[a0], av[a0 + 1]);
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
    live_checks = lps.len;
    if symmetry_def >= 0 && live_checks > 0 {
        fail(0, "SYMMETRY reduction is unsound under temporal liveness properties (PROPERTIES); check safety and liveness separately");
    }
    live_fair = lfs.len;
    sometimes_count = sometimes_defs.len;
    sometimes_hit = 0;
    for p in lps { live_kind.push(p.kind); }
    for i in 0..lfs.len {
        let bit = (1 as u32) << (i as! u32);
        if lfs[i].kind == 0 { live_wf |= bit; } else if lfs[i].kind == 1 { live_sf |= bit; } else { live_forbid |= bit; }
    }
    if ast_arg > 0 { let d = def_named(av[ast_arg]); dump(defs[d].body, 0); }
    t_parse = clock();   // the end of loading; the search takes it from here
    if do_sim {
        simulate(sim_seed, sim_depth, sim_traces);
    } else {
        search(workers);
    }
    print("values interned: ", vh.len, ", nodes: ", nodes.len, ", tokens: ", toks.len, ", source bytes: ", src.len);
    fn us(a: f64, b: f64) -> i64 { ((b - a) * 1000000.0) as! i64 }
    print("spans us: read+lex ", us(t_start, t_lex), ", parse ", us(t_lex, t_parsed), ", resolve ", us(t_parsed, t_resolved),
          ", constants ", us(t_resolved, t_marked), ", assume ", us(t_marked, t_assumed), ", cfg ", us(t_assumed, t_parse),
          ", init ", us(t_parse, t_init), ", search ", us(t_init, t_end));
    print("parse ", ((t_parse - t_start) * 1000.0) as! i64, " ms, search ", ((t_end - t_parse) * 1000.0) as! i64, " ms");
}
