// Stage 50B (`CP-180b` + `CP-193a`): Compact Browser WASM32 Playground API (`<250 KiB` raw).
// Zero `zstd`/threading/OS-exec bloat (`TARGET_OS == "wasi"` clean); runs real exact bounded BFS
// & 50A-2 type inference over arbitrary TLA+ specs via JSON stdio for WebWorker / WASI execution.
import std;
import vals;
import front;
import interp;
import types;

fn enabled_hook(n: i64, env: i64) -> bool {
    let _ = n; let _ = env;
    return false;
}

var w_states: i64[>..] = [];    // flat nv-stride reachable state table
var w_hashes: u64[>..] = [];    // open-addressed seen hashes (0 = empty)
var w_hids:   i64[>..] = [];    // state index per hash slot
var w_count:  i64      = 0;
var w_max:    i64      = 10000;
var w_viol:   bool     = false;
var w_trunc:  bool     = false;
var w_viol_i: i64      = -1;
var w_kn:     i64[>..] = [];    // balanced continuation node stack
var w_ke:     i64[>..] = [];    // balanced continuation env stack
var w_sv:     i64[>..] = [];    // balanced nxt save stack (avoids non-fixed recursive locals)

fn w_state_hash(vals_arr: const i64[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for v in vals_arr {
        h ^= (v as! u64) + 0x9e3779b97f4a7c15;
        h *= 1099511628211;
    }
    return if h == 0 { 1 } else { h };
}

fn w_seen_insert(st: const i64[:]) -> bool {
    if w_hashes.len == 0 || (w_count + 1) * 10 >= w_hashes.len * 7 {
        let ncap = if w_hashes.len == 0 { 1024 } else { w_hashes.len * 2 };
        var nh: u64[>..] = []; nh.resize(ncap, 0);
        var ni: i64[>..] = []; ni.resize(ncap, -1);
        let mask = ncap - 1;
        for sid in 0..w_count {
            let hh = w_state_hash(w_states[sid * nv..(sid + 1) * nv]);
            var sl = (hh as! i64) & mask;
            while nh[sl] != 0 { sl = (sl + 1) & mask; }
            nh[sl] = hh; ni[sl] = sid;
        }
        w_hashes.clear(); w_hashes.append(nh[..]);
        w_hids.clear(); w_hids.append(ni[..]);
    }
    let hh = w_state_hash(st);
    let mask = w_hashes.len - 1;
    var sl = (hh as! i64) & mask;
    while w_hashes[sl] != 0 {
        if w_hashes[sl] == hh {
            let sid = w_hids[sl];
            var eq = true;
            for i in 0..nv { if w_states[sid * nv + i] != st[i] { eq = false; break; } }
            if eq { return false; }
        }
        sl = (sl + 1) & mask;
    }
    if w_count >= w_max {
        w_trunc = true;
        return false;
    }
    let sid = w_count;
    w_count += 1;
    for v in st { w_states.push(v); }
    w_hashes[sl] = hh;
    w_hids[sl] = sid;
    return true;
}

// Helper for `N_EXISTS` binder enumeration matching `interp.goose::each_binding` (supports multiple & tuple binders).
recursive fn wasm_exists_bind(n: i64, bi: i64, env: i64, kbase: i64) {
    if w_viol || w_trunc { return; }
    if bi == nodes[n].n {
        wasm_act(nodes[n].a, env, kbase);
        return;
    }
    let b = kid(n, bi);
    let sv = eval(nodes[b].b, env);
    if vk(sv) != V_SET { return; }
    let smark = w_sv.len;
    for v in 0..nv { w_sv.push(nxt[v]); }
    if nodes[b].c == 1 {
        let arity = nodes[b].n;
        for ei in 0..vlen(sv) {
            let tup = velem(sv, ei);
            if vk(tup) != V_FUN || vlen(tup) / 2 != arity { continue; }
            var e = bind(-9, tup, env);
            var ok_t = true;
            for ti in 0..arity {
                let cv = fun_at(tup, mk_int(ti + 1));
                if cv < 0 { ok_t = false; break; }
                e = bind(kid(b, ti), cv, e);
            }
            if ok_t {
                for v in 0..nv { nxt[v] = w_sv[smark + v]; }
                wasm_exists_bind(n, bi + 1, e, kbase);
            }
        }
    } else {
        for ei in 0..vlen(sv) {
            for v in 0..nv { nxt[v] = w_sv[smark + v]; }
            let e2 = bind(nodes[b].a, velem(sv, ei), env);
            wasm_exists_bind(n, bi + 1, e2, kbase);
        }
    }
    for v in 0..nv { nxt[v] = w_sv[smark + v]; }
    w_sv.resize(smark, 0);
}

// Lightweight recursive TLA+ action walker using global mark-stacks (0 non-fixed recursive locals).
recursive fn wasm_act(n: i64, env: i64, kbase: i64) {
    if w_viol || w_trunc { return; }
    if n < 0 {
        if kbase < w_kn.len {
            let kn = w_kn[kbase];
            let ke = w_ke[kbase];
            wasm_act(kn, ke, kbase + 1);
            return;
        }
        for v in 0..nv { if nxt[v] < 0 { return; } }
        let _ = w_seen_insert(nxt[0..nv]);
        return;
    }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_AND {
        if nd.n <= 0 { wasm_act(-1, env, kbase); return; }
        let old_len = w_kn.len;
        let rem = old_len - kbase;
        for j in 1..nd.n { w_kn.push(kid(n, j)); w_ke.push(env); }
        for j in 0..rem { w_kn.push(w_kn[kbase + j]); w_ke.push(w_ke[kbase + j]); }
        wasm_act(kid(n, 0), env, old_len);
        w_kn.resize(old_len, 0);
        w_ke.resize(old_len, 0);
        return;
    }
    if k == N_OR {
        let smark = w_sv.len;
        for v in 0..nv { w_sv.push(nxt[v]); }
        for j in 0..nd.n {
            for v in 0..nv { nxt[v] = w_sv[smark + v]; }
            wasm_act(kid(n, j), env, kbase);
        }
        for v in 0..nv { nxt[v] = w_sv[smark + v]; }
        w_sv.resize(smark, 0);
        return;
    }
    if k == N_DEF && nd.a >= 0 && nd.a < defs.len {
        wasm_act(defs[nd.a].body, env, kbase);
        return;
    }
    if k == N_UNCHANGED {
        let smark = w_sv.len;
        for v in 0..nv { w_sv.push(nxt[v]); }
        let um = read_mask(nd.a);
        var ok_u = true;
        for v in 0..nv {
            if vm_has(um, v) {
                if nxt[v] < 0 { nxt[v] = cur[v]; }
                else if nxt[v] != cur[v] { ok_u = false; break; }
            }
        }
        if ok_u { wasm_act(-1, env, kbase); }
        for v in 0..nv { nxt[v] = w_sv[smark + v]; }
        w_sv.resize(smark, 0);
        return;
    }
    if k == N_EQ || k == N_IN {
        let v = assign_target(nd.a);
        if v >= 0 {
            let rv = eval(nd.b, env);
            if k == N_EQ {
                let saved = nxt[v];
                if saved < 0 { nxt[v] = rv; }
                else if saved != rv { return; }
                wasm_act(-1, env, kbase);
                nxt[v] = saved;
                return;
            }
            if vk(rv) == V_SET {
                let saved = nxt[v];
                for ei in 0..vlen(rv) {
                    let ev = velem(rv, ei);
                    if saved < 0 || saved == ev {
                        nxt[v] = ev;
                        wasm_act(-1, env, kbase);
                    }
                    nxt[v] = saved;
                }
            }
            return;
        }
    }
    if k == N_IF {
        if eval(nd.a, env) == v_true { wasm_act(nd.b, env, kbase); }
        else { wasm_act(nd.c, env, kbase); }
        return;
    }
    if k == N_EXISTS {
        wasm_exists_bind(n, 0, env, kbase);
        return;
    }
    if eval(n, env) == v_true {
        wasm_act(-1, env, kbase);
    }
}

fn wasm_is_cfg_kw(w: const u8[:]) -> bool {
    return w == "INIT" || w == "NEXT" || w == "INVARIANT" || w == "INVARIANTS" ||
           w == "CONSTANT" || w == "CONSTANTS" || w == "PROPERTY" || w == "PROPERTIES" ||
           w == "SPECIFICATION" || w == "SYMMETRY" || w == "VIEW" || w == "CONSTRAINT" ||
           w == "CONSTRAINTS" || w == "ACTION_CONSTRAINT" || w == "CHECK_DEADLOCK";
}

fn wasm_run_check(spec_src: const u8[:], cfg_src: const u8[:], max_states: i64, out: u8[>..]&) {
    out.clear();
    v_false = intern(V_BOOL, 0, 0);
    v_true = intern(V_BOOL, 1, 0);
    v_empty = mk_set(tmp.len);

    src.clear(); toks.clear(); file_names.clear(); file_ends.clear();
    let s0 = src.len;
    src.append(spec_src); src.push('\n');
    file_names.append("wasm.tla");
    file_ends.push(file_names.len);
    let t_spec = toks.len;
    lex(s0, true);

    let c0 = src.len;
    src.append(cfg_src); src.push('\n');
    file_names.append("wasm.cfg");
    file_ends.push(file_names.len);
    let t_cfg = toks.len;
    lex(c0, false);

    pos = t_spec;
    parse_module();
    first_resolved = nodes.len;
    build_all(mods.len - 1);
    mark_constants();
    nv = var_names.len;

    var init_nm: i64 = -1;
    var next_nm: i64 = -1;
    var inv_nms: i64[>..] = [];
    var ci = t_cfg;
    while ci < toks.len && toks[ci].k != T_END {
        let tk = toks[ci];
        if tk.k == T_ID {
            let w = src[tk.a..tk.b];
            if w == "INIT" && ci + 1 < toks.len && toks[ci + 1].k == T_ID { init_nm = name_id(toks[ci + 1].a, toks[ci + 1].b); ci += 2; continue; }
            if w == "NEXT" && ci + 1 < toks.len && toks[ci + 1].k == T_ID { next_nm = name_id(toks[ci + 1].a, toks[ci + 1].b); ci += 2; continue; }
            if w == "INVARIANT" || w == "INVARIANTS" {
                ci += 1;
                while ci < toks.len && toks[ci].k == T_ID {
                    let nw = src[toks[ci].a..toks[ci].b];
                    if wasm_is_cfg_kw(nw) { break; }
                    inv_nms.push(name_id(toks[ci].a, toks[ci].b));
                    ci += 1;
                }
                continue;
            }
        }
        ci += 1;
    }

    var init_d: i64 = -1;
    var next_d: i64 = -1;
    invariants.clear();
    for di in 0..defs.len {
        if defs[di].name == init_nm { init_d = di; }
        if defs[di].name == next_nm { next_d = di; }
        for inm in inv_nms { if defs[di].name == inm { invariants.push(di); } }
    }
    if init_d < 0 || next_d < 0 {
        out.append("{\"ok\":false,\"error\":\"missing INIT or NEXT in cfg\"}");
        return;
    }
    init_n = defs[init_d].body;
    next_n = defs[next_d].body;
    infer_module_types();

    w_states.clear(); w_hashes.clear(); w_hids.clear();
    w_kn.clear(); w_ke.clear(); w_sv.clear();
    w_count = 0; w_viol = false; w_trunc = false; w_viol_i = -1;
    w_max = if max_states <= 0 { 10000 } else if max_states > 100000 { 100000 } else { max_states };
    cur.clear(); cur.resize(nv, v_false);
    nxt.clear(); nxt.resize(nv, -1);

    initmode = true;
    wasm_act(init_n, -1, 0);
    initmode = false;

    var head: i64 = 0;
    var lvl_end: i64 = w_count;
    var levels: i64 = if w_count > 0 { 1 } else { 0 };
    while head < w_count && !w_viol && !w_trunc {
        for v in 0..nv { cur[v] = w_states[head * nv + v]; nxt[v] = -1; }
        for ii in 0..invariants.len {
            if eval(defs[invariants[ii]].body, -1) != v_true {
                w_viol = true; w_viol_i = ii; break;
            }
        }
        if w_viol { break; }
        wasm_act(next_n, -1, 0);
        head += 1;
        if head == lvl_end && head < w_count {
            levels += 1;
            lvl_end = w_count;
        }
    }

    format(out, "{\"ok\":", !w_viol && !w_trunc, ",\"truncated\":", w_trunc, ",\"target\":\"", TARGET_OS, "\",\"vars\":", nv,
           ",\"defs\":", defs.len, ",\"invariants\":", invariants.len,
           ",\"states\":", w_count, ",\"levels\":", levels, ",\"viol_inv\":", w_viol_i,
           ",\"types_inferred\":", ty_vars.len, "}");
}

fn main() {
    let av = args();
    var read_stdin = false;
    for i in 1..av.len {
        if av[i] == "--stdin" { read_stdin = true; }
    }
    var req: u8[>..] = [];
    if read_stdin {
        var line: u8[>..] = [];
        while true {
            line.clear();
            if !read_line(line) { break; }
            req.append(line[..]);
            req.push('\n');
        }
    }
    var spec_s: u8[>..] = [];
    var cfg_s: u8[>..] = [];
    if req.len == 0 {
        spec_s.append("---- MODULE Counter ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x' = (x + 1) % 4\nInv == x < 4\n====\n");
        cfg_s.append("INIT Init\nNEXT Next\nINVARIANT Inv\n");
    } else {
        let sep = find_bytes(req[..], "===CFG===");
        if sep >= 0 {
            spec_s.append(req[0..sep]);
            if sep + 9 < req.len { cfg_s.append(req[sep + 9..req.len]); }
        } else {
            spec_s.append(req[..]);
            cfg_s.append("INIT Init\nNEXT Next\n");
        }
    }
    var out: u8[>..] = [];
    wasm_run_check(spec_s[..], cfg_s[..], 10000, out);
    print(out[..]);
}
