// Stage 50B (`CP-180b` + `CP-193a`): Compact Browser WASM32 Playground API (`<250 KiB` raw).
// Zero `zstd`/threading/OS-exec bloat (`TARGET_OS == "wasi"` clean); runs real exact bounded BFS
// & 50A-2 type inference over arbitrary TLA+ specs via JSON stdio for WebWorker / WASI execution.
import std, elle, linearize;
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

// `CP-204r`: Portable WASM trace-oracle checker (`tx,kind,key,val,res,call_t,ret_t` CSV lines + optional `CRASH:<t>` / `DUR:<k>,<v>`).
// Checks strict per-key linearizability + durability without host OS threads so browser/WASM playgrounds can verify live traces!
struct WasmOracleOp {
    kind: i64 = 0, // 0 = write(key, val), 1 = read(key)
    key:  i64 = 0,
    val:  i64 = 0,
}

pure fn wasm_oracle_step(s: i64, op: WasmOracleOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s };
}
pure fn wasm_oracle_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn wasm_oracle_st_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn wasm_oracle_st_eq(a: i64, b: i64) -> bool = a == b;
pure fn wasm_oracle_key_of(op: WasmOracleOp) -> i64 = op.key;

fn wasm_check_trace(trace_csv: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var tx_ids: i64[>..] = [];
    var kinds:  i64[>..] = [];
    var keys:   i64[>..] = [];
    var vals:   i64[>..] = [];
    var ress:   i64[>..] = [];
    var call_t: i64[>..] = [];
    var ret_t:  i64[>..] = [];
    var dur_k:  i64[>..] = [];
    var dur_v:  i64[>..] = [];
    var crash_t: i64 = -1;
    var parse_ok = true;
    each_split(trace_csv, '\n') { raw =>
        let ln = trim(raw);
        if parse_ok && ln.len > 0 && ln[0] != '#' {
            if starts_with(ln, "CRASH:") {
                let ct, ok = parse_int(trim(ln[6..]));
                if !ok { parse_ok = false; } else { crash_t = ct; }
            } else if starts_with(ln, "DUR:") {
                let body = trim(ln[4..]);
                let cm = find_byte(body, ',');
                if cm <= 0 || find_byte(body[cm + 1..], ',') >= 0 {
                    parse_ok = false;
                } else {
                    let dk, ok1 = parse_int(trim(body[..cm]));
                    let dv, ok2 = parse_int(trim(body[cm + 1..]));
                    if !ok1 || !ok2 || dv < 0 { parse_ok = false; } else { dur_k.push(dk); dur_v.push(dv); }
                }
            } else {
                var cols: i64[7] = [0; 7];
                var nc: i64 = 0;
                var pos: i64 = 0;
                var extra = false;
                while pos <= ln.len {
                    let cm = find_byte(ln[pos..], ',');
                    let tok = if cm < 0 { trim(ln[pos..]) } else { trim(ln[pos..pos + cm]) };
                    if nc >= 7 { extra = true; break; }
                    let v, ok = parse_int(tok);
                    if !ok { parse_ok = false; break; }
                    cols[nc] = v;
                    nc += 1;
                    if cm < 0 { break; }
                    pos += cm + 1;
                }
                if !parse_ok || extra || nc != 7 || cols[5] < 0 || cols[6] < cols[5] ||
                   (cols[1] != 0 && cols[1] != 1) || (cols[1] == 0 && cols[3] <= 0) ||
                   (cols[1] == 1 && cols[4] < 0) {
                    parse_ok = false;
                } else {
                    tx_ids.push(cols[0]); kinds.push(cols[1]); keys.push(cols[2]); vals.push(cols[3]);
                    ress.push(cols[4]); call_t.push(cols[5]); ret_t.push(cols[6]);
                }
            }
        }
    };
    if !parse_ok {
        out.append("{\"ok\":false,\"error\":\"invalid_trace_csv\",\"mask\":-1}");
        return false;
    }
    // Delegate directly to WASM-portable `elle` + `linearize::check_partitioned` (exact multi-op session & durability).
    var eh = elle::ElleHistory {};
    var lh = linearize::History<WasmOracleOp, i64> {};
    var uniq_txs: i64[>..] = [];
    for i in 0..kinds.len {
        let tid = tx_ids[i];
        var seen = false;
        for u in uniq_txs { if u == tid { seen = true; break; } }
        if !seen { uniq_txs.push(tid); }
    }
    for tid in uniq_txs {
        var t_lo: i64 = 0; var t_hi: i64 = 0; var first = true;
        for i in 0..kinds.len {
            if tx_ids[i] != tid { continue; }
            if first || call_t[i] < t_lo { t_lo = call_t[i]; }
            if first || ret_t[i] > t_hi { t_hi = ret_t[i]; }
            first = false;
        }
        let tx = elle::tx_begin(eh, tid, t_lo, t_hi, elle::TxStatus.Committed);
        for i in 0..kinds.len {
            if tx_ids[i] != tid { continue; }
            if kinds[i] == 0 { elle::tx_write_reg(eh, tx, keys[i], vals[i]); }
            else { elle::tx_read_reg(eh, tx, keys[i], ress[i]); }
        }
    }
    for i in 0..kinds.len {
        if kinds[i] == 0 {
            linearize::record(lh, tx_ids[i], call_t[i], ret_t[i], WasmOracleOp { kind: 0, key: keys[i], val: vals[i] }, ress[i]);
        } else {
            linearize::record(lh, tx_ids[i], call_t[i], ret_t[i], WasmOracleOp { kind: 1, key: keys[i], val: 0 }, ress[i]);
        }
    }
    if crash_t >= 0 { elle::record_crash(eh, crash_t); }
    for j in 0..dur_k.len { elle::record_durable_value(eh, dur_k[j], dur_v[j]); }
    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000,
                                            wasm_oracle_step, wasm_oracle_res_eq,
                                            wasm_oracle_st_hash, wasm_oracle_st_eq, wasm_oracle_key_of);
    var mask: i64 = 0;
    if !lrep.linearizable { mask |= 1; }
    if (erep.anomalies & elle::ANOM_DURABILITY) != 0 { mask |= 2; }
    let other = erep.anomalies & (~elle::ANOM_DURABILITY);
    if other != 0 { mask |= ((other as i64) & 0x3FFF) << 2; }
    format(out, "{\"ok\":", mask == 0, ",\"ops\":", kinds.len, ",\"mask\":", mask, "}");
    return mask == 0;
}

fn main() {
    let av = args();
    var read_stdin = false;
    var check_trace_mode = false;
    var trace_arg: const u8[:] = "";
    for i in 1..av.len {
        if av[i] == "--stdin" { read_stdin = true; }
        else if av[i] == "--check-trace" { check_trace_mode = true; }
        else if starts_with(av[i], "--trace=") { check_trace_mode = true; trace_arg = av[i][8..]; }
    }
    if check_trace_mode {
        var tr_in: u8[>..] = [];
        if trace_arg.len > 0 {
            for b in trace_arg { tr_in.push(if b == ';' { '\n' } else { b }); }
        } else if read_stdin {
            var line: u8[>..] = [];
            while true {
                line.clear();
                if !read_line(line) { break; }
                tr_in.append(line[..]);
                tr_in.push('\n');
            }
        } else {
            tr_in.append("1,0,1,42,42,0,1\n2,1,1,0,42,2,3\nCRASH:4\nDUR:1,42\n");
        }
        var out: u8[>..] = [];
        let ok = wasm_check_trace(tr_in[..], out);
        print(out[..]);
        if !ok { exit(1); }
        return;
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
