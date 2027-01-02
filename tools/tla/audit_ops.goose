// Stage 36B Track 3: Native TLA+ Fast Audit, Query (eval/step/blame/reach/graph),
// Init-Core conflict extraction, and AST Mutation engine shared by `tlc.goose` & `packages/gfork_tla/`.
import std;
import sort_simd;
import os;
import json;
import vals;
import front;
import interp;
import engine;
import live;
import types;

// Parse and resolve an arbitrary TLA+ expression in `root_inst` (rejects trailing tokens).
fn parse_expr_in_root(expr_s: const u8[:]) -> i64 {
    let base = src.len;
    src.append(expr_s);
    src.push('\n');
    file_names.append("--expr");
    file_ends.push(file_names.len);
    let t0 = toks.len;
    lex(base);
    toks.push(Tok { k: T_END, line: 0, col: 0, a: 0, b: 0 });
    pos = t0;
    fence = -1;
    let nd = parse_expr(0);
    if toks[pos].k != T_END { fail(toks[pos].line, "unexpected trailing tokens in --expr"); }
    resolve_in(root_inst, nd);
    return nd;
}

// Parse a JSON state object `{"x": 1, "y": "idle"}` into `cur[0..nv]`.
// Validates strict JSON syntax (`peek == '{'` and `json::finish(r)`), allowing `{}` on 0-var specs.
fn load_state_json_into_cur(line: const u8[:]) -> bool {
    for v in 0..nv { cur[v] = -1; }
    var r = json::reader(line);
    if json::peek(r) != '{' { return false; }
    var sbuf: u8[>..] = [];
    json::each_member(r) { key =>
        let v = jread_val(r, sbuf);
        for vi in 0..nv {
            if name_text(var_names[vi]) == key {
                cur[vi] = v;
                break;
            }
        }
    };
    if !json::finish(r) { return false; }
    for v in 0..nv {
        if cur[v] < 0 { return false; }
    }
    cur_ver += 1;
    return true;
}

// `goose tla eval` (--eval-expr <expr> [--state <json> | --stdin-jsonl])
fn run_eval_cmd(expr_s: const u8[:], state_json: const u8[:], stdin_jsonl: bool) {
    let nd = parse_expr_in_root(expr_s);
    if !stdin_jsonl {
        if state_json.len > 0 {
            if !load_state_json_into_cur(state_json) {
                eprint("error: --state must be a valid JSON object specifying all model variables");
                exit(2);
            }
        }
        let v = eval(nd, -1);
        var j: u8[>..] = [];
        j.append("{\"ok\":true,\"value\":");
        emit_val_json_rt(j, v);
        j.append("}");
        print(j);
        return;
    }
    var buf: u8[>..] = [];
    read_stdin(buf);
    var p: i64 = 0;
    var row_i: i64 = 0;
    while p < buf.len {
        let s = p;
        while p < buf.len && buf[p] != '\n' { p += 1; }
        var e = p;
        if p < buf.len && buf[p] == '\n' { p += 1; }
        if e > s && buf[e - 1] == '\r' { e -= 1; }
        if e <= s { continue; }
        if !load_state_json_into_cur(buf[s..e]) {
            print("{\"row\":", row_i, ",\"ok\":false,\"error\":\"invalid JSON or missing state variables\"}");
            row_i += 1;
            continue;
        }
        let v = eval(nd, -1);
        var j: u8[>..] = [];
        format(j, "{\"row\":", row_i, ",\"ok\":true,\"value\":");
        emit_val_json_rt(j, v);
        j.append("}");
        print(j);
        row_i += 1;
    }
}

// `goose tla step` (--step-state <json>) — reuses engine's `trace_mode` / `trace_collect`!
fn run_step_cmd(state_json: const u8[:]) {
    if !load_state_json_into_cur(state_json) {
        eprint("error: --step-state must be a valid JSON object specifying all model variables");
        exit(2);
    }
    trace_collect.clear();
    trace_collect_act.clear();
    trace_mode = true;
    initmode = false;
    cur_action_id = -1;
    let na = hook_nactions();
    if na > 0 {
        for a in 0..na {
            cur_action_id = a;
            for v in 0..nv { nxt[v] = -1; }
            run_action_step(a);
        }
    } else {
        for v in 0..nv { nxt[v] = -1; }
        hook_next();
    }
    trace_mode = false;
    let nsucc = if nv > 0 { trace_collect.len / nv } else { 0 };
    var j: u8[>..] = [];
    format(j, "{\"ok\":true,\"count\":", nsucc, ",\"successors\":[");
    for si in 0..nsucc {
        if si > 0 { j.push(','); }
        let aid = trace_collect_act[si];
        j.append("{\"action\":");
        json_escape_into(j, if aid >= 0 { hook_action_name(aid) } else { "Next" });
        j.append(",\"state\":{");
        for v in 0..nv {
            if v > 0 { j.push(','); }
            json_escape_into(j, hook_var_name(v));
            j.push(':');
            emit_val_json_rt(j, trace_collect[si * nv + v]);
        }
        j.append("}}");
    }
    j.append("]}");
    print(j);
}

// ---- Cycle-safe AST walkers (guarding `raw_kids` and `N_SUBST`) ----
var walk_seen_mark: i64 = 0;
var walk_seen: i64[>..] = [];

fn walk_reset() {
    if walk_seen.len < defs.len { walk_seen.resize(defs.len, 0); }
    walk_seen_mark += 1;
}

fn walk_visit_def(d: i64) -> bool {
    if d < 0 || d >= defs.len { return false; }
    if walk_seen.len <= d { walk_seen.resize(defs.len, 0); }
    if walk_seen[d] == walk_seen_mark { return false; }
    walk_seen[d] = walk_seen_mark;
    return true;
}

fn has_raw_kids(n: i64) -> bool {
    return node_raw_kids(n);
}

recursive fn collect_and_conjuncts_rec(n: i64, out: i64[>..]&) {
    if n < 0 { return; }
    let nd = nodes[n];
    if nd.k == N_DEF && defs[nd.a].np == 0 {
        if walk_visit_def(nd.a) { collect_and_conjuncts_rec(defs[nd.a].body, out); }
        return;
    }
    if nd.k == N_AND {
        for i in 0..nd.n { collect_and_conjuncts_rec(kid(n, i), out); }
        return;
    }
    out.push(n);
}

fn collect_and_conjuncts(n: i64, out: i64[>..]&) {
    walk_reset();
    collect_and_conjuncts_rec(n, out);
}

fn run_blame_cmd(inv_name: const u8[:], state_json: const u8[:]) {
    if !load_state_json_into_cur(state_json) {
        eprint("error: --blame-inv requires valid JSON --state with all model variables");
        exit(2);
    }
    let nm = name_id_str(inv_name);
    let target_d = if root_inst >= 0 { def_in(root_inst, nm) } else { -1 };
    if target_d < 0 || defs[target_d].np != 0 {
        eprint("error: 0-arg root invariant operator not found: ", inv_name);
        exit(2);
    }
    var conjs: i64[>..] = [];
    collect_and_conjuncts(defs[target_d].body, conjs);
    var failed_n: i64 = 0;
    var j: u8[>..] = [];
    j.append("{\"invariant\":");
    json_escape_into(j, inv_name);
    format(j, ",\"conjuncts\":", conjs.len, ",\"failed\":[");
    for ci in 0..conjs.len {
        let cn = conjs[ci];
        if !eval_bool(cn, -1) {
            if failed_n > 0 { j.push(','); }
            failed_n += 1;
            let ln = nodes[cn].line & 1048575;
            format(j, "{\"index\":", ci, ",\"line\":", ln, "}");
        }
    }
    format(j, "],\"ok\":", if failed_n == 0 { "true" } else { "false" }, "}");
    print(j);
}

fn clear_non_inv_properties() {
    props.clear();
    init_preds.clear();
    sometimes_defs.clear();
    sometimes_count = 0;
    postcondition_def = -1;
    lps.clear();
    lfs.clear();
    live_checks = 0;
    live_ctls.clear();
    live_ltls.clear();
    live_while_plus.clear();
    live_cond_props.clear();
    live_probs.clear();
    live_record_actions = false;
    live_force_graph = false;
    iee_props.clear();
}

// `goose tla reach` (--reach-pred <expr>)
fn run_reach_cmd(pred_s: const u8[:]) {
    let pred_n = parse_expr_in_root(pred_s);
    let neg_n = node(N_NOT, pred_n, 0, nodes[pred_n].line);
    defs.push(Def { name: synth_name("__reach_target"), p0: 0, np: 0, body: neg_n });
    invariants.clear();
    invariants.push(defs.len - 1);
    clear_non_inv_properties();
    output_format = 1;
    suppress_pass_verdict = true;
    exact_mode = true;
    check_deadlock = false;
    search(0);
    suppress_pass_verdict = false;
    // Search finished cleanly without violating `~pred` -> predicate is unreachable (single valid JSON).
    emit_verdict_and_exit(false, "tla/reach/unreachable", str("Predicate unreachable: ", pred_s), 12);
}

// `goose tla graph` (--dump-graph dot|mermaid)
fn run_dump_graph(fmt_kind: const u8[:]) {
    invariants.clear();
    clear_non_inv_properties();
    exact_mode = true;
    check_deadlock = false;
    live_force_graph = true;
    let saved_rec_act = live_record_actions;
    live_record_actions = true;
    let saved_fmt = output_format;
    output_format = 3;
    suppress_pass_verdict = true;
    search(0);
    suppress_pass_verdict = false;
    output_format = saved_fmt;
    live_record_actions = saved_rec_act;
    live_force_graph = false;
    let n = s_fp.len;
    if fmt_kind == "mermaid" {
        print("stateDiagram-v2");
        for s in 0..n {
            for e in g_off[s]..g_off[s + 1] {
                print("    S", s, " --> S", g_dst[e]);
            }
        }
    } else {
        print("digraph tla_states {");
        for s in 0..n {
            var u: u32[>..] = [];
            unpack_into(s, 1, u);
            var lbl: u8[>..] = [];
            for v in 0..nv {
                if v > 0 { lbl.append("\\n"); }
                lbl.append(hook_var_name(v));
                lbl.push('=');
                outb.clear();
                fmt(u[v]);
                for ch in outb {
                    if ch == '"' { lbl.append("\\\""); }
                    else if ch == '\\' { lbl.append("\\\\"); }
                    else { lbl.push(ch); }
                }
            }
            print("  s", s, " [label=\"", lbl, "\"];");
        }
        let na = hook_nactions();
        for s in 0..n {
            for e in g_off[s]..g_off[s + 1] {
                if e < e_act.len && e_act[e] >= 0 && e_act[e] < na {
                    print("  s", s, " -> s", g_dst[e], " [label=\"", hook_action_name(e_act[e]), "\"];");
                } else {
                    print("  s", s, " -> s", g_dst[e], ";");
                }
            }
        }
        print("}");
    }
}

// ---- Static + Single-BFS Fast Tier Audit (`--audit-json`) ----

fn vm_is_empty(m: const VMask&) -> bool {
    return m.w[0] == 0 && m.w[1] == 0 && m.w[2] == 0 && m.w[3] == 0;
}

recursive fn collect_vars_read_rec(n: i64, mask: VMask&, primed_ctx: bool) {
    if n < 0 { return; }
    let nd = nodes[n];
    if nd.k == N_VAR {
        if !primed_ctx && nd.a >= 0 && nd.a < nv { vm_set(mask, nd.a); }
        return;
    }
    if nd.k == N_SUBST { collect_vars_read_rec(nd.a, mask, primed_ctx); return; }
    if nd.k == N_PRIME { collect_vars_read_rec(nd.a, mask, true); return; }
    if nd.k == N_DEF {
        if walk_visit_def(nd.a) { collect_vars_read_rec(defs[nd.a].body, mask, primed_ctx); }
        return;
    }
    if nd.k == N_APPLY {
        for i in 0..nd.n { collect_vars_read_rec(kid(n, i), mask, primed_ctx); }
        if walk_visit_def(nd.a) { collect_vars_read_rec(defs[nd.a].body, mask, primed_ctx); }
        return;
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { collect_vars_read_rec(kid(n, i), mask, primed_ctx); }
    }
    if a_ref(n) { collect_vars_read_rec(nd.a, mask, primed_ctx); }
    if b_ref(nd.k) && nd.b >= 0 { collect_vars_read_rec(nd.b, mask, primed_ctx); }
    if nd.k == N_IF && nd.c >= 0 { collect_vars_read_rec(nd.c, mask, primed_ctx); }
}

fn collect_vars_read(n: i64, mask: VMask&, primed_ctx: bool) {
    walk_reset();
    collect_vars_read_rec(n, mask, primed_ctx);
}

recursive fn collect_vars_written_rec(n: i64, mask: VMask&) {
    if n < 0 { return; }
    let nd = nodes[n];
    if nd.k == N_PRIME {
        collect_vars_read_rec(nd.a, mask, false);
        return;
    }
    if nd.k == N_SUBST { collect_vars_written_rec(nd.a, mask); return; }
    if nd.k == N_UNCHANGED {
        collect_vars_read_rec(nd.a, mask, false);
        return;
    }
    if nd.k == N_DEF {
        if walk_visit_def(nd.a) { collect_vars_written_rec(defs[nd.a].body, mask); }
        return;
    }
    if nd.k == N_APPLY {
        for i in 0..nd.n { collect_vars_written_rec(kid(n, i), mask); }
        if walk_visit_def(nd.a) { collect_vars_written_rec(defs[nd.a].body, mask); }
        return;
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { collect_vars_written_rec(kid(n, i), mask); }
    }
    if a_ref(n) { collect_vars_written_rec(nd.a, mask); }
    if b_ref(nd.k) && nd.b >= 0 { collect_vars_written_rec(nd.b, mask); }
    if nd.k == N_IF && nd.c >= 0 { collect_vars_written_rec(nd.c, mask); }
}

fn collect_vars_written(n: i64, mask: VMask&) {
    walk_reset();
    collect_vars_written_rec(n, mask);
}

recursive fn collect_vars_primed_rec(n: i64, mask: VMask&) {
    if n < 0 { return; }
    let nd = nodes[n];
    // Skip trivial self-copy `x' = x`: it cannot change `x` (`v' # v` is always false).
    if nd.k == N_EQ && nodes[nd.a].k == N_PRIME {
        var lhs = nodes[nd.a].a;
        while lhs >= 0 && nodes[lhs].k == N_SUBST { lhs = nodes[lhs].a; }
        var rhs = nd.b;
        while rhs >= 0 && nodes[rhs].k == N_SUBST { rhs = nodes[rhs].a; }
        if lhs >= 0 && rhs >= 0 && nodes[lhs].k == N_VAR && nodes[rhs].k == N_VAR && nodes[lhs].a == nodes[rhs].a {
            return;
        }
    }
    if nd.k == N_PRIME {
        collect_vars_read_rec(nd.a, mask, false);
        return;
    }
    if nd.k == N_SUBST { collect_vars_primed_rec(nd.a, mask); return; }
    if nd.k == N_UNCHANGED { return; }
    if nd.k == N_DEF {
        if walk_visit_def(nd.a) { collect_vars_primed_rec(defs[nd.a].body, mask); }
        return;
    }
    if nd.k == N_APPLY {
        for i in 0..nd.n { collect_vars_primed_rec(kid(n, i), mask); }
        if walk_visit_def(nd.a) { collect_vars_primed_rec(defs[nd.a].body, mask); }
        return;
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { collect_vars_primed_rec(kid(n, i), mask); }
    }
    if a_ref(n) { collect_vars_primed_rec(nd.a, mask); }
    if b_ref(nd.k) && nd.b >= 0 { collect_vars_primed_rec(nd.b, mask); }
    if nd.k == N_IF && nd.c >= 0 { collect_vars_primed_rec(nd.c, mask); }
}

fn collect_vars_primed(n: i64, mask: VMask&) {
    walk_reset();
    collect_vars_primed_rec(n, mask);
}

// True iff constant value `v` mentions any element of `sym_set` without being equal to `sym_set` itself.
recursive fn val_breaks_sym_set(v: i64, sym_set: i64) -> bool {
    if v == sym_set { return false; }
    let k = vk(v);
    if k == V_MVAL { return set_has(sym_set, v); }
    if k == V_SET || k == V_FUN {
        for i in 0..vlen(v) {
            if val_breaks_sym_set(velem(v, i), sym_set) { return true; }
        }
    }
    return false;
}

// True iff constant value `v` (other than `sym_set` itself) mentions any integer in `[lo_v, hi_v]`.
recursive fn val_breaks_int_range(v: i64, lo_v: i64, hi_v: i64, sym_set: i64) -> bool {
    if v == sym_set { return false; }
    let k = vk(v);
    if k == V_INT {
        let iv = vint(v);
        return iv >= lo_v && iv <= hi_v;
    }
    if k == V_SET || k == V_FUN {
        for i in 0..vlen(v) {
            if val_breaks_int_range(velem(v, i), lo_v, hi_v, sym_set) { return true; }
        }
    }
    return false;
}

// Sound 3-condition SYMMETRY scan: returns true if AST uses any symmetry-breaking operator
// (CHOOSE, ToString, SortSeq, RandomElement) or directly compares/references any individual MVAL (or subset/function) of `sym_set`.
recursive fn ast_breaks_symmetry_rec(n: i64, sym_def: i64, sym_set: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    if nd.k == N_CHOOSE { return true; }
    if nd.k == N_BUILTIN && (nd.a == B_TOSTRING || nd.a == B_SORTSEQ || nd.a == B_RANDOMELEM) { return true; }
    if nd.k == N_CONSTV && val_breaks_sym_set(nd.a, sym_set) { return true; }
    if nd.k == N_SUBST { return ast_breaks_symmetry_rec(nd.a, sym_def, sym_set); }
    if nd.k == N_DEF {
        if nd.a == sym_def { return false; }
        if walk_visit_def(nd.a) { return ast_breaks_symmetry_rec(defs[nd.a].body, sym_def, sym_set); }
        return false;
    }
    if nd.k == N_APPLY {
        for i in 0..nd.n { if ast_breaks_symmetry_rec(kid(n, i), sym_def, sym_set) { return true; } }
        if walk_visit_def(nd.a) { return ast_breaks_symmetry_rec(defs[nd.a].body, sym_def, sym_set); }
        return false;
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { if ast_breaks_symmetry_rec(kid(n, i), sym_def, sym_set) { return true; } }
    }
    if a_ref(n) && ast_breaks_symmetry_rec(nd.a, sym_def, sym_set) { return true; }
    if b_ref(nd.k) && nd.b >= 0 && ast_breaks_symmetry_rec(nd.b, sym_def, sym_set) { return true; }
    if nd.k == N_IF && nd.c >= 0 && ast_breaks_symmetry_rec(nd.c, sym_def, sym_set) { return true; }
    return false;
}

fn spec_breaks_symmetry(sym_def: i64, sym_set: i64) -> bool {
    walk_reset(); if ast_breaks_symmetry_rec(init_n, sym_def, sym_set) { return true; }
    walk_reset(); if ast_breaks_symmetry_rec(next_n, sym_def, sym_set) { return true; }
    for d in invariants { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    for d in props { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    for d in constraints { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    for d in action_constraints { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    for d in sometimes_defs { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    for d in init_preds { walk_reset(); if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; } }
    if view_def >= 0 { walk_reset(); if ast_breaks_symmetry_rec(defs[view_def].body, sym_def, sym_set) { return true; } }
    if postcondition_def >= 0 { walk_reset(); if ast_breaks_symmetry_rec(defs[postcondition_def].body, sym_def, sym_set) { return true; } }
    return false;
}

// `53C-TLA-AUTO-SYM`: Scan whether an integer set `sym_set` (`1..N` or `0..N-1`) is used with any ordering/arithmetic/literal,
// sequence/tuple/bag/cardinality/fold operator, or non-ring modular expression outside `(x +- c) % N`.
// Returns bitmask: bit 0 = breaks full S_N int symmetry, bit 1 = breaks cyclic Z_N ring symmetry.
recursive fn ast_int_sym_flags(n: i64, sym_def: i64, sym_set: i64, lo_v: i64, hi_v: i64, ring_n: i64) -> i64 {
    if n < 0 { return 0; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_CHOOSE || k == N_TUPLE || k == N_SEQSET || k == N_BAGADD || k == N_BAGSUB || k == N_SQSUBEQ || k == N_CIRC { return 3; }
    if k == N_BUILTIN && (nd.a == B_TOSTRING || nd.a == B_SORTSEQ || nd.a == B_RANDOMELEM || nd.a == B_MIN || nd.a == B_MAX ||
       nd.a == B_SUM || nd.a == B_CARD || nd.a == B_LEN || nd.a == B_HEAD || nd.a == B_TAIL || nd.a == B_APPEND || nd.a == B_SUBSEQ ||
       nd.a == B_SELECTSEQ || nd.a == B_FRONT || nd.a == B_LAST || nd.a == B_CONS || nd.a == B_REVERSE || nd.a == B_REMOVEAT ||
       nd.a == B_INSERTAT || nd.a == B_SNOC || nd.a == B_ISPREFIX || nd.a == B_ISSUFFIX || nd.a == B_REMOVE || nd.a == B_REPLACEAT ||
       nd.a == B_SETTOS || nd.a == B_ISABAG || nd.a == B_BAGTOS || nd.a == B_STOBAG || nd.a == B_BAGIN || nd.a == B_BAGCARD ||
       nd.a == B_BAGUNION || nd.a == B_SUBBAG || nd.a == B_BAGADD || nd.a == B_BAGREMOVE || nd.a == B_BAGREMOVEALL ||
       nd.a == B_SUMBAG || nd.a == B_COPIESIN || nd.a == B_QUANTIFY || nd.a == B_FOLDSET || nd.a == B_FOLDLEFT ||
       nd.a == B_FOLDRIGHT || nd.a == B_REDUCESET || nd.a == B_APAFOLDSET || nd.a == B_APAFOLDSEQL ||
       nd.a == B_FOLDFUNCTIONONSET || nd.a == B_FOLDFUNCTION) { return 3; }
    if k == N_LT || k == N_LE || k == N_GT || k == N_GE { return 3; }
    if k == N_MOD {
        // Allow ONLY `(x + c) % N`, `(c + x) % N`, or `(x - c) % N` for cyclic `Z_N` ring (`0..N-1`),
        // scanning the non-constant operand strictly without disabling any checks!
        let mod_v, mod_ok = static_eval_i64(nd.b);
        if lo_v == 0 && ring_n >= 2 && mod_ok && mod_v == ring_n {
            let ak = nodes[nd.a].k;
            if ak == N_PLUS || ak == N_MINUS {
                let _, ca = static_eval_i64(nodes[nd.a].a);
                let _, cb = static_eval_i64(nodes[nd.a].b);
                if (ak == N_PLUS && ca != cb) || (ak == N_MINUS && !ca && cb) {
                    let var_side = if ca { nodes[nd.a].b } else { nodes[nd.a].a };
                    return 1 | ast_int_sym_flags(var_side, sym_def, sym_set, lo_v, hi_v, ring_n);
                }
            }
        }
        return 3;
    }
    if k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV || k == N_POW { return 3; }
    if k == N_NUM {
        let iv = vint(nd.a);
        if iv >= lo_v && iv <= hi_v { return 3; }
    }
    if k == N_CONSTV && val_breaks_int_range(nd.a, lo_v, hi_v, sym_set) { return 3; }
    if k == N_SUBST { return ast_int_sym_flags(nd.a, sym_def, sym_set, lo_v, hi_v, ring_n); }
    if k == N_DEF {
        if nd.a == sym_def { return 0; }
        if walk_visit_def(nd.a) { return ast_int_sym_flags(defs[nd.a].body, sym_def, sym_set, lo_v, hi_v, ring_n); }
        return 0;
    }
    if k == N_APPLY {
        var fl: i64 = 0;
        for i in 0..nd.n { fl |= ast_int_sym_flags(kid(n, i), sym_def, sym_set, lo_v, hi_v, ring_n); }
        if walk_visit_def(nd.a) { fl |= ast_int_sym_flags(defs[nd.a].body, sym_def, sym_set, lo_v, hi_v, ring_n); }
        return fl;
    }
    var fl: i64 = 0;
    if !has_raw_kids(n) {
        for i in 0..nd.n { fl |= ast_int_sym_flags(kid(n, i), sym_def, sym_set, lo_v, hi_v, ring_n); }
    }
    if a_ref(n) { fl |= ast_int_sym_flags(nd.a, sym_def, sym_set, lo_v, hi_v, ring_n); }
    if b_ref(k) && nd.b >= 0 { fl |= ast_int_sym_flags(nd.b, sym_def, sym_set, lo_v, hi_v, ring_n); }
    if k == N_IF && nd.c >= 0 { fl |= ast_int_sym_flags(nd.c, sym_def, sym_set, lo_v, hi_v, ring_n); }
    return fl;
}

// Discover zero-annotation TLX-style symmetries:
//   kind 0 = S_N model-value set
//   kind 1 = S_N equality-only contiguous integer ID set (`1..N` or `0..N-1`)
//   kind 2 = Z_N cyclic ring (`0..N-1` with only `(x +- 1) % N` modular arithmetic)
fn discover_auto_symmetry(out_defs: i64[>..]&, out_vals: i64[>..]&, out_kinds: i64[>..]&) {
    out_defs.clear();
    out_vals.clear();
    out_kinds.clear();
    if root_inst < 0 { return; }
    let rm = mods.len - 1;
    for ri in mods[rm].d0..mods[rm].d0 + mods[rm].nd {
        let r = rawdefs[ri];
        if r.np != 0 || r.body < 0 || r.name < 0 { continue; }
        let d = def_in(root_inst, r.name);
        if d < 0 || !small_static_set(defs[d].body) { continue; }
        let v = eval(defs[d].body, -1);
        if vk(v) != V_SET || vlen(v) < 2 { continue; }
        // Skip duplicate or overlapping constant sets (keep pairwise disjoint groups!).
        var overlaps = false;
        for prev_v in out_vals {
            for ei in 0..vlen(v) {
                if set_has(prev_v, velem(v, ei)) { overlaps = true; break; }
            }
            if overlaps { break; }
        }
        if overlaps { continue; }
        var all_mval = true;
        var all_int = true;
        for ei in 0..vlen(v) {
            let ek = vk(velem(v, ei));
            if ek != V_MVAL { all_mval = false; }
            if ek != V_INT { all_int = false; }
        }
        if all_mval {
            if !spec_breaks_symmetry(d, v) {
                out_defs.push(d);
                out_vals.push(v);
                out_kinds.push(0);
            }
            continue;
        }
        if all_int && vlen(v) >= 2 && vlen(v) <= 16 {
            var lo_v = vint(velem(v, 0));
            var hi_v = lo_v;
            for ei in 1..vlen(v) {
                let iv = vint(velem(v, ei));
                if iv < lo_v { lo_v = iv; }
                if iv > hi_v { hi_v = iv; }
            }
            if hi_v - lo_v + 1 == vlen(v) && (lo_v == 0 || lo_v == 1) {
                var fl: i64 = 0;
                walk_reset(); fl |= ast_int_sym_flags(init_n, d, v, lo_v, hi_v, vlen(v));
                walk_reset(); fl |= ast_int_sym_flags(next_n, d, v, lo_v, hi_v, vlen(v));
                for id in invariants { walk_reset(); fl |= ast_int_sym_flags(defs[id].body, d, v, lo_v, hi_v, vlen(v)); }
                for pd in props { walk_reset(); fl |= ast_int_sym_flags(defs[pd].body, d, v, lo_v, hi_v, vlen(v)); }
                for cd in constraints { walk_reset(); fl |= ast_int_sym_flags(defs[cd].body, d, v, lo_v, hi_v, vlen(v)); }
                for ad in action_constraints { walk_reset(); fl |= ast_int_sym_flags(defs[ad].body, d, v, lo_v, hi_v, vlen(v)); }
                for sd in sometimes_defs { walk_reset(); fl |= ast_int_sym_flags(defs[sd].body, d, v, lo_v, hi_v, vlen(v)); }
                for ip in init_preds { walk_reset(); fl |= ast_int_sym_flags(defs[ip].body, d, v, lo_v, hi_v, vlen(v)); }
                if view_def >= 0 { walk_reset(); fl |= ast_int_sym_flags(defs[view_def].body, d, v, lo_v, hi_v, vlen(v)); }
                if postcondition_def >= 0 { walk_reset(); fl |= ast_int_sym_flags(defs[postcondition_def].body, d, v, lo_v, hi_v, vlen(v)); }
                if (fl & 1) == 0 {
                    out_defs.push(d); out_vals.push(v); out_kinds.push(1);
                } else if lo_v == 0 && (fl & 2) == 0 {
                    out_defs.push(d); out_vals.push(v); out_kinds.push(2);
                }
            }
        }
    }
}

fn is_bool_root_kind(k: i64) -> bool {
    return k == N_AND || k == N_OR || k == N_IMPLIES || k == N_EQUIV || k == N_NOT
        || k == N_FORALL || k == N_EXISTS || k == N_EQ || k == N_NEQ
        || k == N_LT || k == N_GT || k == N_LE || k == N_GE
        || k == N_IN || k == N_NOTIN || k == N_SUBEQ
        || k == N_PSUBSET || k == N_PSUPSET || k == N_SUPSETEQ;
}

// Stage 47B (`CP-168a`): Quantified Vacuity — synthesize existential witness `\E Gamma : Pi /\ A`
// wrapping enclosing `N_FORALL` binders around conjunction of accumulated premises!
fn wrap_existential_witness(q_foralls: const i64[:], prems: const i64[:], ln: i64) -> i64 {
    if prems.len == 0 { return -1; }
    var body: i64 = prems[0];
    if prems.len > 1 {
        let mark = pstk.len;
        for pn in prems { pstk.push(pn); }
        body = node_kids(N_AND, 0, mark, ln);
    }
    var qi = q_foralls.len - 1;
    while qi >= 0 {
        let fn_id = q_foralls[qi];
        let nb = nodes[fn_id].n;
        if nb > 0 {
            let mark = pstk.len;
            for bi in 0..nb { pstk.push(kid(fn_id, bi)); }
            body = node_kids(N_EXISTS, body, mark, ln);
        }
        qi -= 1;
    }
    return body;
}

recursive fn collect_implications_and_foralls_rec(n: i64, q_foralls: i64[>..]&, prems: i64[>..]&,
                                                  out_nodes: i64[>..]&, out_is_imp: bool[>..]&,
                                                  out_witness: i64[>..]&, out_quant: bool[>..]&) {
    if n < 0 { return; }
    let nd = nodes[n];
    if nd.k == N_DEF && defs[nd.a].np == 0 {
        if walk_visit_def(nd.a) {
            collect_implications_and_foralls_rec(defs[nd.a].body, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
        }
        return;
    }
    if nd.k == N_IMPLIES {
        // Mandatory `"Bad => FALSE"` idiom filter: skip `P => FALSE` (which means `~P`).
        let rhs_false = nodes[nd.b].k == N_CONSTV && nodes[nd.b].a == v_false;
        if !rhs_false {
            prems.push(nd.a);
            let w = wrap_existential_witness(q_foralls[..], prems[..], nd.line);
            out_nodes.push(n);
            out_is_imp.push(true);
            out_witness.push(w);
            out_quant.push(q_foralls.len > 0);
            collect_implications_and_foralls_rec(nd.b, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
            let _ = prems.pop();
        }
        return;
    }
    if nd.k == N_FORALL {
        if q_foralls.len == 0 && prems.len == 0 {
            out_nodes.push(n);
            out_is_imp.push(false);
            out_witness.push(-1);
            out_quant.push(false);
        }
        q_foralls.push(n);
        collect_implications_and_foralls_rec(nd.a, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
        let _ = q_foralls.pop();
        return;
    }
    if nd.k == N_IF {
        // Boolean invariant `IF cond THEN a ELSE b`: check both `cond` and `~cond` reachability & recurse!
        prems.push(nd.a);
        let wt = wrap_existential_witness(q_foralls[..], prems[..], nd.line);
        out_nodes.push(n);
        out_is_imp.push(true);
        out_witness.push(wt);
        out_quant.push(q_foralls.len > 0);
        collect_implications_and_foralls_rec(nd.b, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
        let _ = prems.pop();
        if nd.c >= 0 {
            let neg_c = node(N_NOT, nd.a, 0, nd.line);
            prems.push(neg_c);
            let we = wrap_existential_witness(q_foralls[..], prems[..], nd.line);
            out_nodes.push(n);
            out_is_imp.push(true);
            out_witness.push(we);
            out_quant.push(q_foralls.len > 0);
            collect_implications_and_foralls_rec(nd.c, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
            let _ = prems.pop();
        }
        return;
    }
    if nd.k == N_AND {
        for i in 0..nd.n {
            collect_implications_and_foralls_rec(kid(n, i), q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
        }
    }
}

fn collect_implications_and_foralls(n: i64, out_nodes: i64[>..]&, out_is_imp: bool[>..]&,
                                    out_witness: i64[>..]&, out_quant: bool[>..]&) {
    walk_reset();
    var q_foralls: i64[>..] = [];
    var prems: i64[>..] = [];
    collect_implications_and_foralls_rec(n, q_foralls, prems, out_nodes, out_is_imp, out_witness, out_quant);
}

fn run_fast_audit_json() {
    // 1. Run single-threaded exact BFS with coverage enabled. Keep `output_format = 1` +
    //    `suppress_pass_verdict = true` so any real invariant/deadlock/liveness failure still emits
    //    valid structured JSON before exiting 12, while a passing run returns cleanly for audit JSON!
    exact_mode = true;
    coverage_mode = true;
    check_coverage = false;
    // Stage 38A: O(1) `state_post_fault[s]` tracking for fault-recovery `@sometimes` witnesses.
    let na_pre = hook_nactions();
    action_is_fault.clear();
    state_post_fault.clear();
    pf_edge_src.clear();
    pf_edge_dst.clear();
    sometimes_post_fault_hit = 0;
    var has_fault_actions = false;
    for a in 0..na_pre {
        let an = hook_action_name(a);
        let is_f = find(an, "Fault") >= 0 || find(an, "fault") >= 0 || find(an, "Crash") >= 0 ||
                   find(an, "crash") >= 0 || find(an, "Drop") >= 0 || find(an, "drop") >= 0 ||
                   find(an, "Partition") >= 0 || find(an, "partition") >= 0 ||
                   find(an, "Corrupt") >= 0 || find(an, "corrupt") >= 0 ||
                   find(an, "Fail") >= 0 || find(an, "fail") >= 0 ||
                   find(an, "Attack") >= 0 || find(an, "attack") >= 0;
        action_is_fault.push(is_f);
        if is_f { has_fault_actions = true; }
    }
    track_post_fault = has_fault_actions;
    let saved_fmt = output_format;
    let saved_some_cnt = sometimes_count;
    output_format = 1;
    suppress_pass_verdict = true;
    sometimes_count = 0; // compute `sometimes_hit` post-BFS so unreached `@sometimes` emits audit JSON + failure_slices
    search(0);
    sometimes_count = saved_some_cnt;
    track_post_fault = false;
    suppress_pass_verdict = false;
    output_format = saved_fmt;

    let n = nstates;
    let na = hook_nactions();
    let nuv = if user_nv > 0 && user_nv <= nv { user_nv } else { nv };
    let scan_cap: i64 = 65536;
    let truncated = n > scan_cap;
    let cap_n = if truncated { scan_cap } else { n };

    // 2. Collect per-variable distinct value counts + leave-one-out XOR collapse counts.
    var var_distinct: i64[>..] = [];
    var var_loo_states: i64[>..] = [];
    var u_row: u32[>..] = [];
    sometimes_hit = 0;
    if sometimes_defs.len > 0 && n > 0 {
        let all_sm: u64 = if sometimes_defs.len >= 64 { 0xFFFFFFFFFFFFFFFF }
                          else { ((1 as u64) << (sometimes_defs.len as! u64)) - 1 };
        for s in 0..n {
            if (sometimes_hit & all_sm) == all_sm { break; }
            u_row.clear();
            unpack_into(s, 1, u_row);
            for v in 0..nv { cur[v] = u_row[v]; }
            cur_ver += 1;
            for si in 0..sometimes_defs.len {
                if si < 64 && ((sometimes_hit >> (si as! u64)) & 1) == 0 {
                    if eval_bool(defs[sometimes_defs[si]].body, -1) {
                        sometimes_hit |= ((1 as u64) << (si as! u64));
                    }
                }
            }
        }
    }
    for v in 0..nuv {
        var seen_vals: i64[>..] = [];
        var loo_hashes: u64[>..] = [];
        for s in 0..cap_n {
            u_row.clear();
            unpack_into(s, 1, u_row);
            let val_v = u_row[v] as i64;
            var dup_v = false;
            for sv in seen_vals { if sv == val_v { dup_v = true; break; } }
            if !dup_v && seen_vals.len < 1024 { seen_vals.push(val_v); }
            var h: u64 = 14695981039346656037;
            for k in 0..nuv {
                if k == v { continue; }
                h = (h ^ u_row[k]) * 1099511628211;
            }
            loo_hashes.push(h);
        }
        sort_simd::sort_u64(loo_hashes[..]);
        var uniq: i64 = 0;
        for i in 0..loo_hashes.len {
            if i == 0 || loo_hashes[i] != loo_hashes[i - 1] { uniq += 1; }
        }
        var_distinct.push(seen_vals.len);
        var_loo_states.push(uniq);
    }

    // 3. Static COI read mask across all invariants, properties, and @sometimes witnesses.
    var read_mask = vm_zero();
    for d in invariants { collect_vars_read(defs[d].body, read_mask, false); }
    for d in props { collect_vars_read(defs[d].body, read_mask, false); }
    for d in sometimes_defs { collect_vars_read(defs[d].body, read_mask, false); }

    // 4. Static action checks (over user vars `0..nuv` only): MustAssign, MustPrime & VacuousFairness.
    var must_assign_acts: i64[>..] = [];
    var must_assign_vars: i64[>..] = [];
    var must_prime_acts: i64[>..] = [];
    var must_prime_vars: i64[>..] = [];
    var must_prime_lines: i64[>..] = [];
    for a in 0..na {
        var wm = vm_zero();
        collect_vars_written(act_nodes[a], wm);
        for v in 0..nuv {
            if !vm_has(wm, v) {
                must_assign_acts.push(a);
                must_assign_vars.push(v);
            }
        }
        var conjs: i64[>..] = [];
        collect_and_conjuncts(act_nodes[a], conjs);
        for cn in conjs {
            if nodes[cn].k == N_EQ && nodes[nodes[cn].a].k == N_VAR {
                let vv = nodes[nodes[cn].a].a;
                if vv >= 0 && vv < nuv && !vm_has(wm, vv) {
                    must_prime_acts.push(a);
                    must_prime_vars.push(vv);
                    must_prime_lines.push(nodes[cn].line & 1048575);
                }
            }
        }
    }
    var vac_fair_kind: i64[>..] = [];
    var vac_fair_line: i64[>..] = [];
    for lf in lfs {
        if lf.kind < 2 && lf.sub_node >= 0 {
            var sm = vm_zero();
            collect_vars_read(lf.sub_node, sm, false);
            var pm = vm_zero();
            collect_vars_primed(lf.an, pm);
            var overlaps = false;
            for v in 0..nuv { if vm_has(sm, v) && vm_has(pm, v) { overlaps = true; break; } }
            if !vm_is_empty(sm) && !overlaps {
                vac_fair_kind.push(lf.kind);
                vac_fair_line.push(nodes[lf.an].line & 1048575);
            }
        }
    }

    // 5. Single-BFS vacuity check on `N_IMPLIES`, `N_IF`, & quantified `\A ... : P => Q` inside invariants.
    var vac_nodes: i64[>..] = [];
    var vac_is_imp: bool[>..] = [];
    var vac_witness: i64[>..] = [];
    var vac_quant: bool[>..] = [];
    var vac_inv_idx: i64[>..] = [];
    for ii in 0..invariants.len {
        let before = vac_nodes.len;
        collect_implications_and_foralls(defs[invariants[ii]].body, vac_nodes, vac_is_imp, vac_witness, vac_quant);
        for _ in before..vac_nodes.len { vac_inv_idx.push(ii); }
    }
    var vac_hits: i64[>..] = [];
    vac_hits.resize(vac_nodes.len, 0);
    if vac_nodes.len > 0 && cap_n > 0 {
        for s in 0..cap_n {
            u_row.clear();
            unpack_into(s, 1, u_row);
            for v in 0..nv { cur[v] = u_row[v]; }
            cur_ver += 1;
            for vi in 0..vac_nodes.len {
                if vac_hits[vi] > 0 { continue; }
                let vn = vac_nodes[vi];
                if vac_witness[vi] >= 0 {
                    if eval_bool(vac_witness[vi], -1) { vac_hits[vi] += 1; }
                } else if vac_is_imp[vi] {
                    if eval_bool(nodes[vn].a, -1) { vac_hits[vi] += 1; }
                } else {
                    // Top-level N_FORALL: non-vacuous iff ALL binder domains are non-empty.
                    var all_nonempty = nodes[vn].n > 0;
                    for bi in 0..nodes[vn].n {
                        let b = kid(vn, bi);
                        let dom = eval(nodes[b].b, -1);
                        if vk(dom) != V_SET || vlen(dom) == 0 { all_nonempty = false; break; }
                    }
                    if all_nonempty { vac_hits[vi] += 1; }
                }
            }
        }
    }

    recursive fn expr_has_partial_op(n: i64, depth: i64 = 16) -> bool {
        if n < 0 { return false; }
        if depth <= 0 { return true; }
        let nd .= nodes[n];
        let k = nd.k;
        if k == N_DIV || k == N_MOD || k == N_POW || k == N_INDEX || k == N_DOTF || k == N_CHOOSE || k == N_APPLY { return true; }
        if k == N_BUILTIN {
            let b = nd.a;
            if b == B_HEAD || b == B_TAIL || b == B_SUBSEQ || b == B_FRONT || b == B_LAST || b == B_MIN || b == B_MAX
                || b == B_RANDOMELEM || b == B_ASSERT || b == B_REMOVEAT || b == B_INSERTAT { return true; }
        }
        if k == N_DEF { return defs[nd.a].is_rec || expr_has_partial_op(defs[nd.a].body, depth - 1); }
        if !node_raw_kids(n) {
            for i in 0..nd.n { if expr_has_partial_op(kid(n, i), depth - 1) { return true; } }
        }
        if a_ref(n) && expr_has_partial_op(nd.a, depth - 1) { return true; }
        if b_ref(k) && nd.b >= 0 && expr_has_partial_op(nd.b, depth - 1) { return true; }
        if k == N_IF && expr_has_partial_op(nd.c, depth - 1) { return true; }
        return false;
    }

    // 6. Sole-blocker guard analysis for dead actions (`act_firings == 0`) — preserved 100% backward-compatible!
    var sb_act: i64[>..] = [];
    var sb_line: i64[>..] = [];
    for a in 0..na {
        if a < act_firings.len && act_firings[a] > 0 { continue; }
        var conjs: i64[>..] = [];
        collect_and_conjuncts(act_nodes[a], conjs);
        if conjs.len < 2 { continue; }
        var guard_nodes: i64[>..] = [];
        for cn in conjs {
            var wm = vm_zero();
            collect_vars_written(cn, wm);
            if vm_is_empty(wm) { guard_nodes.push(cn); }
        }
        if guard_nodes.len == 0 { continue; }
        var ever_true: bool[>..] = [];
        var g_part: bool[>..] = [];
        ever_true.resize(guard_nodes.len, false);
        for gi in 0..guard_nodes.len { g_part.push(expr_has_partial_op(guard_nodes[gi])); }
        for s in 0..cap_n {
            u_row.clear();
            unpack_into(s, 1, u_row);
            for v in 0..nv { cur[v] = u_row[v]; }
            cur_ver += 1;
            var prefix_ok = true;
            for gi in 0..guard_nodes.len {
                if g_part[gi] && !prefix_ok { continue; }
                let gt = eval_bool(guard_nodes[gi], -1);
                if gt { ever_true[gi] = true; } else { prefix_ok = false; }
            }
        }
        var false_cnt: i64 = 0;
        var sole_idx: i64 = -1;
        for gi in 0..guard_nodes.len {
            if !ever_true[gi] { false_cnt += 1; sole_idx = gi; }
        }
        if false_cnt == 1 && sole_idx >= 0 {
            sb_act.push(a);
            sb_line.push(nodes[guard_nodes[sole_idx]].line & 1048575);
        }
    }

    // 6b. Stage 53B-TLA-PROLOG: In-process Neumerkel 1-minimal failure-slicing (0 subprocesses!)
    // Handles jointly-UNSAT guards, empty `\E` domains, primed contradictions, and unreached `@sometimes`.
    var fs_kind: i64[>..] = [];       // 0 = dead_action, 1 = unreached_sometimes
    var fs_target_id: i64[>..] = [];
    var fs_total: i64[>..] = [];
    var fs_off: i64[>..] = [];
    var fs_idx: i64[>..] = [];
    var fs_line: i64[>..] = [];
    let fs_state_cap = if cap_n > 4096 { 4096 } else { cap_n };
    fs_off.push(0);

    fn record_slice(kind: i64, tid: i64, conjs: const i64[:], active: const bool[:],
                    fs_kind: i64[>..]&, fs_target_id: i64[>..]&, fs_total: i64[>..]&,
                    fs_off: i64[>..]&, fs_idx: i64[>..]&, fs_line: i64[>..]&) {
        fs_kind.push(kind);
        fs_target_id.push(tid);
        fs_total.push(conjs.len);
        for i in 0..conjs.len {
            if active[i] {
                fs_idx.push(i);
                fs_line.push(nodes[conjs[i]].line & 1048575);
            }
        }
        fs_off.push(fs_idx.len);
    }

    fn action_subset_enabled_any(conjs: const i64[:], active: const bool[:], state_cap: i64, u_row: u32[>..]&) -> bool {
        var pmask = vm_zero();
        var ready: bool[>..] = [];
        ready.resize(conjs.len, false);
        var prog_fp = true;
        while prog_fp {
            prog_fp = false;
            for i in 0..conjs.len {
                if !active[i] || ready[i] { continue; }
                let cn = conjs[i];
                let wm = act_writes_mask(cn);
                if vm_any(wm) {
                    var rpm = act_reads_primed_mask(cn);
                    if nodes[cn].k == N_EXISTS || nodes[cn].k == N_OR || nodes[cn].k == N_IF {
                        rpm = vm_andnot(rpm, wm);
                    }
                    if vm_is_subset(rpm, pmask) {
                        pmask = vm_or(pmask, wm);
                        ready[i] = true;
                        prog_fp = true;
                    }
                }
            }
        }
        let saved_nodes = nodes.len;
        let saved_kids = kids.len;
        let mark = pstk.len;
        for i in 0..conjs.len {
            if !active[i] { continue; }
            let cn = conjs[i];
            if ready[i] {
                pstk.push(cn);
            } else if !vm_any(act_writes_mask(cn)) && vm_is_subset(prime_mask(cn), pmask) {
                pstk.push(cn);
            }
        }
        if pstk.len == mark { return state_cap > 0; }
        let nd = if pstk.len - mark == 1 { pstk.pop() } else { node_kids(N_AND, 0, mark, 0) };
        var any_sat = false;
        let saved_init = initmode;
        initmode = false;
        for s in 0..state_cap {
            u_row.clear();
            unpack_into(s, 1, u_row);
            for v in 0..nv { cur[v] = u_row[v]; }
            cur_ver += 1;
            if enabled_hook(nd, -1) { any_sat = true; break; }
        }
        initmode = saved_init;
        if nodes.len > saved_nodes { nodes.resize(saved_nodes); }
        if kids.len > saved_kids { kids.resize(saved_kids); }
        if node_rm.len > saved_nodes { node_rm.resize(saved_nodes); }
        if node_pm.len > saved_nodes { node_pm.resize(saved_nodes); }
        return any_sat;
    }

    if fs_state_cap > 0 {
        for a in 0..na {
            if a < act_firings.len && act_firings[a] > 0 { continue; }
            var conjs: i64[>..] = [];
            collect_and_conjuncts(act_nodes[a], conjs);
            if conjs.len < 1 || conjs.len > 32 { continue; }
            var active: bool[>..] = [];
            var has_part: bool[>..] = [];
            active.resize(conjs.len, true);
            for i in 0..conjs.len { has_part.push(expr_has_partial_op(conjs[i])); }
            if !action_subset_enabled_any(conjs[..], active[..], fs_state_cap, u_row) {
                if conjs.len > 1 {
                    var i = conjs.len - 1;
                    while i >= 0 {
                        // Never drop an earlier guard while a later active conjunct contains a partial op (div/mod/index/Head)!
                        var guards_partial = false;
                        if !vm_any(act_writes_mask(conjs[i])) {
                            for j in i + 1..conjs.len { if active[j] && has_part[j] { guards_partial = true; break; } }
                        }
                        if !guards_partial {
                            active[i] = false;
                            if action_subset_enabled_any(conjs[..], active[..], fs_state_cap, u_row) {
                                active[i] = true;
                            }
                        }
                        i -= 1;
                    }
                }
                record_slice(0, a, conjs[..], active[..], fs_kind, fs_target_id, fs_total, fs_off, fs_idx, fs_line);
            }
        }
        for si in 0..sometimes_defs.len {
            if si >= 64 || ((sometimes_hit >> (si as! u64)) & 1) != 0 { continue; }
            var conjs: i64[>..] = [];
            collect_and_conjuncts(defs[sometimes_defs[si]].body, conjs);
            if conjs.len < 1 || conjs.len > 32 { continue; }
            var active: bool[>..] = [];
            var has_part: bool[>..] = [];
            active.resize(conjs.len, true);
            for i in 0..conjs.len { has_part.push(expr_has_partial_op(conjs[i])); }
            fn pred_subset_sat(conjs: const i64[:], active: const bool[:], state_cap: i64, u_row: u32[>..]&) -> bool {
                for s in 0..state_cap {
                    u_row.clear();
                    unpack_into(s, 1, u_row);
                    for v in 0..nv { cur[v] = u_row[v]; }
                    cur_ver += 1;
                    var all_t = true;
                    for ci in 0..conjs.len {
                        if active[ci] && !eval_bool(conjs[ci], -1) { all_t = false; break; }
                    }
                    if all_t { return true; }
                }
                return false;
            }
            if !pred_subset_sat(conjs[..], active[..], fs_state_cap, u_row) {
                if conjs.len > 1 {
                    var i = conjs.len - 1;
                    while i >= 0 {
                        var guards_partial = false;
                        for j in i + 1..conjs.len { if active[j] && has_part[j] { guards_partial = true; break; } }
                        if !guards_partial {
                            active[i] = false;
                            if pred_subset_sat(conjs[..], active[..], fs_state_cap, u_row) { active[i] = true; }
                        }
                        i -= 1;
                    }
                }
                record_slice(1, si, conjs[..], active[..], fs_kind, fs_target_id, fs_total, fs_off, fs_idx, fs_line);
            }
        }
    }

    // 7. Unlisted root-module 0-arg boolean predicates not checked in `.cfg`.
    var unlisted_defs: i64[>..] = [];
    if root_inst >= 0 {
        let e0 = insts[root_inst].e0;
        let e1 = e0 + insts[root_inst].ne;
        for j in e0..e1 {
            let x = imap[j];
            if !x.own || x.def < 0 || defs[x.def].np != 0 { continue; }
            let d = x.def;
            let nm = name_text(defs[d].name);
            if nm == "Init" || nm == "Next" || nm == "Spec" || nm == "vars" || d == spec_def { continue; }
            if !is_bool_root_kind(nodes[defs[d].body].k) { continue; }
            var listed = false;
            for id in invariants { if id == d { listed = true; } }
            for pd in props { if pd == d { listed = true; } }
            for sd in sometimes_defs { if sd == d { listed = true; } }
            for cd in constraints { if cd == d { listed = true; } }
            if !listed {
                var wm = vm_zero();
                collect_vars_written(defs[d].body, wm);
                if vm_is_empty(wm) { unlisted_defs.push(d); }
            }
        }
    }

    // 8. Sound TLX-style auto-symmetry discovery (model-value S_N, equality-only int S_N, cyclic Z_N, product groups):
    var sym_hints: i64[>..] = [];
    if symmetry_def < 0 && root_inst >= 0 {
        var sh_vals: i64[>..] = [];
        var sh_kinds: i64[>..] = [];
        discover_auto_symmetry(sym_hints, sh_vals, sh_kinds);
    }

    var post_fault_states: i64 = 0;
    let pf_untracked_sym = has_fault_actions && !use_exact;
    if has_fault_actions && !pf_untracked_sym && state_post_fault.len > 0 {
        // O(V + E) CSR BFS propagation of post-fault reachability across tree (`parent`) and cross/back (`pf_edge_*`) edges (`CP-212`: u32 IDs!).
        let nv_pf = state_post_fault.len;
        var deg: u32[>..] = [];
        deg.resize(nv_pf + 1, 0);
        for s in 0..nv_pf {
            let p = parent[s];
            let pi: i64 = p;
            if p != 4294967295 && pi < nv_pf { deg[pi + 1] += 1; }
        }
        for ei in 0..pf_edge_src.len {
            let u: i64 = pf_edge_src[ei];
            let v: i64 = pf_edge_dst[ei];
            if u < nv_pf && v < nv_pf { deg[u + 1] += 1; }
        }
        for s in 0..nv_pf { deg[s + 1] += deg[s]; }
        var cur_off: u32[>..] = [];
        cur_off.resize(nv_pf, 0);
        for s in 0..nv_pf { cur_off[s] = deg[s]; }
        var adj: u32[>..] = [];
        adj.resize(deg[nv_pf] as i64, 0);
        for s in 0..nv_pf {
            let p = parent[s];
            let pi: i64 = p;
            if p != 4294967295 && pi < nv_pf {
                adj[cur_off[pi] as i64] = s as! u32;
                cur_off[pi] += 1;
            }
        }
        for ei in 0..pf_edge_src.len {
            let u: i64 = pf_edge_src[ei];
            let v: i64 = pf_edge_dst[ei];
            if u < nv_pf && v < nv_pf {
                adj[cur_off[u] as i64] = v as! u32;
                cur_off[u] += 1;
            }
        }
        var q: u32[>..] = [];
        for s in 0..nv_pf { if state_post_fault[s] != 0 { q.push(s as! u32); } }
        var qh: i64 = 0;
        while qh < q.len {
            let u: i64 = q[qh];
            qh += 1;
            let e_lo: i64 = deg[u];
            let e_hi: i64 = deg[u + 1];
            for ei in e_lo..e_hi {
                let v: i64 = adj[ei];
                if state_post_fault[v] == 0 {
                    state_post_fault[v] = 1;
                    q.push(v as! u32);
                }
            }
        }
        pf_edge_src.clear();
        pf_edge_dst.clear();

        let all_some_mask: u64 = if sometimes_defs.len >= 64 { 0xFFFFFFFFFFFFFFFF }
                                 else if sometimes_defs.len > 0 { ((1 as u64) << (sometimes_defs.len as! u64)) - 1 }
                                 else { 0 };
        for s in 0..nv_pf {
            if state_post_fault[s] != 0 {
                post_fault_states += 1;
                if sometimes_defs.len > 0 && (sometimes_post_fault_hit & all_some_mask) != all_some_mask {
                    u_row.clear();
                    unpack_into(s, 1, u_row);
                    for v in 0..nv { cur[v] = u_row[v]; }
                    cur_ver += 1;
                    for si in 0..sometimes_defs.len {
                        if si < 64 && ((sometimes_post_fault_hit >> (si as! u64)) & 1) == 0 {
                            if eval_bool(defs[sometimes_defs[si]].body, -1) {
                                sometimes_post_fault_hit |= ((1 as u64) << (si as! u64));
                            }
                        }
                    }
                }
            }
        }
    }

    // Emit unified JSON audit report.
    var j: u8[>..] = [];
    format(j, "{\"states_distinct\":", n, ",\"states_generated\":", generated, ",\"depth\":", final_depth,
           ",\"truncated\":", if truncated { "true" } else { "false" });
    j.append(",\"dead_actions\":[");
    var df: i64 = 0;
    for a in 0..na {
        if a < act_firings.len && act_firings[a] == 0 {
            if df > 0 { j.push(','); }
            df += 1;
            json_escape_into(j, hook_action_name(a));
        }
    }
    j.append("],\"unreached_sometimes\":[");
    var us: i64 = 0;
    for i in 0..sometimes_defs.len {
        if i < 64 && ((sometimes_hit >> (i as! u64)) & 1) == 0 {
            if us > 0 { j.push(','); }
            us += 1;
            json_escape_into(j, name_text(defs[sometimes_defs[i]].name));
        }
    }
    j.append("],\"fault_actions\":[");
    var fa_c: i64 = 0;
    for a in 0..na {
        if a < action_is_fault.len && action_is_fault[a] {
            if fa_c > 0 { j.push(','); }
            fa_c += 1;
            json_escape_into(j, hook_action_name(a));
        }
    }
    format(j, "],\"post_fault_states\":", post_fault_states, ",\"post_fault_unreached_sometimes\":[");
    var pfus: i64 = 0;
    if has_fault_actions && !pf_untracked_sym {
        for i in 0..sometimes_defs.len {
            if i < 64 && ((sometimes_post_fault_hit >> (i as! u64)) & 1) == 0 {
                if pfus > 0 { j.push(','); }
                pfus += 1;
                json_escape_into(j, name_text(defs[sometimes_defs[i]].name));
            }
        }
    }
    j.append("],\"vacuous_clauses\":[");
    var vc: i64 = 0;
    for vi in 0..vac_nodes.len {
        if vac_hits[vi] == 0 {
            let vn = vac_nodes[vi];
            let cfg_disabled = !vac_quant[vi] && vac_is_imp[vi]
                && (nodes[vn].k == N_IMPLIES || nodes[vn].k == N_IF) && nodes[nodes[vn].a].isk == 1;
            if vc > 0 { j.push(','); }
            vc += 1;
            j.append("{\"invariant\":");
            json_escape_into(j, name_text(defs[invariants[vac_inv_idx[vi]]].name));
            let vkind: const u8[:] = if nodes[vn].k == N_IF { "if_branch" }
                                     else if vac_quant[vi] { "quantified_implies" }
                                     else if vac_is_imp[vi] { "implies" }
                                     else { "forall" };
            format(j, ",\"kind\":\"", vkind,
                   "\",\"line\":", nodes[vn].line & 1048575,
                   ",\"severity\":\"", if cfg_disabled { "info" } else { "warn" }, "\"}");
        }
    }
    j.append("],\"sole_blockers\":[");
    for i in 0..sb_act.len {
        if i > 0 { j.push(','); }
        j.append("{\"action\":");
        json_escape_into(j, hook_action_name(sb_act[i]));
        format(j, ",\"line\":", sb_line[i], "}");
    }
    j.append("],\"failure_slices\":[");
    for i in 0..fs_kind.len {
        if i > 0 { j.push(','); }
        let is_some = fs_kind[i] == 1;
        j.append("{\"target\":");
        if is_some { json_escape_into(j, name_text(defs[sometimes_defs[fs_target_id[i]]].name)); }
        else { json_escape_into(j, hook_action_name(fs_target_id[i])); }
        format(j, ",\"kind\":\"", if is_some { "unreached_sometimes" } else { "dead_action" },
               "\",\"total_conjuncts\":", fs_total[i], ",\"lines\":[");
        let o0 = fs_off[i];
        let o1 = fs_off[i + 1];
        for k in o0..o1 {
            if k > o0 { j.push(','); }
            format(j, fs_line[k]);
        }
        j.append("],\"indices\":[");
        for k in o0..o1 {
            if k > o0 { j.push(','); }
            format(j, fs_idx[k]);
        }
        j.append("]}");
    }
    j.append("],\"must_assign\":[");
    for i in 0..must_assign_acts.len {
        if i > 0 { j.push(','); }
        j.append("{\"action\":");
        json_escape_into(j, hook_action_name(must_assign_acts[i]));
        j.append(",\"var\":");
        json_escape_into(j, hook_var_name(must_assign_vars[i]));
        j.push('}');
    }
    j.append("],\"must_prime\":[");
    for i in 0..must_prime_acts.len {
        if i > 0 { j.push(','); }
        j.append("{\"action\":");
        json_escape_into(j, hook_action_name(must_prime_acts[i]));
        j.append(",\"var\":");
        json_escape_into(j, hook_var_name(must_prime_vars[i]));
        format(j, ",\"line\":", must_prime_lines[i], "}");
    }
    j.append("],\"vacuous_fairness\":[");
    for i in 0..vac_fair_kind.len {
        if i > 0 { j.push(','); }
        format(j, "{\"kind\":\"", if vac_fair_kind[i] == 1 { "SF" } else { "WF" }, "\",\"line\":", vac_fair_line[i], "}");
    }
    j.append("],\"const_vars\":[");
    var cv: i64 = 0;
    for v in 0..nuv {
        if var_distinct[v] <= 1 {
            if cv > 0 { j.push(','); }
            cv += 1;
            json_escape_into(j, hook_var_name(v));
        }
    }
    j.append("],\"coi_bloat_vars\":[");
    var cbv: i64 = 0;
    for v in 0..nuv {
        if !vm_has(read_mask, v) && var_distinct[v] > 1 {
            if cbv > 0 { j.push(','); }
            cbv += 1;
            json_escape_into(j, hook_var_name(v));
        }
    }
    j.append("],\"explosion\":[");
    for v in 0..nuv {
        if v > 0 { j.push(','); }
        j.append("{\"var\":");
        json_escape_into(j, hook_var_name(v));
        format(j, ",\"distinct_vals\":", var_distinct[v], ",\"states_without\":", var_loo_states[v], "}");
    }
    j.append("],\"unlisted_preds\":[");
    for i in 0..unlisted_defs.len {
        if i > 0 { j.push(','); }
        json_escape_into(j, name_text(defs[unlisted_defs[i]].name));
    }
    j.append("],\"symmetry_hints\":[");
    for i in 0..sym_hints.len {
        if i > 0 { j.push(','); }
        json_escape_into(j, name_text(defs[sym_hints[i]].name));
    }
    // Stage 48A (`CP-168b`): Per-invariant variable read sets and unique-variable coverage `U(I_k)`.
    var inv_masks: VMask[>..] = [];
    for ii in 0..invariants.len {
        var im = vm_zero();
        collect_vars_read(defs[invariants[ii]].body, im, false);
        inv_masks.push(im);
    }
    j.append("],\"invariant_vars\":[");
    for ii in 0..invariants.len {
        if ii > 0 { j.push(','); }
        j.append("{\"name\":");
        json_escape_into(j, name_text(defs[invariants[ii]].name));
        j.append(",\"vars\":[");
        var vc2: i64 = 0;
        for v in 0..nuv {
            if vm_has(inv_masks[ii], v) {
                if vc2 > 0 { j.push(','); }
                vc2 += 1;
                json_escape_into(j, hook_var_name(v));
            }
        }
        j.append("],\"unique_vars\":[");
        var uvc: i64 = 0;
        for v in 0..nuv {
            if !vm_has(inv_masks[ii], v) { continue; }
            var shared = false;
            for jj in 0..invariants.len {
                if jj != ii && vm_has(inv_masks[jj], v) { shared = true; break; }
            }
            if !shared {
                if uvc > 0 { j.push(','); }
                uvc += 1;
                json_escape_into(j, hook_var_name(v));
            }
        }
        j.append("]}");
    }
    j.append("]}");
    if save_sts_path.len > 0 && n > 0 && !truncated {
        let _ = save_sts_snapshot(save_sts_path[..]);
    }
    print(j);
}

// ---- Init == empty Conflicting Conjunct Core (`--init-core`) ----
// Checks whether a subset of Init conjuncts is satisfiable:
// - Collects variables assigned (`x = e` / `x \in S`) vs read by pure guards in the subset.
// - Drops guards that reference an unassigned variable (free variable -> satisfiable!), avoiding
//   `variable read before it is assigned` crashes on `Init == x = 1 /\ x > 5`!
// - Also honors `.cfg` `CONSTRAINT`s when all variables are assigned!
fn init_assign_var(cn: i64) -> i64 {
    let k = nodes[cn].k;
    if k != N_EQ && k != N_IN { return -1; }
    var t = nodes[cn].a;
    while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
    if t >= 0 && nodes[t].k == N_VAR { return nodes[t].a; }
    return -1;
}

fn mask_subset(rm: const VMask&, am: const VMask&) -> bool {
    for v in 0..nv { if vm_has(rm, v) && !vm_has(am, v) { return false; } }
    return true;
}

fn init_subset_satisfiable(conjs: i64[:], active: bool[:]) -> bool {
    // Fixed-point closure: an assignment `v = e` / `v \in S` only binds `v` (and is safe to execute)
    // once every variable read by its RHS `e`/`S` is already bound in `amask`.
    var amask = vm_zero();
    var ready: bool[>..] = [];
    ready.resize(conjs.len, false);
    var prog = true;
    while prog {
        prog = false;
        for i in 0..conjs.len {
            if !active[i] || ready[i] { continue; }
            let cn = conjs[i];
            let v = init_assign_var(cn);
            if v >= 0 {
                var rhs_rm = vm_zero();
                collect_vars_read(nodes[cn].b, rhs_rm, false);
                if mask_subset(rhs_rm, amask) {
                    vm_set(amask, v);
                    ready[i] = true;
                    prog = true;
                }
            }
        }
    }
    let mark = pstk.len;
    for i in 0..conjs.len {
        if !active[i] { continue; }
        let cn = conjs[i];
        if ready[i] {
            pstk.push(cn);
        } else if init_assign_var(cn) < 0 {
            // Pure guard conjunct: only include if every variable it reads is assigned in `amask`.
            var rm = vm_zero();
            collect_vars_read(cn, rm, false);
            if mask_subset(rm, amask) { pstk.push(cn); }
        }
    }
    if pstk.len == mark { return true; }
    let nd = if pstk.len - mark == 1 { pstk.pop() } else { node_kids(N_AND, 0, mark, 0) };
    var all_vars_assigned = true;
    for v in 0..nv { if !vm_has(amask, v) { all_vars_assigned = false; break; } }

    let saved_init = init_n;
    init_n = nd;
    var ok = false;
    if all_vars_assigned && constraints.len > 0 {
        sim_mode = true;
        sim_succs.clear();
        nsucc = 0;
        wgen = 0;
        initmode = true;
        for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
        hook_init();
        initmode = false;
        sim_mode = false;
        ok = nsucc > 0;
    } else {
        enabled_mode = true;
        enabled_hit = false;
        initmode = true;
        for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
        hook_init();
        initmode = false;
        enabled_mode = false;
        ok = enabled_hit;
    }
    init_n = saved_init;
    return ok;
}

fn run_init_core_json() {
    var conjs: i64[>..] = [];
    collect_and_conjuncts(init_n, conjs);
    var active: bool[>..] = [];
    active.resize(conjs.len, true);
    let base_sat = init_subset_satisfiable(conjs, active);
    if !base_sat && conjs.len > 1 {
        // Greedy 1-minimal core: drop any conjunct whose removal STILL leaves 0 initial states.
        for i in 0..conjs.len {
            active[i] = false;
            if init_subset_satisfiable(conjs, active) { active[i] = true; }
        }
    }
    var j: u8[>..] = [];
    format(j, "{\"init_states\":", if base_sat { 1 } else { 0 }, ",\"total_conjuncts\":", conjs.len, ",\"core\":[");
    if !base_sat {
        var first = true;
        for i in 0..conjs.len {
            if !active[i] { continue; }
            if !first { j.push(','); }
            first = false;
            format(j, "{\"index\":", i, ",\"line\":", nodes[conjs[i]].line & 1048575, "}");
        }
    }
    j.append("]}");
    print(j);
}

// ---- AST Mutation Engine (`--list-mutants`, `--list-mutants-all`, & `--mutant-id <k>`) ----
// Stage 47B (`CP-168a`): Oracle-vs-Model Separation + Complete 8-Op Rule x Op Mutation Grid:
//   0 = UpdateToUnchanged (`x' = e` -> `x' = x`)
//   1 = NegateRel (`<`/`<=`/`>`/`>=`/`=`/`#` on unprimed comparisons -> relational negation)
//   2 = NegateLit (`~P` -> `P`, or `TRUE` <-> `FALSE`)
//   3 = UnchangedHavoc (`UNCHANGED x` or tuple element -> `x' \in ObservedDomain(x)` over exact reachable BFS)
//   4 = DropConjunct (`A /\ B /\ ...` -> replace unprimed guard conjunct `sub_idx` with `TRUE`)
//   5 = ConstTrue / ConstFalse (`sub_idx=1` -> `TRUE`, `sub_idx=0` -> `FALSE` on guards / `IF` conditions)
//   6 = ShiftBound (`<` <-> `<=`, `>` <-> `>=`, or `e + 1` / `e - 1` shift)
//   7 = DropIfBranch (`IF c THEN a ELSE b` -> `a` [`sub_idx=0`] or `b` [`sub_idx=1`])
//   8 = DropSetOp (`A \cup B` / `A \cap B` / `A \ B` -> `A` [`sub_idx=0`] or `B` [`sub_idx=1`])
struct MutantSite { node_id: i64, kind: i64, line: i64, act_id: i64, sub_idx: i64 = -1, op_def: i64 = -1 }

fn is_unprimed_guard_node(n: i64) -> bool {
    if n < 0 { return false; }
    var wm = vm_zero();
    collect_vars_written(n, wm);
    return vm_is_empty(wm);
}

recursive fn scan_mutants_in(n: i64, act_id: i64, cur_op_def: i64, max_cap: i64,
                             out: MutantSite[>..]&, seen_defs: i64[>..]&, oracle_root: const bool[:]) {
    if n < 0 || out.len >= max_cap { return; }
    let nd = nodes[n];
    if nd.k == N_SUBST { scan_mutants_in(nd.a, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); return; }
    if nd.k == N_DEF || nd.k == N_APPLY {
        if nd.k == N_APPLY {
            for i in 0..nd.n { scan_mutants_in(kid(n, i), act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); }
        }
        let d = nd.a;
        // Stage 47B (`CP-168a`): Only protect oracle roots (`invariants[]`/`props[]`/`sometimes_defs[]`),
        // NEVER shield model helpers / derived result operators (e.g. `AtRisk`, `TestUnknown`)!
        if d < 0 || d >= oracle_root.len || oracle_root[d] { return; }
        for sd in seen_defs { if sd == d { return; } }
        seen_defs.push(d);
        scan_mutants_in(defs[d].body, act_id, d, max_cap, out, seen_defs, oracle_root);
        return;
    }
    let ln = nd.line & 1048575;
    let in_init_root = act_id < 0 && cur_op_def < 0;
    let is_init_bind = in_init_root && (nd.k == N_EQ || nd.k == N_IN) && nodes[nd.a].k == N_VAR;
    if nd.k == N_EQ && nodes[nd.a].k == N_PRIME {
        var t = nodes[nd.a].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        if t >= 0 && nodes[t].k == N_VAR && !(nodes[nd.b].k == N_VAR && nodes[nd.b].a == nodes[t].a) {
            out.push(MutantSite { node_id: n, kind: 0, line: ln, act_id: act_id, op_def: cur_op_def });
        }
        // Also scan RHS expression of `x' = expr` so derived calls like `flagged' = AtRisk(bal + 1)` are mutated!
        scan_mutants_in(nd.b, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root);
        return;
    }
    if is_init_bind {
        // Never mutate Init variable bindings into unassigned-variable runtime errors; scan RHS expression instead!
        scan_mutants_in(nd.b, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root);
        return;
    }
    if (nd.k == N_LT || nd.k == N_LE || nd.k == N_GT || nd.k == N_GE || nd.k == N_EQ || nd.k == N_NEQ)
        && nodes[nd.a].k != N_PRIME && nodes[nd.b].k != N_PRIME {
        out.push(MutantSite { node_id: n, kind: 1, line: ln, act_id: act_id, op_def: cur_op_def });
        if out.len < max_cap && (nd.k == N_LT || nd.k == N_LE || nd.k == N_GT || nd.k == N_GE) {
            out.push(MutantSite { node_id: n, kind: 6, line: ln, act_id: act_id, sub_idx: 0, op_def: cur_op_def });
        }
        if out.len < max_cap {
            out.push(MutantSite { node_id: n, kind: 5, line: ln, act_id: act_id, sub_idx: 1, op_def: cur_op_def });
        }
        if out.len < max_cap {
            out.push(MutantSite { node_id: n, kind: 5, line: ln, act_id: act_id, sub_idx: 0, op_def: cur_op_def });
        }
    }
    if nd.k == N_NOT {
        out.push(MutantSite { node_id: n, kind: 2, line: ln, act_id: act_id, sub_idx: 0, op_def: cur_op_def });
    }
    if nd.k == N_CONSTV && (nd.a == v_true || nd.a == v_false) {
        out.push(MutantSite { node_id: n, kind: 2, line: ln, act_id: act_id, sub_idx: 1, op_def: cur_op_def });
    }
    if nd.k == N_AND && nd.n >= 2 {
        for ci in 0..nd.n {
            if out.len >= max_cap { break; }
            let cn = kid(n, ci);
            let cn_init_bind = in_init_root && (nodes[cn].k == N_EQ || nodes[cn].k == N_IN) && nodes[nodes[cn].a].k == N_VAR;
            if !cn_init_bind && is_unprimed_guard_node(cn) {
                out.push(MutantSite { node_id: n, kind: 4, line: nodes[cn].line & 1048575, act_id: act_id, sub_idx: ci, op_def: cur_op_def });
            }
        }
    }
    if nd.k == N_IF {
        if out.len < max_cap { out.push(MutantSite { node_id: n, kind: 7, line: ln, act_id: act_id, sub_idx: 0, op_def: cur_op_def }); }
        if out.len < max_cap && nd.c >= 0 { out.push(MutantSite { node_id: n, kind: 7, line: ln, act_id: act_id, sub_idx: 1, op_def: cur_op_def }); }
    }
    if nd.k == N_CUP || nd.k == N_CAP || nd.k == N_SETMINUS {
        if out.len < max_cap { out.push(MutantSite { node_id: n, kind: 8, line: ln, act_id: act_id, sub_idx: 0, op_def: cur_op_def }); }
        if out.len < max_cap && nd.k != N_SETMINUS { out.push(MutantSite { node_id: n, kind: 8, line: ln, act_id: act_id, sub_idx: 1, op_def: cur_op_def }); }
    }
    if nd.k == N_UNCHANGED {
        var t = nd.a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        if t >= 0 && nodes[t].k == N_VAR {
            out.push(MutantSite { node_id: n, kind: 3, line: ln, act_id: act_id, sub_idx: -1, op_def: cur_op_def });
        } else if t >= 0 && nodes[t].k == N_TUPLE {
            for ki in 0..nodes[t].n {
                if out.len >= max_cap { break; }
                var ek = kid(t, ki);
                while ek >= 0 && nodes[ek].k == N_SUBST { ek = nodes[ek].a; }
                if ek >= 0 && nodes[ek].k == N_VAR {
                    out.push(MutantSite { node_id: n, kind: 3, line: ln, act_id: act_id, sub_idx: ki, op_def: cur_op_def });
                }
            }
        }
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { scan_mutants_in(kid(n, i), act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); }
    }
    if a_ref(n) { scan_mutants_in(nd.a, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); }
    if b_ref(nd.k) && nd.b >= 0 { scan_mutants_in(nd.b, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); }
    if nd.k == N_IF && nd.c >= 0 { scan_mutants_in(nd.c, act_id, cur_op_def, max_cap, out, seen_defs, oracle_root); }
}

fn collect_all_mutants(out: MutantSite[>..]&, max_cap: i64 = 128) {
    out.clear();
    var oracle_root: bool[>..] = [];
    oracle_root.resize(defs.len, false);
    for d in invariants { if d >= 0 && d < oracle_root.len { oracle_root[d] = true; } }
    for d in props { if d >= 0 && d < oracle_root.len { oracle_root[d] = true; } }
    for d in sometimes_defs { if d >= 0 && d < oracle_root.len { oracle_root[d] = true; } }
    for d in constraints { if d >= 0 && d < oracle_root.len { oracle_root[d] = true; } }
    var seen_defs: i64[>..] = [];
    for a in 0..act_nodes.len {
        scan_mutants_in(act_nodes[a], a, -1, max_cap, out, seen_defs, oracle_root);
    }
    if init_n >= 0 && out.len < max_cap {
        scan_mutants_in(init_n, -1, -1, max_cap, out, seen_defs, oracle_root);
    }
    // Also scan root-module derived/result model operators not yet visited via `Next`/`Init`!
    if root_inst >= 0 && out.len < max_cap {
        let e0 = insts[root_inst].e0;
        let e1 = e0 + insts[root_inst].ne;
        for j in e0..e1 {
            if out.len >= max_cap { break; }
            let x = imap[j];
            if !x.own || x.def < 0 { continue; }
            let d = x.def;
            if d >= oracle_root.len || oracle_root[d] || d == spec_def { continue; }
            let nm = name_text(defs[d].name);
            if nm == "Init" || nm == "Next" || nm == "Spec" || nm == "vars" { continue; }
            var already = false;
            for sd in seen_defs { if sd == d { already = true; break; } }
            if already { continue; }
            seen_defs.push(d);
            scan_mutants_in(defs[d].body, -1, d, max_cap, out, seen_defs, oracle_root);
        }
    }
}

fn mutant_kind_name(k: i64, sub_idx: i64 = -1) -> const u8[:] {
    if k == 0 { return "UpdateToUnchanged"; }
    if k == 1 { return "NegateRel"; }
    if k == 2 { return "NegateLit"; }
    if k == 3 { return "UnchangedHavoc"; }
    if k == 4 { return "DropConjunct"; }
    if k == 5 { return if sub_idx == 1 { "ConstTrue" } else { "ConstFalse" }; }
    if k == 6 { return "ShiftBound"; }
    if k == 7 { return "DropIfBranch"; }
    if k == 8 { return "DropSetOp"; }
    if k == 9 { return "PartialActionRetain"; }
    if k == 10 { return "SwapSameTypeVar"; }
    return "Unknown";
}

fn collect_observed_domain(target_v: i64, out_vals: i64[>..]&) {
    out_vals.clear();
    sim_rng.s = 0x9e3779b97f4a7c15;
    sim_mode = true;
    sim_succs.clear();
    nsucc = 0;
    wgen = 0;
    initmode = true;
    for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
    hook_init();
    initmode = false;
    let ninit = nsucc;
    if ninit > 0 {
        var init_pool: i64[>..] = [];
        for x in sim_succs { init_pool.push(x); }
        for i in 0..ninit {
            let val = init_pool[i * nv + target_v];
            var dup = false;
            for sv in out_vals { if sv == val { dup = true; break; } }
            if !dup && out_vals.len < 17 { out_vals.push(val); }
        }
        for tr in 0..16 {
            let pick0 = (sim_next_u64() % (ninit as! u64)) as! i64;
            for v in 0..nv { cur[v] = init_pool[pick0 * nv + v]; nxt[v] = -1; }
            cur_ver += 1;
            for step in 0..16 {
                sim_succs.clear();
                nsucc = 0;
                wgen = 0;
                for v in 0..nv { nxt[v] = -1; }
                hook_next();
                if nsucc == 0 { break; }
                for si in 0..nsucc {
                    let val = sim_succs[si * nv + target_v];
                    var dup = false;
                    for sv in out_vals { if sv == val { dup = true; break; } }
                    if !dup && out_vals.len < 17 { out_vals.push(val); }
                }
                if out_vals.len > 16 { break; }
                let pick = (sim_next_u64() % (nsucc as! u64)) as! i64;
                for v in 0..nv { cur[v] = sim_succs[pick * nv + v]; nxt[v] = -1; }
                cur_ver += 1;
            }
            if out_vals.len > 16 { break; }
        }
    }
    sim_mode = false;
    sim_succs.clear();
    wgen = 0;
    nsucc = 0;
    for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
    cur_ver += 1;
}

fn apply_mutant_site_checked(m: MutantSite, exit_on_skip: bool = true) -> bool {
    jiti_ast_gen += 1;
    let n = m.node_id;
    let ln = nodes[n].line;
    if m.kind == 0 {
        var t = nodes[nodes[n].a].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        nodes[n].b = t;
    } else if m.kind == 1 {
        // NegateRel: true relational negation (`<` <-> `>=`, `<=` <-> `>`, `=` <-> `#`)
        let k = nodes[n].k;
        nodes[n].k = (match k {
            N_LT => N_GE,
            N_GE => N_LT,
            N_LE => N_GT,
            N_GT => N_LE,
            N_EQ => N_NEQ,
            _ => N_EQ,
        }) as! u8;
    } else if m.kind == 2 {
        if m.sub_idx == 1 && nodes[n].k == N_CONSTV {
            nodes[n].a = (if nodes[n].a == v_true { v_false } else { v_true }) as! i32;
        } else {
            let inner = nodes[n].a;
            nodes[n] = nodes[inner];
        }
    } else if m.kind == 3 {
        var t = nodes[n].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        if m.sub_idx < 0 {
            let vv = nodes[t].a;
            var dom: i64[>..] = [];
            collect_observed_domain(vv, dom);
            if dom.len < 2 || dom.len > 16 {
                if exit_on_skip {
                    eprint("mutant skipped: UnchangedHavoc domain size ", dom.len, " outside [2..16]");
                    exit(2);
                }
                return false;
            }
            let mark = tmp.len;
            for val in dom { tmp.push(val); }
            let set_v = mk_set(mark);
            let dom_nd = node(N_CONSTV, set_v, 0, ln);
            let prime_nd = node(N_PRIME, t, 0, ln);
            nodes[n].k = N_IN;
            nodes[n].a = prime_nd as! i32;
            nodes[n].b = dom_nd as! i32;
            nodes[n].c = 0;
            nodes[n].n = 0;
        } else {
            // Tuple `UNCHANGED <<v0, v1, ...>>`: havoc element `m.sub_idx`, preserve `UNCHANGED` on remaining elements!
            var ek = kid(t, m.sub_idx);
            while ek >= 0 && nodes[ek].k == N_SUBST { ek = nodes[ek].a; }
            let vv = nodes[ek].a;
            var dom: i64[>..] = [];
            collect_observed_domain(vv, dom);
            if dom.len < 2 || dom.len > 16 {
                if exit_on_skip {
                    eprint("mutant skipped: UnchangedHavoc domain size ", dom.len, " outside [2..16]");
                    exit(2);
                }
                return false;
            }
            let mark = tmp.len;
            for val in dom { tmp.push(val); }
            let set_v = mk_set(mark);
            let dom_nd = node(N_CONSTV, set_v, 0, ln);
            let prime_nd = node(N_PRIME, ek, 0, ln);
            let in_nd = node(N_IN, prime_nd, dom_nd, ln);
            let tn = nodes[t].n;
            if tn <= 1 {
                nodes[n] = nodes[in_nd];
            } else {
                var conj: i64[>..] = [];
                conj.push(in_nd);
                for j in 0..tn {
                    if j != m.sub_idx { conj.push(node(N_UNCHANGED, kid(t, j), 0, ln)); }
                }
                let amark = pstk.len;
                for cnd in conj { pstk.push(cnd); }
                let and_nd = node_kids(N_AND, 0, amark, ln);
                nodes[n] = nodes[and_nd];
            }
        }
    } else if m.kind == 4 {
        // DropConjunct: replace conjunct `m.sub_idx` in `N_AND` with `TRUE`.
        let ci = m.sub_idx;
        if ci >= 0 && ci < nodes[n].n {
            kids[nodes[n].kid + ci] = node(N_CONSTV, v_true, 0, ln);
        }
    } else if m.kind == 5 {
        // ConstTrue (`sub_idx == 1`) / ConstFalse (`sub_idx == 0`)
        nodes[n].k = N_CONSTV;
        nodes[n].a = (if m.sub_idx == 1 { v_true } else { v_false }) as! i32;
        nodes[n].b = 0;
        nodes[n].c = 0;
        nodes[n].n = 0;
    } else if m.kind == 6 {
        // ShiftBound: `<` <-> `<=`, `>` <-> `>=` (off-by-one boundary shift!)
        let k = nodes[n].k;
        nodes[n].k = (match k {
            N_LT => N_LE,
            N_LE => N_LT,
            N_GT => N_GE,
            _ => N_GT,
        }) as! u8;
    } else if m.kind == 7 {
        // DropIfBranch: `IF c THEN a ELSE b` -> `a` (`sub_idx == 0`) or `b` (`sub_idx == 1`)
        let target_n = if m.sub_idx == 0 { nodes[n].b } else { nodes[n].c };
        if target_n >= 0 { nodes[n] = nodes[target_n]; }
    } else if m.kind == 8 {
        // DropSetOp: `A \cup B` / `A \cap B` / `A \ B` -> `A` (`sub_idx == 0`) or `B` (`sub_idx == 1`)
        let target_n = if m.sub_idx == 0 { nodes[n].a } else { nodes[n].b };
        if target_n >= 0 { nodes[n] = nodes[target_n]; }
    } else if m.kind == 9 {
        // PartialActionRetain (`CP-168b`): Retain all sibling updates while havocing target primed var `v'`.
        var t = nodes[nodes[n].a].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        let vv = nodes[t].a;
        var dom: i64[>..] = [];
        collect_observed_domain(vv, dom);
        // Augment integer domains with out-of-range witnesses so range invariants on `U(I_k)` are also tested!
        var has_int = false;
        var min_i: i64 = 9223372036854775807;
        var max_i: i64 = -9223372036854775807;
        for val in dom {
            if vk(val) == V_INT {
                has_int = true;
                let iv = vint(val);
                if iv < min_i { min_i = iv; }
                if iv > max_i { max_i = iv; }
            }
        }
        if has_int && dom.len < 16 {
            dom.push(mk_int(min_i - 1));
            if dom.len < 16 { dom.push(mk_int(max_i + 1)); }
        }
        if dom.len < 2 {
            if exit_on_skip {
                eprint("mutant skipped: PartialActionRetain domain size ", dom.len, " < 2");
                exit(2);
            }
            return false;
        }
        let mark = tmp.len;
        for val in dom { tmp.push(val); }
        let set_v = mk_set(mark);
        let dom_nd = node(N_CONSTV, set_v, 0, ln);
        nodes[n].k = N_IN;
        nodes[n].b = dom_nd as! i32;
        nodes[n].c = 0;
        nodes[n].n = 0;
    } else if m.kind == 10 {
        // SwapSameTypeVar (`CP-168b`): Swap state variable reference `v1` with same-kind `m.sub_idx` (`v2`).
        if nodes[n].k == N_VAR && m.sub_idx >= 0 && m.sub_idx < nv {
            nodes[n].a = m.sub_idx as! i32;
        }
    }
    // Re-mark constant & variable masks cleanly so no stale ancestor `cache`/`rm`/`pm` survives!
    for idx in first_resolved..nodes.len {
        if nodes[idx].k != N_UNCHANGED && nodes[idx].k != N_BOXACT && nodes[idx].k != N_TEMPORAL {
            nodes[idx].cache = -1;
        }
        if idx < node_rm.len { node_rm[idx] = -1; }
        if idx < node_pm.len { node_pm[idx] = -1; }
    }
    rmasks.clear();
    pmasks.clear();
    plan_cache_clear();
    mark_constants();
    return true;
}

fn apply_mutant_site(m: MutantSite) {
    let _ = apply_mutant_site_checked(m, true);
}

// ---- Stage 48A (`CP-168b`): `PartialActionRetain` Synthesizer for `U(I_k)` Unique-Var Guarded Redundancy ----
recursive fn find_primed_assign_for_var(n: i64, tv: i64, seen_defs: i64[>..]&) -> i64 {
    if n < 0 { return -1; }
    let nd = nodes[n];
    if nd.k == N_SUBST { return find_primed_assign_for_var(nd.a, tv, seen_defs); }
    if nd.k == N_DEF {
        for sd in seen_defs { if sd == nd.a { return -1; } }
        seen_defs.push(nd.a);
        return find_primed_assign_for_var(defs[nd.a].body, tv, seen_defs);
    }
    if (nd.k == N_EQ || nd.k == N_IN) && nodes[nd.a].k == N_PRIME {
        var t = nodes[nd.a].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        if t >= 0 && nodes[t].k == N_VAR && nodes[t].a == tv { return n; }
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n {
            let r = find_primed_assign_for_var(kid(n, i), tv, seen_defs);
            if r >= 0 { return r; }
        }
    }
    if a_ref(n) {
        let r = find_primed_assign_for_var(nd.a, tv, seen_defs);
        if r >= 0 { return r; }
    }
    if b_ref(nd.k) && nd.b >= 0 {
        let r = find_primed_assign_for_var(nd.b, tv, seen_defs);
        if r >= 0 { return r; }
    }
    if nd.k == N_IF && nd.c >= 0 {
        let r = find_primed_assign_for_var(nd.c, tv, seen_defs);
        if r >= 0 { return r; }
    }
    return -1;
}

fn synthesize_and_apply_partial_retain(var_name: const u8[:]) -> bool {
    var tv: i64 = -1;
    for v in 0..nv {
        if hook_var_name(v) == var_name { tv = v; break; }
    }
    if tv < 0 { return false; }
    var best_node: i64 = -1;
    var best_act: i64 = -1;
    for a in 0..act_nodes.len {
        var seen: i64[>..] = [];
        let nd = find_primed_assign_for_var(act_nodes[a], tv, seen);
        if nd >= 0 {
            best_node = nd;
            best_act = a;
            // Prefer an action that also writes/touches other variables (true partial-retain)!
            var wm = vm_zero();
            collect_vars_written(act_nodes[a], wm);
            var wcnt: i64 = 0;
            for v in 0..nv { if vm_has(wm, v) { wcnt += 1; } }
            if wcnt >= 2 { break; }
        }
    }
    if best_node < 0 { return false; }
    let ms = MutantSite { node_id: best_node, kind: 9, line: nodes[best_node].line & 1048575, act_id: best_act };
    apply_mutant_site(ms);
    return true;
}

// ---- Stage 48A (`CP-168b`): Zero-BFS `tla_sts1` Survivor Equivalence Probes ----
fn compute_fps_set_sig(fps: u64[>..]&) -> u64, u64, i64 {
    if fps.len == 0 { return 0, 0, 0; }
    sort_simd::sort_u64(fps[..]);
    var h1: u64 = 14695981039346656037;
    var h2: u64 = 0x9e3779b97f4a7c15;
    var cnt: i64 = 0;
    var prev: u64 = 0;
    for i in 0..fps.len {
        let f = fps[i];
        if cnt == 0 || f != prev {
            h1 = hash_mix(h1 ^ f);
            h2 = hash_mix(h2 + (f * 0xbf58476d1ce4e5b9));
            prev = f;
            cnt += 1;
        }
    }
    return h1, h2, cnt;
}

fn eval_step_sig_for_cur(act_id: i64, fps_buf: u64[>..]&, row_buf: i64[>..]&) -> u64, u64, i64 {
    trace_collect.clear();
    trace_collect_act.clear();
    trace_mode = true;
    initmode = false;
    for v in 0..nv { nxt[v] = -1; }
    if act_id >= 0 && act_id < act_nodes.len {
        cur_action_id = act_id;
        hook_next_action(act_id);
    } else {
        cur_action_id = -1;
        hook_next();
    }
    trace_mode = false;
    fps_buf.clear();
    let ns = if nv > 0 { trace_collect.len / nv } else { 0 };
    if row_buf.len < nv { row_buf.resize(nv, 0); }
    for si in 0..ns {
        for v in 0..nv { row_buf[v] = trace_collect[si * nv + v]; }
        fps_buf.push(state_fp(row_buf[..]));
    }
    return compute_fps_set_sig(fps_buf);
}

fn eval_init_sig(fps_buf: u64[>..]&, row_buf: i64[>..]&) -> u64, u64, i64 {
    trace_collect.clear();
    trace_collect_act.clear();
    trace_mode = true;
    initmode = true;
    for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
    cur_ver += 1;
    hook_init();
    initmode = false;
    trace_mode = false;
    fps_buf.clear();
    let ns = if nv > 0 { trace_collect.len / nv } else { 0 };
    if row_buf.len < nv { row_buf.resize(nv, 0); }
    for si in 0..ns {
        for v in 0..nv { row_buf[v] = trace_collect[si * nv + v]; }
        fps_buf.push(state_fp(row_buf[..]));
    }
    return compute_fps_set_sig(fps_buf);
}

// Step 1 of 4-step pure-helper domain inference: scan `src` for `\* @domain OpName(Dom1, Dom2, ...)`
fn parse_domain_annotation(op_name: const u8[:], np: i64, out_doms: i64[>..]&) -> bool {
    out_doms.clear();
    let needle = str("@domain ", op_name, "(");
    var pos0: i64 = 0;
    while pos0 < src.len {
        let rel = find_bytes(src[pos0..], needle[..]);
        if rel < 0 { return false; }
        let at = pos0 + rel;
        let arg_s = at + needle.len;
        var p = arg_s;
        var dp: i64 = 1;
        while p < src.len && src[p] != '\n' && dp > 0 {
            if src[p] == '(' { dp += 1; } else if src[p] == ')' { dp -= 1; }
            p += 1;
        }
        if dp == 0 && p > arg_s {
            let inner = src[arg_s..p - 1];
            var seg_s: i64 = 0;
            var bd: i64 = 0;
            for ci in 0..inner.len + 1 {
                let end_s = ci == inner.len;
                var split = end_s;
                if !end_s {
                    let ch = inner[ci];
                    if ch == '{' || ch == '(' || ch == '[' { bd += 1; }
                    else if (ch == '}' || ch == ')' || ch == ']') && bd > 0 { bd -= 1; }
                    else if ch == ',' && bd == 0 { split = true; }
                }
                if split {
                    let expr_s = inner[seg_s..ci];
                    let nd = parse_expr_in_root(expr_s);
                    if nd < 0 || nodes[nd].isk != 1 { out_doms.clear(); return false; }
                    let sv = eval(nd, -1);
                    if vk(sv) != V_SET || vlen(sv) == 0 { out_doms.clear(); return false; }
                    out_doms.push(sv);
                    seg_s = ci + 1;
                }
            }
            if out_doms.len == np { return true; }
            out_doms.clear();
        }
        pos0 = at + needle.len;
    }
    return false;
}

// Step 2 of 4-step pure-helper domain inference: scan ALL static call sites, union bounded binder domains,
// and fail closed (`any_unresolved = true`) if ANY call site passes an unresolved/non-constant-binder arg!
recursive fn infer_callsite_domains_rec(n: i64, target_def: i64, bnames: i64[>..]&, bdoms: i64[>..]&,
                                        out_doms: i64[>..]&, any_call: bool&, any_unresolved: bool&, seen_defs: i64[>..]&) {
    if n < 0 || any_unresolved { return; }
    let nd = nodes[n];
    if nd.k == N_SUBST { infer_callsite_domains_rec(nd.a, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs); return; }
    if nd.k == N_DEF {
        for sd in seen_defs { if sd == nd.a { return; } }
        seen_defs.push(nd.a);
        infer_callsite_domains_rec(defs[nd.a].body, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs);
        return;
    }
    if nd.k == N_EXISTS || nd.k == N_FORALL {
        let bm = bnames.len;
        for bi in 0..nd.n {
            let b = kid(n, bi);
            if nodes[b].c == 0 && nodes[b].b >= 0 && nodes[nodes[b].b].isk == 1 {
                let sv = eval(nodes[b].b, -1);
                if vk(sv) == V_SET && vlen(sv) > 0 {
                    bnames.push(nodes[b].a);
                    bdoms.push(sv);
                }
            }
        }
        infer_callsite_domains_rec(nd.a, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs);
        bnames.resize(bm);
        bdoms.resize(bm);
        return;
    }
    if nd.k == N_APPLY && nd.a == target_def && nd.n == out_doms.len {
        any_call = true;
        for pi in 0..nd.n {
            let arg = kid(n, pi);
            var matched = false;
            if nodes[arg].k == N_BOUND {
                var bi = bnames.len - 1;
                while bi >= 0 {
                    if bnames[bi] == nodes[arg].a {
                        out_doms[pi] = if out_doms[pi] < 0 { bdoms[bi] } else { set_op(out_doms[pi], bdoms[bi], 0) };
                        matched = true;
                        break;
                    }
                    bi -= 1;
                }
            }
            if !matched { any_unresolved = true; return; }
        }
    }
    if !has_raw_kids(n) {
        for i in 0..nd.n { infer_callsite_domains_rec(kid(n, i), target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs); }
    }
    if a_ref(n) { infer_callsite_domains_rec(nd.a, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs); }
    if b_ref(nd.k) && nd.b >= 0 { infer_callsite_domains_rec(nd.b, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs); }
    if nd.k == N_IF && nd.c >= 0 { infer_callsite_domains_rec(nd.c, target_def, bnames, bdoms, out_doms, any_call, any_unresolved, seen_defs); }
}

fn infer_pure_helper_domains(def_idx: i64, out_doms: i64[>..]&) -> bool {
    let d = defs[def_idx];
    let np = d.np;
    if np == 0 { out_doms.clear(); return true; }
    let op_nm = name_text(d.name);
    // Step 1: Explicit `\* @domain OpName(S1, ...)` (constant-only sets).
    if parse_domain_annotation(op_nm, np, out_doms) { return true; }
    // Step 2: Exhaustive static call-site binder union across `Next` & `Init` (fail-closed on any unresolved call site!).
    out_doms.clear();
    out_doms.resize(np, -1);
    var any_call = false;
    var any_unresolved = false;
    var bnames: i64[>..] = [];
    var bdoms: i64[>..] = [];
    var seen: i64[>..] = [];
    for a in 0..act_nodes.len {
        infer_callsite_domains_rec(act_nodes[a], def_idx, bnames, bdoms, out_doms, any_call, any_unresolved, seen);
    }
    if init_n >= 0 {
        infer_callsite_domains_rec(init_n, def_idx, bnames, bdoms, out_doms, any_call, any_unresolved, seen);
    }
    if !any_call || any_unresolved { out_doms.clear(); return false; }
    for pi in 0..np {
        if out_doms[pi] < 0 { out_doms.clear(); return false; }
    }
    // Bound Cartesian product <= 4096 (fail closed if domain blows up!)
    var prod: i64 = 1;
    for sv in out_doms {
        let sz = vlen(sv);
        if sz <= 0 { out_doms.clear(); return false; }
        prod *= sz;
        if prod > 4096 { out_doms.clear(); return false; }
    }
    return true;
}

fn emit_probe_json(verdict: const u8[:], scope: const u8[:], mid: i64, kind_s: const u8[:],
                   scanned: i64, witness: i64, reason: const u8[:] = "") {
    var j: u8[>..] = [];
    j.append("{\"verdict\":"); json_escape_into(j, verdict);
    j.append(",\"scope\":"); json_escape_into(j, scope);
    format(j, ",\"mutant_id\":", mid, ",\"kind\":");
    json_escape_into(j, kind_s);
    format(j, ",\"states_scanned\":", scanned, ",\"witness_idx\":", witness);
    if reason.len > 0 {
        j.append(",\"reason\":");
        json_escape_into(j, reason);
    }
    j.push('}');
    print(j);
}

fn run_probe_mutant_on_sts(mid: i64, in_batch: bool = false) {
    var ms: MutantSite[>..] = [];
    collect_all_mutants(ms, 2048);
    if mid < 0 || mid >= ms.len {
        if in_batch {
            emit_probe_json("INAPPLICABLE", "unknown", mid, "out_of_range", 0, -1, "mutant_id_out_of_range");
            return;
        }
        eprint("error: --probe-mutant out of range (", mid, " >= ", ms.len, ")");
        exit(2);
    }
    let m = ms[mid];
    let kname = mutant_kind_name(m.kind, m.sub_idx);
    var fps_buf: u64[>..] = [];
    var row_buf: i64[>..] = [];
    row_buf.resize(nv, 0);

    // Case A: Action mutant (`m.act_id >= 0`) — zero-BFS step-relation equality `S_orig(s) == S_mut(s)` over `tla_sts1`!
    // Soundness: when the mutant sits inside a shared helper def (`m.op_def >= 0`), probe FULL `Next` (`-1`) AND `Init`
    // so divergence in any other action or Init calling that helper is never missed!
    if m.act_id >= 0 {
        let probe_act = if m.op_def >= 0 { -1 } else { m.act_id };
        var oh_init1: u64 = 0; var oh_init2: u64 = 0; var oh_init_cnt: i64 = 0;
        if m.op_def >= 0 {
            oh_init1, oh_init2, oh_init_cnt = eval_init_sig(fps_buf, row_buf);
        }
        var orig_h1: u64[>..] = [];
        var orig_h2: u64[>..] = [];
        var orig_cnt: i64[>..] = [];
        orig_h1.resize(nstates, 0);
        orig_h2.resize(nstates, 0);
        orig_cnt.resize(nstates, 0);
        var u_chunk: u32[>..] = [];
        var base: i64 = 0;
        while base < nstates {
            let cnt = min(256, nstates - base);
            u_chunk.clear();
            unpack_into(base, cnt, u_chunk);
            for k in 0..cnt {
                let si = base + k;
                for v in 0..nv { cur[v] = u_chunk[k * nv + v]; }
                cur_ver += 1;
                let h1, h2, sc = eval_step_sig_for_cur(probe_act, fps_buf, row_buf);
                orig_h1[si] = h1;
                orig_h2[si] = h2;
                orig_cnt[si] = sc;
            }
            base += cnt;
        }
        if !apply_mutant_site_checked(m, !in_batch) {
            emit_probe_json("INAPPLICABLE", "action", mid, kname, 0, -1, "mutant_not_applicable");
            return;
        }
        if m.op_def >= 0 {
            let mh_i1, mh_i2, mh_ic = eval_init_sig(fps_buf, row_buf);
            if mh_ic != oh_init_cnt || mh_i1 != oh_init1 || mh_i2 != oh_init2 {
                emit_probe_json("PROBE_VIOLATED", "action", mid, kname, 1, 0);
                return;
            }
        }
        base = 0;
        while base < nstates {
            let cnt = min(256, nstates - base);
            u_chunk.clear();
            unpack_into(base, cnt, u_chunk);
            for k in 0..cnt {
                let si = base + k;
                for v in 0..nv { cur[v] = u_chunk[k * nv + v]; }
                cur_ver += 1;
                let h1, h2, sc = eval_step_sig_for_cur(probe_act, fps_buf, row_buf);
                if sc != orig_cnt[si] || h1 != orig_h1[si] || h2 != orig_h2[si] {
                    emit_probe_json("PROBE_VIOLATED", "action", mid, kname, si + 1, si);
                    return;
                }
            }
            base += cnt;
        }
        emit_probe_json("EQUIVALENT_IN_CFG", "action", mid, kname, nstates, -1);
        return;
    }

    // Case B: `Init` mutant (`m.act_id < 0 && m.op_def < 0`) — `Init_orig == Init_mut` set equality!
    if m.op_def < 0 {
        let oh1, oh2, ocnt = eval_init_sig(fps_buf, row_buf);
        if !apply_mutant_site_checked(m, !in_batch) {
            emit_probe_json("INAPPLICABLE", "init", mid, kname, 0, -1, "mutant_not_applicable");
            return;
        }
        let mh1, mh2, mcnt = eval_init_sig(fps_buf, row_buf);
        if mcnt != ocnt || mh1 != oh1 || mh2 != oh2 {
            emit_probe_json("PROBE_VIOLATED", "init", mid, kname, 1, 0);
        } else {
            emit_probe_json("EQUIVALENT_IN_CFG", "init", mid, kname, 1, -1);
        }
        return;
    }

    // Case C: Pure / derived helper operator (`m.op_def >= 0`) — 4-step sound domain inference or fail-closed `PROBE_INCONCLUSIVE`!
    let d = defs[m.op_def];
    var pdoms: i64[>..] = [];
    if !infer_pure_helper_domains(m.op_def, pdoms) {
        emit_probe_json("PROBE_INCONCLUSIVE", "pure_helper", mid, kname, 0, -1, "unbounded_or_unknown_param_domain");
        return;
    }
    var u_chunk: u32[>..] = [];
    var idx_tup: i64[>..] = [];
    idx_tup.resize(d.np, 0);

    fn eval_op_over_tuples(def_i: i64, doms: const i64[:], idx_t: i64[>..]&, out_h: u64&) {
        let dd = defs[def_i];
        var h: u64 = 14695981039346656037;
        if dd.np == 0 {
            let rv = eval(dd.body, -1);
            out_h = hash_mix(h ^ (rv as! u64));
            return;
        }
        for i in 0..dd.np { idx_t[i] = 0; }
        loop {
            let emark = envs.len;
            var e: i64 = -1;
            for i in 0..dd.np {
                e = bind(params[dd.p0 + i], velem(doms[i], idx_t[i]), e);
            }
            let rv = eval(dd.body, e);
            envs.resize(emark);
            h = hash_mix(h ^ (rv as! u64));
            var p = dd.np - 1;
            while p >= 0 {
                idx_t[p] += 1;
                if idx_t[p] < vlen(doms[p]) { break; }
                idx_t[p] = 0;
                p -= 1;
            }
            if p < 0 { break; }
        }
        out_h = h;
    }

    var orig_hs: u64[>..] = [];
    orig_hs.resize(nstates, 0);
    var base: i64 = 0;
    while base < nstates {
        let cnt = min(256, nstates - base);
        u_chunk.clear();
        unpack_into(base, cnt, u_chunk);
        for k in 0..cnt {
            let si = base + k;
            for v in 0..nv { cur[v] = u_chunk[k * nv + v]; }
            cur_ver += 1;
            var hv: u64 = 0;
            eval_op_over_tuples(m.op_def, pdoms[..], idx_tup, hv);
            orig_hs[si] = hv;
        }
        base += cnt;
    }
    if !apply_mutant_site_checked(m, !in_batch) {
        emit_probe_json("INAPPLICABLE", "pure_helper", mid, kname, 0, -1, "mutant_not_applicable");
        return;
    }
    base = 0;
    while base < nstates {
        let cnt = min(256, nstates - base);
        u_chunk.clear();
        unpack_into(base, cnt, u_chunk);
        for k in 0..cnt {
            let si = base + k;
            for v in 0..nv { cur[v] = u_chunk[k * nv + v]; }
            cur_ver += 1;
            var hv: u64 = 0;
            eval_op_over_tuples(m.op_def, pdoms[..], idx_tup, hv);
            if hv != orig_hs[si] {
                emit_probe_json("PROBE_VIOLATED", "pure_helper", mid, kname, si + 1, si);
                return;
            }
        }
        base += cnt;
    }
    emit_probe_json("EQUIVALENT_IN_CFG", "pure_helper", mid, kname, nstates, -1);
}

fn run_list_mutants_json(max_cap: i64 = 128) {
    var ms: MutantSite[>..] = [];
    collect_all_mutants(ms, max_cap);
    var j: u8[>..] = [];
    format(j, "{\"count\":", ms.len, ",\"mutants\":[");
    for i in 0..ms.len {
        if i > 0 { j.push(','); }
        let act_nm: const u8[:] = if ms[i].act_id >= 0 { hook_action_name(ms[i].act_id) } else { "Init" };
        let op_nm: const u8[:] = if ms[i].op_def >= 0 { name_text(defs[ms[i].op_def].name) } else { act_nm };
        format(j, "{\"id\":", i, ",\"kind\":\"", mutant_kind_name(ms[i].kind, ms[i].sub_idx),
               "\",\"line\":", ms[i].line, ",\"action\":");
        json_escape_into(j, act_nm);
        j.append(",\"op\":");
        json_escape_into(j, op_nm);
        j.push('}');
    }
    j.append("]}");
    print(j);
}

// ---- Stage 50A-1 (`CP-181`/`CP-182`): In-process `--mutant-batch` & `--probe-mutant-batch` ----
fn parse_id_csv(csv: const u8[:], out: i64[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < csv.len {
        while i < csv.len && (csv[i] == ',' || csv[i] == ' ' || csv[i] == '\t') { i += 1; }
        let s = i;
        while i < csv.len && csv[i] >= '0' && csv[i] <= '9' { i += 1; }
        if i > s {
            let v, ok = parse_int(csv[s..i]);
            if ok && v >= 0 { out.push(v); }
        } else if i < csv.len {
            i += 1;
        }
    }
}

fn run_mutant_batch_inproc(ids_csv: const u8[:]) {
    var ids: i64[>..] = [];
    parse_id_csv(ids_csv, ids);
    var ms: MutantSite[>..] = [];
    collect_all_mutants(ms, 2048);

    // Snapshot resolved AST & kids ONCE for O(1) in-memory restoration across the batch!
    let snap_nodes_len = nodes.len;
    let snap_kids_len = kids.len;
    var orig_nodes: Node[>..] = [];
    for idx in first_resolved..snap_nodes_len { orig_nodes.push(nodes[idx]); }
    var orig_kids: i64[>..] = [];
    for idx in 0..snap_kids_len { orig_kids.push(kids[idx]); }

    por_mode = false;
    output_format = 1;
    suppress_pass_verdict = true;
    batch_capture_exit = true;

    for mid in ids {
        if mid < 0 || mid >= ms.len {
            print("{\"id\":", mid, ",\"rc\":2}");
            continue;
        }
        // Restore pristine AST snapshot
        nodes.resize(snap_nodes_len);
        for k in 0..orig_nodes.len { nodes[first_resolved + k] = orig_nodes[k]; }
        kids.resize(snap_kids_len);
        for k in 0..orig_kids.len { kids[k] = orig_kids[k]; }
        if node_rm.len > 0 { for k in 0..node_rm.len { node_rm[k] = -1; } }
        if node_pm.len > 0 { for k in 0..node_pm.len { node_pm[k] = -1; } }
        rmasks.clear();
        pmasks.clear();
        plan_cache_clear();
        jiti_ast_gen += 1;
        reset_search_state();

        if !apply_mutant_site_checked(ms[mid], false) {
            print("{\"id\":", mid, ",\"rc\":2}");
            continue;
        }
        search(0);
        let rc: i64 = if batch_exit_code >= 0 { batch_exit_code } else { 0 };
        print("{\"id\":", mid, ",\"rc\":", rc, "}");
    }
    batch_capture_exit = false;
}

fn run_probe_mutant_batch_on_sts(ids_csv: const u8[:]) {
    var ids: i64[>..] = [];
    parse_id_csv(ids_csv, ids);
    var ms: MutantSite[>..] = [];
    collect_all_mutants(ms, 2048);
    let snap_nodes_len = nodes.len;
    let snap_kids_len = kids.len;
    var orig_nodes: Node[>..] = [];
    for idx in first_resolved..snap_nodes_len { orig_nodes.push(nodes[idx]); }
    var orig_kids: i64[>..] = [];
    for idx in 0..snap_kids_len { orig_kids.push(kids[idx]); }

    for mid in ids {
        nodes.resize(snap_nodes_len);
        for k in 0..orig_nodes.len { nodes[first_resolved + k] = orig_nodes[k]; }
        kids.resize(snap_kids_len);
        for k in 0..orig_kids.len { kids[k] = orig_kids[k]; }
        if node_rm.len > 0 { for k in 0..node_rm.len { node_rm[k] = -1; } }
        if node_pm.len > 0 { for k in 0..node_pm.len { node_pm[k] = -1; } }
        rmasks.clear();
        pmasks.clear();
        plan_cache_clear();
        run_probe_mutant_on_sts(mid, true);
    }
}

// ---- Stage 50A-1 (`CP-181`): Real-AST `--skeleton-json` superseding `stdlib/tla.goose` byte scraper! ----
fn sk_ident_ok(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    let c0 = s[0];
    if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') { return false; }
    for c in s {
        if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') { return false; }
    }
    return true;
}

fn sk_push_u(buf: u8[>..]&, s_arr: i64[>..]&, e_arr: i64[>..]&, item: const u8[:]) {
    if !sk_ident_ok(item) { return; }
    for i in 0..s_arr.len {
        if buf[s_arr[i]..e_arr[i]] == item { return; }
    }
    s_arr.push(buf.len);
    buf.append(item);
    e_arr.push(buf.len);
}

recursive fn sk_collect_str_lits(n: i64, buf: u8[>..]&, ps: i64[>..]&, pe: i64[>..]& , depth: i64 = 0) {
    if n < 0 || depth > 48 { return; }
    let nd = nodes[n];
    let k: i64 = nd.k;
    if k == N_CONSTV && vk(nd.a) == V_STR {
        sk_push_u(buf, ps, pe, vstr(nd.a));
        return;
    }
    if k == N_DEF { sk_collect_str_lits(defs[nd.a].body, buf, ps, pe, depth + 1); return; }
    if k == N_SUBST { sk_collect_str_lits(nd.a, buf, ps, pe, depth + 1); return; }
    if !node_raw_kids(n) { for i in 0..nd.n { sk_collect_str_lits(kid(n, i), buf, ps, pe, depth + 1); } }
    if a_ref(n) { sk_collect_str_lits(nd.a, buf, ps, pe, depth + 1); }
    if b_ref(k) { sk_collect_str_lits(nd.b, buf, ps, pe, depth + 1); }
    if k == N_IF { sk_collect_str_lits(nd.c, buf, ps, pe, depth + 1); }
}

fn sk_is_phase_var_node(n: i64) -> bool {
    if n < 0 { return false; }
    var t = n;
    while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
    if t < 0 { return false; }
    if nodes[t].k == N_VAR {
        let nm = var_slot_name(nodes[t].a);
        return nm == "phase" || nm == "state";
    }
    if nodes[t].k == N_NAME {
        let nm = name_text(nodes[t].a);
        return nm == "phase" || nm == "state";
    }
    return false;
}

recursive fn sk_collect_typeok_phases(n: i64, buf: u8[>..]&, ps: i64[>..]&, pe: i64[>..]& , depth: i64 = 0) {
    if n < 0 || depth > 32 { return; }
    let nd = nodes[n];
    if nd.k == N_AND {
        for i in 0..nd.n { sk_collect_typeok_phases(kid(n, i), buf, ps, pe, depth + 1); }
        return;
    }
    if (nd.k == N_IN || nd.k == N_EQ) && sk_is_phase_var_node(nd.a) {
        sk_collect_str_lits(nd.b, buf, ps, pe, depth + 1);
    }
}

recursive fn sk_collect_phase_guards(n: i64, ph_buf: const u8[:], ph_s: const i64[:], ph_e: const i64[:], allowed: bool[>..]&, depth: i64 = 0) {
    if n < 0 || depth > 32 { return; }
    let nd = nodes[n];
    if nd.k == N_DEF { sk_collect_phase_guards(defs[nd.a].body, ph_buf, ph_s, ph_e, allowed, depth + 1); return; }
    if nd.k == N_SUBST { sk_collect_phase_guards(nd.a, ph_buf, ph_s, ph_e, allowed, depth + 1); return; }
    if nd.k == N_EXISTS { sk_collect_phase_guards(nd.a, ph_buf, ph_s, ph_e, allowed, depth + 1); return; }
    if nd.k == N_AND {
        for i in 0..nd.n { sk_collect_phase_guards(kid(n, i), ph_buf, ph_s, ph_e, allowed, depth + 1); }
        return;
    }
    if nd.k == N_OR {
        for i in 0..nd.n { sk_collect_phase_guards(kid(n, i), ph_buf, ph_s, ph_e, allowed, depth + 1); }
        return;
    }
    if (nd.k == N_EQ || nd.k == N_IN) && sk_is_phase_var_node(nd.a) {
        var tmp_b: u8[>..] = [];
        var tmp_s: i64[>..] = [];
        var tmp_e: i64[>..] = [];
        sk_collect_str_lits(nd.b, tmp_b, tmp_s, tmp_e, 0);
        for ti in 0..tmp_s.len {
            let lit = tmp_b[tmp_s[ti]..tmp_e[ti]];
            for pi in 0..ph_s.len {
                if ph_buf[ph_s[pi]..ph_e[pi]] == lit { allowed[pi] = true; }
            }
        }
    }
}

recursive fn sk_collect_next_actions(n: i64, act_buf: u8[>..]&, act_s: i64[>..]&, act_e: i64[>..]&, act_nodes: i64[>..]&, depth: i64 = 0) {
    if n < 0 || depth > 24 { return; }
    let nd = nodes[n];
    if nd.k == N_OR {
        for i in 0..nd.n { sk_collect_next_actions(kid(n, i), act_buf, act_s, act_e, act_nodes, depth + 1); }
        return;
    }
    if nd.k == N_EXISTS {
        sk_collect_next_actions(nd.a, act_buf, act_s, act_e, act_nodes, depth + 1);
        return;
    }
    if nd.k == N_DEF || nd.k == N_APPLY {
        let nm = name_text(defs[nd.a].name);
        if sk_ident_ok(nm) {
            var dup = false;
            for i in 0..act_s.len { if act_buf[act_s[i]..act_e[i]] == nm { dup = true; break; } }
            if !dup {
                act_s.push(act_buf.len);
                act_buf.append(nm);
                act_e.push(act_buf.len);
                act_nodes.push(defs[nd.a].body);
            }
        }
        return;
    }
    if nd.k == N_NAME {
        let nm = name_text(nd.a);
        if sk_ident_ok(nm) {
            var dup = false;
            for i in 0..act_s.len { if act_buf[act_s[i]..act_e[i]] == nm { dup = true; break; } }
            if !dup {
                act_s.push(act_buf.len);
                act_buf.append(nm);
                act_e.push(act_buf.len);
                act_nodes.push(-1);
            }
        }
    }
}

fn run_skeleton_json() {
    var act_buf: u8[>..] = [];
    var act_s: i64[>..] = [];
    var act_e: i64[>..] = [];
    var act_nodes: i64[>..] = [];
    let d_next = if name_of("Next") >= 0 { def_in(root_inst, name_of("Next")) } else { -1 };
    if d_next >= 0 {
        sk_collect_next_actions(defs[d_next].body, act_buf, act_s, act_e, act_nodes);
    }

    var ph_buf: u8[>..] = [];
    var ph_s: i64[>..] = [];
    var ph_e: i64[>..] = [];
    let d_ph = if name_of("Phases") >= 0 { def_in(root_inst, name_of("Phases")) } else { -1 };
    if d_ph >= 0 { sk_collect_str_lits(defs[d_ph].body, ph_buf, ph_s, ph_e); }
    let d_ty = if name_of("TypeOK") >= 0 { def_in(root_inst, name_of("TypeOK")) } else { -1 };
    if ph_s.len == 0 && d_ty >= 0 {
        sk_collect_typeok_phases(defs[d_ty].body, ph_buf, ph_s, ph_e);
        if ph_s.len == 0 { sk_collect_str_lits(defs[d_ty].body, ph_buf, ph_s, ph_e); }
    }
    let d_in = if name_of("Init") >= 0 { def_in(root_inst, name_of("Init")) } else { -1 };
    if ph_s.len == 0 && d_in >= 0 { sk_collect_str_lits(defs[d_in].body, ph_buf, ph_s, ph_e); }
    if ph_s.len == 0 {
        sk_push_u(ph_buf, ph_s, ph_e, "Init");
        sk_push_u(ph_buf, ph_s, ph_e, "Active");
        sk_push_u(ph_buf, ph_s, ph_e, "Done");
    }

    var j: u8[>..] = [];
    j.append("{\"phases\":[");
    for pi in 0..ph_s.len {
        if pi > 0 { j.push(','); }
        json_escape_into(j, ph_buf[ph_s[pi]..ph_e[pi]]);
    }
    j.append("],\"actions\":[");
    var allowed: bool[>..] = [];
    for ai in 0..act_s.len {
        if ai > 0 { j.push(','); }
        j.append("{\"name\":");
        json_escape_into(j, act_buf[act_s[ai]..act_e[ai]]);
        j.append(",\"guards\":[");
        allowed.clear();
        allowed.resize(ph_s.len, false);
        if act_nodes[ai] >= 0 {
            sk_collect_phase_guards(act_nodes[ai], ph_buf[..], ph_s[..], ph_e[..], allowed);
        }
        var first_g = true;
        for pi in 0..ph_s.len {
            if allowed[pi] {
                if !first_g { j.push(','); }
                first_g = false;
                format(j, pi);
            }
        }
        j.append("]}");
    }
    j.append("]}");
    print(j);
}

// ---------------------------------------------------------------- Stage 50A-2 (`CP-180b`): Persistent `<0.2 ms/step` Session Engine
// Shared stdio JSONL protocol backing `repl`, `dap` (O(1) `stepBack`), `studio` (SSE/AnimView/Next-Witness/Ego-Graph/Hist),
// `lsp` (symbols/hover/diagnostics), and `gen-tests` (100% BFS action-cover).
fn sess_emit_state_obj(out: u8[>..]&, st: const i64[:]) {
    out.push('{');
    for v in 0..nv {
        if v > 0 { out.push(','); }
        json_escape_into(out, hook_var_name(v));
        out.push(':');
        emit_val_json_rt(out, st[v]);
    }
    out.push('}');
}

fn sess_collect_next_for_cur(disabled_out: i64[>..]&) {
    trace_collect.clear();
    trace_collect_act.clear();
    disabled_out.clear();
    trace_mode = true;
    initmode = false;
    cur_action_id = -1;
    let na = hook_nactions();
    if na > 0 {
        for a in 0..na {
            let before = trace_collect_act.len;
            cur_action_id = a;
            for v in 0..nv { nxt[v] = -1; }
            run_action_step(a);
            if trace_collect_act.len == before { disabled_out.push(a); }
        }
    } else {
        for v in 0..nv { nxt[v] = -1; }
        hook_next();
    }
    trace_mode = false;
}

fn sess_ensure_bfs_graph(bfs_ready: bool&) {
    if bfs_ready { return; }
    bfs_ready = true;
    live_force_graph = true;
    live_record_actions = true;
    exact_mode = true;
    por_mode = false;
    suppress_pass_verdict = true;
    output_format = 1;
    let save_capture = batch_capture_exit;
    batch_capture_exit = true;
    batch_exit_code = -1;
    if max_states_limit <= 0 { max_states_limit = 50000; }
    search(0);
    live_build();
    batch_capture_exit = save_capture;
    suppress_pass_verdict = false;
}

fn sess_find_state_idx(st: const i64[:]) -> i64 {
    if nstates <= 0 || nv <= 0 { return -1; }
    var urow: u32[>..] = [];
    for s in 0..nstates {
        urow.clear();
        unpack_into(s, 1, urow);
        var eq = true;
        for v in 0..nv { if urow[v] != st[v] { eq = false; break; } }
        if eq { return s; }
    }
    return -1;
}

fn sess_trace_to_state(target: i64, out_nodes: i64[>..]&, out_acts: i64[>..]&) {
    out_nodes.clear();
    out_acts.clear();
    let n = s_fp.len;
    if target < 0 || target >= n { return; }
    var par: i64[>..] = []; par.resize(n, -2);
    var pact: i64[>..] = []; pact.resize(n, -1);
    var q: i64[>..] = [];
    for s in 0..n_init { par[s] = -1; q.push(s); }
    var h: i64 = 0;
    while h < q.len && par[target] == -2 {
        let u = q[h]; h += 1;
        for e in g_off[u]..g_off[u + 1] {
            let w = g_dst[e] as i64;
            if par[w] == -2 {
                par[w] = u;
                pact[w] = if e < e_act.len { e_act[e] } else { -1 };
                q.push(w);
            }
        }
    }
    if par[target] == -2 { return; }
    var rev_s: i64[>..] = [];
    var rev_a: i64[>..] = [];
    var x = target;
    while x >= 0 {
        rev_s.push(x);
        rev_a.push(pact[x]);
        x = par[x];
    }
    var i = rev_s.len - 1;
    while i >= 0 { out_nodes.push(rev_s[i]); out_acts.push(rev_a[i]); i -= 1; }
}

fn run_session_stdio() {
    var hist_states: i64[>..] = [];
    var hist_acts: i64[>..] = [];
    var cursor: i64 = -1;
    var bfs_ready = false;
    var line: u8[>..] = [];
    var out: u8[>..] = [];
    var sb: u8[>..] = [];
    var disabled_acts: i64[>..] = [];

    fn load_init_into_hist(h_st: i64[>..]&, h_ac: i64[>..]&, cur_p: i64&, out_j: u8[>..]&) {
        trace_collect.clear();
        trace_collect_act.clear();
        trace_mode = true;
        initmode = true;
        for v in 0..nv { cur[v] = -1; nxt[v] = -1; }
        hook_init();
        trace_mode = false;
        initmode = false;
        let ni = if nv > 0 { trace_collect.len / nv } else { 0 };
        h_st.clear();
        h_ac.clear();
        cur_p = -1;
        if ni > 0 {
            for v in 0..nv { cur[v] = trace_collect[v]; h_st.push(trace_collect[v]); }
            h_ac.push(-1);
            cur_p = 0;
            cur_ver += 1;
        }
        format(out_j, "{\"ok\":true,\"cursor\":", cur_p, ",\"init_count\":", ni, ",\"vars\":[");
        for v in 0..nv { if v > 0 { out_j.push(','); } json_escape_into(out_j, hook_var_name(v)); }
        out_j.append("],\"actions\":[");
        let na = hook_nactions();
        for a in 0..na { if a > 0 { out_j.push(','); } json_escape_into(out_j, hook_action_name(a)); }
        out_j.append("],\"state\":");
        if cur_p >= 0 { sess_emit_state_obj(out_j, h_st[0..nv]); } else { out_j.append("null"); }
        out_j.append(",\"init_states\":[");
        let show_n = if ni > 32 { 32 } else { ni };
        for si in 0..show_n {
            if si > 0 { out_j.push(','); }
            sess_emit_state_obj(out_j, trace_collect[si * nv..(si + 1) * nv]);
        }
        out_j.append("]}\n");
    }

    loop {
        line.clear();
        if !read_line(line) { break; }
        let trimmed = trim(line[..]);
        if trimmed.len == 0 { continue; }
        out.clear();
        var cmd: u8[>..] = [];
        var expr_s: u8[>..] = [];
        var inv_s: u8[>..] = [];
        var state_s: u8[>..] = [];
        var idx_arg: i64 = -1;
        var skip_arg: i64 = 0;
        var radius_arg: i64 = 2;
        if trimmed[0] == '{' {
            var r = json::reader(trimmed);
            json::each_member(r) { k =>
                if k == "cmd" { sb.clear(); cmd.append(json::read_string(r, sb)); }
                else if k == "expr" || k == "pred" { sb.clear(); expr_s.append(json::read_string(r, sb)); }
                else if k == "inv" { sb.clear(); inv_s.append(json::read_string(r, sb)); }
                else if k == "state" { sb.clear(); state_s.append(json::read_string(r, sb)); }
                else if k == "idx" || k == "cursor" { idx_arg = json::read_int(r); }
                else if k == "skip" { skip_arg = json::read_int(r); }
                else if k == "radius" { radius_arg = json::read_int(r); }
                else { json::skip(r); }
            };
        } else {
            cmd.append(trimmed);
        }

        if cmd == "quit" || cmd == "exit" {
            write_stdout("{\"ok\":true,\"bye\":true}\n");
            break;
        } else if cmd == "init" {
            load_init_into_hist(hist_states, hist_acts, cursor, out);
            write_stdout(out[..]);
        } else if cmd == "back" {
            if cursor > 0 {
                cursor -= 1;
                for v in 0..nv { cur[v] = hist_states[cursor * nv + v]; }
                cur_ver += 1;
                format(out, "{\"ok\":true,\"cursor\":", cursor, ",\"history_len\":", hist_acts.len, ",\"state\":");
                sess_emit_state_obj(out, hist_states[cursor * nv..(cursor + 1) * nv]);
                out.append("}\n");
            } else {
                format(out, "{\"ok\":false,\"error\":\"at initial state\",\"cursor\":", cursor, "}\n");
            }
            write_stdout(out[..]);
        } else if cmd == "goto" {
            if idx_arg >= 0 && idx_arg < hist_acts.len {
                cursor = idx_arg;
                for v in 0..nv { cur[v] = hist_states[cursor * nv + v]; }
                cur_ver += 1;
                format(out, "{\"ok\":true,\"cursor\":", cursor, ",\"history_len\":", hist_acts.len, ",\"state\":");
                sess_emit_state_obj(out, hist_states[cursor * nv..(cursor + 1) * nv]);
                out.append("}\n");
            } else {
                out.append("{\"ok\":false,\"error\":\"cursor out of range\"}\n");
            }
            write_stdout(out[..]);
        } else if cmd == "step" {
            if state_s.len > 0 {
                if !load_state_json_into_cur(state_s[..]) {
                    write_stdout("{\"ok\":false,\"error\":\"invalid state JSON\"}\n");
                    continue;
                }
            } else if cursor < 0 {
                var tmp_init: u8[>..] = [];
                load_init_into_hist(hist_states, hist_acts, cursor, tmp_init);
            } else {
                for v in 0..nv { cur[v] = hist_states[cursor * nv + v]; }
                cur_ver += 1;
            }
            sess_collect_next_for_cur(disabled_acts);
            let nsucc = if nv > 0 { trace_collect.len / nv } else { 0 };
            if idx_arg >= 0 && idx_arg < nsucc {
                let keep_n = cursor + 1;
                hist_acts.resize(keep_n);
                hist_states.resize(keep_n * nv);
                for v in 0..nv {
                    let nv_id = trace_collect[idx_arg * nv + v];
                    hist_states.push(nv_id);
                    cur[v] = nv_id;
                }
                hist_acts.push(trace_collect_act[idx_arg]);
                cursor = keep_n;
                cur_ver += 1;
                sess_collect_next_for_cur(disabled_acts);
            }
            let nsucc2 = if nv > 0 { trace_collect.len / nv } else { 0 };
            format(out, "{\"ok\":true,\"cursor\":", cursor, ",\"history_len\":", hist_acts.len, ",\"state\":");
            if cursor >= 0 { sess_emit_state_obj(out, hist_states[cursor * nv..(cursor + 1) * nv]); } else { out.append("null"); }
            out.append(",\"next\":[");
            for si in 0..nsucc2 {
                if si > 0 { out.push(','); }
                let aid = trace_collect_act[si];
                format(out, "{\"idx\":", si, ",\"action\":");
                json_escape_into(out, if aid >= 0 { hook_action_name(aid) } else { "Next" });
                out.append(",\"state\":");
                sess_emit_state_obj(out, trace_collect[si * nv..(si + 1) * nv]);
                out.push('}');
            }
            out.append("],\"disabled\":[");
            for di in 0..disabled_acts.len {
                if di > 0 { out.push(','); }
                json_escape_into(out, hook_action_name(disabled_acts[di]));
            }
            out.append("]}\n");
            write_stdout(out[..]);
        } else if cmd == "eval" {
            if expr_s.len == 0 { write_stdout("{\"ok\":false,\"error\":\"empty expr\"}\n"); continue; }
            if cursor >= 0 { for v in 0..nv { cur[v] = hist_states[cursor * nv + v]; } cur_ver += 1; }
            let nd = parse_expr_in_root(expr_s[..]);
            if nd < 0 { write_stdout("{\"ok\":false,\"error\":\"parse failed\"}\n"); continue; }
            let v = eval(nd, -1);
            out.append("{\"ok\":true,\"value\":");
            emit_val_json_rt(out, v);
            out.append("}\n");
            write_stdout(out[..]);
        } else if cmd == "blame" {
            if cursor >= 0 { for v in 0..nv { cur[v] = hist_states[cursor * nv + v]; } cur_ver += 1; }
            let d = if inv_s.len > 0 && name_of(inv_s[..]) >= 0 { def_in(root_inst, name_of(inv_s[..])) } else { -1 };
            if d < 0 {
                out.append("{\"ok\":false,\"error\":\"unknown invariant\"}\n");
            } else {
                var conjs: i64[>..] = [];
                collect_and_conjuncts(defs[d].body, conjs);
                var failing: i64 = 0;
                out.append("{\"ok\":true,\"inv\":"); json_escape_into(out, inv_s[..]); out.append(",\"conjuncts\":[");
                for ci in 0..conjs.len {
                    if ci > 0 { out.push(','); }
                    let ok_c = eval_bool(conjs[ci], -1);
                    if !ok_c { failing += 1; }
                    format(out, "{\"idx\":", ci, ",\"line\":", nodes[conjs[ci]].line & 1048575, ",\"holds\":", if ok_c { "true" } else { "false" }, "}");
                }
                format(out, "],\"failing\":", failing, "}\n");
            }
            write_stdout(out[..]);
        } else if cmd == "witness" {
            sess_ensure_bfs_graph(bfs_ready);
            let nd = if expr_s.len > 0 { parse_expr_in_root(expr_s[..]) } else { -1 };
            var matches: i64[>..] = [];
            var urow: u32[>..] = [];
            for s in 0..nstates {
                urow.clear(); unpack_into(s, 1, urow);
                for v in 0..nv { cur[v] = urow[v]; }
                cur_ver += 1;
                if nd < 0 || eval_bool(nd, -1) { matches.push(s); }
            }
            if matches.len == 0 {
                out.append("{\"ok\":true,\"found\":false,\"total_matches\":0,\"trace\":[]}\n");
            } else {
                let pick_i = if skip_arg >= 0 { skip_arg % matches.len } else { 0 };
                let target_s = matches[pick_i];
                var t_nodes: i64[>..] = [];
                var t_acts: i64[>..] = [];
                sess_trace_to_state(target_s, t_nodes, t_acts);
                format(out, "{\"ok\":true,\"found\":true,\"witness_idx\":", pick_i, ",\"total_matches\":", matches.len, ",\"trace\":[");
                var st_v: i64[>..] = []; st_v.resize(nv, 0);
                for ti in 0..t_nodes.len {
                    if ti > 0 { out.push(','); }
                    urow.clear(); unpack_into(t_nodes[ti], 1, urow);
                    for v in 0..nv { st_v[v] = urow[v]; }
                    out.append("{\"action\":");
                    json_escape_into(out, if t_acts[ti] >= 0 { hook_action_name(t_acts[ti]) } else { "Init" });
                    out.append(",\"state\":");
                    sess_emit_state_obj(out, st_v[..]);
                    out.push('}');
                }
                out.append("]}\n");
            }
            write_stdout(out[..]);
        } else if cmd == "graph" {
            sess_ensure_bfs_graph(bfs_ready);
            let rad = if radius_arg >= 1 && radius_arg <= 4 { radius_arg } else { 2 };
            let center = if cursor >= 0 { sess_find_state_idx(hist_states[cursor * nv..(cursor + 1) * nv]) } else { 0 };
            let c0 = if center >= 0 { center } else { 0 };
            let n = s_fp.len;
            var dist: i64[>..] = []; dist.resize(n, -1);
            var ego: i64[>..] = [];
            if n > 0 { dist[c0] = 0; ego.push(c0); }
            var eh: i64 = 0;
            while eh < ego.len && ego.len < 64 {
                let u = ego[eh]; eh += 1;
                if dist[u] >= rad { continue; }
                for e in g_off[u]..g_off[u + 1] {
                    let w = g_dst[e] as i64;
                    if dist[w] < 0 && ego.len < 64 { dist[w] = dist[u] + 1; ego.push(w); }
                }
            }
            let na = hook_nactions();
            var act_cnt: i64[>..] = []; act_cnt.resize(if na > 0 { na } else { 1 }, 0);
            var max_deg: i64 = 0;
            for s in 0..n {
                let deg = g_off[s + 1] - g_off[s];
                if deg > max_deg { max_deg = deg; }
                for e in g_off[s]..g_off[s + 1] {
                    let ai = if e < e_act.len && e_act[e] >= 0 && e_act[e] < act_cnt.len { e_act[e] } else { 0 };
                    act_cnt[ai] += 1;
                }
            }
            format(out, "{\"ok\":true,\"states_total\":", n, ",\"edges_total\":", g_dst.len, ",\"max_branch\":", max_deg, ",\"center\":", c0, ",\"action_counts\":[");
            for ai in 0..act_cnt.len {
                if ai > 0 { out.push(','); }
                out.append("{\"action\":");
                json_escape_into(out, if na > 0 { hook_action_name(ai) } else { "Next" });
                format(out, ",\"edges\":", act_cnt[ai], "}");
            }
            out.append("],\"nodes\":[");
            var urow: u32[>..] = [];
            var st_v: i64[>..] = []; st_v.resize(nv, 0);
            for ei in 0..ego.len {
                if ei > 0 { out.push(','); }
                let s = ego[ei];
                urow.clear(); unpack_into(s, 1, urow);
                for v in 0..nv { st_v[v] = urow[v]; }
                format(out, "{\"id\":", s, ",\"dist\":", dist[s], ",\"state\":");
                sess_emit_state_obj(out, st_v[..]);
                out.push('}');
            }
            out.append("],\"edges\":[");
            var first_e = true;
            for ei in 0..ego.len {
                let u = ego[ei];
                for e in g_off[u]..g_off[u + 1] {
                    let w = g_dst[e] as i64;
                    if dist[w] >= 0 {
                        if !first_e { out.push(','); }
                        first_e = false;
                        let ai = if e < e_act.len { e_act[e] } else { -1 };
                        format(out, "{\"src\":", u, ",\"dst\":", w, ",\"action\":");
                        json_escape_into(out, if ai >= 0 { hook_action_name(ai) } else { "Next" });
                        out.push('}');
                    }
                }
            }
            out.append("]}\n");
            write_stdout(out[..]);
        } else if cmd == "hist" {
            if expr_s.len == 0 { write_stdout("{\"ok\":false,\"error\":\"empty hist expr\"}\n"); continue; }
            sess_ensure_bfs_graph(bfs_ready);
            let nd = parse_expr_in_root(expr_s[..]);
            if nd < 0 { write_stdout("{\"ok\":false,\"error\":\"parse failed\"}\n"); continue; }
            var vals_u: i64[>..] = [];
            var cnts: i64[>..] = [];
            var urow: u32[>..] = [];
            for s in 0..nstates {
                urow.clear(); unpack_into(s, 1, urow);
                for v in 0..nv { cur[v] = urow[v]; }
                cur_ver += 1;
                let rv = eval(nd, -1);
                var fi: i64 = -1;
                for i in 0..vals_u.len { if vals_u[i] == rv { fi = i; break; } }
                if fi >= 0 { cnts[fi] += 1; } else { vals_u.push(rv); cnts.push(1); }
            }
            format(out, "{\"ok\":true,\"states\":", nstates, ",\"bins\":[");
            for i in 0..vals_u.len {
                if i > 0 { out.push(','); }
                out.append("{\"value\":");
                emit_val_json_rt(out, vals_u[i]);
                format(out, ",\"count\":", cnts[i], "}");
            }
            out.append("]}\n");
            write_stdout(out[..]);
        } else if cmd == "cover" {
            sess_ensure_bfs_graph(bfs_ready);
            let na = hook_nactions();
            let n = s_fp.len;
            var covered: bool[>..] = []; covered.resize(if na > 0 { na } else { 1 }, false);
            var urow: u32[>..] = [];
            var st_v: i64[>..] = []; st_v.resize(nv, 0);
            format(out, "{\"ok\":true,\"total_actions\":", na, ",\"vars\":[");
            for v in 0..nv { if v > 0 { out.push(','); } json_escape_into(out, hook_var_name(v)); }
            out.append("],\"traces\":[");
            var emitted_tr: i64 = 0;
            for ai in 0..covered.len {
                var found_u: i64 = -1;
                var found_w: i64 = -1;
                for s in 0..n {
                    for e in g_off[s]..g_off[s + 1] {
                        let ea = if e < e_act.len { e_act[e] } else { 0 };
                        if ea == ai { found_u = s; found_w = g_dst[e]; break; }
                    }
                    if found_u >= 0 { break; }
                }
                if found_u < 0 { continue; }
                covered[ai] = true;
                var t_nodes: i64[>..] = [];
                var t_acts: i64[>..] = [];
                sess_trace_to_state(found_u, t_nodes, t_acts);
                t_nodes.push(found_w);
                t_acts.push(ai);
                if emitted_tr > 0 { out.push(','); }
                emitted_tr += 1;
                out.append("{\"target_action\":");
                json_escape_into(out, if na > 0 { hook_action_name(ai) } else { "Next" });
                out.append(",\"steps\":[");
                for ti in 0..t_nodes.len {
                    if ti > 0 { out.push(','); }
                    urow.clear(); unpack_into(t_nodes[ti], 1, urow);
                    for v in 0..nv { st_v[v] = urow[v]; }
                    out.append("{\"action\":");
                    json_escape_into(out, if t_acts[ti] >= 0 { hook_action_name(t_acts[ti]) } else { "Init" });
                    out.append(",\"state\":");
                    sess_emit_state_obj(out, st_v[..]);
                    out.push('}');
                }
                out.append("]}");
            }
            format(out, "],\"covered_actions\":", emitted_tr, "}\n");
            write_stdout(out[..]);
        } else if cmd == "symbols" {
            infer_module_types();
            out.append("{\"ok\":true,\"vars\":[");
            for v in 0..nv {
                if v > 0 { out.push(','); }
                var sn: u8[>..] = [];
                ty_kind_snowcat_name(ty_vars[v].kind, ty_vars[v].elem_k, ty_vars[v].val_k, sn);
                var dom: u8[>..] = [];
                ty_kind_tla_domain(ty_vars[v], dom);
                out.append("{\"name\":"); json_escape_into(out, name_text(var_names[v]));
                out.append(",\"type\":"); json_escape_into(out, sn[..]);
                out.append(",\"domain\":"); json_escape_into(out, dom[..]);
                out.push('}');
            }
            out.append("],\"defs\":[");
            var first_d = true;
            for d in 0..defs.len {
                if defs[d].ins != root_inst || defs[d].body < 0 { continue; }
                if !first_d { out.push(','); }
                first_d = false;
                out.append("{\"name\":"); json_escape_into(out, name_text(defs[d].name));
                format(out, ",\"arity\":", defs[d].np, ",\"line\":", nodes[defs[d].body].line & 1048575, "}");
            }
            out.append("]}\n");
            write_stdout(out[..]);
        } else {
            out.append("{\"ok\":false,\"error\":\"unknown session cmd\"}\n");
            write_stdout(out[..]);
        }
    }
}
