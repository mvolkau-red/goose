// Stage 36B Track 3: Native TLA+ Fast Audit, Query (eval/step/blame/reach/graph),
// Init-Core conflict extraction, and AST Mutation engine shared by `tlc.goose` & `packages/gfork_tla/`.
import std;
import os;
import json;
import vals;
import front;
import interp;
import engine;
import live;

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
    let k = nodes[n].k;
    return k == N_LAMBDA || k == N_LETDEF || (k == N_BINDER && nodes[n].c == 1);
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
    live_probs.clear();
    live_record_actions = false;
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
    let saved_fmt = output_format;
    output_format = 3;
    suppress_pass_verdict = true;
    search(0);
    suppress_pass_verdict = false;
    output_format = saved_fmt;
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
        for s in 0..n {
            for e in g_off[s]..g_off[s + 1] {
                print("  s", s, " -> s", g_dst[e], ";");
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

// Sound 3-condition SYMMETRY scan: returns true if AST uses any symmetry-breaking operator
// (CHOOSE, ToString, SortSeq, RandomElement) or directly compares/references any individual MVAL in `sym_set`.
recursive fn ast_breaks_symmetry_rec(n: i64, sym_def: i64, sym_set: i64) -> bool {
    if n < 0 { return false; }
    let nd = nodes[n];
    if nd.k == N_CHOOSE { return true; }
    if nd.k == N_BUILTIN && (nd.a == B_TOSTRING || nd.a == B_SORTSEQ || nd.a == B_RANDOMELEM) { return true; }
    if nd.k == N_CONSTV && vk(nd.a) == V_MVAL {
        for i in 0..vlen(sym_set) {
            if velem(sym_set, i) == nd.a { return true; }
        }
    }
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
    walk_reset();
    if ast_breaks_symmetry_rec(init_n, sym_def, sym_set) { return true; }
    walk_reset();
    if ast_breaks_symmetry_rec(next_n, sym_def, sym_set) { return true; }
    for d in invariants {
        walk_reset();
        if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; }
    }
    for d in props {
        walk_reset();
        if ast_breaks_symmetry_rec(defs[d].body, sym_def, sym_set) { return true; }
    }
    return false;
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
    output_format = 1;
    suppress_pass_verdict = true;
    search(0);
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
        loo_hashes.sort();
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

    // 6. Sole-blocker guard analysis for dead actions (`act_firings == 0`).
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
        ever_true.resize(guard_nodes.len, false);
        for s in 0..cap_n {
            u_row.clear();
            unpack_into(s, 1, u_row);
            for v in 0..nv { cur[v] = u_row[v]; }
            cur_ver += 1;
            for gi in 0..guard_nodes.len {
                if !ever_true[gi] && eval_bool(guard_nodes[gi], -1) { ever_true[gi] = true; }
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

    // 8. Sound 3-condition SYMMETRY hint:
    //    (1) model-value constant set `|S| >= 2`,
    //    (2) no liveness/temporal properties & no existing SYMMETRY,
    //    (3) no symmetry-breaking operators (CHOOSE/ToString/SortSeq/RandomElement) or element literals in spec!
    var sym_hints: i64[>..] = [];
    if symmetry_def < 0 && !live_need_graph() && root_inst >= 0 {
        let rm = mods.len - 1;
        for ri in mods[rm].d0..mods[rm].d0 + mods[rm].nd {
            let r = rawdefs[ri];
            if r.np != 0 || r.body < 0 || r.name < 0 { continue; }
            let d = def_in(root_inst, r.name);
            if d < 0 || nodes[defs[d].body].isk != 1 { continue; }
            let v = eval(defs[d].body, -1);
            if vk(v) == V_SET && vlen(v) >= 2 {
                var all_mval = true;
                for ei in 0..vlen(v) { if vk(velem(v, ei)) != V_MVAL { all_mval = false; break; } }
                if all_mval && !spec_breaks_symmetry(d, v) { sym_hints.push(d); }
            }
        }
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
    j.append("]}");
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

fn apply_mutant_site(m: MutantSite) {
    let n = m.node_id;
    let ln = nodes[n].line;
    if m.kind == 0 {
        var t = nodes[nodes[n].a].a;
        while t >= 0 && nodes[t].k == N_SUBST { t = nodes[t].a; }
        nodes[n].b = t;
    } else if m.kind == 1 {
        // NegateRel: true relational negation (`<` <-> `>=`, `<=` <-> `>`, `=` <-> `#`)
        let k = nodes[n].k;
        nodes[n].k = match k {
            N_LT => N_GE,
            N_GE => N_LT,
            N_LE => N_GT,
            N_GT => N_LE,
            N_EQ => N_NEQ,
            _ => N_EQ,
        };
    } else if m.kind == 2 {
        if m.sub_idx == 1 && nodes[n].k == N_CONSTV {
            nodes[n].a = if nodes[n].a == v_true { v_false } else { v_true };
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
                eprint("mutant skipped: UnchangedHavoc domain size ", dom.len, " outside [2..16]");
                exit(2);
            }
            let mark = tmp.len;
            for val in dom { tmp.push(val); }
            let set_v = mk_set(mark);
            let dom_nd = node(N_CONSTV, set_v, 0, ln);
            let prime_nd = node(N_PRIME, t, 0, ln);
            nodes[n].k = N_IN;
            nodes[n].a = prime_nd;
            nodes[n].b = dom_nd;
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
                eprint("mutant skipped: UnchangedHavoc domain size ", dom.len, " outside [2..16]");
                exit(2);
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
        nodes[n].a = if m.sub_idx == 1 { v_true } else { v_false };
        nodes[n].b = 0;
        nodes[n].c = 0;
        nodes[n].n = 0;
    } else if m.kind == 6 {
        // ShiftBound: `<` <-> `<=`, `>` <-> `>=` (off-by-one boundary shift!)
        let k = nodes[n].k;
        nodes[n].k = match k {
            N_LT => N_LE,
            N_LE => N_LT,
            N_GT => N_GE,
            _ => N_GT,
        };
    } else if m.kind == 7 {
        // DropIfBranch: `IF c THEN a ELSE b` -> `a` (`sub_idx == 0`) or `b` (`sub_idx == 1`)
        let target_n = if m.sub_idx == 0 { nodes[n].b } else { nodes[n].c };
        if target_n >= 0 { nodes[n] = nodes[target_n]; }
    } else if m.kind == 8 {
        // DropSetOp: `A \cup B` / `A \cap B` / `A \ B` -> `A` (`sub_idx == 0`) or `B` (`sub_idx == 1`)
        let target_n = if m.sub_idx == 0 { nodes[n].a } else { nodes[n].b };
        if target_n >= 0 { nodes[n] = nodes[target_n]; }
    }
    // Re-mark constant & variable masks cleanly so no stale ancestor `cache`/`rm`/`pm` survives!
    for idx in first_resolved..nodes.len {
        if nodes[idx].k != N_UNCHANGED && nodes[idx].k != N_BOXACT && nodes[idx].k != N_TEMPORAL {
            nodes[idx].cache = -1;
        }
        nodes[idx].rm = -1;
        nodes[idx].pm = -1;
    }
    rmasks.clear();
    pmasks.clear();
    mark_constants();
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
