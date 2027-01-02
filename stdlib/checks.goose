// Built-in Stage 2 `#check #run` whole-program checks built purely on Stage 1
// flat SoA reflection tables (`stdlib/comptime.goose`).
//
// Usage:
//   #import checks;
//   #check #run checks::must_use();
//   #check #run checks::forbid_effects("domain/", EFFECT_IMPURE);
//   #check #run checks::api_diff(baseline_snapshot);

import std;
import comptime;
import blake3;
import app;
import ilp;
import cap;
import csr;

namespace checks;

pure fn p() -> app::Plugin {
    return app::Plugin { name: "checks", import_mod: "checks", check_call: "checks::suite()" };
}

pure fn path_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        var ok = true;
        for j in 0..needle.len {
            let a = if hay[i + j] == '\\' { '/' } else { hay[i + j] };
            let b = if needle[j] == '\\' { '/' } else { needle[j] };
            if a != b { ok = false; break; }
        }
        if ok { return true; }
        i += 1;
    }
    return false;
}

// 1. `@must_use`: reports an error whenever a non-void call to a `@must_use`
//    function discards its return value.
fn must_use() {
    let pool = decl_pool();
    let fns = decl_fns();
    let notes = decl_notes();
    let edges = decl_call_edges();

    var is_mu: bool[>..] = [];
    is_mu.resize(fns.len, false);
    for n in notes {
        if decl_str(pool, n.name) == "must_use" {
            let owner = decl_str(pool, n.owner);
            for i in 0..fns.len {
                if decl_str(pool, fns[i].name) == owner { is_mu[i] = true; }
            }
        }
    }

    for e in edges {
        if e.discarded != 0 && e.callee >= 0 && e.callee < is_mu.len && is_mu[e.callee] {
            check_error(decl_str(pool, e.file), e.line,
                        str("@must_use return value of `", decl_str(pool, fns[e.callee].name), "` is discarded"));
        }
    }
}

// 2. Module effect `forbids`: rejects any function whose source path contains
//    `file_substr` if it exhibits `forbidden_kind` (`EFFECT_IMPURE`,
//    `EFFECT_EXTERN`, `EFFECT_TRUSTED`, `EFFECT_THREAD`).
fn forbid_effects(file_substr: const u8[:], forbidden_kind: i64) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();

    for ef in effs {
        if ef.kind != forbidden_kind { continue; }
        if ef.fn_ < 0 || ef.fn_ >= locs.len { continue; }
        let fn_file = decl_str(pool, locs[ef.fn_].file);
        if (locs[ef.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        if !path_contains(fn_file, file_substr) { continue; }
        check_error(decl_str(pool, ef.file), ef.line,
                    str("forbidden effect (", decl_str(pool, ef.detail), ") in `",
                        decl_str(pool, fns[ef.fn_].name), "` under module filter `", file_substr, "`"));
    }
}

// 3. Public API diff: formats a deterministic non-stdlib API signature snapshot
//    and reports any baseline signature line that was removed or changed.
fn format_api_snapshot(out: u8[>..]&) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();

    for i in 0..fns.len {
        if i >= locs.len { continue; }
        if (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        if nm == "main" || (nm.len >= 4 && nm[..4] == "__gs") { continue; }
        format(out, "fn ", nm, "(");
        var first = true;
        for p in params {
            if p.fn_ == i {
                if !first { out.append(", "); }
                first = false;
                out.append(decl_str(pool, p.ty));
            }
        }
        out.append(")");
        var rfirst = true;
        for r in rets {
            if r.fn_ == i {
                if rfirst { out.append(" -> "); rfirst = false; } else { out.append(", "); }
                out.append(decl_str(pool, r.ty));
            }
        }
        out.push('\n');
    }
}

// 3b. Coroutine frame size budget: fails compilation if any `coro fn` frame exceeds `max_bytes`.
fn max_coro_frame(max_bytes: i64 = 64) {
    let pool = decl_pool();
    let layouts = decl_layouts();
    for row in layouts {
        if (row.is_soa & LAYOUT_CORO) == 0 { continue; }
        if row.size > max_bytes {
            check_error("<checks>", 1,
                        str("coro frame `", decl_str(pool, row.owner), "` is ", row.size,
                            " bytes, exceeding max_coro_frame(", max_bytes, ")"));
        }
    }
}

fn api_diff(baseline: const u8[:]) {
    var current: u8[>..] = [];
    format_api_snapshot(current);
    each_split(baseline, '\n') { raw_line =>
        let line = if raw_line.len > 0 && raw_line[raw_line.len - 1] == '\r' { raw_line[..raw_line.len - 1] } else { raw_line };
        if line.len > 0 {
            var found = false;
            each_split(current, '\n') { cur_line =>
                if cur_line == line { found = true; }
            };
            if !found {
                check_error("<api-diff>", 1, str("breaking API change: missing or modified signature `", line, "`"));
            }
        }
    };
}

// 4. Bounded queue/mailbox `@must_use`: flags discarded `mput(...)` / `qput(...)`
//    bool return values (which silently drop messages when bounded by `qlimit`).
fn must_use_queues() {
    let pool = decl_pool();
    let locs = decl_fn_locs();
    let nodes = decl_body_nodes();
    for bn in nodes {
        if bn.kind != 1 { continue; }
        if bn.fn_ < 0 || bn.fn_ >= locs.len { continue; }
        if (locs[bn.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        let tgt = decl_str(pool, bn.target);
        if (starts_with(tgt, "mput:") || starts_with(tgt, "qput:")) && ends_with(tgt, "!discard") {
            let op = if starts_with(tgt, "mput:") { "mput" } else { "qput" };
            check_error(decl_str(pool, locs[bn.fn_].file), bn.line,
                        str("@must_use return value of bounded `", op, "` is discarded"));
        }
    }
}

// 5. Mailbox payload consistency: verifies every `mput` payload type `T` has a
//    matching `mget<T>` or `mpoll<T>` receiver in some function of the program.
fn mailbox_types() {
    let pool = decl_pool();
    let locs = decl_fn_locs();
    let nodes = decl_body_nodes();
    for bn in nodes {
        if bn.kind != 1 { continue; }
        if bn.fn_ < 0 || bn.fn_ >= locs.len { continue; }
        if (locs[bn.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        let tgt = decl_str(pool, bn.target);
        if !starts_with(tgt, "mput:") { continue; }
        var ty = tgt[5..];
        if ends_with(ty, "!discard") { ty = ty[..ty.len - 8]; }
        if ty.len == 0 { continue; }
        var matched = false;
        for r in nodes {
            if r.kind != 1 { continue; }
            let rt = decl_str(pool, r.target);
            if starts_with(rt, "mget:") && rt[5..] == ty { matched = true; break; }
            if starts_with(rt, "mpoll:") && rt[6..] == ty { matched = true; break; }
        }
        if !matched {
            check_error(decl_str(pool, locs[bn.fn_].file), bn.line,
                        str("mput sends `", ty, "` which no function receives via mget<", ty, "> or mpoll<", ty, ">"));
        }
    }
}

pure fn base_name(s: const u8[:]) -> const u8[:] = ct_short_name(s)

// Shared note/typed-note -> non-stdlib fn mask marker (deduplicated across blocking & sim checks).
fn mark_fns_with_note(pool: const u8[:], fns: const DeclFn[:], locs: const FnLocRow[:],
                      note_name: const u8[:], out_mask: bool[:]) {
    if note_name.len == 0 { return; }
    for n in decl_notes() {
        if decl_str(pool, n.name) != note_name { continue; }
        let ow = decl_str(pool, n.owner);
        if ow.len == 0 { continue; }
        for i in 0..fns.len {
            if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
            if decl_str(pool, fns[i].name) == ow { out_mask[i] = true; }
        }
    }
    for nv in decl_note_vals() {
        if decl_str(pool, nv.type_name) != note_name { continue; }
        let ow = decl_str(pool, nv.owner);
        if ow.len == 0 { continue; }
        for i in 0..fns.len {
            if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
            if decl_str(pool, fns[i].name) == ow { out_mask[i] = true; }
        }
    }
}

// CSR single-source reachability helper used by `audit_coverage`.
fn csr_reaches_any(nf: i64, head: const i64[:], adj: const i64[:], start: i64, is_target: const bool[:]) -> bool {
    if start < 0 || start >= nf { return false; }
    var vis: bool[>..] = [];
    vis.resize(nf, false);
    var q: i64[>..] = [];
    vis[start] = true;
    q.push(start);
    var qh: i64 = 0;
    while qh < q.len {
        let u = q[qh];
        qh += 1;
        if is_target[u] { return true; }
        for ei in head[u]..head[u + 1] {
            let v = adj[ei];
            if !vis[v] { vis[v] = true; q.push(v); }
        }
    }
    return false;
}

// Local WAL-read SQLite externs allowed inside web handlers when `allow_sqlite_reads == true`
// (`sqlite::exec`, `open_raw`, `close`, `sleep_ms`, `read_file`, `tcp::*`, `mget`, etc. remain forbidden!).
pure fn is_mediated_sqlite_read_extern(nm: const u8[:]) -> bool {
    return nm == "sqlite::prepare" || nm == "sqlite::reg_stmt" || nm == "sqlite::step" ||
           nm == "sqlite::stmt_reset" || nm == "sqlite::clear_bindings" || nm == "sqlite::get_stmt" ||
           nm == "sqlite::last_insert_rowid" || nm == "sqlite::changes" || nm == "sqlite::errmsg" ||
           starts_with(nm, "sqlite::bind_") || starts_with(nm, "sqlite::col_");
}

// 6. Event-loop handler non-blocking lint: rejects blocking I/O / sleep calls inside
//    functions whose unqualified name starts with `handler_prefix` (e.g. "handle_")
//    or that carry `@<note_name>` / typed note `<note_name>` (e.g. "web::Route"), in O(fns + edges).
//    When `allow_sqlite_reads == true`, mediated local SQLite WAL read externs are permitted while
//    all other blocking calls (`sleep_ms`, `read_file`, `sqlite::exec`, `tcp::*`, `mget`, etc.) fail closed.
fn forbid_blocking_in_handlers(handler_prefix: const u8[:], note_name: const u8[:] = "",
                               allow_sqlite_reads: bool = false) {
    let pool = decl_pool();
    let locs = decl_fn_locs();
    let fns = decl_fns();
    var is_handler: bool[>..] = [];
    is_handler.resize(fns.len, false);
    if handler_prefix.len > 0 {
        for i in 0..fns.len {
            if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
            if starts_with(base_name(decl_str(pool, fns[i].name)), handler_prefix) {
                is_handler[i] = true;
            }
        }
    }
    mark_fns_with_note(pool[..], fns[..], locs[..], note_name, is_handler[..]);
    let effs = decl_effects();
    if !allow_sqlite_reads {
        // Unified Axiom A3 transitive effect check: zero hardcoded function-name lists!
        for ef in effs {
            if ef.kind != EFFECT_MASK || ef.fn_ < 0 || ef.fn_ >= is_handler.len || !is_handler[ef.fn_] { continue; }
            if (ef.line & EF_BLOCKING) != 0 {
                let caller_full = decl_str(pool, fns[ef.fn_].name);
                let rfile = if ef.fn_ < locs.len { decl_str(pool, locs[ef.fn_].file) } else { decl_str(pool, ef.file) };
                let rline = if ef.fn_ < locs.len { locs[ef.fn_].line } else { 1 };
                check_error(rfile, rline,
                            str("non-blocking handler `", caller_full,
                                "` has transitive Blocking effect (", decl_str(pool, ef.detail), ")"));
            }
        }
        return;
    }
    let nf = fns.len;
    var fn_eff: i64[>..] = [];
    var has_direct_blk: bool[>..] = [];
    fn_eff.resize(nf, 0);
    has_direct_blk.resize(nf, false);
    for ef in effs {
        if ef.kind == EFFECT_MASK && ef.fn_ >= 0 && ef.fn_ < nf {
            fn_eff[ef.fn_] = fn_eff[ef.fn_] | ef.line;
        }
    }
    // Mark every function that directly calls a blocking builtin (`mget`, `qget`, `thread_wait`)
    // so combining a mediated SQLite read with a blocking builtin can never hide the builtin!
    for bn in decl_body_nodes() {
        if bn.kind != BODY_CALL || bn.fn_ < 0 || bn.fn_ >= nf { continue; }
        let tgt = decl_str(pool, bn.target);
        if tgt == "qget" || starts_with(tgt, "qget:") || tgt == "thread_wait" || tgt == "mget" || starts_with(tgt, "mget:") {
            has_direct_blk[bn.fn_] = true;
        }
    }
    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, decl_call_edges()[..], head, adj);
    var seen_gen: i64[>..] = [];
    seen_gen.resize(nf, 0);
    var q: i64[>..] = [];
    for h in 0..nf {
        if !is_handler[h] || (fn_eff[h] & EF_BLOCKING) == 0 { continue; }
        let gen = h + 1;
        q.clear();
        seen_gen[h] = gen;
        q.push(h);
        var qh: i64 = 0;
        var bad_fn: i64 = -1;
        while qh < q.len && bad_fn < 0 {
            let u = q[qh];
            qh += 1;
            if (fns[u].flags & DECL_EXTERN) != 0 {
                if (fn_eff[u] & EF_BLOCKING) != 0 && !is_mediated_sqlite_read_extern(decl_str(pool, fns[u].name)) {
                    bad_fn = u;
                    break;
                }
                continue;
            }
            if has_direct_blk[u] { bad_fn = u; break; }
            var has_blk_callee = false;
            for ei in head[u]..head[u + 1] {
                let v = adj[ei];
                if (fn_eff[v] & EF_BLOCKING) == 0 { continue; }
                has_blk_callee = true;
                if (fns[v].flags & DECL_EXTERN) != 0 && is_mediated_sqlite_read_extern(decl_str(pool, fns[v].name)) {
                    continue;
                }
                if seen_gen[v] != gen {
                    seen_gen[v] = gen;
                    q.push(v);
                }
            }
            if (fn_eff[u] & EF_BLOCKING) != 0 && !has_blk_callee { bad_fn = u; break; }
        }
        if bad_fn >= 0 {
            let caller_full = decl_str(pool, fns[h].name);
            let offender = decl_str(pool, fns[bad_fn].name);
            let rfile = if h < locs.len { decl_str(pool, locs[h].file) } else { "<checks>" };
            let rline = if h < locs.len { locs[h].line } else { 1 };
            check_error(rfile, rline,
                        str("non-blocking handler `", caller_full,
                            "` reaches unmediated Blocking effect `", offender, "`"));
        }
    }
}

// ---- Stage 3 Pre-Optimizer Instrumentation Plugins ----

// 7. Wraps every non-stdlib, instrumentable function carrying `@<note_name>` with entry/exit trace logging.
fn trace_noted(note_name: const u8[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    for n in decl_notes() {
        if decl_str(pool, n.name) != note_name { continue; }
        let owner = decl_str(pool, n.owner);
        var ok = false;
        for f in fns {
            if decl_str(pool, f.name) == owner {
                ok = (f.flags & (DECL_EXTERN | DECL_PURE | DECL_GENERIC | DECL_THREAD)) == 0;
                break;
            }
        }
        if !ok { continue; }
        ct_wrap_fn(owner,
                   str("print(\"[trace] enter ", owner, "\");"),
                   str("print(\"[trace] exit ", owner, "\");"));
    }
}

pure fn ct_is_valid_qident(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var seg_start = true;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == ':' {
            if seg_start || i + 1 >= s.len || s[i + 1] != ':' { return false; }
            seg_start = true;
            i += 2;
            continue;
        }
        let is_a = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        let is_d = c >= '0' && c <= '9';
        if seg_start {
            if !is_a { return false; }
            seg_start = false;
        } else if !is_a && !is_d {
            return false;
        }
        i += 1;
    }
    return !seg_start;
}

fn ct_append_escaped_str(out: u8[>..]&, s: const u8[:]) {
    for ch in s {
        if ch == '\\' || ch == '"' { out.push('\\'); out.push(ch); }
        else if ch == '\n' { out.append("\\n"); }
        else if ch == '\r' { out.append("\\r"); }
        else if ch == '\t' { out.append("\\t"); }
        else { out.push(ch); }
    }
}

// Shared legality & overload pre-pass for Stage-3 AST instrumentation (`instrument_{metrics,flight,prof}`).
// Populates `name_cnt` (overloaded `qname` detection) and transitively marks `no_inst[fi] = 1` for any fn
// declared or transitively reachable from `thread_fn`, `pure`, `checkfree`, `#gpu::kernel`/`#gpu_kernel`, or `@constant_time`.
fn ct_collect_fn_guards(pool: const u8[:], fns: const DeclFn[:], notes: const DeclNote[:],
                        edges: const CallEdgeRow[:], di: const DeclIndex&,
                        name_cnt: i32[>..]&, no_inst: u8[>..]&) {
    let nf = fns.len;
    name_cnt.clear(); name_cnt.resize(nf, 0);
    no_inst.clear();  no_inst.resize(nf, 0);
    for fi in 0..nf {
        let first = di_find_fn_exact(di, pool, fns, decl_str(pool, fns[fi].name));
        if first >= 0 && first < nf { name_cnt[first] += 1; }
        if (fns[fi].flags & (DECL_THREAD | DECL_PURE | DECL_CHECKFREE)) != 0 {
            no_inst[fi] = 1;
        }
    }
    for n in notes {
        let nn = decl_str(pool, n.name);
        if nn == "gpu::kernel" || nn == "gpu_kernel" || nn == "kernel" || nn == "constant_time" {
            let fi = di_find_fn_exact(di, pool, fns, decl_str(pool, n.owner));
            if fi >= 0 && fi < nf { no_inst[fi] = 1; }
        }
    }
    var changed = true;
    while changed {
        changed = false;
        for e in edges {
            if e.caller >= 0 && e.caller < nf && e.callee >= 0 && e.callee < nf &&
               no_inst[e.caller] != 0 && no_inst[e.callee] == 0 {
                no_inst[e.callee] = 1;
                changed = true;
            }
        }
    }
}

// 7b. `53C-REGIMES-EPOCH-IMMUNE`: Zero-alloc Stage-3 counter instrumentation for `@<note_name>` functions.
fn instrument_metrics(note_name: const u8[:], counter_var: const u8[:]) {
    if note_name.len == 0 { return; }
    if !ct_is_valid_qident(counter_var) {
        check_error("<checks::instrument_metrics>", 1,
                    str("checks::instrument_metrics: invalid counter_var identifier `", counter_var, "`"));
        return;
    }
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let edges = decl_call_edges();
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], []);
    var name_cnt: i32[>..] = [];
    var no_inst: u8[>..] = [];
    ct_collect_fn_guards(pool, fns, notes, edges, di, name_cnt, no_inst);
    var seen: u8[>..] = []; seen.resize(fns.len, 0);
    for n in notes {
        if decl_str(pool, n.name) != note_name { continue; }
        let owner = decl_str(pool, n.owner);
        let fi = di_find_fn_exact(di, pool, fns, owner);
        if fi < 0 || seen[fi] != 0 || name_cnt[fi] > 1 || no_inst[fi] != 0 { continue; }
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN | FN_LOC_TRUSTED)) != 0 { continue; }
        if (fns[fi].flags & (DECL_EXTERN | DECL_GENERIC)) != 0 { continue; }
        seen[fi] = 1;
        ct_insert_before(owner, str(counter_var, " += 1;"));
    }
}

// 7c. `53C-REGIMES-EPOCH-IMMUNE` + `54B-PROF-DEFER-ALLOC`: Zero-alloc Stage-3 flight-recorder
// instrumentation via `ct_insert_before` + native `defer` (handles multi-return & stamps paired `dur_ns`!).
fn instrument_flight(note_name: const u8[:], ring_var: const u8[:]) {
    if note_name.len == 0 { return; }
    if !ct_is_valid_qident(ring_var) {
        check_error("<checks::instrument_flight>", 1,
                    str("checks::instrument_flight: invalid ring_var identifier `", ring_var, "`"));
        return;
    }
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let efs = decl_effects();
    let notes = decl_notes();
    let edges = decl_call_edges();
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], []);
    var name_cnt: i32[>..] = [];
    var no_inst: u8[>..] = [];
    ct_collect_fn_guards(pool, fns, notes, edges, di, name_cnt, no_inst);
    var seen: u8[>..] = []; seen.resize(fns.len, 0);
    for n in notes {
        if decl_str(pool, n.name) != note_name { continue; }
        let owner = decl_str(pool, n.owner);
        let fi = di_find_fn_exact(di, pool, fns, owner);
        if fi < 0 || seen[fi] != 0 || name_cnt[fi] > 1 || no_inst[fi] != 0 { continue; }
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN | FN_LOC_TRUSTED)) != 0 { continue; }
        if (fns[fi].flags & (DECL_EXTERN | DECL_GENERIC)) != 0 { continue; }
        var is_coro = false;
        for ef in efs {
            if ef.fn_ == fi && ef.kind == EFFECT_MASK && (ef.line & EF_SUSPEND) != 0 { is_coro = true; break; }
        }
        if is_coro { continue; }
        seen[fi] = 1;
        var oesc: u8[>..] = [];
        ct_append_escaped_str(oesc, owner);
        let tv = gensym("flt_t0");
        var code: u8[>..] = [];
        format(code, "let ", tv[..], " = clock_ns() as! u64; ",
               "trace_ir::record_loc(", ring_var, ", ", tv[..], ", 0, 0, 0, trace_ir::EventKind.Call, \"",
               oesc[..], "\", \"", oesc[..], "\", \"enter\"); ",
               "defer { let ", tv[..], "_e = clock_ns() as! u64; ",
               "let ", tv[..], "_d = if ", tv[..], "_e >= ", tv[..], " { ", tv[..], "_e - ", tv[..], " } else { 0 }; ",
               "trace_ir::record_loc(", ring_var, ", ", tv[..], "_e, 0, 0, 0, trace_ir::EventKind.Return, \"",
               oesc[..], "\", \"", oesc[..], "\", \"exit\", !BUILD_RELEASE, 0, 0, 0, ", tv[..], "_d); };");
        ct_insert_before(owner, code[..]);
    }
}

// 7d. `54B-PROF-DEFER-ALLOC`: Zero-tax metaprogramming profiler (`ct_insert_before` + native `defer` + `prof::ProfTable`).
// Emits 0 directives in `--release` (`if BUILD_RELEASE { return; }`), bypasses `WrapFnExits` multi-return gaps,
// skips overloaded/pure/checkfree/extern/trusted/generic/thread/coro/#gpu::kernel fns & 2ns tiny leaves!
fn instrument_prof(table_var: const u8[:], note_name: const u8[:] = "",
                   skip_tiny_leaves: bool = true, skip_main: bool = true) {
    if BUILD_RELEASE { return; }
    if !ct_is_valid_qident(table_var) {
        check_error("<checks::instrument_prof>", 1,
                    str("checks::instrument_prof: invalid table_var identifier `", table_var, "`"));
        return;
    }
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let efs = decl_effects();
    let notes = decl_notes();
    let edges = decl_call_edges();
    let bnodes = decl_body_nodes();
    let nf = fns.len;
    if nf == 0 { return; }

    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], []);

    // Per-function legality & structural metadata arrays (O(F + E + B + N), zero quadratic scans).
    var name_cnt:  i32[>..] = [];
    var no_inst:   u8[>..]  = [];
    ct_collect_fn_guards(pool, fns, notes, edges, di, name_cnt, no_inst);
    var is_coro:   u8[>..]  = []; is_coro.resize(nf, 0);
    var has_note:  u8[>..]  = []; has_note.resize(nf, 0);
    var is_hot:    u8[>..]  = []; is_hot.resize(nf, 0);
    var skip_note: u8[>..]  = []; skip_note.resize(nf, 0);
    var out_deg:   i32[>..] = []; out_deg.resize(nf, 0);
    var has_loop:  u8[>..]  = []; has_loop.resize(nf, 0);
    var body_mass: i32[>..] = []; body_mass.resize(nf, 0);

    var main_fi: i64 = -1;
    for fi in 0..nf {
        if decl_str(pool, fns[fi].name) == "main" { main_fi = fi; }
    }
    for ef in efs {
        if ef.fn_ >= 0 && ef.fn_ < nf && ef.kind == EFFECT_MASK && (ef.line & EF_SUSPEND) != 0 {
            is_coro[ef.fn_] = 1;
        }
    }
    for n in notes {
        let owner = decl_str(pool, n.owner);
        let nname = decl_str(pool, n.name);
        let fi = di_find_fn_exact(di, pool, fns, owner);
        if fi < 0 || fi >= nf { continue; }
        if note_name.len > 0 && nname == note_name { has_note[fi] = 1; }
        if nname == "hot" { is_hot[fi] = 1; }
        if nname == "no_prof" { skip_note[fi] = 1; }
    }
    for e in edges {
        if e.caller >= 0 && e.caller < nf { out_deg[e.caller] += 1; }
    }
    for b in bnodes {
        if b.fn_ >= 0 && b.fn_ < nf {
            body_mass[b.fn_] += 1;
            if b.kind == BODY_LOOP { has_loop[b.fn_] = 1; }
        }
    }

    var reg_code: u8[>..] = [];
    var main_prof_code: u8[>..] = [];
    var slot_id: i64 = 0;
    for fi in 0..nf {
        if slot_id >= 512 { break; }
        let nm = decl_str(pool, fns[fi].name);
        if skip_main && nm == "main" { continue; }
        if note_name.len > 0 && has_note[fi] == 0 { continue; }
        if skip_note[fi] != 0 || is_coro[fi] != 0 || no_inst[fi] != 0 { continue; }
        // Skip overloaded duplicate `qname`s (`find_target_fn` hits overload #0).
        let first = di_find_fn_exact(di, pool, fns, nm);
        if first != fi || name_cnt[fi] > 1 { continue; }
        // Skip stdlib, package, extern, trusted, and generic functions.
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN | FN_LOC_PKG | FN_LOC_TRUSTED)) != 0 {
            continue;
        }
        if (fns[fi].flags & (DECL_EXTERN | DECL_GENERIC)) != 0 { continue; }
        // Auto-skip 2ns trivial leaves (`out_deg == 0 && !has_loop && body_mass <= 1 && !#hot`) unless explicitly noted.
        if skip_tiny_leaves && note_name.len == 0 && is_hot[fi] == 0 &&
           out_deg[fi] == 0 && has_loop[fi] == 0 && body_mass[fi] <= 1 {
            continue;
        }
        var nesc: u8[>..] = [];
        ct_append_escaped_str(nesc, nm);
        format(reg_code, "prof::prof_register_slot(", table_var, ", ", slot_id, ", \"", nesc[..], "\"); ");
        let pv = gensym("prof");
        var code: u8[>..] = [];
        format(code, "let ", pv[..], " = prof::prof_enter(", table_var, ", ", slot_id, "); ",
               "defer { prof::prof_exit(", table_var, ", ", pv[..], "); };");
        if nm == "main" {
            main_prof_code.append(code[..]);
        } else {
            ct_insert_before(nm, code[..]);
        }
        slot_id += 1;
    }
    if main_fi >= 0 && no_inst[main_fi] == 0 &&
       (main_fi >= locs.len || (locs[main_fi].flags & FN_LOC_TRUSTED) == 0) &&
       (fns[main_fi].flags & (DECL_EXTERN | DECL_GENERIC)) == 0 {
        if reg_code.len > 0 || main_prof_code.len > 0 {
            var main_all: u8[>..] = [];
            main_all.append(reg_code[..]);
            main_all.append(main_prof_code[..]);
            ct_insert_before("main", main_all[..]);
        }
    }
}

// 8. Instruments every non-stdlib, non-extern, non-`main` function with `<counter_var> += 1;`.
fn fn_coverage(counter_var: const u8[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    for loc in decl_fn_locs() {
        if (loc.flags & (FN_LOC_STDLIB | FN_LOC_EXTERN)) != 0 { continue; }
        if loc.fn_ < 0 || loc.fn_ >= fns.len { continue; }
        let fn_row = fns[loc.fn_];
        if (fn_row.flags & (DECL_EXTERN | DECL_PURE | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fn_row.name);
        if nm == "main" { continue; }
        ct_insert_before(nm, str(counter_var, " += 1;"));
    }
}

// 9. Injects a guarded V2-V4 domain mutant branch at the entry of `fn_name`.
fn domain_mutant(fn_name: const u8[:], mutant_id: const u8[:], guard_expr: const u8[:], mutant_stmt: const u8[:]) {
    let pool = decl_pool();
    var found = false;
    for f in decl_fns() {
        if decl_str(pool, f.name) == fn_name { found = true; break; }
    }
    if !found {
        check_error("<checks>", 1, str("checks::domain_mutant: unknown function `", fn_name, "`"));
        return;
    }
    ct_register_mutant(fn_name, mutant_id, guard_expr, mutant_stmt);
}

// 10. Stage 1 `decl_layouts()` check: verifies a struct's exact packed byte size and alignment.
fn assert_layout(struct_name: const u8[:], max_size: i64, want_align: i64 = 0) {
    let pool = decl_pool();
    for l in decl_layouts() {
        if decl_str(pool, l.owner) == struct_name {
            if l.size > max_size {
                check_error("<checks>", 1, str("struct `", struct_name, "` size ", l.size, " exceeds limit ", max_size));
            }
            if want_align > 0 && l.align != want_align {
                check_error("<checks>", 1, str("struct `", struct_name, "` align ", l.align, " != ", want_align));
            }
            return;
        }
    }
    check_error("<checks>", 1, str("struct `", struct_name, "` not found in decl_layouts()"));
}

// 10b. CP-185: Pure-Goose Cross-ABI GPU Struct Layout Prover (`cuda`, `std430`, `std140`, `wgsl`,
//      `hlsl_cbuffer`, `metal`) against Goose's `#pragma pack(1)` layout (`0` C++).
//      Joins `decl_field_layouts()` + `decl_fields()` + `decl_layouts()`, detects misaligned fields,
//      `std140`/`hlsl_cbuffer` 16B array strides & 16B register straddles, and `metal` `float3` 16B mismatch!
fn gpu_abi_round_up(x: i64, a: i64) -> i64 {
    if a <= 1 { return x; }
    return ((x + a - 1) / a) * a;
}

// Parses fixed-array type `T[N]` -> `(base_type, count)` or `(ty, 0)` if scalar/struct.
fn gpu_abi_split_array(ty: const u8[:]) -> const u8[:], i64 {
    if ty.len < 4 || ty[ty.len - 1] != ']' { return ty, 0; }
    var lb: i64 = -1;
    var depth: i64 = 0;
    var i = ty.len - 1;
    while i >= 0 {
        if ty[i] == ']' { depth += 1; }
        else if ty[i] == '[' {
            depth -= 1;
            if depth == 0 { lb = i; break; }
        }
        i -= 1;
    }
    if lb <= 0 || lb + 1 >= ty.len - 1 { return ty, 0; }
    let cnt, ok = parse_int(ty[lb + 1..ty.len - 1]);
    if !ok || cnt <= 0 { return ty, 0; }
    return ty[..lb], cnt;
}

fn gpu_abi_scalar_size_align(ty: const u8[:]) -> i64, i64 {
    if ty == "u8" || ty == "i8" || ty == "bool" { return 1, 1; }
    if ty == "u16" || ty == "i16" { return 2, 2; }
    if ty == "u32" || ty == "i32" || ty == "f32" { return 4, 4; }
    if ty == "u64" || ty == "i64" || ty == "f64" { return 8, 8; }
    return -1, -1;
}

fn gpu_abi_field_metrics(ty: const u8[:], abi: const u8[:], goose_sz: i64) -> i64, i64, i64, bool {
    // Returns `(abi_size, abi_align, elem_stride, is_vec_or_arr_16_trap)`.
    let ssz, sal = gpu_abi_scalar_size_align(ty);
    if ssz > 0 { return ssz, sal, ssz, false; }
    // Recognize canonical vector names (`vec2`/`float2`, `vec3`/`float3`, `vec4`/`float4`)
    // AND fixed arrays `[N]T` / `T[N]`.
    if ty == "vec2" || ty == "float2" || ty == "uvec2" || ty == "ivec2" {
        return 8, 8, 8, false;
    }
    if ty == "vec3" || ty == "float3" || ty == "uvec3" || ty == "ivec3" {
        if abi == "cuda" { return 12, 4, 12, false; }
        if abi == "metal" { return 16, 16, 16, true; }
        return 12, 16, 16, true;
    }
    if ty == "vec4" || ty == "float4" || ty == "uvec4" || ty == "ivec4" {
        return 16, 16, 16, false;
    }
    let elem, cnt = gpu_abi_split_array(ty);
    if cnt > 0 {
        let esz, eal = gpu_abi_scalar_size_align(elem);
        if esz > 0 {
            if abi == "std140" || abi == "hlsl_cbuffer" {
                // UBO / cbuffer arrays round element stride up to 16 bytes!
                let st = gpu_abi_round_up(esz, 16);
                let tot = if abi == "hlsl_cbuffer" { (cnt - 1) * st + esz } else { cnt * st };
                return tot, 16, st, cnt > 1 && st != esz;
            }
            if (abi == "std430" || abi == "wgsl" || abi == "metal") && cnt == 3 && esz == 4 {
                // 3-lane float3/vec3 array (`f32[3]`) vs packed 12 B host: warn on metal/vec3 alignment!
                if abi == "metal" { return 16, 16, 4, true; }
            }
            return cnt * esz, eal, esz, false;
        }
    }
    // Nested struct: align by max(16, ...) under std140/hlsl_cbuffer, else max(4, natural).
    let base_al = if abi == "std140" || abi == "hlsl_cbuffer" { 16 } else { 4 };
    let sz = if goose_sz > 0 { gpu_abi_round_up(goose_sz, base_al) } else { base_al };
    return sz, base_al, sz, false;
}

fn gpu_abi_layout(struct_name: const u8[:], abis_csv: const u8[:] = "cuda,std430,std140,wgsl,hlsl_cbuffer,metal") -> u8[>..] {
    let pool = decl_pool();
    let layouts = decl_layouts();
    let flayouts = decl_field_layouts();
    let fields = decl_fields();

    var found = false;
    var host_size: i64 = 0;
    var host_align: i64 = 1;
    for l in layouts {
        if decl_str(pool, l.owner) == struct_name {
            found = true;
            host_size = l.size;
            host_align = l.align;
            break;
        }
    }
    if !found {
        check_error("<checks>", 1, str("checks::gpu_abi_layout: struct `", struct_name, "` not found"));
        return [];
    }

    // Collect non-pad fields in offset order and join with `decl_fields()` type strings.
    var f_offs: i64[>..] = [];
    var f_szs: i64[>..] = [];
    var f_names_off: i64[>..] = [];
    var f_names_len: i64[>..] = [];
    var f_tys_off: i64[>..] = [];
    var f_tys_len: i64[>..] = [];
    var sbuf: u8[>..] = [];
    for fl in flayouts {
        if decl_str(pool, fl.owner) != struct_name { continue; }
        let fname = decl_str(pool, fl.name);
        var ftype: const u8[:] = pool[0..0];
        for df in fields {
            if decl_str(pool, df.owner) == struct_name && decl_str(pool, df.name) == fname {
                ftype = decl_str(pool, df.ty);
                break;
            }
        }
        f_offs.push(fl.byte_offset);
        f_szs.push(fl.size);
        f_names_off.push(sbuf.len); f_names_len.push(fname.len); sbuf.append(fname);
        f_tys_off.push(sbuf.len); f_tys_len.push(ftype.len); sbuf.append(ftype);
    }

    var canon: u8[>..] = [];
    format(canon, "gfork.gpu_abi.v1|", struct_name, "|", host_size, "|", host_align);

    var p: i64 = 0;
    var checked_abis: i64 = 0;
    while p < abis_csv.len {
        let c = find_byte(abis_csv[p..], ',');
        let end = if c >= 0 { p + c } else { abis_csv.len };
        let abi = trim(abis_csv[p..end]);
        p = if c >= 0 { end + 1 } else { abis_csv.len };
        if abi.len == 0 { continue; }
        checked_abis += 1;
        if abi != "cuda" && abi != "std430" && abi != "std140" &&
           abi != "wgsl" && abi != "hlsl_cbuffer" && abi != "metal" {
            check_error("<checks>", 1, str("checks::gpu_abi_layout: unknown ABI `", abi, "`"));
            continue;
        }
        var cur: i64 = 0;
        var max_al: i64 = if abi == "std140" || abi == "hlsl_cbuffer" { 16 } else { 1 };
        for fi in 0..f_offs.len {
            let fnm = sbuf[f_names_off[fi]..f_names_off[fi] + f_names_len[fi]];
            let fty = sbuf[f_tys_off[fi]..f_tys_off[fi] + f_tys_len[fi]];
            let g_off = f_offs[fi];
            let g_sz = f_szs[fi];
            let asz, aal, astride, trap16 = gpu_abi_field_metrics(fty, abi, g_sz);
            if aal > max_al { max_al = aal; }
            var abi_off = gpu_abi_round_up(cur, aal);
            // HLSL cbuffer 16-byte register straddle rule: if a field does not fit in the
            // remaining bytes of the current 16B register (and is <= 16B or array/vec), it
            // advances to the next 16B boundary!
            var straddled = false;
            if abi == "hlsl_cbuffer" {
                let rem16 = 16 - (cur % 16);
                if rem16 < 16 && asz > rem16 {
                    abi_off = gpu_abi_round_up(cur, 16);
                    straddled = true;
                }
            }
            if abi_off != g_off {
                let why_str = if straddled { " (straddles 16B register; add explicit pad or #align)" }
                              else { " (add explicit pad or #align)" };
                check_error("<checks>", 1, str("checks::gpu_abi_layout(`", struct_name, "`, ", abi, "): field `",
                            fnm, "` (", fty, ") host offset ", g_off, " != ", abi, " offset ", abi_off, why_str));
            }
            if asz != g_sz || trap16 {
                check_error("<checks>", 1, str("checks::gpu_abi_layout(`", struct_name, "`, ", abi, "): field `",
                            fnm, "` (", fty, ") host size ", g_sz, " != ", abi, " size ", asz,
                            " (stride=", astride, ")"));
            }
            cur = abi_off + asz;
            format(canon, "|", abi, ":", fnm, "@", abi_off, "+", asz);
        }
        let abi_total = gpu_abi_round_up(cur, max_al);
        if abi_total != host_size {
            check_error("<checks>", 1, str("checks::gpu_abi_layout(`", struct_name, "`, ", abi,
                        "): struct host size ", host_size, " != ", abi, " padded size ", abi_total));
        }
    }
    if checked_abis == 0 {
        check_error("<checks>", 1, str("checks::gpu_abi_layout(`", struct_name, "`): empty ABI list"));
    }
    return canon;
}

// Shared O(V + E) flat CSR adjacency builder over `decl_call_edges`.
fn build_call_csr(nf: i64, edges: const CallEdgeRow[:], head: i64[>..]&, adj: i64[>..]&) {
    var deg: i64[>..] = [];
    deg.resize(nf, 0);
    for e in edges {
        if e.caller >= 0 && e.caller < nf && e.callee >= 0 && e.callee < nf {
            deg[e.caller] += 1;
        }
    }
    head.clear();
    head.resize(nf + 1, 0);
    for i in 0..nf { head[i + 1] = head[i] + deg[i]; }
    var fill: i64[>..] = [];
    for i in 0..nf { fill.push(head[i]); }
    adj.clear();
    adj.resize(head[nf], 0);
    for e in edges {
        if e.caller >= 0 && e.caller < nf && e.callee >= 0 && e.callee < nf {
            let p = fill[e.caller];
            adj[p] = e.callee;
            fill[e.caller] = p + 1;
        }
    }
}

// 11. Stage 2 Dogfood Stdlib API Coverage Matrix: reports how many imported stdlib functions
//     are transitively exercised from non-stdlib program code (optionally gated by `min_pct`).
fn stdlib_coverage(module_filter: const u8[:] = "", min_pct: i64 = 0) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let edges = decl_call_edges();
    let nf = fns.len;

    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    var reached: bool[>..] = [];
    reached.resize(nf, false);
    var q: i64[>..] = [];
    for i in 0..nf {
        if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) == 0 {
            reached[i] = true;
            q.push(i);
        }
    }
    var qh: i64 = 0;
    while qh < q.len {
        let u = q[qh];
        qh += 1;
        for ei in head[u]..head[u + 1] {
            let v = adj[ei];
            if !reached[v] {
                reached[v] = true;
                q.push(v);
            }
        }
    }

    var total: i64 = 0;
    var hit: i64 = 0;
    var unhit_sample: u8[>..] = [];
    var unhit_shown: i64 = 0;
    for i in 0..nf {
        if i >= locs.len || (locs[i].flags & FN_LOC_STDLIB) == 0 { continue; }
        let file = decl_str(pool, locs[i].file);
        if module_filter.len > 0 && !path_contains(file, module_filter) { continue; }
        let nm = decl_str(pool, fns[i].name);
        let bn = base_name(nm);
        if bn.len >= 2 && bn[0] == '_' && bn[1] == '_' { continue; }
        total += 1;
        if reached[i] {
            hit += 1;
        } else if unhit_shown < 8 {
            if unhit_shown > 0 { unhit_sample.append(", "); }
            unhit_sample.append(nm);
            unhit_shown += 1;
        }
    }
    if total == 0 {
        if module_filter.len > 0 || min_pct > 0 {
            check_error("<stdlib-coverage>", 1,
                        str("stdlib_coverage matched 0 stdlib functions (filter=`", module_filter, "`)"));
        }
        return;
    }
    let pct: i64 = (hit * 100) / total;
    if min_pct > 0 && pct < min_pct {
        check_error("<stdlib-coverage>", 1,
                    str("stdlib coverage ", hit, "/", total, " (", pct, "%) below minimum ", min_pct,
                        "% (filter=`", module_filter, "`, sample unhit: ", unhit_sample[..], ")"));
    } else if min_pct <= 0 {
        check_note("<stdlib-coverage>", 1,
                   str("stdlib coverage ", hit, "/", total, " (", pct, "%) (filter=`", module_filter, "`)"));
    }
}

// 12. Deterministic simulation effect gate (M2 preset, unified on Axiom A3 transitive
//     `EFFECT_MASK` bitmask — zero hardcoded function lists or duplicate call-graph BFS).
fn forbid_os_io_in_sim(file_substr: const u8[:] = "", note_name: const u8[:] = "sim") {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();
    let nf = fns.len;

    // Identify functions in simulation scope (by file filter, `@<note_name>`, or typed note).
    var in_sim: bool[>..] = [];
    in_sim.resize(nf, false);
    if file_substr.len > 0 {
        for i in 0..nf {
            if i >= locs.len || (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
            if path_contains(decl_str(pool, locs[i].file), file_substr) {
                in_sim[i] = true;
            }
        }
    }
    mark_fns_with_note(pool[..], fns[..], locs[..], note_name, in_sim[..]);

    let sim_forbidden = EF_OS_TIME | EF_FS | EF_NET | EF_THREAD | EF_EXTERN | EF_BLOCKING;
    for ef in effs {
        if ef.kind != EFFECT_MASK || ef.fn_ < 0 || ef.fn_ >= nf || !in_sim[ef.fn_] { continue; }
        if (ef.line & sim_forbidden) != 0 {
            let rfile = if ef.fn_ < locs.len { decl_str(pool, locs[ef.fn_].file) } else { "<sim>" };
            let rline = if ef.fn_ < locs.len { locs[ef.fn_].line } else { 1 };
            check_error(rfile, rline,
                        str("non-deterministic OS I/O/clock/thread escape in sim fn `",
                            decl_str(pool, fns[ef.fn_].name), "` (effects: ",
                            decl_str(pool, ef.detail), ")"));
        }
    }
}

pure fn strip_note_quotes(raw: const u8[:]) -> const u8[:] = ct_unquote(raw)

pure fn is_mutable_shadow_param_ty(ty: const u8[:]) -> bool {
    let t = trim(ty);
    if starts_with(t, "linear ") { return true; }
    if !starts_with(t, "const ") && (ends_with(t, "&") || ends_with(t, "?") || find(t, "&<") >= 0) { return true; }
    if ends_with(t, "[:]") && !starts_with(t, "const ") { return true; }
    return false;
}

// 9. Tier C `@verify::shadow("pure_ref"[, "fallback"[, sample_every]])` differential shadow verification:
//    Validates that every `@verify::shadow` target references a unique pure non-extern Goose
//    reference function (and optional pure fallback function + power-of-2 sample period) with
//    identical immutable parameter & return types (rejecting overloaded, generic, void,
//    self-referential, or mutable/linear-param targets). In `--profile checked`/`goose test`/`--debug`/JIT
//    asserts NaN-safe parity on 100% of calls; in `--release` elides to 0 ns without a fallback, or
//    emits a lock-free sampled atomic circuit-breaker returning `fallback` (no abort) on mismatch.
fn split_shadow_note_args(raw: const u8[:], a0: u8[>..]&, a1: u8[>..]&, a2: u8[>..]&) -> i64 {
    a0.clear(); a1.clear(); a2.clear();
    var idx: i64 = 0;
    var i: i64 = 0;
    while i < raw.len {
        while i < raw.len && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') { i += 1; }
        if i >= raw.len { break; }
        let start = i;
        var in_str = false;
        var depth: i64 = 0;
        while i < raw.len {
            let ch = raw[i];
            if in_str {
                if ch == '\\' && i + 1 < raw.len { i += 2; continue; }
                if ch == '"' { in_str = false; }
                i += 1;
                continue;
            }
            if ch == '"' { in_str = true; i += 1; continue; }
            if ch == '(' || ch == '[' || ch == '{' { depth += 1; i += 1; continue; }
            if ch == ')' || ch == ']' || ch == '}' { if depth > 0 { depth -= 1; } i += 1; continue; }
            if depth == 0 && ch == ',' { break; }
            i += 1;
        }
        let tok = trim(raw[start..i]);
        if idx == 0 { a0.append(tok); }
        else if idx == 1 { a1.append(tok); }
        else if idx == 2 { a2.append(tok); }
        idx += 1;
        if i < raw.len && raw[i] == ',' { i += 1; }
    }
    return idx;
}

fn verify_shadow_externs() {
    let pool    = decl_pool();
    let fns     = decl_fns();
    let locs    = decl_fn_locs();
    let params  = decl_params();
    let rets    = decl_rets();
    let notes   = decl_notes();
    let nvals   = decl_note_vals();
    let nfields = decl_note_fields();
    let effs    = decl_effects();
    var seen_fn: bool[>..] = [];
    seen_fn.resize(fns.len, false);

    for n in notes {
        if decl_str(pool, n.name) != "verify::shadow" { continue; }
        let owner = decl_str(pool, n.owner);
        var a0: u8[>..] = [];
        var a1: u8[>..] = [];
        var a2: u8[>..] = [];
        let nargs = split_shadow_note_args(decl_str(pool, n.args), a0, a1, a2);
        var ref_buf: u8[>..] = [];
        var fb_buf: u8[>..] = [];
        ref_buf.append(strip_note_quotes(a0[..]));
        if nargs >= 2 { fb_buf.append(strip_note_quotes(a1[..])); }
        var sample_every: i64 = 64;
        var bad_sample = false;
        var eval_struct = false;
        for nv in nvals {
            if decl_str(pool, nv.name) != "verify::shadow" || decl_str(pool, nv.owner) != owner { continue; }
            if nv.line != 0 && n.line != 0 && nv.line != n.line { continue; }
            if nv.kind == NT_STRUCT {
                ref_buf.clear();
                ref_buf.append(note_field_str(pool, nfields[..], nv, "ref_fn", ""));
                fb_buf.clear();
                fb_buf.append(note_field_str(pool, nfields[..], nv, "fallback_fn", ""));
                sample_every = note_field_i64(pool, nfields[..], nv, "sample_every", 64);
                eval_struct = true;
                break;
            }
            if nv.kind == NT_STR {
                ref_buf.clear();
                ref_buf.append(decl_str(pool, nv.sval));
                break;
            }
        }
        if !eval_struct && nargs >= 3 {
            let sraw = trim(a2[..]);
            if sraw.len == 0 {
                bad_sample = true;
            } else {
                var sv: i64 = 0;
                for ch in sraw {
                    if ch < '0' || ch > '9' || sv > 65536 { bad_sample = true; break; }
                    sv = sv * 10 + (ch - '0');
                }
                sample_every = sv;
            }
        }
        let ref_name = ref_buf[..];
        let fb_name = fb_buf[..];
        var fi: i64 = -1;
        var f_cnt: i64 = 0;
        for i in 0..fns.len {
            if decl_str(pool, fns[i].name) == owner {
                if fi < 0 { fi = i; }
                f_cnt += 1;
            }
        }
        if f_cnt == 0 {
            check_error("<shadow>", 1, str("@verify::shadow attached to non-function `", owner, "`"));
            continue;
        }
        let ffile = if fi < locs.len { decl_str(pool, locs[fi].file) } else { "<shadow>" };
        let fline = if fi < locs.len { locs[fi].line } else { 1 };
        if f_cnt > 1 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: overloaded targets are not supported"));
            continue;
        }
        if seen_fn[fi] {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: duplicate annotation is not supported"));
            continue;
        }
        seen_fn[fi] = true;
        if (fns[fi].flags & (DECL_GENERIC | DECL_THREAD)) != 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: generic/thread targets are not supported"));
            continue;
        }
        if nargs > 3 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "` accepts at most 3 arguments (ref, fallback, sample_every)"));
            continue;
        }
        if ref_name.len == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "` requires a non-empty pure reference function name"));
            continue;
        }
        if nargs >= 2 && fb_name.len == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "` requires a non-empty pure fallback function name when 2nd argument is provided"));
            continue;
        }
        if bad_sample || sample_every < 1 || sample_every > 65536 || (sample_every & (sample_every - 1)) != 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: sample_every must be a power of 2 in 1..=65536"));
            continue;
        }
        var last_sep: i64 = -1;
        var si: i64 = 0;
        while si + 1 < owner.len {
            if owner[si] == ':' && owner[si + 1] == ':' { last_sep = si; si += 2; continue; }
            si += 1;
        }
        var fp: i64[>..] = [];
        for pi in 0..params.len { if params[pi].fn_ == fi { fp.push(pi); } }
        var fr: i64[>..] = [];
        for rix in 0..rets.len { if rets[rix].fn_ == fi { fr.push(rix); } }
        if fr.len == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: target must return at least one value"));
            continue;
        }

        // Validate both `ref_name` (pass 0) and optional `fb_name` (pass 1) with identical strict rules.
        var ri_ref: i64 = -1;
        var ri_fb: i64 = -1;
        var all_ok = true;
        let npass: i64 = if fb_name.len > 0 { 2 } else { 1 };
        for pass in 0..npass {
            let cname = if pass == 0 { ref_name } else { fb_name };
            let role = if pass == 0 { "reference" } else { "fallback" };
            var ns_c: u8[>..] = [];
            if last_sep >= 0 && find_byte(cname, ':') < 0 {
                ns_c.append(owner[..last_sep + 2]);
                ns_c.append(cname);
            }
            var ri: i64 = -1;
            var r_cnt: i64 = 0;
            if ns_c.len > 0 {
                for i in 0..fns.len {
                    if decl_str(pool, fns[i].name) == ns_c[..] {
                        if ri < 0 { ri = i; }
                        r_cnt += 1;
                    }
                }
            }
            if r_cnt == 0 {
                for i in 0..fns.len {
                    if decl_str(pool, fns[i].name) == cname {
                        if ri < 0 { ri = i; }
                        r_cnt += 1;
                    }
                }
            }
            if r_cnt == 0 {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: ", role, " function `", cname, "` not found"));
                all_ok = false; break;
            }
            if r_cnt > 1 {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: ", role, " `", cname, "` is overloaded/ambiguous"));
                all_ok = false; break;
            }
            if fi == ri {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "` cannot reference itself"));
                all_ok = false; break;
            }
            if (fns[ri].flags & DECL_GENERIC) != 0 {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: ", role, " `", cname, "` must not be generic"));
                all_ok = false; break;
            }
            if (fns[ri].flags & DECL_EXTERN) != 0 {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: ", role, " `", cname, "` must not be extern"));
                all_ok = false; break;
            }
            var ref_impure = (fns[ri].flags & DECL_PURE) == 0;
            for ef in effs {
                if ef.fn_ == ri && ef.kind != EFFECT_PURE && ef.kind != EFFECT_MASK {
                    ref_impure = true;
                    break;
                }
            }
            if ref_impure {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: ", role, " `", cname, "` must be a pure Goose fn"));
                all_ok = false; break;
            }
            var rp: i64[>..] = [];
            for pi in 0..params.len { if params[pi].fn_ == ri { rp.push(pi); } }
            if fp.len != rp.len {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: parameter count mismatch with `", cname, "`"));
                all_ok = false; break;
            }
            for k in 0..fp.len {
                let fty = trim(decl_str(pool, params[fp[k]].ty));
                let rty = trim(decl_str(pool, params[rp[k]].ty));
                if fty.len == 0 || rty.len == 0 {
                    check_error(ffile, fline, str("@verify::shadow on `", owner, "`: untyped parameter ", k, " is not supported"));
                    all_ok = false; break;
                }
                if (params[fp[k]].isvar & 1) != 0 || (params[rp[k]].isvar & 1) != 0 ||
                   is_mutable_shadow_param_ty(fty) || is_mutable_shadow_param_ty(rty) {
                    check_error(ffile, fline, str("@verify::shadow on `", owner, "`: mutable/linear parameter ", k, " (`", fty, "`) is not supported"));
                    all_ok = false; break;
                }
                if fty != rty {
                    check_error(ffile, fline, str("@verify::shadow on `", owner, "`: parameter ", k, " type mismatch with `", cname, "`"));
                    all_ok = false; break;
                }
            }
            if !all_ok { break; }
            var rr: i64[>..] = [];
            for rix in 0..rets.len { if rets[rix].fn_ == ri { rr.push(rix); } }
            if fr.len != rr.len {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: return count mismatch with `", cname, "`"));
                all_ok = false; break;
            }
            for k in 0..fr.len {
                let frty = trim(decl_str(pool, rets[fr[k]].ty));
                let rrty = trim(decl_str(pool, rets[rr[k]].ty));
                if starts_with(frty, "linear ") || starts_with(rrty, "linear ") {
                    check_error(ffile, fline, str("@verify::shadow on `", owner, "`: linear return ", k, " (`", frty, "`) is not supported"));
                    all_ok = false; break;
                }
                if frty != rrty {
                    check_error(ffile, fline, str("@verify::shadow on `", owner, "`: return ", k, " type mismatch with `", cname, "`"));
                    all_ok = false; break;
                }
            }
            if !all_ok { break; }
            if pass == 0 { ri_ref = ri; } else { ri_fb = ri; }
        }
        if !all_ok { continue; }
        if ri_fb >= 0 {
            ct_shadow_check_fallback(owner, decl_str(pool, fns[ri_ref].name), decl_str(pool, fns[ri_fb].name), sample_every);
        } else {
            ct_shadow_check(owner, decl_str(pool, fns[ri_ref].name));
        }
    }
}

pure fn is_ident_char_ct(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == ':';
}

pure fn type_mentions_ident(ty: const u8[:], ident: const u8[:]) -> bool {
    if ident.len == 0 || ty.len < ident.len { return false; }
    var i: i64 = 0;
    while i + ident.len <= ty.len {
        if ty[i..i + ident.len] == ident {
            let left_ok = i == 0 || !is_ident_char_ct(ty[i - 1]);
            let right_ok = i + ident.len == ty.len || !is_ident_char_ct(ty[i + ident.len]);
            if left_ok && right_ok { return true; }
        }
        i += 1;
    }
    return false;
}

pure fn ident_leaf(name: const u8[:]) -> const u8[:] = ct_short_name(name)

pure fn type_mentions_qname(ty: const u8[:], qname: const u8[:]) -> bool {
    if type_mentions_ident(ty, qname) { return true; }
    let leaf = ident_leaf(qname);
    if leaf.len != qname.len && type_mentions_ident(ty, leaf) { return true; }
    return false;
}

pure fn is_non_ct_sort_or_search(name: const u8[:]) -> bool {
    let leaf = ident_leaf(name);
    if leaf == "sort" || leaf == "stable_sort" || leaf == "bsearch" || leaf == "sort_by" ||
       leaf == "lower_bound" || leaf == "eytzinger_lower_bound" {
        return true;
    }
    if leaf.len >= 10 && leaf[..10] == "radix_sort" { return true; }
    if name.len >= 11 && name[..11] == "sort_simd::" { return true; }
    return false;
}

// 9. Stage 37A Tier-2 AST Constant-Time Audit (`#check #run checks::constant_time()`):
//    - Rejects non-constant-time `sort`/`stable_sort`/`radix_sort*`/`sort_simd::*`/`bsearch`/
//      `lower_bound`/`eytzinger_lower_bound` called inside `@constant_time` functions OR inside
//      any user function handling a `#secret` type (structs, enums, aliases, direct or transitive,
//      qualified or unqualified), directing callers to `stdlib/ct_sort.goose`.
//    - Rejects `match` (and `if`/`loop` in `@constant_time("strict")`), invalid `@constant_time`
//      mode strings, and allocating/I/O/blocking effects inside user `@constant_time` functions.
// Fixed-point closure of `#secret` nominal types (direct annotations, `#secret` fields,
// containing structs/enums, and type aliases). Shared by `constant_time()` and `wasm_safe()`.
fn collect_secret_types(pool: const u8[:], secret_names: DeclStr[>..]&, is_secret_ty: bool[>..]&) {
    let structs = decl_structs();
    let enums = decl_enums();
    let aliases = decl_aliases();
    let fields = decl_fields();
    let notes = decl_notes();

    secret_names.clear();
    for s in structs { secret_names.push(s.name); }
    for e in enums { secret_names.push(e.name); }
    for a in aliases { secret_names.push(a.name); }
    is_secret_ty.clear();
    is_secret_ty.resize(secret_names.len, false);

    for n in notes {
        if decl_str(pool, n.name) != "secret" { continue; }
        let owner = decl_str(pool, n.owner);
        var ty_name = owner;
        for k in 0..owner.len {
            if owner[k] == '.' { ty_name = owner[..k]; break; }
        }
        for ti in 0..secret_names.len {
            if decl_str(pool, secret_names[ti]) == ty_name { is_secret_ty[ti] = true; }
        }
    }
    var changed = true;
    while changed {
        changed = false;
        for f in fields {
            let fown_raw = decl_str(pool, f.owner);
            var fown = fown_raw;
            for k in 0..fown_raw.len {
                if fown_raw[k] == '.' { fown = fown_raw[..k]; break; }
            }
            let fty = decl_str(pool, f.ty);
            var oi: i64 = -1;
            for ti in 0..secret_names.len {
                if decl_str(pool, secret_names[ti]) == fown { oi = ti; break; }
            }
            if oi < 0 || is_secret_ty[oi] { continue; }
            for ti in 0..secret_names.len {
                if !is_secret_ty[ti] { continue; }
                if type_mentions_qname(fty, decl_str(pool, secret_names[ti])) {
                    is_secret_ty[oi] = true;
                    changed = true;
                    break;
                }
            }
        }
        let alias_base = structs.len + enums.len;
        for ai in 0..aliases.len {
            let oi = alias_base + ai;
            if is_secret_ty[oi] { continue; }
            let tgt = decl_str(pool, aliases[ai].target);
            for ti in 0..secret_names.len {
                if !is_secret_ty[ti] { continue; }
                if type_mentions_qname(tgt, decl_str(pool, secret_names[ti])) {
                    is_secret_ty[oi] = true;
                    changed = true;
                    break;
                }
            }
        }
    }
}

fn constant_time(include_pkgs: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    let notes = decl_notes();
    let edges = decl_call_edges();
    let locs = decl_fn_locs();
    let body = decl_body_nodes();
    let effs = decl_effects();

    // 1. Fixed-point closure of secret nominal types (structs, enums, and type aliases).
    var secret_names: DeclStr[>..] = [];
    var is_secret_ty: bool[>..] = [];
    collect_secret_types(pool, secret_names, is_secret_ty);

    // 2. Identify `@constant_time` functions (`1` = standard/loop, `2` = strict) and secret-param fns.
    var ct_mode: u8[>..] = [];
    ct_mode.resize(fns.len, 0);
    for n in notes {
        if decl_str(pool, n.name) != "constant_time" { continue; }
        let owner = decl_str(pool, n.owner);
        let arg = strip_note_quotes(decl_str(pool, n.args));
        if arg.len > 0 && arg != "strict" && arg != "loop" {
            check_error(decl_str(pool, n.file), n.line,
                        str("@constant_time on `", owner, "`: unknown mode `", arg,
                            "` (expected empty, \"loop\", or \"strict\")"));
            continue;
        }
        let mode: u8 = if arg == "strict" { 2 } else { 1 };
        for fi in 0..fns.len {
            if decl_str(pool, fns[fi].name) == owner && ct_mode[fi] < mode {
                ct_mode[fi] = mode;
            }
        }
    }

    var touches_secret: bool[>..] = [];
    touches_secret.resize(fns.len, false);
    for p in params {
        if p.fn_ < 0 || p.fn_ >= fns.len { continue; }
        let pty = decl_str(pool, p.ty);
        for ti in 0..secret_names.len {
            if !is_secret_ty[ti] { continue; }
            if type_mentions_qname(pty, decl_str(pool, secret_names[ti])) {
                touches_secret[p.fn_] = true;
                break;
            }
        }
    }

    // 3. Reject non-CT sort/search calls from any `@constant_time` or secret-handling user fn
    //    (covers both resolved call edges and generic/unspecialized `BODY_CALL` targets).
    for e in edges {
        if e.caller < 0 || e.caller >= fns.len || e.callee < 0 || e.callee >= fns.len { continue; }
        if !include_pkgs && e.caller < locs.len && (locs[e.caller].flags & FN_LOC_STDLIB) != 0 { continue; }
        if ct_mode[e.caller] == 0 && !touches_secret[e.caller] { continue; }
        let cname = decl_str(pool, fns[e.callee].name);
        if is_non_ct_sort_or_search(cname) {
            check_error(decl_str(pool, e.file), e.line,
                        str("non-constant-time `", cname, "` called in `", decl_str(pool, fns[e.caller].name),
                            "` (use `ct_sort::ct_sort_*` for constant-time / #secret data)"));
        }
    }

    // 4. Reject secret-branching `match` (and `if`/`loop` in `@constant_time("strict")`),
    //    unspecialized non-CT calls, and side-effectful ops inside user `@constant_time` functions.
    for b in body {
        if b.fn_ < 0 || b.fn_ >= fns.len { continue; }
        if !include_pkgs && b.fn_ < locs.len && (locs[b.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        let ffile = if b.fn_ < locs.len { decl_str(pool, locs[b.fn_].file) } else { decl_str(pool, fns[b.fn_].file) };
        if b.kind == BODY_CALL && (ct_mode[b.fn_] != 0 || touches_secret[b.fn_]) {
            let tgt = decl_str(pool, b.target);
            if is_non_ct_sort_or_search(tgt) {
                var already = false;
                for e in edges {
                    if e.caller == b.fn_ && e.line == b.line { already = true; break; }
                }
                if !already {
                    check_error(ffile, b.line,
                                str("non-constant-time `", tgt, "` called in `", decl_str(pool, fns[b.fn_].name),
                                    "` (use `ct_sort::ct_sort_*` for constant-time / #secret data)"));
                }
            }
        }
        if ct_mode[b.fn_] == 0 { continue; }
        if b.kind == BODY_MATCH {
            check_error(ffile, b.line,
                        str("@constant_time function `", decl_str(pool, fns[b.fn_].name),
                            "` contains a `match` branch (use `ct_select`/`ct_mask`/`ct_cswap`)"));
        } else if ct_mode[b.fn_] == 2 && b.kind == BODY_IF {
            check_error(ffile, b.line,
                        str("@constant_time(\"strict\") function `", decl_str(pool, fns[b.fn_].name),
                            "` contains an `if` branch (use `ct_select`/`ct_mask`/`ct_cswap`)"));
        } else if ct_mode[b.fn_] == 2 && b.kind == BODY_LOOP {
            check_error(ffile, b.line,
                        str("@constant_time(\"strict\") function `", decl_str(pool, fns[b.fn_].name),
                            "` contains a loop (use `@constant_time(\"loop\")` or unrolled fixed-size ops)"));
        }
    }
    let bad_mask = EF_ALLOC | EF_BLOCKING | EF_NET | EF_FS | EF_OS_TIME | EF_THREAD;
    for ef in effs {
        if ef.kind != EFFECT_MASK { continue; }
        if ef.fn_ < 0 || ef.fn_ >= fns.len { continue; }
        if !include_pkgs && ef.fn_ < locs.len && (locs[ef.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        if ct_mode[ef.fn_] == 0 { continue; }
        if (ef.line & bad_mask) != 0 {
            let ffile = if ef.fn_ < locs.len { decl_str(pool, locs[ef.fn_].file) } else { decl_str(pool, fns[ef.fn_].file) };
            let fline = if ef.fn_ < locs.len { locs[ef.fn_].line } else { fns[ef.fn_].line };
            check_error(ffile, fline,
                        str("@constant_time function `", decl_str(pool, fns[ef.fn_].name),
                            "` has forbidden non-constant-time effects (", decl_str(pool, ef.detail), ")"));
        }
    }
}

// 14. WebAssembly safety check (`checks::wasm_safe`): verifies non-stdlib functions
//     have no WASM-forbidden effects (`EF_THREAD`, non-stdlib `extern fn`, and in
//     `sandbox = true` mode no `Net | Fs | OsTime | Blocking` and optional `Abort`),
//     and ensures no `export fn` accepts or returns a `#secret`-marked type.
fn wasm_safe(sandbox: bool = false, allow_abort: bool = true) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();
    let edges = decl_call_edges();
    let params = decl_params();
    let rets = decl_rets();

    // Reachability from runtime entry points (`main`, all `export fn`s, and global initializers
    // with `caller == -1`), matching `--audit-policy` so compile-time-only helpers aren't flagged.
    let nf = fns.len;
    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);
    var reached: bool[>..] = [];
    reached.resize(nf, false);
    var q: i64[>..] = [];
    var has_entry = false;
    for i in 0..nf {
        let nm = decl_str(pool, fns[i].name);
        let is_exp = i < locs.len && (locs[i].flags & FN_LOC_EXPORT) != 0;
        if nm == "main" || is_exp {
            has_entry = true;
            if !reached[i] { reached[i] = true; q.push(i); }
        }
    }
    for e in edges {
        if e.caller == -1 && e.callee >= 0 && e.callee < nf && !reached[e.callee] {
            reached[e.callee] = true;
            q.push(e.callee);
        }
    }
    var qh: i64 = 0;
    while qh < q.len {
        let u = q[qh];
        qh += 1;
        for ei in head[u]..head[u + 1] {
            let v = adj[ei];
            if !reached[v] { reached[v] = true; q.push(v); }
        }
    }

    // Reject non-stdlib `extern fn` declarations reachable at runtime.
    for i in 0..nf {
        if has_entry && !reached[i] { continue; }
        if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        if (fns[i].flags & DECL_EXTERN) != 0 {
            let ffile = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
            let fline = if i < locs.len { locs[i].line } else { fns[i].line };
            check_error(ffile, fline,
                        str("wasm_safe: non-stdlib `extern fn ", decl_str(pool, fns[i].name),
                            "` is forbidden on WebAssembly targets"));
        }
    }

    var bad_mask: i64 = EF_THREAD | EF_NET;
    if sandbox {
        bad_mask = bad_mask | EF_FS | EF_OS_TIME | EF_BLOCKING;
    }
    if !allow_abort { bad_mask = bad_mask | EF_ABORT; }
    for ef in effs {
        if ef.kind != EFFECT_MASK || ef.fn_ < 0 || ef.fn_ >= nf { continue; }
        if has_entry && !reached[ef.fn_] { continue; }
        if ef.fn_ < locs.len && (locs[ef.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        if (ef.line & bad_mask) != 0 {
            let ffile = if ef.fn_ < locs.len { decl_str(pool, locs[ef.fn_].file) } else { decl_str(pool, fns[ef.fn_].file) };
            let fline = if ef.fn_ < locs.len { locs[ef.fn_].line } else { fns[ef.fn_].line };
            check_error(ffile, fline,
                        str("wasm_safe: function `", decl_str(pool, fns[ef.fn_].name),
                            "` has forbidden WASM effect (", decl_str(pool, ef.detail), ")"));
        }
    }

    // Reject `#secret`-annotated types (including transitive wrappers, aliases, and `#secret` fields)
    // crossing any `export fn` WASM boundary.
    var secret_names: DeclStr[>..] = [];
    var is_secret_ty: bool[>..] = [];
    collect_secret_types(pool, secret_names, is_secret_ty);
    var any_secret = false;
    for b in is_secret_ty { if b { any_secret = true; break; } }
    if !any_secret { return; }
    for i in 0..nf {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = decl_str(pool, fns[i].name);
        let ffile = decl_str(pool, locs[i].file);
        let fline = locs[i].line;
        for p in params {
            if p.fn_ != i { continue; }
            let pt = decl_str(pool, p.ty);
            for ti in 0..secret_names.len {
                if !is_secret_ty[ti] { continue; }
                let sn = decl_str(pool, secret_names[ti]);
                if type_mentions_qname(pt, sn) {
                    check_error(ffile, fline,
                                str("wasm_safe: export fn `", fname, "` exposes #secret type `", sn, "` in parameter"));
                }
            }
        }
        for r in rets {
            if r.fn_ != i { continue; }
            let rt = decl_str(pool, r.ty);
            for ti in 0..secret_names.len {
                if !is_secret_ty[ti] { continue; }
                let sn = decl_str(pool, secret_names[ti]);
                if type_mentions_qname(rt, sn) {
                    check_error(ffile, fline,
                                str("wasm_safe: export fn `", fname, "` returns #secret type `", sn, "` across WASM boundary"));
                }
            }
        }
    }
}

pure fn is_audit_sink_name(nm: const u8[:]) -> bool {
    return nm == "audit::emit" || starts_with(nm, "merkle_log::append");
}

// Strict parameter type check: ONLY `oidc::VerifiedViewer` (or `const oidc::VerifiedViewer&` / `oidc::VerifiedViewer&`).
// Rejects nullable `VerifiedViewer?`, slices `VerifiedViewer[:]`, fn pointers, and forged local structs!
pure fn is_verified_viewer_param(ty: const u8[:]) -> bool {
    var s: i64 = 0;
    var e = ty.len;
    while s < e && (ty[s] == ' ' || ty[s] == '\t') { s += 1; }
    while e > s && (ty[e - 1] == ' ' || ty[e - 1] == '\t') { e -= 1; }
    if starts_with(ty[s..e], "const ") {
        s += 6;
        while s < e && (ty[s] == ' ' || ty[s] == '\t') { s += 1; }
    }
    if e > s && ty[e - 1] == '&' {
        e -= 1;
        while e > s && (ty[e - 1] == ' ' || ty[e - 1] == '\t') { e -= 1; }
    }
    return ty[s..e] == "oidc::VerifiedViewer";
}

// 15. Stage 37B `checks::audit_coverage()`:
//     (a) Every non-stdlib mutating route (`@web::post`/`put`/`patch`/`delete`/`del`, `@route_mut`,
//         `@reducer`, `@privileged`, or `web::Route` with non-GET/HEAD/OPTIONS method) MUST carry
//         `@audit` / `@audit_exempt` OR call (directly or transitively) `audit::emit` / `merkle_log::append*`.
//     (b) Every non-stdlib route (`@route`, `@route_mut`, `@web::*`, or `web::Route` note) NOT
//         marked `@public` MUST accept `oidc::VerifiedViewer` (by value or ref — never nullable/slice/forged;
//         `@audit_exempt` NEVER bypasses AuthN!).
fn audit_coverage() {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let nvals = decl_note_vals();
    let nfields = decl_note_fields();
    let params = decl_params();
    let edges = decl_call_edges();
    let nf = fns.len;

    var is_route:       bool[>..] = [];
    var is_mut:         bool[>..] = [];
    var is_public:      bool[>..] = [];
    var is_shared_view: bool[>..] = [];
    var sv_rec_off:     i64[>..]  = [];
    var sv_rec_len:     i64[>..]  = [];
    var sv_rec_pool:    u8[>..]   = [];
    var has_audit:      bool[>..] = [];
    var is_exempt:      bool[>..] = [];
    var is_sink:        bool[>..] = [];
    is_route.resize(nf, false);
    is_mut.resize(nf, false);
    is_public.resize(nf, false);
    is_shared_view.resize(nf, false);
    sv_rec_off.resize(nf, 0);
    sv_rec_len.resize(nf, 0);
    has_audit.resize(nf, false);
    is_exempt.resize(nf, false);
    is_sink.resize(nf, false);

    for i in 0..nf {
        if is_audit_sink_name(decl_str(pool, fns[i].name)) { is_sink[i] = true; }
    }

    for n in notes {
        let nm = decl_str(pool, n.name);
        let ow = decl_str(pool, n.owner);
        if ow.len == 0 { continue; }
        for i in 0..nf {
            if decl_str(pool, fns[i].name) != ow { continue; }
            if nm == "route" || nm == "web::get" || nm == "web::head" ||
               nm == "web::options" || nm == "web::sse" || nm == "web::route" {
                is_route[i] = true;
            } else if nm == "route_mut" || nm == "web::post" || nm == "web::put" ||
                      nm == "web::patch" || nm == "web::delete" || nm == "web::del" {
                is_route[i] = true;
                is_mut[i] = true;
            } else if nm == "reducer" || nm == "privileged" {
                is_mut[i] = true;
            } else if nm == "public" {
                is_public[i] = true;
            } else if nm == "audit" {
                has_audit[i] = true;
            } else if nm == "audit_exempt" {
                is_exempt[i] = true;
            }
        }
    }
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        let ow = decl_str(pool, nv.owner);
        if ow.len == 0 { continue; }
        for i in 0..nf {
            if decl_str(pool, fns[i].name) != ow { continue; }
            if tn == "web::Route" || base_name(tn) == "Route" {
                is_route[i] = true;
                let sv = note_field_str(pool, nfields[..], nv, "method", "");
                // Fail-closed: any method other than GET / HEAD / OPTIONS (case-insensitive) is mutating!
                if !eq_ignore_ascii_case(sv, "GET") && !eq_ignore_ascii_case(sv, "HEAD") && !eq_ignore_ascii_case(sv, "OPTIONS") {
                    is_mut[i] = true;
                }
                if note_field_bool(pool, nfields[..], nv, "shared_view", false) {
                    is_shared_view[i] = true;
                    let rec_s = note_field_str(pool, nfields[..], nv, "record", "");
                    if rec_s.len > 0 {
                        sv_rec_off[i] = sv_rec_pool.len;
                        sv_rec_len[i] = rec_s.len;
                        sv_rec_pool.append(rec_s);
                    }
                }
            }
        }
    }

    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    for i in 0..nf {
        if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        let fname = decl_str(pool, fns[i].name);
        let ffile = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        let fline = if i < locs.len { locs[i].line } else { fns[i].line };

        if is_route[i] {
            var has_viewer = false;
            for p in params {
                if p.fn_ != i { continue; }
                if is_verified_viewer_param(decl_str(pool, p.ty)) {
                    has_viewer = true;
                    break;
                }
            }
            if is_shared_view[i] {
                if is_mut[i] {
                    check_error(ffile, fline,
                                str("audit_coverage: shared_view route `", fname, "` cannot be mutating"));
                }
                if has_viewer {
                    check_error(ffile, fline,
                                str("audit_coverage: shared_view route `", fname,
                                    "` must be viewer-independent (cannot accept `oidc::VerifiedViewer`)"));
                }
                // Fail-closed: `shared_view = true` may omit `VerifiedViewer` ONLY when explicitly `@public`
                // OR backed by a unique `#policy` record whose `read` rule is viewer-independent!
                if !is_public[i] {
                    let rec = sv_rec_pool[sv_rec_off[i]..sv_rec_off[i] + sv_rec_len[i]];
                    var pol_matches: i64 = 0;
                    var pol_safe = false;
                    if rec.len > 0 {
                        for pn in notes {
                            if decl_str(pool, pn.name) != "policy" { continue; }
                            let pow = decl_str(pool, pn.owner);
                            if pow == rec || base_name(pow) == rec {
                                pol_matches += 1;
                                let rarg, has_r = ct_note_arg(decl_str(pool, pn.args), "read");
                                if has_r && (rarg == "allow" || rarg == "public" || rarg == "true" ||
                                             rarg == "deny" || rarg == "none" || rarg == "false") {
                                    pol_safe = true;
                                }
                            }
                        }
                    }
                    if rec.len == 0 || pol_matches != 1 || !pol_safe {
                        check_error(ffile, fline,
                                    str("audit_coverage: shared_view route `", fname,
                                        "` must be annotated @public or name a unique viewer-independent #policy record"));
                    }
                }
            } else if !is_public[i] && !has_viewer {
                check_error(ffile, fline,
                            str("audit_coverage: non-@public route `", fname,
                                "` must accept `oidc::VerifiedViewer` (or be annotated @public)"));
            }
        }

        if is_mut[i] && !has_audit[i] && !is_exempt[i] {
            if !csr_reaches_any(nf, head[..], adj[..], i, is_sink[..]) {
                check_error(ffile, fline,
                            str("audit_coverage: mutating/privileged handler `", fname,
                                "` omits @audit / audit::emit / merkle_log::append (or @audit_exempt)"));
            }
        }
    }
}

// 16. Stage 37C-Perf (Bucket D): Static False-Sharing Audit (`checks::no_false_sharing`).
//     Flags any non-stdlib struct annotated `@shared` / `@per_worker` / `@atomic_slot` (including
//     every generic instantiation) whose resolved layout stride (`size` or `align`) is below
//     `min_stride` (default 64 B, or 128 B for spatial-prefetcher safety).
fn no_false_sharing(min_stride: i64 = 64) {
    let pool = decl_pool();
    let structs = decl_structs();
    let notes = decl_notes();
    let layouts = decl_layouts();
    let req = if min_stride < 64 { 64 } else { min_stride };

    for n in notes {
        let nm = decl_str(pool, n.name);
        if nm != "shared" && nm != "per_worker" && nm != "atomic_slot" { continue; }
        let ow = decl_str(pool, n.owner);
        if ow.len == 0 { continue; }
        var is_struct = false;
        var tfile: const u8[:] = pool[0..0];
        var tline: i64 = 0;
        for t in structs {
            if decl_str(pool, t.name) == ow {
                is_struct = true;
                tfile = decl_str(pool, t.file);
                tline = t.line;
                break;
            }
        }
        if !is_struct || path_contains(tfile, "/stdlib/") { continue; }
        for lo in layouts {
            if (lo.is_soa & LAYOUT_CORO) != 0 { continue; }
            let lo_ow = decl_str(pool, lo.owner);
            let matched = lo_ow == ow || (lo_ow.len > ow.len && lo_ow[..ow.len] == ow && lo_ow[ow.len] == '<');
            if matched && (lo.align < req || lo.size < req) {
                check_error(tfile, tline,
                            str("no_false_sharing: @", nm, " struct `", lo_ow, "` has size=", lo.size,
                                " align=", lo.align, " (< ", req, " B); add `#align(", req, ")`"));
            }
        }
    }
}

// 17. Stage 37C-Perf (Bucket D): `#secret` DSE-Safe Zeroing Lint (`checks::secret_zero_check`).
//     Flags non-stdlib functions (unless `@secret_zero_exempt`) accepting mutable `#secret`
//     parameters that contain a manual loop without directly or transitively calling `secure_zero`.
fn secret_zero_check(skip_pkg: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let notes = decl_notes();
    let edges = decl_call_edges();
    let nodes = decl_body_nodes();
    let nf = fns.len;

    var secret_names: DeclStr[>..] = [];
    var is_secret_ty: bool[>..] = [];
    collect_secret_types(pool, secret_names, is_secret_ty);

    var has_loop: bool[>..] = [];
    var calls_sz: bool[>..] = [];
    var exempt: bool[>..] = [];
    has_loop.resize(nf, false);
    calls_sz.resize(nf, false);
    exempt.resize(nf, false);
    for bn in nodes {
        if bn.fn_ < 0 || bn.fn_ >= nf { continue; }
        if bn.kind == BODY_LOOP { has_loop[bn.fn_] = true; }
        else if bn.kind == BODY_CALL && base_name(decl_str(pool, bn.target)) == "secure_zero" {
            calls_sz[bn.fn_] = true;
        }
    }
    for n in notes {
        if decl_str(pool, n.name) == "secret_zero_exempt" {
            let ow = decl_str(pool, n.owner);
            for i in 0..nf {
                if decl_str(pool, fns[i].name) == ow { exempt[i] = true; }
            }
        }
    }

    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    for i in 0..nf {
        if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        if skip_pkg && i < locs.len && (locs[i].flags & FN_LOC_PKG) != 0 { continue; }
        if !has_loop[i] || calls_sz[i] || exempt[i] { continue; }
        var mut_secret = false;
        for p in params {
            if p.fn_ != i { continue; }
            let pt = decl_str(pool, p.ty);
            if starts_with(pt, "const ") { continue; }
            let is_mut_param = (p.isvar & 1) != 0 || ends_with(pt, "&") || ends_with(pt, "[:]") || find(pt, "&<") >= 0;
            if !is_mut_param { continue; }
            for ti in 0..secret_names.len {
                if !is_secret_ty[ti] { continue; }
                if type_mentions_qname(pt, decl_str(pool, secret_names[ti])) {
                    mut_secret = true;
                    break;
                }
            }
            if mut_secret { break; }
        }
        if !mut_secret { continue; }
        // Transitive check: allow functions that delegate wiping to a helper calling `secure_zero`.
        var vis: bool[>..] = [];
        vis.resize(nf, false);
        var q: i64[>..] = [];
        vis[i] = true;
        q.push(i);
        var reached_sz = false;
        var qh: i64 = 0;
        while qh < q.len && !reached_sz {
            let u = q[qh];
            qh += 1;
            if calls_sz[u] { reached_sz = true; break; }
            for ei in head[u]..head[u + 1] {
                let v = adj[ei];
                if !vis[v] { vis[v] = true; q.push(v); }
            }
        }
        if !reached_sz {
            let fname = decl_str(pool, fns[i].name);
            let ffile = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
            let fline = if i < locs.len { locs[i].line } else { fns[i].line };
            check_error(ffile, fline,
                        str("secret_zero_check: fn `", fname,
                            "` loops over mutable #secret data without calling `secure_zero` (DSE risk)"));
        }
    }
}

// 18. Stage 37C-Perf-2 (Wave 1): Guard against calling opt-in unchecked JSON container skippers
//     (`json::skip_unchecked` / `json::skip_container_simd`) on untrusted input unless the caller
//     is explicitly annotated `@trusted_json_input`.
fn no_untrusted_unchecked_skip() {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let nodes = decl_body_nodes();
    let nf = fns.len;

    var exempt: bool[>..] = [];
    exempt.resize(nf, false);
    for n in notes {
        if decl_str(pool, n.name) == "trusted_json_input" {
            let ow = decl_str(pool, n.owner);
            for i in 0..nf {
                if decl_str(pool, fns[i].name) == ow { exempt[i] = true; }
            }
        }
    }

    for bn in nodes {
        if bn.fn_ < 0 || bn.fn_ >= nf || bn.kind != BODY_CALL { continue; }
        if bn.fn_ < locs.len && (locs[bn.fn_].flags & FN_LOC_STDLIB) != 0 { continue; }
        if exempt[bn.fn_] { continue; }
        let tgt = base_name(decl_str(pool, bn.target));
        if tgt == "skip_unchecked" || tgt == "skip_container_simd" {
            let fname = decl_str(pool, fns[bn.fn_].name);
            let ffile = if bn.fn_ < locs.len { decl_str(pool, locs[bn.fn_].file) } else { decl_str(pool, fns[bn.fn_].file) };
            let fline = if bn.fn_ < locs.len { locs[bn.fn_].line } else { fns[bn.fn_].line };
            check_error(ffile, fline,
                        str("no_untrusted_unchecked_skip: fn `", fname,
                            "` calls `", tgt, "` without `@trusted_json_input` (use strict `json::skip` on untrusted input)"));
        }
    }
}

pure fn is_non_program_path(p: const u8[:]) -> bool {
    return path_contains(p, "/stdlib/") || path_contains(p, "/packages/") ||
           starts_with(p, "stdlib/") || starts_with(p, "stdlib\\") ||
           starts_with(p, "packages/") || starts_with(p, "packages\\");
}

// 19. Stage 38A: Deterministic BLAKE3 spec-lock digest matching `VerdictManifest.spec_lock_blake3`.
//     Covers top-level program functions, `requires`/`ensures` clauses, struct `invariant` clauses
//     (`ensures == CLAUSE_INVARIANT`, `fn_ == -(struct_idx + 1)`), and `@spec::*`/`@monoid`/`@associative`/`@commutative` notes.
fn spec_lock_digest(out_hex: u8[>..]&) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let structs = decl_structs();
    let clauses = decl_clauses();
    let notes = decl_notes();

    var buf: u8[>..] = [];
    for i in 0..fns.len {
        let ffile = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        if i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        if i >= locs.len && is_non_program_path(ffile) { continue; }
        let nm = decl_str(pool, fns[i].name);
        if starts_with(nm, "__gs") { continue; }
        format(buf, "fn:", nm, "\n");
        for c in clauses {
            if c.fn_ == i && c.ensures == CLAUSE_REQUIRES {
                format(buf, "req:", decl_str(pool, c.text), "\n");
            }
        }
        for c in clauses {
            if c.fn_ == i && c.ensures == CLAUSE_ENSURES {
                format(buf, "ens:", decl_str(pool, c.text), "\n");
            }
        }
        for nt in notes {
            if decl_str(pool, nt.owner) != nm { continue; }
            if decl_str(pool, nt.file) != ffile { continue; }
            let nn = decl_str(pool, nt.name);
            if starts_with(nn, "spec::") || nn == "monoid" || nn == "associative" || nn == "commutative" {
                format(buf, "note:", nn, "(", decl_str(pool, nt.args), ")\n");
            }
        }
    }
    for i in 0..structs.len {
        let sfile = decl_str(pool, structs[i].file);
        if is_non_program_path(sfile) { continue; }
        let sn = decl_str(pool, structs[i].name);
        if starts_with(sn, "__anon_") { continue; }
        let inv_key = -(i + 1);
        for c in clauses {
            if c.fn_ == inv_key && c.ensures == CLAUSE_INVARIANT {
                format(buf, "inv:", sn, ":", decl_str(pool, c.text), "\n");
            }
        }
        for nt in notes {
            if decl_str(pool, nt.owner) != sn { continue; }
            if decl_str(pool, nt.file) != sfile { continue; }
            let nn = decl_str(pool, nt.name);
            if starts_with(nn, "spec::") {
                format(buf, "snote:", sn, ":", nn, "(", decl_str(pool, nt.args), ")\n");
            }
        }
    }
    out_hex.clear();
    blake3::hash_hex(buf[..], out_hex);
}

// 20. Stage 38A: Fail compilation via `#check #run checks::spec_diff("...")` if program specs drifted.
fn spec_diff(expected_hex: const u8[:]) {
    var cur: u8[>..] = [];
    spec_lock_digest(cur);
    if cur[..] != expected_hex {
        check_error("<spec-diff>", 1,
                    str("spec-lock drift: expected ", expected_hex, ", got ", cur[..]));
    }
}

// 21. Stage 38B: Lightweight Ubiquitous-Language Vocabulary Check (`#check #run checks::vocab([...])`).
//     Verifies every required domain term is realized by at least one user struct, enum, or fn,
//     and rejects any `@vocab("...")` note naming a term outside the approved glossary.
fn vocab(terms: const (const u8[:])[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let structs = decl_structs();
    let enums = decl_enums();
    let notes = decl_notes();

    for t in terms {
        var found = false;
        for st in structs {
            let sn = decl_str(pool, st.name);
            if sn == t || base_name(sn) == t { found = true; break; }
        }
        if !found {
            for en in enums {
                let en_n = decl_str(pool, en.name);
                if en_n == t || base_name(en_n) == t { found = true; break; }
            }
        }
        if !found {
            for f in fns {
                let fn_n = decl_str(pool, f.name);
                if fn_n == t || base_name(fn_n) == t { found = true; break; }
            }
        }
        if !found {
            check_error("<vocab>", 1, str("checks::vocab: required domain term `", t, "` has no matching declaration"));
        }
    }
    for nt in notes {
        if decl_str(pool, nt.name) != "vocab" { continue; }
        let raw = trim(decl_str(pool, nt.args));
        let term = if raw.len >= 2 && raw[0] == '"' && raw[raw.len - 1] == '"' {
            raw[1..raw.len - 1]
        } else { raw };
        var ok = false;
        for t in terms {
            if t == term { ok = true; break; }
        }
        if !ok {
            check_error(decl_str(pool, nt.file), nt.line,
                        str("checks::vocab: `@vocab(\"", term, "\")` is not in the approved domain vocabulary"));
        }
    }
}

fn anti_slop_report(fail: bool, file: const u8[:], line: i64, msg: const u8[:]) {
    if fail { check_error(file, line, msg); } else { check_warn(file, line, msg); }
}

pure fn anti_slop_exempt(pool: const u8[:], notes: const DeclNote[:], owner: const u8[:]) -> bool {
    for nt in notes {
        if decl_str(pool, nt.owner) != owner { continue; }
        let nn = decl_str(pool, nt.name);
        if nn == "anti_slop_exempt" || nn == "boundary" || nn == "align" ||
           nn == "c_abi" || nn == "secret" || nn == "pii" { return true; }
    }
    return false;
}

pure fn anti_slop_has_note(pool: const u8[:], notes: const DeclNote[:], owner: const u8[:], want: const u8[:]) -> bool {
    for nt in notes {
        if decl_str(pool, nt.owner) == owner && decl_str(pool, nt.name) == want { return true; }
    }
    return false;
}

// 22. Phase 40 Track 40B-Structural: Whole-Program Anti-Slop Policy Check (`#check #run checks::anti_slop()`).
//     Flags 4 architectural/mechanical-sympathy smells over Stage 1 SoA reflection tables:
//       1) Bool-flag struct bags (`>= max_bool_fields` `bool` fields)
//       2) Cache-line-straddling layouts (`size in (64, 80]` without `#align`, or scalar field crossing 64B line)
//       3) Unannotated `pure fn` (proved pure via `EF_PURE`, missing `pure` keyword)
//       4) Effect creep (`>= 3` orthogonal side-effect domains among FS/NET/BLOCKING/THREAD/OS_TIME/TRUSTED,
//          or `EF_ALLOC` inside `checkfree` / `@hot`)
fn anti_slop(max_bool_fields: i64 = 3, fail: bool = false) {
    let pool = decl_pool();
    let structs = decl_structs();
    let fields = decl_fields();
    let layouts = decl_layouts();
    let flayouts = decl_field_layouts();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();
    let notes = decl_notes();

    // 1. Bool-flag struct bags & 2. Cache-line-straddling layouts
    for st in structs {
        let sfile = decl_str(pool, st.file);
        if is_non_program_path(sfile) { continue; }
        let sn = decl_str(pool, st.name);
        if starts_with(sn, "__anon_") || anti_slop_exempt(pool, notes, sn) { continue; }
        var bool_cnt: i64 = 0;
        for fd in fields {
            let own = decl_str(pool, fd.owner);
            if own != sn || find_byte(own, '.') >= 0 { continue; }
            if trim(decl_str(pool, fd.ty)) == "bool" { bool_cnt += 1; }
        }
        if bool_cnt >= max_bool_fields {
            anti_slop_report(fail, sfile, st.line,
                             str("checks::anti_slop: struct `", sn, "` has ", bool_cnt,
                                 " bool flag fields; consider a typed enum state ADT"));
        }
        var is_soa = false;
        for lr in layouts {
            if decl_str(pool, lr.owner) != sn { continue; }
            if lr.is_soa != 0 { is_soa = true; continue; }
            if lr.size > 64 && lr.size <= 80 {
                anti_slop_report(fail, sfile, st.line,
                                 str("checks::anti_slop: struct `", sn, "` is ", lr.size,
                                     " B (straddles 64 B cache line by ", lr.size - 64, " B); reorder/pack fields or `#align(64)`"));
            }
        }
        if !is_soa {
            for fl in flayouts {
                if decl_str(pool, fl.owner) != sn { continue; }
                if fl.size > 1 && fl.size <= 8 && fl.align == fl.size &&
                   (fl.byte_offset / 64) != ((fl.byte_offset + fl.size - 1) / 64) {
                    anti_slop_report(fail, sfile, st.line,
                                     str("checks::anti_slop: scalar field `", sn, ".", decl_str(pool, fl.name),
                                         "` (offset=", fl.byte_offset, ", size=", fl.size, ") straddles a 64 B cache-line boundary"));
                }
            }
        }
    }

    // 3. Unannotated `pure fn` & 4. Effect creep
    for i in 0..fns.len {
        let ffile = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        if i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG | FN_LOC_EXPORT | FN_LOC_EXTERN)) != 0 {
            continue;
        }
        if i >= locs.len && is_non_program_path(ffile) { continue; }
        let nm = decl_str(pool, fns[i].name);
        if nm == "main" || starts_with(nm, "__gs") || anti_slop_exempt(pool, notes, nm) { continue; }
        let flg = fns[i].flags;
        var has_mask = false;
        var mask: i64 = 0;
        for ef in effs {
            if ef.fn_ == i && ef.kind == EFFECT_MASK { has_mask = true; mask = ef.line; break; }
        }
        if has_mask && (flg & (DECL_PURE | DECL_EXTERN | DECL_THREAD | DECL_GENERIC)) == 0 && (mask & EF_PURE) != 0 {
            anti_slop_report(fail, ffile, fns[i].line,
                             str("checks::anti_slop: fn `", nm, "` is provably pure; annotate as `pure fn`"));
        }
        if has_mask {
            var doms: i64 = 0;
            if (mask & EF_FS) != 0 { doms += 1; }
            if (mask & EF_NET) != 0 { doms += 1; }
            if (mask & EF_BLOCKING) != 0 { doms += 1; }
            if (mask & EF_THREAD) != 0 { doms += 1; }
            if (mask & EF_OS_TIME) != 0 { doms += 1; }
            if (mask & EF_TRUSTED) != 0 { doms += 1; }
            if doms >= 3 {
                anti_slop_report(fail, ffile, fns[i].line,
                                 str("checks::anti_slop: effect creep in `", nm, "` (", doms,
                                     " orthogonal side-effect domains); split pure core from I/O boundary"));
            }
            if (mask & EF_ALLOC) != 0 && ((flg & DECL_CHECKFREE) != 0 || anti_slop_has_note(pool, notes, nm, "hot")) {
                anti_slop_report(fail, ffile, fns[i].line,
                                 str("checks::anti_slop: `checkfree`/`@hot` fn `", nm, "` allocates (`EF_ALLOC`)"));
            }
        }
    }

    // 5. Stage 42D Cross-Boundary `#policy` Hygiene (over `DT_CALL_EDGE` + `BODY_CALL` + `VerifiedViewer`,
    //    NEVER touching `#secret`/`#pii` fail-closed barriers — including transitive `#secret` fields — or `@anti_slop_exempt`!):
    //    (a) Dead `#policy`: viewer-dependent `#policy` (`owner`/`owner_or_admin`/`tenant`) whose `<S>_can_read`
    //        or `<S>_can_write` has ZERO real non-`__z3_policy_*` callers in the program.
    //    (b) Redundant double-check `#policy`: an outer `VerifiedViewer` route/boundary handler calls `<S>_can_read`
    //        (or `<S>_can_write`) AND ALSO calls an inner helper that redundantly calls the exact same policy check.
    let edges = decl_call_edges();
    let bnodes = decl_body_nodes();
    let params = decl_params();
    let nf = fns.len;
    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    // Pre-bucket `BODY_CALL` indices per function for O(F + B) lookup instead of rescanning `bnodes` per policy.
    var bc_head: i64[>..] = [];
    var bc_cnt: i64[>..] = [];
    bc_head.resize(nf + 1, 0);
    bc_cnt.resize(nf, 0);
    var total_bc: i64 = 0;
    for bn in bnodes {
        if bn.kind == BODY_CALL && bn.fn_ >= 0 && bn.fn_ < nf {
            bc_cnt[bn.fn_] += 1;
            total_bc += 1;
        }
    }
    var run_bc: i64 = 0;
    for i in 0..nf {
        bc_head[i] = run_bc;
        run_bc += bc_cnt[i];
        bc_cnt[i] = 0;
    }
    bc_head[nf] = run_bc;
    var bc_idx: i64[>..] = [];
    bc_idx.resize(total_bc, 0);
    for bi in 0..bnodes.len {
        let bn = bnodes[bi];
        if bn.kind == BODY_CALL && bn.fn_ >= 0 && bn.fn_ < nf {
            let pos = bc_head[bn.fn_] + bc_cnt[bn.fn_];
            bc_idx[pos] = bi;
            bc_cnt[bn.fn_] += 1;
        }
    }

    var sec_names: DeclStr[>..] = [];
    var is_sec_ty: bool[>..] = [];
    collect_secret_types(pool, sec_names, is_sec_ty);

    var is_route_vv: bool[>..] = [];
    is_route_vv.resize(nf, false);
    for i in 0..nf {
        if i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        let fnm = decl_str(pool, fns[i].name);
        if anti_slop_exempt(pool, notes, fnm) || starts_with(fnm, "oidc::") { continue; }
        for p in params {
            if p.fn_ == i && is_verified_viewer_param(decl_str(pool, p.ty)) { is_route_vv[i] = true; break; }
        }
    }

    for nt in notes {
        if decl_str(pool, nt.name) != "policy" { continue; }
        let sfile = decl_str(pool, nt.file);
        if is_non_program_path(sfile) { continue; }
        let sowner = decl_str(pool, nt.owner);
        if sowner.len == 0 || find_byte(sowner, '.') >= 0 || anti_slop_exempt(pool, notes, sowner) { continue; }
        let sname = base_name(sowner);
        let pargs = decl_str(pool, nt.args);
        let rrule, has_r = ct_note_arg(pargs, "read");
        let wrule, has_w = ct_note_arg(pargs, "write");
        let rd_dep = has_r && (rrule == "owner" || rrule == "owner_or_admin" || rrule == "tenant");
        let wr_dep = has_w && (wrule == "owner" || wrule == "owner_or_admin" || wrule == "tenant");
        if !rd_dep && !wr_dep { continue; }

        // Check direct `#secret`/`#pii` on `sowner` or its fields AND transitive `#secret` closure!
        var rec_sensitive = false;
        for si in 0..sec_names.len {
            if is_sec_ty[si] && decl_str(pool, sec_names[si]) == sowner {
                rec_sensitive = true;
                break;
            }
        }
        if !rec_sensitive {
            let field_pfx = str(sowner, ".");
            for sn in notes {
                let snn = decl_str(pool, sn.name);
                if snn != "secret" && snn != "pii" { continue; }
                let sno = decl_str(pool, sn.owner);
                if sno == sowner || starts_with(sno, field_pfx[..]) {
                    rec_sensitive = true;
                    break;
                }
            }
        }

        let can_r = str(sname, "_can_read");
        let can_w = str(sname, "_can_write");
        var is_can_r: bool[>..] = [];
        var is_can_w: bool[>..] = [];
        is_can_r.resize(nf, false);
        is_can_w.resize(nf, false);
        var has_r_fn = false;
        var has_w_fn = false;
        for i in 0..nf {
            let bn = base_name(decl_str(pool, fns[i].name));
            if bn == can_r[..] { is_can_r[i] = true; has_r_fn = true; }
            if bn == can_w[..] { is_can_w[i] = true; has_w_fn = true; }
        }
        var calls_r: bool[>..] = [];
        var calls_w: bool[>..] = [];
        calls_r.resize(nf, false);
        calls_w.resize(nf, false);
        for e in edges {
            if e.caller < 0 || e.caller >= nf || e.callee < 0 || e.callee >= nf { continue; }
            if is_can_r[e.callee] { calls_r[e.caller] = true; }
            if is_can_w[e.callee] { calls_w[e.caller] = true; }
        }
        // Also scan pre-inline `BODY_CALL` nodes so `pure inline fn <Rec>_can_{read,write}` overloads are never missed!
        for bn in bnodes {
            if bn.kind != BODY_CALL || bn.fn_ < 0 || bn.fn_ >= nf { continue; }
            let tgt = base_name(decl_str(pool, bn.target));
            if tgt == can_r[..] { calls_r[bn.fn_] = true; }
            if tgt == can_w[..] { calls_w[bn.fn_] = true; }
        }
        var real_r_callers: i64 = 0;
        var real_w_callers: i64 = 0;
        for ci in 0..nf {
            if !calls_r[ci] && !calls_w[ci] { continue; }
            let cnm = base_name(decl_str(pool, fns[ci].name));
            if starts_with(cnm, "__z3_policy_") || starts_with(cnm, "__web_") { continue; }
            if calls_r[ci] { real_r_callers += 1; }
            if calls_w[ci] { real_w_callers += 1; }
        }
        if rd_dep && has_r_fn && real_r_callers == 0 {
            anti_slop_report(fail, sfile, nt.line,
                             str("checks::anti_slop: [dead-policy] `#policy` on `", sowner,
                                 "` read rule is never enforced by any non-Z3 caller (`", can_r[..], "` unused)"));
        }
        if wr_dep && has_w_fn && real_w_callers == 0 {
            anti_slop_report(fail, sfile, nt.line,
                             str("checks::anti_slop: [dead-policy] `#policy` on `", sowner,
                                 "` write rule is never enforced by any non-Z3 caller (`", can_w[..], "` unused)"));
        }
        if rec_sensitive { continue; }
        // Check redundant double-check across `VerifiedViewer` route -> inner helper boundary!
        for pi in 0..2 {
            if pi == 0 && (!rd_dep || !has_r_fn) { continue; }
            if pi == 1 && (!wr_dep || !has_w_fn) { continue; }
            let p_nm = if pi == 0 { can_r[..] } else { can_w[..] };
            for ri in 0..nf {
                let r_calls = if pi == 0 { calls_r[ri] } else { calls_w[ri] };
                if !is_route_vv[ri] || !r_calls { continue; }
                let r_qname = decl_str(pool, fns[ri].name);
                let r_ns = ct_ns_prefix(r_qname);
                var reported_cal: bool[>..] = [];
                reported_cal.resize(nf, false);
                for ei in head[ri]..head[ri + 1] {
                    let cal = adj[ei];
                    if cal == ri || cal < 0 || cal >= nf || reported_cal[cal] { continue; }
                    if (pi == 0 && is_can_r[cal]) || (pi == 1 && is_can_w[cal]) { continue; }
                    let c_calls = if pi == 0 { calls_r[cal] } else { calls_w[cal] };
                    if !c_calls { continue; }
                    let cal_nm = decl_str(pool, fns[cal].name);
                    if anti_slop_exempt(pool, notes, cal_nm) { continue; }
                    reported_cal[cal] = true;
                    let rfile = if ri < locs.len { decl_str(pool, locs[ri].file) } else { decl_str(pool, fns[ri].file) };
                    let rline = if ri < locs.len { locs[ri].line } else { fns[ri].line };
                    anti_slop_report(fail, rfile, rline,
                                     str("checks::anti_slop: [redundant-policy-recheck] route `",
                                         r_qname, "` and callee `", cal_nm, "` both invoke `", p_nm, "`"));
                }
                for bi_pos in bc_head[ri]..bc_head[ri + 1] {
                    let bn = bnodes[bc_idx[bi_pos]];
                    let raw_tgt = decl_str(pool, bn.target);
                    let tgt_base = base_name(raw_tgt);
                    if tgt_base == p_nm { continue; }
                    let has_qual = find_bytes(raw_tgt, "::") >= 0;
                    for cal in 0..nf {
                        if cal == ri || reported_cal[cal] { continue; }
                        if (pi == 0 && is_can_r[cal]) || (pi == 1 && is_can_w[cal]) { continue; }
                        let c_calls = if pi == 0 { calls_r[cal] } else { calls_w[cal] };
                        if !c_calls { continue; }
                        let cal_nm = decl_str(pool, fns[cal].name);
                        var matched = false;
                        if has_qual {
                            matched = cal_nm == raw_tgt;
                        } else {
                            matched = ct_ns_prefix(cal_nm) == r_ns && base_name(cal_nm) == tgt_base;
                        }
                        if !matched || anti_slop_exempt(pool, notes, cal_nm) { continue; }
                        reported_cal[cal] = true;
                        let rfile = if ri < locs.len { decl_str(pool, locs[ri].file) } else { decl_str(pool, fns[ri].file) };
                        let rline = if ri < locs.len { locs[ri].line } else { fns[ri].line };
                        anti_slop_report(fail, rfile, rline,
                                         str("checks::anti_slop: [redundant-policy-recheck] route `",
                                             r_qname, "` and callee `", cal_nm, "` both invoke `", p_nm, "`"));
                    }
                }
            }
        }
    }
}

// 10. Actor / worker mailbox topology verifier (`CP-135c`):
//     - Collects every non-stdlib `thread fn` and `@actor`-annotated worker root.
//     - Propagates transitive `mput:<T>` sends and `mget:<T>`/`mpoll:<T>` receives over `decl_call_edges()`.
//     - Verifies the actor-to-actor message graph is acyclic via `ilp::dag_is_acyclic()`.
//     - Flags transitive `EF_BLOCKING` effects on `@actor`-annotated workers.
fn actor_topology() {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let edges = decl_call_edges();
    let bnodes = decl_body_nodes();
    let effs = decl_effects();
    let nf = fns.len;
    if nf == 0 { return; }

    var is_actor_note: bool[>..] = [];
    is_actor_note.resize(nf, false);
    mark_fns_with_note(pool[..], fns[..], locs[..], "actor", is_actor_note[..]);

    var actor_fns: i64[>..] = [];
    for i in 0..nf {
        if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        let is_thr = (fns[i].flags & DECL_THREAD) != 0;
        if is_thr || is_actor_note[i] {
            actor_fns.push(i);
        }
    }
    let na = actor_fns.len;
    if na == 0 { return; }

    // Reject transitive blocking effects on `@actor`-annotated workers.
    for ef in effs {
        if ef.kind != EFFECT_MASK || ef.fn_ < 0 || ef.fn_ >= nf || !is_actor_note[ef.fn_] { continue; }
        if (ef.line & EF_BLOCKING) != 0 {
            let rfile = if ef.fn_ < locs.len { decl_str(pool, locs[ef.fn_].file) } else { decl_str(pool, ef.file) };
            let rline = if ef.fn_ < locs.len { locs[ef.fn_].line } else { 1 };
            check_error(rfile, rline,
                        str("checks::actor_topology: @actor `", decl_str(pool, fns[ef.fn_].name),
                            "` has transitive Blocking effect (", decl_str(pool, ef.detail), ")"));
        }
    }

    // Build call-graph CSR.
    var head: i64[>..] = [];
    head.resize(nf + 1, 0);
    for e in edges {
        if e.caller >= 0 && e.caller < nf && e.callee >= 0 && e.callee < nf {
            head[e.caller + 1] += 1;
        }
    }
    for i in 0..nf { head[i + 1] += head[i]; }
    var cur: i64[>..] = copy(head);
    var adj: i64[>..] = [];
    adj.resize(head[nf], 0);
    for e in edges {
        if e.caller >= 0 && e.caller < nf && e.callee >= 0 && e.callee < nf {
            adj[cur[e.caller]] = e.callee;
            cur[e.caller] += 1;
        }
    }

    // Index `mput:` / `mget:` / `mpoll:` body nodes by function.
    var fn_send_a: i64[>..] = [];
    var fn_send_ty: (const u8[:])[>..] = [];
    var fn_recv_a: i64[>..] = [];
    var fn_recv_ty: (const u8[:])[>..] = [];
    for bn in bnodes {
        if bn.kind != BODY_CALL || bn.fn_ < 0 || bn.fn_ >= nf { continue; }
        let tgt = decl_str(pool, bn.target);
        if starts_with(tgt, "mput:") {
            var ty = tgt[5..];
            if ends_with(ty, "!discard") { ty = ty[..ty.len - 8]; }
            if ty.len > 0 { fn_send_a.push(bn.fn_); fn_send_ty.push(ty); }
        } else if starts_with(tgt, "mget:") {
            let ty = tgt[5..];
            if ty.len > 0 { fn_recv_a.push(bn.fn_); fn_recv_ty.push(ty); }
        } else if starts_with(tgt, "mpoll:") {
            let ty = tgt[6..];
            if ty.len > 0 { fn_recv_a.push(bn.fn_); fn_recv_ty.push(ty); }
        }
    }

    // Collect transitive sends & receives per actor via BFS over the call graph.
    var act_send_id: i64[>..] = [];
    var act_send_ty: (const u8[:])[>..] = [];
    var act_recv_id: i64[>..] = [];
    var act_recv_ty: (const u8[:])[>..] = [];
    var vis: bool[>..] = [];
    var q: i64[>..] = [];
    for ai in 0..na {
        vis.resize(nf, false);
        fill(vis[..], false);
        q.clear();
        let root = actor_fns[ai];
        vis[root] = true;
        q.push(root);
        var qh: i64 = 0;
        while qh < q.len {
            let u = q[qh];
            qh += 1;
            for ei in head[u]..head[u + 1] {
                let v = adj[ei];
                if !vis[v] { vis[v] = true; q.push(v); }
            }
        }
        for si in 0..fn_send_a.len {
            if vis[fn_send_a[si]] {
                act_send_id.push(ai);
                act_send_ty.push(fn_send_ty[si]);
            }
        }
        for ri in 0..fn_recv_a.len {
            if vis[fn_recv_a[ri]] {
                act_recv_id.push(ai);
                act_recv_ty.push(fn_recv_ty[ri]);
            }
        }
    }

    // Build deduplicated directed actor graph (`u -> v` when actor `u` sends `T` and actor `v` receives `T`).
    var eu: i64[>..] = [];
    var ev: i64[>..] = [];
    for si in 0..act_send_id.len {
        let u = act_send_id[si];
        let sty = act_send_ty[si];
        for ri in 0..act_recv_id.len {
            let v = act_recv_id[ri];
            if u == v || act_recv_ty[ri] != sty { continue; }
            var dup = false;
            for k in 0..eu.len {
                if eu[k] == u && ev[k] == v { dup = true; break; }
            }
            if !dup { eu.push(u); ev.push(v); }
        }
    }

    if !ilp::dag_is_acyclic(na, eu[..], ev[..]) {
        let f0 = actor_fns[0];
        let rfile = if f0 < locs.len { decl_str(pool, locs[f0].file) } else { decl_str(pool, fns[f0].file) };
        let rline = if f0 < locs.len { locs[f0].line } else { fns[f0].line };
        check_error(rfile, rline,
                    "checks::actor_topology: cyclic actor mailbox topology detected (break feedback loops asynchronously via WAL)");
    }
}

// ---- Stage 44A (`CP-149`): Roc-Style Declarative `sandbox_policy` Over Axiom A3 `effects<F>()` ----
// Forbids ambient `Fs | Net | OsTime | Thread | Extern | Trusted` effects in user app functions unless
// explicitly allowed via `allowed_effects` OR capability-mediated via a strict `cap::Fs` / `cap::Net` /
// `cap::Clock` parameter (and blocks forging `cap::root()`, calling `@sandbox_host` helpers, or bypassing
// `cap::*` with direct ambient `os::*` / `fs::*` / `proc::*` / `extern` calls!).
const SANDBOX_DEFAULT_ALLOWED: i64 = EF_ALLOC | EF_BLOCKING | EF_ABORT | EF_AS_NARROW | EF_IMPURE | EF_SUSPEND | EF_DEBUG;

pure fn sandbox_strip_param_ty(ty: const u8[:]) -> const u8[:] {
    let s0 = trim(ty);
    let s1 = if starts_with(s0, "const ") { trim(s0[6..]) } else { s0 };
    return if s1.len > 0 && s1[s1.len - 1] == '&' { trim(s1[..s1.len - 1]) } else { s1 };
}

pure fn sandbox_is_cap_ty(ty: const u8[:], cap_name: const u8[:]) -> bool {
    return sandbox_strip_param_ty(ty) == cap_name;
}

fn sandbox_policy(allowed_effects: i64 = SANDBOX_DEFAULT_ALLOWED, file_substr: const u8[:] = "",
                  allow_cap_params: bool = true) {
    let pool   = decl_pool();
    let fns    = decl_fns();
    let locs   = decl_fn_locs();
    let effs   = decl_effects();
    let params = decl_params();
    let edges  = decl_call_edges();
    let nf     = fns.len;

    var fn_eff: i64[>..] = [];
    var fn_det: i64[>..] = [];
    var is_host: bool[>..] = [];
    fn_eff.resize(nf, 0);
    fn_det.resize(nf, -1);
    is_host.resize(nf, false);
    mark_fns_with_note(pool[..], fns[..], locs[..], "sandbox_host", is_host[..]);
    mark_fns_with_note(pool[..], fns[..], locs[..], "platform_host", is_host[..]);
    for ei in 0..effs.len {
        let e = effs[ei];
        if e.kind == EFFECT_MASK && e.fn_ >= 0 && e.fn_ < nf {
            fn_eff[e.fn_] = e.line;
            fn_det[e.fn_] = ei;
        }
    }

    for fi in 0..nf {
        let f = fns[fi];
        let nm = decl_str(pool, f.name);
        let ffile = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, f.file) };
        let fline = if fi < locs.len { locs[fi].line } else { f.line };
        let lflags = if fi < locs.len { locs[fi].flags } else { 0 };
        if (lflags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        if is_non_program_path(ffile) { continue; }
        if path_contains(ffile, "comptime-generated/") || starts_with(ffile, "<") { continue; }
        if file_substr.len > 0 && !path_contains(ffile, file_substr) { continue; }
        if is_host[fi] { continue; }

        if (f.flags & DECL_EXTERN) != 0 {
            if (allowed_effects & EF_EXTERN) == 0 {
                check_error(ffile, fline,
                            str("sandbox_policy: user extern fn `", nm, "` is forbidden under sandbox policy"));
            }
            continue;
        }

        var cap_grant: i64 = 0;
        if allow_cap_params {
            for p in params {
                if p.fn_ != fi { continue; }
                let pty = decl_str(pool, p.ty);
                if sandbox_is_cap_ty(pty, "cap::Fs") { cap_grant |= EF_FS; }
                else if sandbox_is_cap_ty(pty, "cap::Net") { cap_grant |= EF_NET; }
                else if sandbox_is_cap_ty(pty, "cap::Clock") { cap_grant |= EF_OS_TIME; }
            }
        }

        // Anti-forgery, host-isolation & ambient-bypass gate:
        // - Cannot call `cap::root()` or any `@sandbox_host`/`@platform_host` helper.
        // - Cannot directly invoke `extern fn` when `EF_EXTERN` is not allowed.
        // - Even with a `cap::*` parameter, stdlib/pkg callees carrying ambient effects MUST reside in
        //   `cap.goose` (blocks bypassing `cap::Fs` jail via direct `os::read_file` / `proc::run_args`!).
        for ce in edges {
            if ce.caller != fi || ce.callee < 0 || ce.callee >= nf { continue; }
            let cal = ce.callee;
            let cnm = decl_str(pool, fns[cal].name);
            let cfile = if cal < locs.len { decl_str(pool, locs[cal].file) } else { "" };
            let clflags = if cal < locs.len { locs[cal].flags } else { 0 };
            let in_cap_mod = path_contains(cfile, "cap.goose");
            if cnm == "cap::root" || (cnm == "root" && in_cap_mod) {
                check_error(ffile, fline,
                            str("sandbox_policy: sandboxed fn `", nm, "` cannot call `cap::root()` (mint capabilities in `@sandbox_host` / platform entry)"));
                continue;
            }
            if is_host[cal] {
                check_error(ffile, fline,
                            str("sandbox_policy: sandboxed fn `", nm, "` cannot call `@sandbox_host` fn `", cnm, "`"));
                continue;
            }
            if (allowed_effects & EF_EXTERN) == 0 && (fns[cal].flags & DECL_EXTERN) != 0 {
                check_error(ffile, fline,
                            str("sandbox_policy: sandboxed fn `", nm, "` cannot call extern fn `", cnm, "` directly"));
                continue;
            }
            let ceff = fn_eff[cal] & ~EF_PURE;
            let camb = ceff & ~allowed_effects;
            if camb != 0 && (clflags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 {
                let cap_ok = in_cap_mod && ((camb & ~(cap_grant | EF_EXTERN)) == 0);
                if !cap_ok {
                    check_error(ffile, fline,
                                str("sandbox_policy: sandboxed fn `", nm, "` cannot call ambient stdlib/pkg fn `", cnm,
                                    "` directly — mediate I/O through `cap::*`"));
                }
            }
        }
        // Capability-mediated calls in `cap.goose` wrap stdlib OS `extern` FFI internally;
        // direct `extern` and ambient non-`cap.goose` stdlib/pkg calls are already blocked above!
        if cap_grant != 0 { cap_grant |= EF_EXTERN; }

        let eff_mask = fn_eff[fi] & ~EF_PURE;
        let forbidden = eff_mask & ~(allowed_effects | cap_grant);
        if forbidden != 0 {
            let det_s = if fn_det[fi] >= 0 { decl_str(pool, effs[fn_det[fi]].detail) } else { "ambient_io" };
            check_error(ffile, fline,
                        str("sandbox_policy: app fn `", nm, "` uses forbidden ambient effects (", det_s, ") — inject a `cap::*` handle or move I/O to platform"));
        }
    }
}

// ---- Phase 48B (`CP-218`): Compile-Time Import-Cone Ratchet (`checks::import_cone`) ----
// Machine-enforces 1-cone package boundaries (e.g. `gfork_ml`, `CP-160` `gfork_search/code_features`,
// `49` `gfork_mem`, and `0 stdlib/ -> packages/`) directly over Stage-1 whole-program reflection!
pure fn path_contains_seg(hay: const u8[:], needle_in: const u8[:]) -> bool {
    var nlen = needle_in.len;
    while nlen > 0 && (needle_in[nlen - 1] == '/' || needle_in[nlen - 1] == '\\') { nlen -= 1; }
    if nlen == 0 || hay.len < nlen { return false; }
    let needle = needle_in[..nlen];
    var i: i64 = 0;
    while i + nlen <= hay.len {
        let lok = i == 0 || hay[i - 1] == '/' || hay[i - 1] == '\\';
        let rok = i + nlen == hay.len || hay[i + nlen] == '/' || hay[i + nlen] == '\\';
        if lok && rok {
            var ok = true;
            for j in 0..nlen {
                let a = if hay[i + j] == '\\' { '/' } else { hay[i + j] };
                let b = if needle[j] == '\\' { '/' } else { needle[j] };
                if a != b { ok = false; break; }
            }
            if ok { return true; }
        }
        i += 1;
    }
    return false;
}

pure fn import_cone_is_stdlib_tok(tok: const u8[:]) -> bool {
    return tok == "stdlib" || tok == "stdlib/";
}

pure fn import_cone_matches_mod(fpath: const u8[:], lflags: i64, module_substr: const u8[:]) -> bool {
    if import_cone_is_stdlib_tok(module_substr) {
        return (lflags & FN_LOC_STDLIB) != 0;
    }
    return path_contains_seg(fpath, module_substr);
}

pure fn import_cone_allowed(cfile: const u8[:], clflags: i64, module_substr: const u8[:],
                            allowed_deps_csv: const u8[:]) -> bool {
    if cfile.len == 0 || starts_with(cfile, "<") || path_contains(cfile, "comptime-generated/") {
        return true;
    }
    if import_cone_matches_mod(cfile, clflags, module_substr) { return true; }
    var pos: i64 = 0;
    while pos < allowed_deps_csv.len {
        let cm = find_byte(allowed_deps_csv[pos..], ',');
        let raw_tok = if cm >= 0 { allowed_deps_csv[pos..pos + cm] } else { allowed_deps_csv[pos..] };
        pos = if cm >= 0 { pos + cm + 1 } else { allowed_deps_csv.len };
        let tok = trim(raw_tok);
        if tok.len == 0 { continue; }
        if import_cone_is_stdlib_tok(tok) {
            if (clflags & FN_LOC_STDLIB) != 0 { return true; }
        } else if path_contains_seg(cfile, tok) {
            return true;
        }
    }
    return false;
}

fn import_cone(module_substr: const u8[:], allowed_deps_csv: const u8[:]) {
    if module_substr.len == 0 { return; }
    let pool  = decl_pool();
    let fns   = decl_fns();
    let locs  = decl_fn_locs();
    let edges = decl_call_edges();
    let nf    = fns.len;

    for e in edges {
        if e.caller < 0 || e.caller >= nf || e.callee < 0 || e.callee >= nf { continue; }
        let caller_file = if e.caller < locs.len { decl_str(pool, locs[e.caller].file) }
                          else { decl_str(pool, fns[e.caller].file) };
        let caller_flags = if e.caller < locs.len { locs[e.caller].flags } else { 0 };
        if !import_cone_matches_mod(caller_file, caller_flags, module_substr) { continue; }
        let callee_file = if e.callee < locs.len { decl_str(pool, locs[e.callee].file) }
                          else { decl_str(pool, fns[e.callee].file) };
        let clflags = if e.callee < locs.len { locs[e.callee].flags } else { 0 };
        if !import_cone_allowed(callee_file, clflags, module_substr, allowed_deps_csv) {
            let rfile = decl_str(pool, e.file);
            let ef = if rfile.len > 0 { rfile } else { caller_file };
            let el = if e.line > 0 { e.line } else if e.caller < locs.len { locs[e.caller].line } else { 1 };
            check_error(ef, el,
                        str("checks::import_cone: `", decl_str(pool, fns[e.caller].name),
                            "` in `", module_substr, "` depends on forbidden module `", callee_file,
                            "` via `", decl_str(pool, fns[e.callee].name),
                            "` (allowed: `", allowed_deps_csv, "`)"));
        }
    }
}

fn forbid_stdlib_to_packages(exempt_csv: const u8[:] = "") {
    if exempt_csv.len == 0 {
        import_cone("stdlib", "stdlib");
    } else {
        import_cone("stdlib", str("stdlib,", exempt_csv));
    }
}

// 22. Stage 50A-2 (`CP-192a` E4): Polyglot FFI `distinct` Export Audit.
//     Verifies that every `export fn` taking >= 2 slice parameters where at least one is writable (`T[:]`)
//     marks its writable slice parameters `distinct` (or explicitly opts in with `@allow_alias`).
fn export_distinct_audit() {
    let pool   = decl_pool();
    let fns    = decl_fns();
    let locs   = decl_fn_locs();
    let params = decl_params();
    let notes  = decl_notes();

    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_EXPORT) == 0 { continue; }
        let fname = decl_str(pool, fns[i].name);
        var exempt = false;
        for nt in notes {
            if decl_str(pool, nt.owner) == fname && decl_str(pool, nt.name) == "allow_alias" {
                exempt = true; break;
            }
        }
        if exempt { continue; }
        var n_slices: i64 = 0;
        var n_mut_non_dist: i64 = 0;
        for p in params {
            if p.fn_ != i { continue; }
            let pt = trim(decl_str(pool, p.ty));
            if ends_with(pt, "[:]") {
                n_slices += 1;
                let is_c = starts_with(pt, "const ");
                if !is_c && (p.isvar & PARAM_IS_DISTINCT) == 0 {
                    n_mut_non_dist += 1;
                }
            }
        }
        if n_slices >= 2 && n_mut_non_dist > 0 {
            let ffile = decl_str(pool, locs[i].file);
            let fline = locs[i].line;
            check_error(ffile, fline,
                        str("checks::export_distinct_audit: export fn `", fname,
                            "` takes ", n_slices, " slice params with ", n_mut_non_dist,
                            " writable non-distinct slice(s); mark writable slices `distinct` (or `@allow_alias`)"));
        }
    }
}

// 23. Stage 50A-2 (`CP-192a` E5): Reactive Merkle-Anchored Claim Ratchet over `DT_CLAIM`.
//     Computes deterministic BLAKE3 digest of all non-stdlib `DeclClaimRow`s and optionally
//     fails closed if `kept_check_cnt` exceeds `max_kept_checks` or `abort_mask` regresses on `checkfree` fns.
fn claim_ledger_digest(out_hex: u8[>..]&) {
    let pool   = decl_pool();
    let claims = decl_claims();
    let fns    = decl_fns();
    let locs   = decl_fn_locs();
    var buf: u8[>..] = [];
    buf.append("gfork.claim_ledger.v1\n");
    for i in 0..claims.len {
        let nm = decl_str(pool, claims[i].fn_name);
        if starts_with(nm, "__gs") { continue; }
        if i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        if i < fns.len && i >= locs.len && is_non_program_path(decl_str(pool, fns[i].file)) { continue; }
        format(buf, nm, "|", claims[i].abort_mask, "|", claims[i].kept_check_cnt, "|",
               claims[i].would_hold, "|", claims[i].distinct_mask, "|", claims[i].simd_lowered, "\n");
    }
    let dig = blake3::hash(buf[..]);
    out_hex.clear();
    let hex_ch = "0123456789abcdef";
    for b in dig {
        out_hex.push(hex_ch[((b >> 4) & 15) as! i64]);
        out_hex.push(hex_ch[(b & 15) as! i64]);
    }
}

fn claim_ratchet(max_kept_checks: i64 = -1, require_simd_count: i64 = 0) {
    let pool   = decl_pool();
    let claims = decl_claims();
    let fns    = decl_fns();
    let locs   = decl_fn_locs();
    var tot_kept: i64 = 0;
    var tot_simd: i64 = 0;
    for i in 0..claims.len {
        let nm = decl_str(pool, claims[i].fn_name);
        if starts_with(nm, "__gs") { continue; }
        if i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        tot_kept += claims[i].kept_check_cnt;
        tot_simd += claims[i].simd_lowered;
        if i < fns.len && (fns[i].flags & DECL_CHECKFREE) != 0 && (claims[i].abort_mask & EF_ABORT) != 0 {
            let ff = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
            let fl = if i < locs.len { locs[i].line } else { fns[i].line };
            check_error(ff, fl, str("checks::claim_ratchet: checkfree fn `", nm, "` regressed with EF_ABORT"));
        }
    }
    if max_kept_checks >= 0 && tot_kept > max_kept_checks {
        check_error("<claim_ratchet>", 1,
                    str("checks::claim_ratchet: total kept_check_cnt=", tot_kept,
                        " exceeds budget max_kept_checks=", max_kept_checks));
    }
    if require_simd_count > 0 && tot_simd < require_simd_count {
        check_error("<claim_ratchet>", 1,
                    str("checks::claim_ratchet: total simd_lowered=", tot_simd,
                        " below required=", require_simd_count));
    }
}

// `CP-202` Law 1: Reject heap allocations (`EF_ALLOC`) in hot functions matching `file_substr`!
fn no_alloc_hot(file_substr: const u8[:], include_pkgs: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let claims = decl_claims();
    var is_hot: bool[>..] = [];
    is_hot.resize(fns.len, false);
    for n in notes {
        let nn = decl_str(pool, n.name);
        if nn == "hot" || nn == "hot_loop" {
            let ow = decl_str(pool, n.owner);
            for i in 0..fns.len {
                if decl_str(pool, fns[i].name) == ow { is_hot[i] = true; }
            }
        }
    }
    for i in 0..claims.len {
        if i >= fns.len || !is_hot[i] { continue; }
        if !include_pkgs && i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        let ff = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        if !path_contains(ff, file_substr) { continue; }
        if (claims[i].abort_mask & EF_ALLOC) != 0 {
            let fl = if i < locs.len { locs[i].line } else { fns[i].line };
            check_error(ff, fl, str("checks::no_alloc_hot: `@hot` fn `", decl_str(pool, fns[i].name),
                                    "` exhibits EF_ALLOC (hoist scratch or use stack buffer)"));
        }
    }
}

// `CP-202` Law 1 + `53C-REGIMES-EPOCH-IMMUNE`: Audits all `checkfree` / `@constant_time` / `#gpu::kernel`
// functions (including dormant package fns when `include_pkgs == true`) so zero dormant BCE/abort regressions hide!
fn audit_dormant_verified(include_pkgs: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let claims = decl_claims();
    let notes = decl_notes();
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], notes);
    for i in 0..claims.len {
        if i >= fns.len { continue; }
        if !include_pkgs && i < locs.len && (locs[i].flags & (FN_LOC_STDLIB | FN_LOC_PKG)) != 0 { continue; }
        let nm = decl_str(pool, fns[i].name);
        let is_cf = (fns[i].flags & DECL_CHECKFREE) != 0;
        let is_ct = di_has_note(di, pool, notes, nm, "constant_time");
        let is_gk = di_has_note(di, pool, notes, nm, "gpu::kernel");
        if !is_cf && !is_ct && !is_gk { continue; }
        let has_abort = (claims[i].abort_mask & EF_ABORT) != 0;
        if claims[i].kept_check_cnt > 0 || ((is_ct || is_gk) && has_abort) {
            let ff = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
            let fl = if i < locs.len { locs[i].line } else { fns[i].line };
            let kind: const u8[:] = if is_ct { "@constant_time" } else if is_gk { "#gpu::kernel" } else { "checkfree" };
            check_error(ff, fl, str("checks::audit_dormant_verified: ", kind, " fn `",
                                    nm, "` retains kept_check_cnt=", claims[i].kept_check_cnt,
                                    " abort=", if has_abort { 1 } else { 0 }));
        }
    }
}

// 24. `53A-CAP1`: Compile-time CleverLang-grade capability-budget & strict no-abort proofs
//     over existing `DT_EFFECT` + `cap.goose` + `checkfree` + `DT_CLAIM` (`0` C++, `0` new stdlib).
//     Returns `>= 0` on unique match, `-1` if not found, `-2` if unqualified name is ambiguous.
fn cap_find_fn(pool: const u8[:], fns: const DeclFn[:], fn_name: const u8[:]) -> i64 {
    var fallback: i64 = -1;
    var fb_count: i64 = 0;
    for i in 0..fns.len {
        let nm = decl_str(pool, fns[i].name);
        if nm == fn_name { return i; }
        if base_name(nm) == fn_name {
            fallback = i;
            fb_count += 1;
        }
    }
    if fb_count > 1 { return -2; }
    return fallback;
}

pure fn cap_is_attenuated_cap_fn(nm: const u8[:]) -> bool {
    return starts_with(nm, "cap::") && nm != "cap::root";
}

pure fn cap_is_direct_io_name(nm: const u8[:]) -> bool {
    if nm == "cap::root" { return true; }
    if starts_with(nm, "cap::") { return false; }
    return starts_with(nm, "fs::") || starts_with(nm, "tcp::") || starts_with(nm, "io_ring::") ||
           starts_with(nm, "http::") || starts_with(nm, "http_client::") || starts_with(nm, "http_io::") ||
           starts_with(nm, "ws::") || starts_with(nm, "tls::") || starts_with(nm, "udp::") ||
           starts_with(nm, "dns::") || starts_with(nm, "sqlite::") || starts_with(nm, "s3::") ||
           starts_with(nm, "proc::") || starts_with(nm, "mmap_open") ||
           nm == "open_raw" || nm == "stat_raw" || nm == "read_dir_fast" ||
           nm == "read_file" || nm == "write_file" || nm == "write_file_atomic" ||
           nm == "append_file" || nm == "delete_file" || nm == "rename_file" ||
           nm == "make_dir" || nm == "delete_dir" || nm == "exec_raw" || nm == "exec_stdin_raw";
}

// O(V + E) multi-source BFS over `build_call_csr`. When `firewall_cap == true`, attenuated
// `cap::*` functions (except `cap::root`) are firewalled boundaries (never expanded).
fn cap_mark_reachable_multi(pool: const u8[:], fns: const DeclFn[:], seeds: const i64[:],
                            firewall_cap: bool, vis: bool[>..]&) {
    let nf = fns.len;
    vis.clear();
    vis.resize(nf, false);
    if seeds.len == 0 { return; }
    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, decl_call_edges(), head, adj);
    var q: i64[>..] = [];
    for s in seeds {
        if s >= 0 && s < nf && !vis[s] {
            vis[s] = true;
            q.push(s);
        }
    }
    var qh: i64 = 0;
    while qh < q.len {
        let u = q[qh];
        qh += 1;
        for ei in head[u]..head[u + 1] {
            let v = adj[ei];
            if v < 0 || v >= nf || vis[v] { continue; }
            if firewall_cap && cap_is_attenuated_cap_fn(decl_str(pool, fns[v].name)) { continue; }
            vis[v] = true;
            q.push(v);
        }
    }
}

fn cap_check_mask_cone(root_label: const u8[:], mask: const bool[:], allowed_caps: u64) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();
    let claims = decl_claims();
    let edges = decl_call_edges();
    // Check `DT_EFFECT` rows for file/line-precise diagnostics on explicit effects.
    for ef in effs {
        if ef.fn_ < 0 || ef.fn_ >= mask.len || !mask[ef.fn_] { continue; }
        var req: u64 = 0;
        var label: const u8[:] = "";
        if ef.kind == EFFECT_IMPURE  { req = cap::CAP_IMPURE;  label = "CAP_IMPURE"; }
        else if ef.kind == EFFECT_EXTERN  { req = cap::CAP_EXTERN;  label = "CAP_EXTERN"; }
        else if ef.kind == EFFECT_TRUSTED { req = cap::CAP_TRUSTED; label = "CAP_TRUSTED"; }
        else if ef.kind == EFFECT_THREAD  { req = cap::CAP_THREAD;  label = "CAP_THREAD"; }
        if req != 0 && (allowed_caps & req) == 0 {
            check_error(decl_str(pool, ef.file), ef.line,
                        str("checks::cap_budget(", root_label, "): `", decl_str(pool, fns[ef.fn_].name),
                            "` uses forbidden ", label, " (", decl_str(pool, ef.detail), ")"));
        }
    }
    // Check complete Axiom A3 bitmasks in `DT_CLAIM` (catches `EF_THREAD` inside regular fns,
    // `EF_IMPURE`/`EF_EXTERN` masked by `trusted fn`, `EF_ALLOC`, `EF_ABORT`, and extern `EF_FS|EF_NET`!).
    for i in 0..claims.len {
        if i >= mask.len || !mask[i] { continue; }
        let ff = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        let fl = if i < locs.len { locs[i].line } else { fns[i].line };
        let nm = decl_str(pool, fns[i].name);
        let am = claims[i].abort_mask;
        if (allowed_caps & cap::CAP_ALLOC) == 0 && (am & EF_ALLOC) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_ALLOC)"));
        }
        if (allowed_caps & cap::CAP_ABORT) == 0 && (am & EF_ABORT) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_ABORT)"));
        }
        if (allowed_caps & cap::CAP_THREAD) == 0 && (am & EF_THREAD) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_THREAD)"));
        }
        if (allowed_caps & cap::CAP_TRUSTED) == 0 && (am & EF_TRUSTED) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_TRUSTED)"));
        }
        if (allowed_caps & cap::CAP_EXTERN) == 0 && (am & EF_EXTERN) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_EXTERN)"));
        }
        if (allowed_caps & cap::CAP_IMPURE) == 0 && (am & EF_IMPURE) != 0 {
            check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm, "` exceeds budget (EF_IMPURE)"));
        }
        if (allowed_caps & cap::CAP_IO) == 0 {
            let is_ext = i < locs.len && (locs[i].flags & FN_LOC_EXTERN) != 0;
            if nm == "cap::root" || (is_ext && (am & (EF_FS | EF_NET)) != 0) {
                check_error(ff, fl, str("checks::cap_budget(", root_label, "): `", nm,
                                        "` performs direct I/O without CAP_IO (use attenuated cap::*)"));
            }
        }
    }
    if (allowed_caps & cap::CAP_IO) == 0 {
        for e in edges {
            if e.caller < 0 || e.caller >= mask.len || !mask[e.caller] { continue; }
            if e.callee < 0 || e.callee >= fns.len { continue; }
            let callee_nm = decl_str(pool, fns[e.callee].name);
            if cap_is_direct_io_name(callee_nm) {
                check_error(decl_str(pool, e.file), e.line,
                            str("checks::cap_budget(", root_label, "): `", decl_str(pool, fns[e.caller].name),
                                "` calls direct I/O `", callee_nm, "` without CAP_IO (use attenuated cap::*)"));
            }
        }
    }
}

fn cap_check_noabort_cone(root_label: const u8[:], mask: const bool[:], max_kept_checks: i64) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let claims = decl_claims();
    for i in 0..claims.len {
        if i >= mask.len || !mask[i] { continue; }
        let ff = if i < locs.len { decl_str(pool, locs[i].file) } else { decl_str(pool, fns[i].file) };
        let fl = if i < locs.len { locs[i].line } else { fns[i].line };
        let nm = decl_str(pool, fns[i].name);
        if (claims[i].abort_mask & EF_ABORT) != 0 {
            check_error(ff, fl, str("checks::noabort_strict(", root_label, "): reachable `", nm, "` exhibits EF_ABORT"));
        }
        if max_kept_checks >= 0 && claims[i].kept_check_cnt > max_kept_checks {
            check_error(ff, fl, str("checks::noabort_strict(", root_label, "): reachable `", nm,
                                    "` retains kept_check_cnt=", claims[i].kept_check_cnt,
                                    " > ", max_kept_checks));
        }
    }
}

// Enforces that `fn_name` and its entire transitive call cone (firewalled at attenuated `cap::*`)
// stay within `allowed_caps` (`cap::CAP_*`).
fn cap_budget(fn_name: const u8[:], allowed_caps: u64) {
    let pool = decl_pool();
    let fns = decl_fns();
    let idx = cap_find_fn(pool, fns, fn_name);
    if idx == -2 {
        check_error("<cap_budget>", 1, str("checks::cap_budget: ambiguous function name `", fn_name, "` (qualify with namespace)"));
        return;
    }
    if idx < 0 {
        check_error("<cap_budget>", 1, str("checks::cap_budget: unknown function `", fn_name, "`"));
        return;
    }
    let seeds: i64[1] = [idx];
    var vis: bool[>..] = [];
    cap_mark_reachable_multi(pool, fns, seeds[..], true, vis);
    cap_check_mask_cone(fn_name, vis[..], allowed_caps);
}

// Transitively enforces `cap_budget` across every non-stdlib function whose source path contains `file_substr`.
fn cap_budget_module(file_substr: const u8[:], allowed_caps: u64) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    var seeds: i64[>..] = [];
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        if path_contains(decl_str(pool, locs[i].file), file_substr) { seeds.push(i); }
    }
    if seeds.len == 0 {
        check_error("<cap_budget_module>", 1,
                    str("checks::cap_budget_module: filter `", file_substr, "` matched 0 functions"));
        return;
    }
    var vis: bool[>..] = [];
    cap_mark_reachable_multi(pool, fns, seeds[..], true, vis);
    cap_check_mask_cone(file_substr, vis[..], allowed_caps);
}

// Enforces CleverLang `@noabort(strict)` parity: `fn_name` and its transitive call cone must have
// zero `EF_ABORT` effects AND at most `max_kept_checks` (default `0`) runtime bounds/div/ovf checks!
fn noabort_strict(fn_name: const u8[:], max_kept_checks: i64 = 0) {
    let pool = decl_pool();
    let fns = decl_fns();
    let idx = cap_find_fn(pool, fns, fn_name);
    if idx == -2 {
        check_error("<noabort_strict>", 1, str("checks::noabort_strict: ambiguous function name `", fn_name, "` (qualify with namespace)"));
        return;
    }
    if idx < 0 {
        check_error("<noabort_strict>", 1, str("checks::noabort_strict: unknown function `", fn_name, "`"));
        return;
    }
    let seeds: i64[1] = [idx];
    var vis: bool[>..] = [];
    cap_mark_reachable_multi(pool, fns, seeds[..], false, vis);
    cap_check_noabort_cone(fn_name, vis[..], max_kept_checks);
}

fn noabort_strict_module(file_substr: const u8[:], max_kept_checks: i64 = 0) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    var seeds: i64[>..] = [];
    for i in 0..fns.len {
        if i >= locs.len || (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
        if path_contains(decl_str(pool, locs[i].file), file_substr) { seeds.push(i); }
    }
    if seeds.len == 0 {
        check_error("<noabort_strict_module>", 1,
                    str("checks::noabort_strict_module: filter `", file_substr, "` matched 0 functions"));
        return;
    }
    var vis: bool[>..] = [];
    cap_mark_reachable_multi(pool, fns, seeds[..], false, vis);
    cap_check_noabort_cone(file_substr, vis[..], max_kept_checks);
}

// `53A-CHECKS-HYGIENE` + `53C-REGIMES-EPOCH-IMMUNE`: Self-activating 95/5 whole-program check suite
// (`#check #run checks::suite()`). Builds ONE shared `DeclIndex` to auto-activate applicable high-ROI checks
// (`verify_shadow_externs`, `no_alloc_hot`, `constant_time`, `secret_zero_check`, `policy_enforced`,
// `no_false_sharing`, `actor_topology`) with zero vacuous noise!
fn suite(profile: const u8[:] = "default") {
    must_use();
    let pool = decl_pool();
    let fns = decl_fns();
    let notes = decl_notes();
    let edges = decl_call_edges();
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], notes);
    var has_shadow = false;
    var has_hot = false;
    var has_web_route = false;
    var has_ct = false;
    var has_secret = false;
    var has_policy = false;
    var has_shared = false;
    for n in notes {
        let nf = decl_str(pool, n.file);
        let is_lib = path_contains(nf, "stdlib/") || path_contains(nf, "packages/");
        let nm = decl_str(pool, n.name);
        if nm == "verify::shadow" || nm == "shadow" { has_shadow = true; }
        else if nm == "hot" { has_hot = true; }
        else if nm == "web::Route" || starts_with(nm, "web::") || nm == "route" || nm == "route_mut" { has_web_route = true; }
        else if !is_lib && nm == "constant_time" { has_ct = true; }
        else if !is_lib && nm == "secret" { has_secret = true; }
        else if nm == "policy" || nm == "gfork::policy" { has_policy = true; }
        else if !is_lib && nm == "shared" { has_shared = true; }
    }
    var has_mput = false;
    for e in edges {
        if e.callee >= 0 && e.callee < fns.len && base_name(decl_str(pool, fns[e.callee].name)) == "mput" {
            has_mput = true;
            break;
        }
    }
    if has_shadow { verify_shadow_externs(); }
    if has_hot { no_alloc_hot(""); }
    if has_ct { constant_time(); }
    if has_secret { secret_zero_check(true); }
    if has_shared { no_false_sharing(); }
    if has_mput { actor_topology(); }
    if profile == "default" {
        if has_web_route { forbid_blocking_in_handlers("handle_", "web::Route", true); }
        if has_policy && has_web_route { policy_enforced_with_idx(pool, fns, notes, edges, di); }
    } else if profile == "web" {
        forbid_blocking_in_handlers("handle_", "web::Route");
        if has_policy { policy_enforced_with_idx(pool, fns, notes, edges, di); }
    } else if profile == "fullstack" {
        forbid_blocking_in_handlers("handle_", "web::Route");
        sec_hygiene();
        policy_enforced_with_idx(pool, fns, notes, edges, di);
    } else if profile == "gpu" {
        if !has_hot { no_alloc_hot(""); }
    } else if profile == "wasm" {
        wasm_safe();
    } else if profile == "stdlib" {
        forbid_stdlib_to_packages();
    } else {
        check_error("<checks::suite>", 1,
                    str("checks::suite: unknown profile `", profile,
                        "` (expected default|web|fullstack|gpu|wasm|stdlib)"));
    }
}

// ---- `53C-REGIMES-EPOCH-IMMUNE`: 6 Composable Zero-Keyword Compiler Regimes + Auditable `@checks::waiver` ----

struct WaiverNote {
    rule:         const u8[:] = "",
    reason:       const u8[:] = "",
    expiry_epoch: i64         = 0,
}

pure fn waiver(rule: const u8[:], reason: const u8[:], expiry_epoch: i64) -> WaiverNote {
    return WaiverNote { rule: rule, reason: reason, expiry_epoch: expiry_epoch };
}

// Parses `@checks::waiver("regime:rule", "reason", expiry_epoch)` or `@waiver(rule=..., reason=..., expiry_epoch=N)`.
// Returns `(has_match, valid_unexpired)` and fills `err_out` when expired or missing reason.
fn check_fn_waiver(pool: const u8[:], notes: const DeclNote[:], fn_name: const u8[:],
                   rule_id: const u8[:], cur_epoch: i64, err_out: u8[>..]&) -> bool, bool {
    err_out.clear();
    for n in notes {
        let nn = decl_str(pool, n.name);
        if nn != "checks::waiver" && nn != "allow::waiver" && nn != "waiver" { continue; }
        let own = decl_str(pool, n.owner);
        if own != fn_name { continue; }
        let args = decl_str(pool, n.args);
        let r_k, has_rk = ct_note_arg(args, "rule");
        let rsn_k, has_rsn = ct_note_arg(args, "reason");
        let exp_k, has_exp = ct_note_arg(args, "expiry_epoch");
        var rule_s: const u8[:] = r_k;
        var reason_s: const u8[:] = rsn_k;
        var exp_s: const u8[:] = exp_k;
        if !has_rk {
            // Positional `"regime:rule", "reason", N` fallback
            let p0: i64 = 0;
            let e0, ok0 = ct_note_scan_seg(args, p0);
            if ok0 && e0 > p0 {
                rule_s = ct_unquote(ct_trim(args[p0..e0]));
                if e0 + 1 < args.len {
                    let e1, ok1 = ct_note_scan_seg(args, e0 + 1);
                    if ok1 {
                        reason_s = ct_unquote(ct_trim(args[e0 + 1..e1]));
                        if e1 + 1 < args.len {
                            let e2, ok2 = ct_note_scan_seg(args, e1 + 1);
                            if ok2 { exp_s = ct_unquote(ct_trim(args[e1 + 1..e2])); }
                        }
                    }
                }
            }
            let _ = has_rsn; let _ = has_exp;
        }
        if rule_s != rule_id { continue; }
        if ct_trim(reason_s).len == 0 {
            format(err_out, "EXPIRED_OR_INVALID_WAIVER: @allow::waiver(", rule_id, ") on `", fn_name, "` requires non-empty reason");
            return true, false;
        }
        let exp_ep, ok_ep = parse_int(exp_s);
        if !ok_ep || exp_ep < cur_epoch {
            format(err_out, "EXPIRED_OR_INVALID_WAIVER: @allow::waiver(", rule_id, ") on `", fn_name,
                   "` expired (expiry_epoch=", exp_s, " < cur_epoch=", cur_epoch, ")");
            return true, false;
        }
        return true, true;
    }
    return false, false;
}

// Composes any subset of 6 zero-keyword compiler regimes (`total|deterministic|zero-trust|crypto|kernel|hostile-world`),
// separated by `,` or `|`, over non-stdlib functions matching `file_substr` (empty = all non-stdlib/non-pkg fns).
fn regime(spec_csv: const u8[:], file_substr: const u8[:] = "", cur_epoch: i64 = 2) {
    var r_total = false;
    var r_det = false;
    var r_zt = false;
    var r_crypto = false;
    var r_kernel = false;
    var r_hostile = false;
    var n_toks: i64 = 0;

    var pos: i64 = 0;
    while pos <= spec_csv.len {
        var end = pos;
        while end < spec_csv.len && spec_csv[end] != ',' && spec_csv[end] != '|' { end += 1; }
        let tok = ct_trim(spec_csv[pos..end]);
        pos = end + 1;
        if tok.len == 0 { continue; }
        n_toks += 1;
        if tok == "total" { r_total = true; }
        else if tok == "deterministic" { r_det = true; }
        else if tok == "zero-trust" { r_zt = true; }
        else if tok == "crypto" { r_crypto = true; }
        else if tok == "kernel" { r_kernel = true; }
        else if tok == "hostile-world" { r_hostile = true; r_zt = true; r_det = true; }
        else {
            check_error("<checks::regime>", 1,
                        str("checks::regime: unknown regime `", tok,
                            "` (expected total|deterministic|zero-trust|crypto|kernel|hostile-world)"));
            return;
        }
    }
    if n_toks == 0 {
        check_error("<checks::regime>", 1, "checks::regime: empty regime spec");
        return;
    }

    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let effs = decl_effects();
    let claims = decl_claims();
    let notes = decl_notes();
    let edges = decl_call_edges();

    // Precompute per-function effect bitmask once (`O(E)`): `ef.kind == 5` carries packed `EF_*` mask,
    // combined with `claims[fi].abort_mask` (exact compiler-proved transitive `EF_*` mask).
    var fn_eff: i64[>..] = [];
    fn_eff.resize(fns.len, 0);
    for ef in effs {
        if ef.fn_ >= 0 && ef.fn_ < fns.len && ef.kind == 5 {
            fn_eff[ef.fn_] |= ef.line;
        }
    }
    for ci in 0..min(claims.len, fns.len) {
        fn_eff[ci] |= claims[ci].abort_mask;
    }

    // Mutual-recursion cycle check via `csr::tarjan_scc` when `total` is active.
    var in_cycle: bool[>..] = [];
    in_cycle.resize(fns.len, false);
    if r_total && fns.len > 0 {
        var es: u32[>..] = []; var ed: u32[>..] = [];
        for e in edges {
            if e.caller >= 0 && e.caller < fns.len && e.callee >= 0 && e.callee < fns.len {
                if e.caller == e.callee { in_cycle[e.caller] = true; }
                es.push(e.caller as! u32); ed.push(e.callee as! u32);
            }
        }
        var cg = csr::CsrSlice<u32> {};
        var cgs = csr::GraphScratch {};
        if csr::csr_build_directed(cg, cgs, fns.len, es[..], ed[..]) {
            var comp: u32[>..] = [];
            var csz: u32[>..] = [];
            let nc = csr::csr_tarjan_scc(cg, cgs, comp, csz);
            for fi in 0..fns.len {
                if fi < comp.len && comp[fi] < nc && csz[comp[fi]] > 1 { in_cycle[fi] = true; }
            }
        }
    }

    var werr: u8[>..] = [];
    for fi in 0..fns.len {
        let ffile = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, fns[fi].file) };
        let fline = if fi < locs.len { locs[fi].line } else { fns[fi].line };
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN)) != 0 { continue; }
        if file_substr.len == 0 && fi < locs.len && (locs[fi].flags & FN_LOC_PKG) != 0 { continue; }
        if file_substr.len > 0 && !path_contains(ffile, file_substr) { continue; }
        let fnm = decl_str(pool, fns[fi].name);
        if fnm == "main" { continue; }
        let em = fn_eff[fi];
        let kc = if fi < claims.len { claims[fi].kept_check_cnt } else { 0 };
        let ab = (em & EF_ABORT) != 0;

        if r_total {
            if (fns[fi].flags & DECL_RECURSIVE) != 0 || in_cycle[fi] {
                let m, ok = check_fn_waiver(pool, notes, fnm, "total:recursion", cur_epoch, werr);
                if !m { check_error(ffile, fline, str("checks::regime(total): recursive fn `", fnm, "` forbidden")); }
                else if !ok { check_error(ffile, fline, werr[..]); }
            }
            if ab || kc > 0 {
                let m, ok = check_fn_waiver(pool, notes, fnm, "total:abort", cur_epoch, werr);
                if !m { check_error(ffile, fline, str("checks::regime(total): fn `", fnm, "` may abort (kept_checks=", kc, ")")); }
                else if !ok { check_error(ffile, fline, werr[..]); }
            }
        }
        if r_det {
            let det_bad = em & (EF_OS_TIME | EF_FS | EF_NET | EF_THREAD | EF_EXTERN);
            if det_bad != 0 {
                let m, ok = check_fn_waiver(pool, notes, fnm, "deterministic:nondet", cur_epoch, werr);
                if !m { check_error(ffile, fline, str("checks::regime(deterministic): fn `", fnm, "` uses non-deterministic effect mask=", det_bad)); }
                else if !ok { check_error(ffile, fline, werr[..]); }
            }
        }
        if r_zt {
            let zt_bad = em & (EF_TRUSTED | EF_EXTERN | EF_AS_NARROW);
            if zt_bad != 0 {
                let m, ok = check_fn_waiver(pool, notes, fnm, "zero-trust:unsafe", cur_epoch, werr);
                if !m { check_error(ffile, fline, str("checks::regime(zero-trust): fn `", fnm, "` uses forbidden effect mask=", zt_bad)); }
                else if !ok { check_error(ffile, fline, werr[..]); }
            }
        }
        if r_kernel {
            let k_bad = em & (EF_ALLOC | EF_BLOCKING | EF_ABORT);
            if k_bad != 0 {
                let m, ok = check_fn_waiver(pool, notes, fnm, "kernel:noalloc_noabort", cur_epoch, werr);
                if !m { check_error(ffile, fline, str("checks::regime(kernel): fn `", fnm, "` uses alloc/blocking/abort mask=", k_bad)); }
                else if !ok { check_error(ffile, fline, werr[..]); }
            }
        }
    }

    if r_zt {
        sec_hygiene();
        policy_enforced();
    }
    if r_crypto {
        constant_time();
        secret_zero_check();
    }
    if r_hostile {
        must_use();
    }
    if r_crypto || r_hostile {
        audit_dormant_verified();
    }
}

// `53A-SEC-TAINT` (LNT-01): Static InfoSec Hygiene Gate (`#check #run checks::sec_hygiene()`).
// Flags non-stdlib struct fields whose names indicate secret material without `#secret` (opt-out `#non_secret`)!
pure fn field_name_looks_secret(nm: const u8[:]) -> bool {
    return nm == "secret" || nm == "password" || nm == "passwd" || nm == "client_secret" ||
           nm == "secret_key" || nm == "auth_token" || nm == "api_key" || nm == "private_key" ||
           ends_with(nm, "_secret") || ends_with(nm, "_password") || ends_with(nm, "_privkey");
}

fn sec_hygiene() {
    let pool = decl_pool();
    let fields = decl_fields();
    let notes = decl_notes();
    for fl in fields {
        let ffile = decl_str(pool, fl.file);
        if path_contains(ffile, "stdlib/") { continue; }
        let fname = decl_str(pool, fl.name);
        if !field_name_looks_secret(fname) { continue; }
        let owner = decl_str(pool, fl.owner);
        let fq = str(owner, ".", fname);
        var tagged = false;
        for n in notes {
            let no = decl_str(pool, n.owner);
            let nn = decl_str(pool, n.name);
            if (no == fq[..] || no == owner) && (nn == "secret" || nn == "non_secret" || nn == "public") {
                tagged = true;
                break;
            }
        }
        if !tagged {
            check_error(ffile, fl.line,
                        str("checks::sec_hygiene: field `", fq[..],
                            "` looks like secret material but lacks `#secret` (add `#secret` or `#non_secret`)"));
        }
    }
}

// `53A-SEC-WEB-POL` + `53B-CSR-VERIFY-BLAME` + `53C-REGIMES-EPOCH-IMMUNE`:
// Unbypassable transitive `#policy` Write + Read-IDOR + Discarded-Bool Enforcement Gate on `#web::*`
// Route Handlers over canonical `stdlib/csr.goose` CSR graph + `DeclIndex`!
// Rejects any `#web::*` handler that:
//   (1) discards the boolean result of `<Rec>_can_write*` / `<Rec>_can_read*` (`e.discarded != 0`), OR
//   (2) transitively mutates (`_insert`/`_update`/`_delete`/`_put`) without `<Rec>_can_write*`, OR
//   (3) transitively reads (`_get`/`_find_*`/`_scan`) without `<Rec>_can_read*` (Read-IDOR / BOLA!), OR
//   (4) accesses the record BEFORE the earliest policy gate in source/CFG order!
fn policy_enforced() {
    let pool = decl_pool();
    let fns = decl_fns();
    let notes = decl_notes();
    let edges = decl_call_edges();
    var di = DeclIndex {};
    decl_index_build(di, pool, [], [], fns, [], [], notes);
    policy_enforced_with_idx(pool, fns, notes, edges, di);
}

fn policy_enforced_with_idx(pool: const u8[:], fns: const DeclFn[:], notes: const DeclNote[:],
                            edges: const CallEdgeRow[:], di: const DeclIndex&) {
    let locs = decl_fn_locs();
    var pol_recs: (const u8[:])[>..] = [];
    for n in notes {
        let nn = decl_str(pool, n.name);
        if nn == "policy" || nn == "gfork::policy" {
            let own = decl_str(pool, n.owner);
            if own.len > 0 && find_byte(own, '.') < 0 { pol_recs.push(base_name(own)); }
        }
    }
    if pol_recs.len == 0 || fns.len == 0 { return; }

    var is_web_h: bool[>..] = [];
    var is_exempt: bool[>..] = [];
    is_web_h.resize(fns.len, false);
    is_exempt.resize(fns.len, false);
    for n in notes {
        let nn = decl_str(pool, n.name);
        let own = decl_str(pool, n.owner);
        let want_web = starts_with(nn, "web::") || nn == "web" || nn == "route" || nn == "route_mut";
        let want_ex = nn == "unchecked_policy";
        if (want_web || want_ex) && di.fn_head.len > 0 {
            var cur = di.fn_head[(ptrhash_fnv1a(own) & di.fn_mask) as i64];
            while cur >= 0 {
                if decl_str(pool, fns[cur].name) == own {
                    if want_web { is_web_h[cur] = true; }
                    if want_ex { is_exempt[cur] = true; }
                }
                cur = di.fn_next[cur];
            }
        }
    }
    let nvals = decl_note_vals();
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        let own = decl_str(pool, nv.owner);
        if own.len > 0 && (tn == "web::Route" || base_name(tn) == "Route") && di.fn_head.len > 0 {
            var cur = di.fn_head[(ptrhash_fnv1a(own) & di.fn_mask) as i64];
            while cur >= 0 {
                if decl_str(pool, fns[cur].name) == own { is_web_h[cur] = true; }
                cur = di.fn_next[cur];
            }
        }
    }

    // Close discarded-bool policy crack: precompute `is_pol_gate` once over `fns` (0 per-edge allocations!).
    var is_pol_gate: u8[>..] = [];
    is_pol_gate.resize(fns.len, 0);
    for fi in 0..fns.len {
        let cn = base_name(decl_str(pool, fns[fi].name));
        if find_bytes(cn, "_can_") < 0 { continue; }
        for pr in pol_recs {
            if cn.len >= pr.len + 9 && cn[..pr.len] == pr &&
               (starts_with(cn[pr.len..], "_can_write") || starts_with(cn[pr.len..], "_can_read")) {
                is_pol_gate[fi] = 1;
                break;
            }
        }
    }
    for e in edges {
        if e.discarded == 0 || e.caller < 0 || e.caller >= fns.len || e.callee < 0 || e.callee >= fns.len { continue; }
        if is_exempt[e.caller] || is_pol_gate[e.callee] == 0 { continue; }
        let ef = decl_str(pool, e.file);
        check_error(ef, e.line,
                    str("checks::policy_enforced: discarded return value of policy gate `",
                        base_name(decl_str(pool, fns[e.callee].name)), "` in `",
                        decl_str(pool, fns[e.caller].name), "`"));
    }

    // Build ONE O(V+E) CSR call graph + per-caller CSR edge-line table (eliminates cubic BFS!).
    var e_src: u32[>..] = [];
    var e_dst: u32[>..] = [];
    var e_ln:  i64[>..] = [];
    for e in edges {
        if e.caller >= 0 && e.caller < fns.len && e.callee >= 0 && e.callee < fns.len {
            e_src.push(e.caller as! u32);
            e_dst.push(e.callee as! u32);
            e_ln.push(e.line);
        }
    }
    var g = csr::CsrSlice<u32> {};
    var gs = csr::GraphScratch {};
    if !csr::csr_build_directed(g, gs, fns.len, e_src[..], e_dst[..]) { return; }
    var g_lines = csr::CsrSlice<i64> {};
    var ln_wp: u32[>..] = [];
    ln_wp.resize(fns.len, 0);
    csr::slice_init_scatter(g_lines, gs.counts[..fns.len], ln_wp[..], 0);
    for e in 0..e_src.len {
        let u = e_src[e];
        let pos = ln_wp[u];
        g_lines.data[pos] = e_ln[e];
        ln_wp[u] = pos + 1;
    }

    var cone: u32[>..] = [];
    var blame: u32[>..] = [];
    var sub_cone: u32[>..] = [];
    var ord_q: u32[>..] = [];
    var ord_seen: u8[>..] = [];
    ord_seen.resize(fns.len, 0);
    let empty_stop: u8[>..] = [];
    var chk_mask: u8[>..] = [];
    var acc_mask: u8[>..] = [];
    chk_mask.resize(fns.len, 0);
    acc_mask.resize(fns.len, 0);

    // Check BOTH modes per `#policy` record: mode 0 = Write (`_insert/_update/_delete/_put` -> `_can_write`),
    // mode 1 = Read-IDOR/BOLA (`_get/_find_*/_scan` -> `_can_read`).
    for pr in pol_recs {
        let ins_nm  = str(pr, "_insert");
        let upd_nm  = str(pr, "_update");
        let del_nm  = str(pr, "_delete");
        let put_nm  = str(pr, "_put");
        let get_nm  = str(pr, "_get");
        let find_px = str(pr, "_find_");
        let scan_nm = str(pr, "_scan");
        let cw_nm   = str(pr, "_can_write");
        let cr_nm   = str(pr, "_can_read");

        for mode in 0..2 {
            let chk_nm: const u8[:] = if mode == 0 { cw_nm[..] } else { cr_nm[..] };
            let verb: const u8[:]   = if mode == 0 { "mutates" } else { "reads" };
            var any_acc = false;
            for vi in 0..fns.len {
                let cn = base_name(decl_str(pool, fns[vi].name));
                let is_acc = if mode == 0 {
                    cn == ins_nm[..] || cn == upd_nm[..] || cn == del_nm[..] || cn == put_nm[..]
                } else {
                    cn == get_nm[..] || starts_with(cn, find_px[..]) || cn == scan_nm[..]
                };
                if is_acc {
                    acc_mask[vi] = 1;
                    chk_mask[vi] = 0;
                    any_acc = true;
                } else if starts_with(cn, chk_nm) {
                    chk_mask[vi] = 1;
                    acc_mask[vi] = 0;
                } else {
                    acc_mask[vi] = 0;
                    chk_mask[vi] = 0;
                }
            }
            if !any_acc { continue; }

            for fi in 0..fns.len {
                if !is_web_h[fi] || is_exempt[fi] { continue; }
                let seed: u32[1] = [fi as! u32];
                csr::csr_bfs_cone(g, gs, seed[..], empty_stop[..], cone);
                var first_acc: i64 = -1;
                var has_chk = false;
                for vu in cone {
                    let v = vu as i64;
                    if v == fi { continue; }
                    if first_acc < 0 && acc_mask[v] != 0 { first_acc = v; }
                    if chk_mask[v] != 0 { has_chk = true; }
                }
                if first_acc < 0 { continue; }
                let acc_line: i64 = if fi < locs.len { locs[fi].line } else { 1 };
                let acc_file: const u8[:] = if fi < locs.len { decl_str(pool, locs[fi].file) } else { "<policy>" };

                if !has_chk {
                    let _ = csr::csr_reconstruct_path(gs, first_acc as! u32, blame);
                    var bpath: u8[>..] = [];
                    for bi in 0..blame.len {
                        if bi > 0 { bpath.append(" -> "); }
                        bpath.append(decl_str(pool, fns[blame[bi]].name));
                    }
                    check_error(acc_file, acc_line,
                                str("checks::policy_enforced: #web handler `", decl_str(pool, fns[fi].name),
                                    "` ", verb, " #policy record `", pr, "` without calling `", chk_nm,
                                    "` [blame: ", bpath[..], "] (call policy gate or annotate `#unchecked_policy`)"));
                    continue;
                }

                // Check-before-access dominance along earliest gate-reaching call chain.
                ord_q.clear();
                for oi in 0..fns.len { ord_seen[oi] = 0; }
                ord_q.push(fi as! u32);
                ord_seen[fi] = 1;
                var oqh: i64 = 0;
                var ord_viol_ln: i64 = -1;
                var ord_chk_ln: i64 = -1;
                var ord_fn_idx: i64 = fi;
                while oqh < ord_q.len && ord_viol_ln < 0 {
                    let cur_u = ord_q[oqh];
                    oqh += 1;
                    var min_chk_ln: i64 = 0x7FFFFFFFFFFFFFFF;
                    var min_acc_ln: i64 = 0x7FFFFFFFFFFFFFFF;
                    let lo = g.offs[cur_u];
                    let hi = g.offs[cur_u + 1];
                    for ei in lo..hi {
                        let c = g.data[ei];
                        let ln = g_lines.data[ei];
                        if ln <= 0 { continue; }
                        let cseed: u32[1] = [c];
                        csr::csr_bfs_cone(g, gs, cseed[..], empty_stop[..], sub_cone);
                        var reaches_chk = false;
                        var reaches_acc = false;
                        for sv in sub_cone {
                            if chk_mask[sv] != 0 { reaches_chk = true; }
                            if acc_mask[sv] != 0 { reaches_acc = true; }
                        }
                        if reaches_chk && ln < min_chk_ln { min_chk_ln = ln; }
                        if !reaches_chk && reaches_acc && ln < min_acc_ln { min_acc_ln = ln; }
                    }
                    if min_acc_ln < min_chk_ln && min_chk_ln < 0x7FFFFFFFFFFFFFFF {
                        ord_viol_ln = min_acc_ln;
                        ord_chk_ln = min_chk_ln;
                        ord_fn_idx = cur_u;
                        break;
                    }
                    for ei in lo..hi {
                        let c = g.data[ei];
                        let ln = g_lines.data[ei];
                        if ln <= 0 || ln > min_chk_ln || chk_mask[c] != 0 || ord_seen[c] != 0 { continue; }
                        let cseed: u32[1] = [c];
                        csr::csr_bfs_cone(g, gs, cseed[..], empty_stop[..], sub_cone);
                        var reaches_chk = false;
                        var reaches_acc = false;
                        for sv in sub_cone {
                            if chk_mask[sv] != 0 { reaches_chk = true; }
                            if acc_mask[sv] != 0 { reaches_acc = true; }
                        }
                        if reaches_chk && reaches_acc {
                            ord_seen[c] = 1;
                            ord_q.push(c);
                        }
                    }
                }
                if ord_viol_ln >= 0 {
                    let vf: const u8[:] = if ord_fn_idx < locs.len { decl_str(pool, locs[ord_fn_idx].file) } else { acc_file };
                    check_error(vf, ord_viol_ln,
                                str("checks::policy_enforced: #web handler `", decl_str(pool, fns[fi].name),
                                    "` ", verb, " #policy record `", pr, "` at line ", ord_viol_ln,
                                    " before policy gate `", chk_nm, "` at line ", ord_chk_ln));
                }
            }
        }
    }
}

// ============================================================================
// 54B-DECISION-META-LAWS: Hypothesis Conjecture `ChoiceTape` & Shortlex `(len, lex)` Shrinker
// ============================================================================
// Unified choice-sequence abstraction for PBT, stateful models, and TLA+ `engine::simulate()`.
// Fail-closed contract:
//   - Replay overrun (`pos + need > bytes.len`) sets `TAPE_OVERRUN` (NEVER silent `%` wrap!).
//   - Out-of-bounds replay draw (`val > max_val`) sets `TAPE_INVALID` (never silent modulo bias!).
//   - Every accepted shrink candidate satisfies strict shortlex descent `tape_is_strictly_smaller(cand, best)`
//     AND `tape.status == TAPE_VALID`, bounded by `max_calls`.

const TAPE_VALID:   u8 = 0;
const TAPE_INVALID: u8 = 1;
const TAPE_OVERRUN: u8 = 2;

struct ChoiceSpan {
    start: i32 = 0,
    end:   i32 = 0,
    label: u32 = 0,
}

root struct ChoiceTape {
    bytes:     u8[>..]         = [],
    spans:     ChoiceSpan[>..] = [],
    pos:       i64             = 0,
    max_bytes: i64             = 4096,
    rng:       u64             = 0,
    status:    u8              = TAPE_VALID,
    recording: bool            = false,
}

pure inline fn tape_ok(t: const ChoiceTape&) -> bool { return t.status == TAPE_VALID; }
inline fn tape_reject(t: ChoiceTape&) { if t.status == TAPE_VALID { t.status = TAPE_INVALID; } }

fn tape_init_record(t: ChoiceTape&, seed: u64, max_bytes: i64 = 4096) {
    t.bytes.clear();
    t.spans.clear();
    t.pos = 0;
    t.max_bytes = if max_bytes > 0 { max_bytes } else { 0 };
    t.rng = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
    t.status = TAPE_VALID;
    t.recording = true;
}

fn tape_init_replay(t: ChoiceTape&, src: const u8[:]) {
    t.bytes.clear();
    t.spans.clear();
    t.bytes.append(src);
    t.pos = 0;
    t.max_bytes = src.len;
    t.rng = 0;
    t.status = TAPE_VALID;
    t.recording = false;
}

fn tape_next_rng(t: ChoiceTape&) -> u64 {
    t.rng = t.rng + 0x9E3779B97F4A7C15;
    return mix64(t.rng);
}

fn tape_begin_span(t: ChoiceTape&, label: u32 = 0) -> i64 {
    let idx = t.spans.len;
    t.spans.push(ChoiceSpan { start: t.pos as! i32, end: t.pos as! i32, label });
    return idx;
}

fn tape_end_span(t: ChoiceTape&, idx: i64) {
    if idx >= 0 && idx < t.spans.len {
        t.spans[idx].end = t.pos as! i32;
    }
}

// Draws `1` raw byte (fail-closed `TAPE_OVERRUN` on EOF in replay or `max_bytes` in record).
fn tape_draw_u8(t: ChoiceTape&) -> u8 {
    if t.status != TAPE_VALID { return 0; }
    if t.recording {
        if t.pos >= t.max_bytes {
            t.status = TAPE_OVERRUN;
            return 0;
        }
        let b = (tape_next_rng(t) & 0xFF) as! u8;
        t.bytes.push(b);
        t.pos += 1;
        return b;
    }
    if t.pos >= t.bytes.len {
        t.status = TAPE_OVERRUN;
        return 0;
    }
    let b = t.bytes[t.pos];
    t.pos += 1;
    return b;
}

fn tape_draw_bool(t: ChoiceTape&) -> bool {
    let b = tape_draw_u8(t);
    if t.status != TAPE_VALID { return false; }
    if !t.recording && b > 1 {
        t.status = TAPE_INVALID;
        return false;
    }
    if t.recording {
        let bit: u8 = b & 1;
        t.bytes[t.pos - 1] = bit;
        return bit != 0;
    }
    return b != 0;
}

pure fn tape_u64_width(max_val: u64) -> i64 {
    if max_val <= 0xFF { return 1; }
    if max_val <= 0xFFFF { return 2; }
    if max_val <= 0xFFFFFFFF { return 4; }
    return 8;
}

// Draws an unsigned integer in `0..=max_val` using big-endian minimal width (1/2/4/8 B) so
// shortlex byte minimization directly minimizes numeric value toward `0`!
// Fail-closed: replay overrun -> `TAPE_OVERRUN`, replay `val > max_val` -> `TAPE_INVALID` (0 silent `%` wrap!).
fn tape_draw_u64(t: ChoiceTape&, max_val: u64) -> u64 {
    if t.status != TAPE_VALID { return 0; }
    if max_val == 0 { return 0; }
    let w = tape_u64_width(max_val);
    if t.recording {
        if t.pos + w > t.max_bytes {
            t.status = TAPE_OVERRUN;
            return 0;
        }
        let r = tape_next_rng(t);
        let val = if max_val == 0xFFFFFFFFFFFFFFFF { r } else { r % (max_val + 1) };
        var sh = (w - 1) * 8;
        for _ in 0..w {
            t.bytes.push(((val >> (sh as! u64)) & 0xFF) as! u8);
            sh -= 8;
        }
        t.pos += w;
        return val;
    }
    if t.pos + w > t.bytes.len {
        t.status = TAPE_OVERRUN;
        return 0;
    }
    var val: u64 = 0;
    for i in 0..w {
        val = (val << 8) | t.bytes[t.pos + i];
    }
    t.pos += w;
    if val > max_val {
        t.status = TAPE_INVALID;
        return 0;
    }
    return val;
}

fn tape_draw_i64(t: ChoiceTape&, lo: i64, hi: i64) -> i64 {
    if t.status != TAPE_VALID { return lo; }
    if hi < lo {
        t.status = TAPE_INVALID;
        return 0;
    }
    let span_u: u64 = (hi as! u64) - (lo as! u64);
    let off = tape_draw_u64(t, span_u);
    if t.status != TAPE_VALID { return lo; }
    return ((lo as! u64) + off) as! i64;
}

// Strict shortlex order `(len, lex)`: `true` iff `a` is strictly shorter, or equal length & lex-smaller.
pure fn tape_is_strictly_smaller(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return a.len < b.len; }
    for i in 0..a.len {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return false;
}

struct TapeShrinkResult {
    orig_len:          i64     = 0,
    final_len:         i64     = 0,
    oracle_calls:      i64     = 0,
    steps_accepted:    i64     = 0,
    strict_descent_ok: bool    = true,
    shrunk:            u8[>..] = [],
}

// Single candidate-evaluation choke point: enforces `max_calls`, `TAPE_VALID`, unused-suffix trim,
// and strict shortlex descent `tape_is_strictly_smaller(cand[..eff], best)` before mutating `best`.
fn tape_try_cand<Oracle: fn(ChoiceTape&) -> bool>(
    tape: ChoiceTape&, cand: const u8[:], best: u8[>..]&, best_spans: ChoiceSpan[>..]&,
    res: TapeShrinkResult&, max_calls: i64
) -> bool {
    if res.oracle_calls >= max_calls || !tape_is_strictly_smaller(cand, best[..]) { return false; }
    tape_init_replay(tape, cand);
    res.oracle_calls += 1;
    if !Oracle(tape) || tape.status != TAPE_VALID { return false; }
    let eff = if tape.pos < cand.len { tape.pos } else { cand.len };
    if !tape_is_strictly_smaller(cand[..eff], best[..]) {
        res.strict_descent_ok = false;
        return false;
    }
    best.clear();
    best.append(cand[..eff]);
    best_spans.clear();
    for sp in tape.spans { best_spans.push(sp); }
    res.steps_accepted += 1;
    return true;
}

// Conjecture span-structured shortlex `(len, lex)` shrinker:
//   - Enforces `tape.status == TAPE_VALID` on every replay (rejects overruns/invalid tapes even if oracle returns true).
//   - Automatically trims unused suffix bytes (`tape.pos < cand.len`).
//   - Runs span ddmin deletion, block/byte deletion, span zeroing, unified 2B/1B big-endian binary search toward 0,
//     and lex-decreasing adjacent byte swap, strictly enforcing `tape_is_strictly_smaller(cand, best)` & `max_calls`.
fn tape_shrink<Oracle: fn(ChoiceTape&) -> bool>(orig: const u8[:], max_calls: i64 = 512) -> TapeShrinkResult {
    var res = TapeShrinkResult { orig_len: orig.len, final_len: orig.len, .. };
    res.shrunk.append(orig);
    if max_calls <= 0 { return res; }

    var tape = ChoiceTape {};
    var best: u8[>..] = [];
    best.append(orig);
    var best_spans: ChoiceSpan[>..] = [];

    // Baseline check: fail closed if `orig` itself is invalid/overrun or does not satisfy `Oracle`.
    tape_init_replay(tape, best[..]);
    res.oracle_calls += 1;
    if !Oracle(tape) || tape.status != TAPE_VALID {
        res.final_len = best.len;
        return res;
    }
    if tape.pos < best.len {
        best.resize(tape.pos, 0);
        res.steps_accepted += 1;
    }
    for sp in tape.spans { best_spans.push(sp); }

    var cand: u8[>..] = [];
    var try_pass = true;
    while try_pass && res.oracle_calls < max_calls {
        try_pass = false;

        // Pass 1: Structured span ddmin deletion (removes whole op/record spans in O(log S) calls).
        if best_spans.len > 0 && res.oracle_calls < max_calls {
            var grp: i64 = if best_spans.len >= 4 { best_spans.len / 2 } else { 1 };
            while grp >= 1 && res.oracle_calls < max_calls {
                var si: i64 = 0;
                while si < best_spans.len && res.oracle_calls < max_calls {
                    let se = if si + grp < best_spans.len { si + grp } else { best_spans.len };
                    let b0: i64 = best_spans[si].start;
                    let b1: i64 = best_spans[se - 1].end;
                    if b0 >= 0 && b1 > b0 && b1 <= best.len {
                        cand.clear();
                        if b0 > 0 { cand.append(best[..b0]); }
                        if b1 < best.len { cand.append(best[b1..]); }
                        if tape_try_cand(tape, cand[..], best, best_spans, res, max_calls, Oracle) {
                            try_pass = true;
                            break;
                        }
                    }
                    si = se;
                }
                if try_pass { break; }
                grp = if grp == 1 { 0 } else { grp / 2 };
            }
            if try_pass { continue; }
        }

        // Pass 2: Block byte deletion (8, 4, 2, 1 bytes) — catches unspanned tapes & trailing padding.
        let del_sizes: i64[4] = [8, 4, 2, 1];
        for ds in del_sizes {
            if ds > best.len || res.oracle_calls >= max_calls { continue; }
            var di: i64 = 0;
            while di + ds <= best.len && res.oracle_calls < max_calls {
                cand.clear();
                if di > 0 { cand.append(best[..di]); }
                if di + ds < best.len { cand.append(best[di + ds..]); }
                if tape_try_cand(tape, cand[..], best, best_spans, res, max_calls, Oracle) {
                    try_pass = true;
                    break;
                }
                di += ds;
            }
            if try_pass { break; }
        }
        if try_pass { continue; }

        // Pass 3: Zeroing non-zero spans in one call.
        for sp in best_spans {
            if res.oracle_calls >= max_calls { break; }
            let s0: i64 = sp.start;
            let s1: i64 = sp.end;
            if s0 < 0 || s1 <= s0 || s1 > best.len { continue; }
            var any_nz = false;
            for k in s0..s1 { if best[k] != 0 { any_nz = true; break; } }
            if !any_nz { continue; }
            cand.clear();
            cand.append(best[..]);
            for k in s0..s1 { cand[k] = 0; }
            if tape_try_cand(tape, cand[..], best, best_spans, res, max_calls, Oracle) {
                try_pass = true;
                break;
            }
        }
        if try_pass { continue; }

        // Pass 4: Unified 2B/1B big-endian binary search toward 0 (escapes carry plateaus like 3891 -> 1001!).
        let widths: i64[2] = [2, 1];
        for w in widths {
            var pos: i64 = 0;
            while pos + w <= best.len && res.oracle_calls < max_calls {
                let cur_v: u64 = if w == 2 { ((best[pos] as u64) << 8) | best[pos + 1] } else { best[pos] };
                if cur_v == 0 { pos += 1; continue; }
                var lo: u64 = 0;
                var hi: u64 = cur_v;
                var shrunk_w = false;
                while lo < hi && res.oracle_calls < max_calls {
                    let mid = lo + (hi - lo) / 2;
                    cand.clear();
                    cand.append(best[..]);
                    if w == 2 {
                        cand[pos] = ((mid >> 8) & 0xFF) as! u8;
                        cand[pos + 1] = (mid & 0xFF) as! u8;
                    } else {
                        cand[pos] = (mid & 0xFF) as! u8;
                    }
                    if tape_try_cand(tape, cand[..], best, best_spans, res, max_calls, Oracle) {
                        hi = mid;
                        shrunk_w = true;
                        try_pass = true;
                        if best.len < pos + w { break; }
                    } else {
                        lo = mid + 1;
                    }
                }
                if shrunk_w { break; }
                pos += 1;
            }
            if try_pass { break; }
        }
        if try_pass { continue; }

        // Pass 5: Lex-decreasing adjacent byte swap.
        var si: i64 = 0;
        while si + 1 < best.len && res.oracle_calls < max_calls {
            if best[si] > best[si + 1] {
                cand.clear();
                cand.append(best[..]);
                let tmp = cand[si];
                cand[si] = cand[si + 1];
                cand[si + 1] = tmp;
                if tape_try_cand(tape, cand[..], best, best_spans, res, max_calls, Oracle) {
                    try_pass = true;
                    break;
                }
            }
            si += 1;
        }
    }

    res.shrunk.clear();
    res.shrunk.append(best[..]);
    res.final_len = best.len;
    return res;
}

// ============================================================================
// Stage 54B (`54B-PROGRESS-LOCKDEP-ROLLUP`): BREACH Gate + `lockdep` Wait-Cycles
// ============================================================================

pure fn is_direct_compress_sink(nm: const u8[:]) -> bool {
    let b = base_name(nm);
    if b == "compress" || b == "compress_with" || b == "compress_with_bufs" ||
       b == "compress_block" || b == "compress_block_ctx" || b == "compress_frame" ||
       b == "deflate_compress" || b == "deflate_compress_with" ||
       b == "gzip_compress" || b == "zstd_compress" || b == "brotli_compress" {
        return true;
    }
    return starts_with(nm, "gzip::compress") || starts_with(nm, "gzip::deflate_compress") ||
           starts_with(nm, "zstd::compress") || starts_with(nm, "brotli::compress") ||
           starts_with(nm, "lz4::compress");
}

pure fn is_http_response_sink(nm: const u8[:], caller_has_ctx: bool) -> bool {
    let b = base_name(nm);
    if b == "send_bytes" || b == "send_staged_h2_body" || b == "send_streamed" ||
       b == "send_streamed_query" || b == "open_live_sse" || b == "static_asset_serve" ||
       b == "send_range_or_etag" || b == "send_sse" || b == "send_datastar" ||
       b == "h2_reply" || b == "h2_reply_ctx" || b == "delay_reply" ||
       b == "html_query" || b == "json_query" || b == "connect_json_ok" || b == "connect_json_err" ||
       starts_with(nm, "http::send_response") || starts_with(nm, "http::write_response") {
        return true;
    }
    if starts_with(nm, "web_rt::") || caller_has_ctx {
        return b == "bytes" || b == "echo_body" || b == "text" || b == "text_int" ||
               b == "html" || b == "json" || b == "datastar" || b == "sse";
    }
    return false;
}

pure fn is_secret_runtime_source(nm: const u8[:]) -> bool {
    let b = base_name(nm);
    return b == "auth_token" || b == "auth_header" || b == "pwhash_create" ||
           b == "jwt_sign" || starts_with(nm, "secret::");
}

// Static BREACH compression non-interference gate (`#check #run checks::breach_guard()`).
// Reuses `collect_secret_types` and `build_call_csr`: forbids non-stdlib functions that mix
// `#secret` data (params, returns, or runtime secret sources) with HTTP responses without calling
// `web_rt::disable_compress` (or `@breach_exempt`), and forbids direct compression without `@breach_exempt`.
fn breach_guard(include_pkgs: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let params = decl_params();
    let rets = decl_rets();
    let notes = decl_notes();
    let edges = decl_call_edges();
    let nodes = decl_body_nodes();
    let nf = fns.len;
    if nf == 0 { return; }

    var secret_names: DeclStr[>..] = [];
    var is_secret_ty: bool[>..] = [];
    collect_secret_types(pool, secret_names, is_secret_ty);

    var touches_secret: bool[>..] = [];
    var has_web_ctx:    bool[>..] = [];
    var has_http_sink:  bool[>..] = [];
    var has_comp_sink:  bool[>..] = [];
    var calls_nocomp:   bool[>..] = [];
    var exempt:         bool[>..] = [];
    touches_secret.resize(nf, false);
    has_web_ctx.resize(nf, false);
    has_http_sink.resize(nf, false);
    has_comp_sink.resize(nf, false);
    calls_nocomp.resize(nf, false);
    exempt.resize(nf, false);

    for p in params {
        if p.fn_ < 0 || p.fn_ >= nf { continue; }
        let pty = decl_str(pool, p.ty);
        if type_mentions_qname(pty, "web_rt::Ctx") || type_mentions_ident(pty, "WebRes") {
            has_web_ctx[p.fn_] = true;
        }
        for ti in 0..secret_names.len {
            if !is_secret_ty[ti] { continue; }
            if type_mentions_qname(pty, decl_str(pool, secret_names[ti])) {
                touches_secret[p.fn_] = true;
                break;
            }
        }
    }
    for r in rets {
        if r.fn_ < 0 || r.fn_ >= nf { continue; }
        let rty = decl_str(pool, r.ty);
        for ti in 0..secret_names.len {
            if !is_secret_ty[ti] { continue; }
            if type_mentions_qname(rty, decl_str(pool, secret_names[ti])) {
                touches_secret[r.fn_] = true;
                break;
            }
        }
    }
    for n in notes {
        let nn = decl_str(pool, n.name);
        let ow = decl_str(pool, n.owner);
        if nn == "breach_exempt" {
            for fi in 0..nf {
                if decl_str(pool, fns[fi].name) == ow { exempt[fi] = true; }
            }
        } else if nn == "secret" {
            for fi in 0..nf {
                if decl_str(pool, fns[fi].name) == ow { touches_secret[fi] = true; }
            }
        }
    }
    for bn in nodes {
        if bn.fn_ < 0 || bn.fn_ >= nf || bn.kind != BODY_CALL { continue; }
        let tgt = decl_str(pool, bn.target);
        if tgt == "web_rt::disable_compress" {
            calls_nocomp[bn.fn_] = true;
        }
        if is_secret_runtime_source(tgt) {
            touches_secret[bn.fn_] = true;
        }
        if is_direct_compress_sink(tgt) {
            has_comp_sink[bn.fn_] = true;
        }
        if is_http_response_sink(tgt, has_web_ctx[bn.fn_]) {
            has_http_sink[bn.fn_] = true;
        }
    }
    for e in edges {
        if e.caller < 0 || e.caller >= nf || e.callee < 0 || e.callee >= nf { continue; }
        let cname = decl_str(pool, fns[e.callee].name);
        if cname == "web_rt::disable_compress" { calls_nocomp[e.caller] = true; }
        if is_secret_runtime_source(cname) { touches_secret[e.caller] = true; }
        if is_direct_compress_sink(cname) { has_comp_sink[e.caller] = true; }
        if is_http_response_sink(cname, has_web_ctx[e.caller]) { has_http_sink[e.caller] = true; }
    }

    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    var vis: bool[>..] = [];
    var q: i64[>..] = [];
    for fi in 0..nf {
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN)) != 0 { continue; }
        if !include_pkgs && fi < locs.len && (locs[fi].flags & FN_LOC_PKG) != 0 { continue; }
        if exempt[fi] { continue; }
        vis.clear();
        vis.resize(nf, false);
        q.clear();
        vis[fi] = true;
        q.push(fi);
        var seen_sec = false;
        var seen_http = false;
        var seen_comp = false;
        var seen_nocomp = false;
        var qh: i64 = 0;
        while qh < q.len {
            let u = q[qh];
            qh += 1;
            let u_is_std = u != fi && u < locs.len && (locs[u].flags & FN_LOC_STDLIB) != 0;
            if touches_secret[u] { seen_sec = true; }
            if has_http_sink[u] { seen_http = true; }
            if !u_is_std && has_comp_sink[u] { seen_comp = true; }
            if calls_nocomp[u] { seen_nocomp = true; }
            // Never expand into stdlib internals (`send_bytes` -> `gzip::compress`) as direct compression!
            if u_is_std { continue; }
            for ei in head[u]..head[u + 1] {
                let v = adj[ei];
                if !vis[v] { vis[v] = true; q.push(v); }
            }
        }
        if seen_sec && seen_comp {
            let ffile = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, fns[fi].file) };
            let fline = if fi < locs.len { locs[fi].line } else { fns[fi].line };
            check_error(ffile, fline,
                        str("checks::breach_guard: fn `", decl_str(pool, fns[fi].name),
                            "` compresses #secret data directly (BREACH side-channel risk)"));
        } else if seen_sec && seen_http && !seen_nocomp {
            let ffile = if fi < locs.len { decl_str(pool, locs[fi].file) } else { decl_str(pool, fns[fi].file) };
            let fline = if fi < locs.len { locs[fi].line } else { fns[fi].line };
            check_error(ffile, fline,
                        str("checks::breach_guard: fn `", decl_str(pool, fns[fi].name),
                            "` mixes #secret data with HTTP response without `web_rt::disable_compress` (BREACH risk)"));
        }
    }
}

// ---- Decidable `lockdep` Wait-Cycle Proof (reuses `csr::csr_tarjan_scc`, strictly ignores `try_lock`) ----

const LOCK_KIND_MUTEX:       u8 = 0;
const LOCK_KIND_EVENTFD:     u8 = 1;
const LOCK_KIND_PUSH_CREDIT: u8 = 2;
const LOCK_KIND_RECV_MUTED:  u8 = 3;
const LOCK_KIND_IO_RING:     u8 = 4;

struct WaitEdge {
    holder:      u32  = 0,
    waiter:      u32  = 0,
    kind:        u8   = 0,
    is_try_lock: bool = false,
}

struct LockdepReport {
    ok:               bool = true,
    has_cycle:        bool = false,
    cycle_nodes:      i64  = 0,
    n_sccs:           i64  = 0,
    ignored_trylocks: i64  = 0,
    first_cycle_node: i64  = -1,
}

// Fail-closed `lockdep` wait-graph verifier backed by `csr::csr_tarjan_scc`.
// Strictly ignores non-blocking `is_try_lock` edges (while still validating resource ID bounds);
// detects self-deadlocks (`A -> A`) & multi-resource cycles over mutex/eventfd/push_credit/recv_muted/io_ring.
fn lockdep_check_wait_graph(n_resources: i64, edges: const WaitEdge[:]) -> LockdepReport {
    var rep = LockdepReport { ok: false };
    if n_resources <= 0 || n_resources > 1048576 { return rep; }
    var es: u32[>..] = [];
    var ed: u32[>..] = [];
    var has_self_loop: bool[>..] = [];
    has_self_loop.resize(n_resources, false);
    var self_loop_node: i64 = -1;
    for e in edges {
        let u = e.holder as i64;
        let v = e.waiter as i64;
        if u < 0 || u >= n_resources || v < 0 || v >= n_resources { return rep; }
        if e.is_try_lock {
            rep.ignored_trylocks += 1;
            continue;
        }
        if u == v {
            has_self_loop[u] = true;
            if self_loop_node < 0 || u < self_loop_node { self_loop_node = u; }
        }
        es.push(e.holder);
        ed.push(e.waiter);
    }
    if es.len == 0 {
        rep.ok = true;
        rep.n_sccs = n_resources;
        return rep;
    }
    var cg = csr::CsrSlice<u32> {};
    var cgs = csr::GraphScratch {};
    if !csr::csr_build_directed(cg, cgs, n_resources, es[..], ed[..]) { return rep; }
    var comp: u32[>..] = [];
    var csz: u32[>..] = [];
    let nc = csr::csr_tarjan_scc(cg, cgs, comp, csz);
    rep.n_sccs = nc;
    var cyc_cnt: i64 = 0;
    var first_cyc: i64 = self_loop_node;
    for u in 0..n_resources {
        let in_scc = u < comp.len && comp[u] < nc && csz[comp[u]] > 1;
        if in_scc || has_self_loop[u] {
            cyc_cnt += 1;
            if first_cyc < 0 || u < first_cyc { first_cyc = u; }
        }
    }
    if cyc_cnt > 0 {
        rep.ok = false;
        rep.has_cycle = true;
        rep.cycle_nodes = cyc_cnt;
        rep.first_cycle_node = first_cyc;
        return rep;
    }
    rep.ok = true;
    return rep;
}

pure fn lockdep_is_trylock_name(nm: const u8[:]) -> bool {
    let b = base_name(nm);
    return starts_with(b, "try_lock") || starts_with(b, "try_acquire") ||
           starts_with(b, "try_wait") || starts_with(b, "try_await") ||
           find(b, "_try_lock") >= 0 || find(b, "_try_acquire") >= 0 ||
           find(b, "_try_wait") >= 0;
}

pure fn lockdep_unlock_key(nm: const u8[:]) -> const u8[:], bool {
    let b = base_name(nm);
    if starts_with(b, "unlock_") && b.len > 7 { return b[7..], true; }
    if ends_with(b, "_unlock") && b.len > 7 { return b[..b.len - 7], true; }
    if starts_with(b, "release_") && b.len > 8 { return b[8..], true; }
    if ends_with(b, "_release") && b.len > 8 { return b[..b.len - 8], true; }
    if b == "unlock" { return "lock", true; }
    if b == "release" { return "acquire", true; }
    return "", false;
}

pure fn lockdep_acquire_key(nm: const u8[:]) -> const u8[:], u8, bool {
    if lockdep_is_trylock_name(nm) { return "", 0, false; }
    let _, is_un = lockdep_unlock_key(nm);
    if is_un { return "", 0, false; }
    let b = base_name(nm);
    if starts_with(b, "eventfd") || find(b, "_eventfd") >= 0 { return b, LOCK_KIND_EVENTFD, true; }
    if b == "push_credit" || starts_with(b, "push_credit_") || b == "credit_acquire" {
        return "push_credit", LOCK_KIND_PUSH_CREDIT, true;
    }
    if b == "recv_muted" || starts_with(b, "wait_recv_muted") || find(b, "recv_muted") >= 0 {
        return "recv_muted", LOCK_KIND_RECV_MUTED, true;
    }
    if nm == "io_ring::wait" || starts_with(b, "io_ring_wait") {
        return "io_ring", LOCK_KIND_IO_RING, true;
    }
    if starts_with(b, "lock_") && b.len > 5 { return b[5..], LOCK_KIND_MUTEX, true; }
    if ends_with(b, "_lock") && b.len > 5 { return b[..b.len - 5], LOCK_KIND_MUTEX, true; }
    if starts_with(b, "acquire_") && b.len > 8 { return b[8..], LOCK_KIND_MUTEX, true; }
    if ends_with(b, "_acquire") && b.len > 8 { return b[..b.len - 8], LOCK_KIND_MUTEX, true; }
    if b == "lock" || b == "acquire" || b == "worker_wait" || starts_with(b, "await_") {
        return b, LOCK_KIND_MUTEX, true;
    }
    return "", 0, false;
}

fn lockdep_intern_res(pool: csr::CsrBytes&, key: const u8[:]) -> i64 {
    let n = csr::csr_len(pool);
    for i in 0..n {
        if csr::csr_get(pool, i) == key { return i; }
    }
    return csr::csr_push(pool, key);
}

// Static comptime `lockdep` wait-cycle gate (`#check #run checks::lockdep()`).
// Combines explicit `#lock_order("A -> B")` / `#waits_on("A -> B")` annotations with O(F + N) CSR-indexed
// intra- and inter-procedural blocking lock/wait acquisition pairs (strictly ignoring `try_lock*`), then
// runs `lockdep_check_wait_graph` (`csr::csr_tarjan_scc`) to prove wait-cycle freedom!
fn lockdep(include_pkgs: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    let notes = decl_notes();
    let edges = decl_call_edges();
    let nodes = decl_body_nodes();
    let nf = fns.len;

    var res_pool = csr::CsrBytes {};
    var w_edges: WaitEdge[>..] = [];

    // 1. Parse explicit `#lock_order("A -> B")` / `#waits_on("A -> B")` notes.
    for n in notes {
        let nn = decl_str(pool, n.name);
        if nn != "lock_order" && nn != "waits_on" { continue; }
        let raw = strip_note_quotes(decl_str(pool, n.args));
        var pos: i64 = 0;
        while pos < raw.len {
            let cm = find_byte(raw[pos..], ',');
            let seg = if cm >= 0 { raw[pos..pos + cm] } else { raw[pos..] };
            pos = if cm >= 0 { pos + cm + 1 } else { raw.len };
            let arr = find(seg, "->");
            if arr <= 0 || arr + 2 >= seg.len { continue; }
            let lhs = trim(ct_unquote(trim(seg[..arr])));
            let rhs = trim(ct_unquote(trim(seg[arr + 2..])));
            if lhs.len == 0 || rhs.len == 0 { continue; }
            let u = lockdep_intern_res(res_pool, lhs);
            let v = lockdep_intern_res(res_pool, rhs);
            w_edges.push(WaitEdge { holder: u as! u32, waiter: v as! u32, kind: LOCK_KIND_MUTEX, is_try_lock: false });
        }
    }

    // 2. O(F + N) CSR bucket of `BODY_CALL` nodes per function + call-graph CSR!
    var head: i64[>..] = [];
    var adj: i64[>..] = [];
    build_call_csr(nf, edges[..], head, adj);

    var bn_head: i64[>..] = [];
    bn_head.resize(nf + 1, 0);
    for bn in nodes {
        if bn.fn_ >= 0 && bn.fn_ < nf && bn.kind == BODY_CALL { bn_head[bn.fn_ + 1] += 1; }
    }
    for fi in 0..nf { bn_head[fi + 1] += bn_head[fi]; }
    var bn_fill: i64[>..] = [];
    bn_fill.resize(nf, 0);
    for fi in 0..nf { bn_fill[fi] = bn_head[fi]; }
    var bn_ord: i64[>..] = [];
    bn_ord.resize(bn_head[nf], 0);
    for bi in 0..nodes.len {
        let bn = nodes[bi];
        if bn.fn_ >= 0 && bn.fn_ < nf && bn.kind == BODY_CALL {
            bn_ord[bn_fill[bn.fn_]] = bi;
            bn_fill[bn.fn_] += 1;
        }
    }

    var fn_acq_fn:  i64[>..] = [];
    var fn_acq_res: i64[>..] = [];
    var call_held:  i64[>..] = [];
    var call_tgt:   i64[>..] = [];
    var held: i64[>..] = [];

    for fi in 0..nf {
        if fi < locs.len && (locs[fi].flags & (FN_LOC_STDLIB | FN_LOC_EXTERN)) != 0 { continue; }
        if !include_pkgs && fi < locs.len && (locs[fi].flags & FN_LOC_PKG) != 0 { continue; }
        held.clear();
        for bp in bn_head[fi]..bn_head[fi + 1] {
            let bn = nodes[bn_ord[bp]];
            let tgt = decl_str(pool, bn.target);
            if lockdep_is_trylock_name(tgt) { continue; }
            let ukey, is_un = lockdep_unlock_key(tgt);
            if is_un {
                let uid = lockdep_intern_res(res_pool, ukey);
                var wi: i64 = 0;
                for hi in 0..held.len {
                    if held[hi] != uid { held[wi] = held[hi]; wi += 1; }
                }
                held.resize(wi, 0);
                continue;
            }
            let akey, akind, is_acq = lockdep_acquire_key(tgt);
            if is_acq {
                let rid = lockdep_intern_res(res_pool, akey);
                fn_acq_fn.push(fi);
                fn_acq_res.push(rid);
                for h_id in held {
                    w_edges.push(WaitEdge { holder: h_id as! u32, waiter: rid as! u32, kind: akind, is_try_lock: false });
                }
                var dup_h = false;
                for h_id in held { if h_id == rid { dup_h = true; break; } }
                if !dup_h { held.push(rid); }
                continue;
            }
            if held.len > 0 {
                // Record inter-procedural call made while holding `held` locks!
                let tbase = base_name(tgt);
                for ei in head[fi]..head[fi + 1] {
                    let cal = adj[ei];
                    let cname = decl_str(pool, fns[cal].name);
                    if cname == tgt || base_name(cname) == tbase {
                        for h_id in held {
                            call_held.push(h_id);
                            call_tgt.push(cal);
                        }
                    }
                }
            }
        }
    }

    // 3. O(F + A) CSR bucket of per-function direct acquires for fast inter-procedural propagation!
    var acq_head: i64[>..] = [];
    acq_head.resize(nf + 1, 0);
    for ai in 0..fn_acq_fn.len { acq_head[fn_acq_fn[ai] + 1] += 1; }
    for fi in 0..nf { acq_head[fi + 1] += acq_head[fi]; }
    var acq_fill: i64[>..] = [];
    acq_fill.resize(nf, 0);
    for fi in 0..nf { acq_fill[fi] = acq_head[fi]; }
    var acq_res: i64[>..] = [];
    acq_res.resize(fn_acq_res.len, 0);
    for ai in 0..fn_acq_fn.len {
        let u = fn_acq_fn[ai];
        acq_res[acq_fill[u]] = fn_acq_res[ai];
        acq_fill[u] += 1;
    }

    var vis: bool[>..] = [];
    var q: i64[>..] = [];
    for ci in 0..call_held.len {
        let h_id = call_held[ci];
        let root_c = call_tgt[ci];
        vis.clear();
        vis.resize(nf, false);
        q.clear();
        vis[root_c] = true;
        q.push(root_c);
        var qh: i64 = 0;
        while qh < q.len {
            let u = q[qh];
            qh += 1;
            for ap in acq_head[u]..acq_head[u + 1] {
                w_edges.push(WaitEdge { holder: h_id as! u32, waiter: acq_res[ap] as! u32, kind: LOCK_KIND_MUTEX, is_try_lock: false });
            }
            for ei in head[u]..head[u + 1] {
                let v = adj[ei];
                if !vis[v] { vis[v] = true; q.push(v); }
            }
        }
    }

    let n_res = csr::csr_len(res_pool);
    if n_res == 0 || w_edges.len == 0 { return; }
    let rep = lockdep_check_wait_graph(n_res, w_edges[..]);
    if !rep.ok {
        if rep.has_cycle {
            let cname = if rep.first_cycle_node >= 0 && rep.first_cycle_node < n_res {
                csr::csr_get(res_pool, rep.first_cycle_node)
            } else {
                "<unknown>"
            };
            check_error("<checks::lockdep>", 1,
                        str("checks::lockdep: wait-cycle detected involving resource `", cname,
                            "` (cycle_nodes=", rep.cycle_nodes, ")"));
        } else {
            check_error("<checks::lockdep>", 1,
                        str("checks::lockdep: wait-graph verification failed closed (n_resources=", n_res, ")"));
        }
    }
}
