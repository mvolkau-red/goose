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

namespace checks;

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
fn max_coro_frame(max_bytes: i64) {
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

pure fn base_name(s: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var i:     i64 = 0;
    while i + 1 < s.len {
        if s[i] == ':' && s[i + 1] == ':' { start = i + 2; i += 2; continue; }
        i += 1;
    }
    return s[start..];
}

// 6. Event-loop handler non-blocking lint: rejects blocking I/O / sleep calls inside
//    functions whose unqualified name starts with `handler_prefix` (e.g. "handle_")
//    or that carry `@<note_name>` / typed note `<note_name>` (e.g. "web::Route"), in O(fns + edges).
fn forbid_blocking_in_handlers(handler_prefix: const u8[:], note_name: const u8[:] = "") {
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
    if note_name.len > 0 {
        var owners: (const u8[:])[>..] = [];
        for n in decl_notes() {
            if decl_str(pool, n.name) == note_name {
                let ow = decl_str(pool, n.owner);
                if ow.len > 0 { owners.push(ow); }
            }
        }
        for nv in decl_note_vals() {
            if decl_str(pool, nv.type_name) == note_name {
                let ow = decl_str(pool, nv.owner);
                if ow.len > 0 { owners.push(ow); }
            }
        }
        for owner in owners {
            for i in 0..fns.len {
                if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
                if decl_str(pool, fns[i].name) == owner { is_handler[i] = true; }
            }
        }
    }
    // Unified Axiom A3 transitive effect check: zero hardcoded function-name lists!
    for ef in decl_effects() {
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
    if note_name.len > 0 {
        var owners: (const u8[:])[>..] = [];
        for n in decl_notes() {
            if decl_str(pool, n.name) == note_name {
                let ow = decl_str(pool, n.owner);
                if ow.len > 0 { owners.push(ow); }
            }
        }
        for nv in decl_note_vals() {
            if decl_str(pool, nv.type_name) == note_name {
                let ow = decl_str(pool, nv.owner);
                if ow.len > 0 { owners.push(ow); }
            }
        }
        for owner in owners {
            for i in 0..nf {
                if i < locs.len && (locs[i].flags & FN_LOC_STDLIB) != 0 { continue; }
                if decl_str(pool, fns[i].name) == owner { in_sim[i] = true; }
            }
        }
    }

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

pure fn strip_note_quotes(raw: const u8[:]) -> const u8[:] {
    let t = trim(raw);
    return if t.len >= 2 && t[0] == '"' && t[t.len - 1] == '"' { t[1..t.len - 1] } else { t };
}

pure fn is_mutable_shadow_param_ty(ty: const u8[:]) -> bool {
    let t = trim(ty);
    if starts_with(t, "linear ") { return true; }
    if !starts_with(t, "const ") && (ends_with(t, "&") || ends_with(t, "?") || find(t, "&<") >= 0) { return true; }
    if ends_with(t, "[:]") && !starts_with(t, "const ") { return true; }
    return false;
}

// 9. Tier C `@verify::shadow("pure_ref")` differential shadow verification (Stage 34B):
//    Validates that every `@verify::shadow("pure_ref")` target references a unique pure
//    non-extern Goose reference function with identical immutable parameter & return types
//    (rejecting overloaded, generic, void, self-referential, or mutable/linear-param targets),
//    and emits `SHADOW_CHECK` so `--profile checked`, `goose test`, `--debug`, and JIT
//    automatically assert bit-exact parity while `--release` elides to 0 ns overhead.
fn verify_shadow_externs() {
    let pool   = decl_pool();
    let fns    = decl_fns();
    let locs   = decl_fn_locs();
    let params = decl_params();
    let rets   = decl_rets();
    let notes  = decl_notes();
    let nvals  = decl_note_vals();
    let effs   = decl_effects();

    for n in notes {
        if decl_str(pool, n.name) != "verify::shadow" { continue; }
        let owner = decl_str(pool, n.owner);
        var ref_name = strip_note_quotes(decl_str(pool, n.args));
        for nv in nvals {
            if nv.kind == NT_STR && decl_str(pool, nv.name) == "verify::shadow" && decl_str(pool, nv.owner) == owner {
                ref_name = decl_str(pool, nv.sval);
                break;
            }
        }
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
        if (fns[fi].flags & (DECL_GENERIC | DECL_THREAD)) != 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: generic/thread targets are not supported"));
            continue;
        }
        if ref_name.len == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "` requires a non-empty pure reference function name"));
            continue;
        }
        var ri: i64 = -1;
        var r_cnt: i64 = 0;
        for i in 0..fns.len {
            if decl_str(pool, fns[i].name) == ref_name {
                if ri < 0 { ri = i; }
                r_cnt += 1;
            }
        }
        if r_cnt == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: reference function `", ref_name, "` not found"));
            continue;
        }
        if r_cnt > 1 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: reference `", ref_name, "` is overloaded/ambiguous"));
            continue;
        }
        if fi == ri {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "` cannot reference itself"));
            continue;
        }
        if (fns[ri].flags & DECL_GENERIC) != 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: reference `", ref_name, "` must not be generic"));
            continue;
        }
        if (fns[ri].flags & DECL_EXTERN) != 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: reference `", ref_name, "` must not be extern"));
            continue;
        }
        var ref_impure = (fns[ri].flags & DECL_PURE) == 0;
        for ef in effs {
            if ef.fn_ == ri && ef.kind != EFFECT_PURE {
                ref_impure = true;
                break;
            }
        }
        if ref_impure {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: reference `", ref_name, "` must be a pure Goose fn"));
            continue;
        }
        var fp: i64[>..] = [];
        var rp: i64[>..] = [];
        for pi in 0..params.len {
            if params[pi].fn_ == fi { fp.push(pi); }
            if params[pi].fn_ == ri { rp.push(pi); }
        }
        if fp.len != rp.len {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: parameter count mismatch with `", ref_name, "`"));
            continue;
        }
        var sig_ok = true;
        for k in 0..fp.len {
            let fty = trim(decl_str(pool, params[fp[k]].ty));
            let rty = trim(decl_str(pool, params[rp[k]].ty));
            if fty.len == 0 || rty.len == 0 {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: untyped parameter ", k, " is not supported"));
                sig_ok = false;
                break;
            }
            if params[fp[k]].isvar != 0 || params[rp[k]].isvar != 0 ||
               is_mutable_shadow_param_ty(fty) || is_mutable_shadow_param_ty(rty) {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: mutable/linear parameter ", k, " (`", fty, "`) is not supported"));
                sig_ok = false;
                break;
            }
            if fty != rty {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: parameter ", k, " type mismatch with `", ref_name, "`"));
                sig_ok = false;
                break;
            }
        }
        if !sig_ok { continue; }
        var fr: i64[>..] = [];
        var rr: i64[>..] = [];
        for rix in 0..rets.len {
            if rets[rix].fn_ == fi { fr.push(rix); }
            if rets[rix].fn_ == ri { rr.push(rix); }
        }
        if fr.len == 0 {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: target must return at least one value"));
            continue;
        }
        if fr.len != rr.len {
            check_error(ffile, fline, str("@verify::shadow on `", owner, "`: return count mismatch with `", ref_name, "`"));
            continue;
        }
        for k in 0..fr.len {
            let frty = trim(decl_str(pool, rets[fr[k]].ty));
            let rrty = trim(decl_str(pool, rets[rr[k]].ty));
            if starts_with(frty, "linear ") || starts_with(rrty, "linear ") {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: linear return ", k, " (`", frty, "`) is not supported"));
                sig_ok = false;
                break;
            }
            if frty != rrty {
                check_error(ffile, fline, str("@verify::shadow on `", owner, "`: return ", k, " type mismatch with `", ref_name, "`"));
                sig_ok = false;
                break;
            }
        }
        if !sig_ok { continue; }
        ct_shadow_check(owner, ref_name);
    }
}
