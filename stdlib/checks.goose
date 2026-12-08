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

pure fn path_eq_byte(a: u8, b: u8) -> bool {
    let na = if a == '\\' { '/' } else { a };
    let nb = if b == '\\' { '/' } else { b };
    return na == nb;
}

pure fn path_contains(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        var ok = true;
        var j: i64 = 0;
        while j < needle.len {
            if !path_eq_byte(hay[i + j], needle[j]) { ok = false; break; }
            j += 1;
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
            var msg: u8[>..] = [];
            format(msg, "@must_use return value of `", decl_str(pool, fns[e.callee].name), "` is discarded");
            check_error(decl_str(pool, e.file), e.line, msg);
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
        var msg: u8[>..] = [];
        format(msg, "forbidden effect (", decl_str(pool, ef.detail), ") in `",
               decl_str(pool, fns[ef.fn_].name), "` under module filter `", file_substr, "`");
        check_error(decl_str(pool, ef.file), ef.line, msg);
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

fn api_diff(baseline: const u8[:]) {
    var current: u8[>..] = [];
    format_api_snapshot(current);
    var pos: i64 = 0;
    while pos < baseline.len {
        var eol = pos;
        while eol < baseline.len && baseline[eol] != '\n' { eol += 1; }
        var end = eol;
        if end > pos && baseline[end - 1] == '\r' { end -= 1; }
        if end > pos {
            let line = baseline[pos..end];
            var found = false;
            var cpos: i64 = 0;
            while cpos < current.len {
                var ceol = cpos;
                while ceol < current.len && current[ceol] != '\n' { ceol += 1; }
                if current[cpos..ceol] == line { found = true; break; }
                cpos = if ceol < current.len { ceol + 1 } else { ceol };
            }
            if !found {
                var msg: u8[>..] = [];
                format(msg, "breaking API change: missing or modified signature `", line, "`");
                check_error("<api-diff>", 1, msg);
            }
        }
        pos = if eol < baseline.len { eol + 1 } else { eol };
    }
}

pure fn starts_with(s: const u8[:], pfx: const u8[:]) -> bool {
    return s.len >= pfx.len && s[..pfx.len] == pfx;
}

pure fn ends_with(s: const u8[:], sfx: const u8[:]) -> bool {
    return s.len >= sfx.len && s[s.len - sfx.len..] == sfx;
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
            var msg: u8[>..] = [];
            format(msg, "@must_use return value of bounded `", op, "` is discarded");
            check_error(decl_str(pool, locs[bn.fn_].file), bn.line, msg);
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
            var msg: u8[>..] = [];
            format(msg, "mput sends `", ty, "` which no function receives via mget<", ty, "> or mpoll<", ty, ">");
            check_error(decl_str(pool, locs[bn.fn_].file), bn.line, msg);
        }
    }
}

pure fn base_name(s: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var i: i64 = 0;
    while i + 1 < s.len {
        if s[i] == ':' && s[i + 1] == ':' { start = i + 2; i += 2; continue; }
        i += 1;
    }
    return s[start..];
}

// 6. Event-loop handler non-blocking lint: rejects blocking I/O / sleep calls inside
//    functions whose unqualified name starts with `handler_prefix` (e.g. "handle_").
fn forbid_blocking_in_handlers(handler_prefix: const u8[:]) {
    let pool = decl_pool();
    let locs = decl_fn_locs();
    let fns = decl_fns();
    let edges = decl_call_edges();
    for e in edges {
        if e.caller < 0 || e.caller >= locs.len || e.caller >= fns.len { continue; }
        if (locs[e.caller].flags & FN_LOC_STDLIB) != 0 { continue; }
        let caller_full = decl_str(pool, fns[e.caller].name);
        if !starts_with(base_name(caller_full), handler_prefix) { continue; }
        if e.callee < 0 || e.callee >= fns.len { continue; }
        let callee = base_name(decl_str(pool, fns[e.callee].name));
        if callee == "sleep_ms" || callee == "exec_raw" || callee == "read_file"
           || callee == "write_file" || callee == "thread_wait" {
            var msg: u8[>..] = [];
            format(msg, "non-blocking handler `", caller_full, "` must not call blocking `", callee, "`");
            check_error(decl_str(pool, locs[e.caller].file), e.line, msg);
        }
    }
}
