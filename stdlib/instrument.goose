// Pure-Goose Stage 3 instrumentation plugins (`stdlib/instrument.goose`) built on
// Stage 1 flat SoA reflection tables (`decl_fns`, `decl_notes`, `decl_fn_locs`) and
// Stage 3 bounded pre-Optimizer hooks (`ct_insert_before`, `ct_wrap_fn`, `ct_register_mutant`).
//
// Usage inside `#check #run`:
//   #import instrument;
//   #check #run instrument::trace_noted("trace");
//   #check #run instrument::fn_coverage("cov_hits");
//   #check #run instrument::domain_mutant("apply_fee", "m1", "active_mutant == 1", "return amount;");

namespace instrument;

import comptime;

fn has_fn(name: const u8[:]) -> bool {
    let pool = decl_pool();
    let fns = decl_fns();
    for f in fns {
        if decl_str(pool, f.name) == name { return true; }
    }
    return false;
}

// Wraps every non-stdlib, instrumentable function carrying `@<note_name>` (e.g. `@trace`)
// with entry/exit trace logging via `ct_wrap_fn`.
fn trace_noted(note_name: const u8[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let notes = decl_notes();
    for n in notes {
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
        var enter_s: u8[>..] = [];
        var exit_s:  u8[>..] = [];
        format(enter_s, "print(\"[trace] enter ", owner, "\");");
        format(exit_s, "print(\"[trace] exit ", owner, "\");");
        ct_wrap_fn(owner, enter_s, exit_s);
    }
}

// Instruments every non-stdlib, non-extern, non-`main` function with a line/function
// hit counter incrementing `<counter_var> += 1;` at function entry.
fn fn_coverage(counter_var: const u8[:]) {
    let pool = decl_pool();
    let fns = decl_fns();
    let locs = decl_fn_locs();
    for loc in locs {
        if (loc.flags & FN_LOC_STDLIB) != 0 || (loc.flags & FN_LOC_EXTERN) != 0 { continue; }
        if loc.fn_ < 0 || loc.fn_ >= fns.len { continue; }
        let fn_row = fns[loc.fn_];
        if (fn_row.flags & (DECL_EXTERN | DECL_PURE | DECL_GENERIC | DECL_THREAD)) != 0 { continue; }
        let nm = decl_str(pool, fn_row.name);
        if nm == "main" { continue; }
        var stmt: u8[>..] = [];
        format(stmt, counter_var, " += 1;");
        ct_insert_before(nm, stmt);
    }
}

// Injects a guarded V2-V4 domain mutant branch at the entry of `fn_name`.
// `guard_expr` can be any Goose boolean expression (e.g. `env("GOOSE_MUTANT") == "m1"`,
// `active_mutant == 1`, or a `sim::fault_active(...)` check).
fn domain_mutant(fn_name: const u8[:], mutant_id: const u8[:], guard_expr: const u8[:], mutant_stmt: const u8[:]) {
    if !has_fn(fn_name) {
        var msg: u8[>..] = [];
        format(msg, "instrument::domain_mutant: unknown function `", fn_name, "`");
        check_error("<instrument>", 1, msg);
        return;
    }
    ct_register_mutant(fn_name, mutant_id, guard_expr, mutant_stmt);
}
