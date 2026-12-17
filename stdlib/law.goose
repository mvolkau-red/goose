// Stage 38A: Unified `@law` Dispatcher (Axiom A2, 0 C++ LOC).
// Routes decidable multi-function algebraic laws to Z3 first (emitting contract-verified
// proof obligations checked by `--verdict` / `--contracts=prove`), fails closed on malformed
// or unsupported `@law::*` annotations, and provides an exact O(log N) overflow-free binary-search
// shrinker (`law::shrink_i64`) for runtime property-test fallbacks.
//
// Supported typed declaration annotations (`import law;` + `#import law;`, call once in root module):
//   @law::idempotent              on `fn f(x: T) -> T`       -> `f(f(x)) == f(x)`
//   @law::roundtrip("decode_fn")  on `fn encode(x: T) -> U`  -> `decode_fn(encode(x)) == x`
//   @law::equiv("ref_fn")         on `fn fast(x: T) -> U`    -> `fast(x) == ref_fn(x)`
//   @law::conservation("meas")    on `fn step(x: T) -> T`    -> `meas(step(x)) == meas(x)`
//   @law::commutative             on `fn op(a: T, b: T) -> T`-> `op(a, b) == op(b, a)`
//   @law::associative             on `fn op(a: T, b: T) -> T`-> `op(op(a, b), c) == op(a, op(b, c))`
//
// Usage:
//   import law;
//   #import law;
//   #insert #run law::emit_proofs();

import std;
import comptime;

namespace law;

struct LawSpec {
    kind:   const u8[:] = "",
    target: const u8[:] = "",
}

const idempotent  = LawSpec { kind: "idempotent" };
const commutative = LawSpec { kind: "commutative" };
const associative = LawSpec { kind: "associative" };
pure fn roundtrip(target: const u8[:]) -> LawSpec { return LawSpec { kind: "roundtrip", target: target }; }
pure fn equiv(target: const u8[:]) -> LawSpec { return LawSpec { kind: "equiv", target: target }; }
pure fn conservation(target: const u8[:]) -> LawSpec { return LawSpec { kind: "conservation", target: target }; }

pure fn is_z3_scalar_ty(ty: const u8[:]) -> bool {
    return ty == "i8" || ty == "i16" || ty == "i32" || ty == "i64" ||
           ty == "u8" || ty == "u16" || ty == "u32" || ty == "u64" ||
           ty == "bool";
}

fn sanitize_ident(s: const u8[:], out: u8[>..]&) {
    for c in s {
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        out.push(if ok { c } else { '_' });
    }
}

// Exact O(log N) overflow-free binary-search shrinker toward 0 (handles `INT64_MIN` & all signed i64).
// Assumes `F(init_bad) == false`; returns the smallest-magnitude counterexample found in `<= 64` steps.
fn shrink_i64<F>(init_bad: i64) -> i64 {
    if init_bad == 0 || !F(0) { return 0; }
    var good: i64 = 0;
    var bad: i64 = init_bad;
    for _ in 0..96 {
        let diff = bad - good; // safe: `good` is 0 or same sign as `bad`, `|good| < |bad|`
        if diff == 1 || diff == -1 { break; }
        let mid = good + diff / 2;
        if mid == good || mid == bad { break; }
        if !F(mid) { bad = mid; } else { good = mid; }
    }
    return bad;
}

// Emits Z3-decidable proof functions (`export fn law_z3_<idx>_<fn>`) via `#insert #run law::emit_proofs();`.
// Fails closed at compile time if any `@law::*` annotation is malformed, has wrong arity, or uses unsupported types.
fn emit_proofs() {
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    let rets = decl_rets();
    let clauses = decl_clauses();
    let nvals = decl_note_vals();
    let nflds = decl_note_fields();

    var code: u8[>..] = [];
    var z3_count: i64 = 0;

    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn != "law::LawSpec" && tn != "LawSpec" { continue; }
        let kind = note_field_str(pool, nflds, nv, "kind", "");
        let arg = note_field_str(pool, nflds, nv, "target", "");
        let owner = decl_str(pool, nv.owner);

        var fidx: i64 = -1;
        for fi in 0..fns.len {
            if decl_str(pool, fns[fi].name) == owner { fidx = fi; break; }
        }
        if fidx < 0 {
            fail(str("@law::", kind, " attached to unknown function `", owner, "`"), "<law>", 1);
        }

        var p_names: (const u8[:])[>..] = [];
        var p_tys: (const u8[:])[>..] = [];
        for p in params {
            if p.fn_ == fidx {
                p_names.push(decl_str(pool, p.name));
                p_tys.push(decl_str(pool, p.ty));
            }
        }
        var r_tys: (const u8[:])[>..] = [];
        for r in rets {
            if r.fn_ == fidx { r_tys.push(decl_str(pool, r.ty)); }
        }
        if r_tys.len != 1 {
            fail(str("@law::", kind, " on `", owner, "` requires exactly 1 return value"), "<law>", 1);
        }

        var all_z3 = is_z3_scalar_ty(r_tys[0]);
        for pt in p_tys { if !is_z3_scalar_ty(pt) { all_z3 = false; } }
        if !all_z3 {
            fail(str("@law::", kind, " on `", owner, "` uses non-scalar types not yet supported by Z3 law dispatch"), "<law>", 1);
        }

        // Collect owner's `requires` clauses to forward onto unary/binary harnesses using matching parameter names.
        var req_s: u8[>..] = [];
        for c in clauses {
            if c.fn_ == fidx && c.ensures == CLAUSE_REQUIRES {
                format(req_s, " requires ", decl_str(pool, c.text));
            }
        }

        var safe_nm: u8[>..] = [];
        sanitize_ident(owner, safe_nm);
        let rty = r_tys[0];

        if kind == "idempotent" {
            if p_tys.len != 1 || p_tys[0] != rty {
                fail(str("@law::idempotent on `", owner, "` requires signature fn(T) -> T"), "<law>", 1);
            }
            let pn = p_names[0];
            format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ")", req_s[..],
                   " -> bool ensures result { return ", owner, "(", owner, "(", pn, ")) == ", owner, "(", pn, "); }\n");
            z3_count += 1;
        } else if kind == "roundtrip" {
            if p_tys.len != 1 || arg.len == 0 {
                fail(str("@law::roundtrip on `", owner, "` requires 1 parameter and non-empty decode target"), "<law>", 1);
            }
            let pn = p_names[0];
            format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ")", req_s[..],
                   " -> bool ensures result { return ", arg, "(", owner, "(", pn, ")) == ", pn, "; }\n");
            z3_count += 1;
        } else if kind == "equiv" {
            if p_tys.len < 1 || p_tys.len > 2 || arg.len == 0 {
                fail(str("@law::equiv on `", owner, "` requires 1-2 parameters and non-empty reference target"), "<law>", 1);
            }
            if p_tys.len == 1 {
                let pn = p_names[0];
                format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ")", req_s[..],
                       " -> bool ensures result { return ", owner, "(", pn, ") == ", arg, "(", pn, "); }\n");
            } else {
                let p0 = p_names[0];
                let p1 = p_names[1];
                format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1], ")", req_s[..],
                       " -> bool ensures result { return ", owner, "(", p0, ", ", p1, ") == ", arg, "(", p0, ", ", p1, "); }\n");
            }
            z3_count += 1;
        } else if kind == "conservation" {
            if p_tys.len != 1 || p_tys[0] != rty || arg.len == 0 {
                fail(str("@law::conservation on `", owner, "` requires fn(T) -> T and non-empty measure target"), "<law>", 1);
            }
            let pn = p_names[0];
            format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ")", req_s[..],
                   " -> bool ensures result { return ", arg, "(", owner, "(", pn, ")) == ", arg, "(", pn, "); }\n");
            z3_count += 1;
        } else if kind == "commutative" {
            if p_tys.len != 2 || p_tys[0] != p_tys[1] {
                fail(str("@law::commutative on `", owner, "` requires signature fn(T, T) -> U"), "<law>", 1);
            }
            format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[1],
                   ") -> bool ensures result { return ", owner, "(a, b) == ", owner, "(b, a); }\n");
            z3_count += 1;
        } else if kind == "associative" {
            if p_tys.len != 2 || p_tys[0] != p_tys[1] || p_tys[0] != rty {
                fail(str("@law::associative on `", owner, "` requires signature fn(T, T) -> T"), "<law>", 1);
            }
            format(code, "export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0], ", c: ", p_tys[0],
                   ") -> bool ensures result { return ", owner, "(", owner, "(a, b), c) == ", owner, "(a, ", owner, "(b, c)); }\n");
            z3_count += 1;
        } else {
            fail(str("unknown @law kind `", kind, "` on `", owner, "`"), "<law>", 1);
        }
    }

    format(code, "const LAW_Z3_PROOFS: i64 = ", z3_count, ";\n");
    emit(code[..]);
}
