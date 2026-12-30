// Stage 38A: Unified `@law` Dispatcher (Axiom A2, 0 C++ LOC).
// Routes decidable multi-function algebraic laws to Z3 first (emitting contract-verified
// proof obligations checked by `--verdict` / `--contracts=prove`), fails closed on malformed
// or unsupported `@law::*` annotations, and provides an exact O(log N) overflow-free binary-search
// shrinker (`law::shrink_i64`) for runtime property-test fallbacks.
//
// Supported typed declaration annotations (`import law;` + `#import law;`, call once in root module):
//   @law::idempotent                 on `fn f(x: T) -> T`       -> `f(f(x)) == f(x)`
//                                    or `fn op(a: T, b: T) -> T`-> `op(a, a) == a`
//   @law::roundtrip("decode_fn")     on `fn encode(x: T) -> U`  -> `decode_fn(encode(x)) == x`
//   @law::equiv("ref_fn")            on `fn fast(x: T) -> U`    -> `fast(x) == ref_fn(x)`
//   @law::conservation("meas")       on `fn step(x: T) -> T`    -> `meas(step(x)) == meas(x)`
//   @law::commutative                on `fn op(a: T, b: T) -> T`-> `op(a, b) == op(b, a)`
//   @law::associative                on `fn op(a: T, b: T) -> T`-> `op(op(a, b), c) == op(a, op(b, c))`
//   @law::inflationary("leq_fn")     on `fn op(a: T, b: T) -> T`-> `leq_fn(a, op(a, b)) && leq_fn(b, op(a, b))`
//                                    or `fn step(x: T) -> T`    -> `leq_fn(x, step(x))`
//   @law::delta_sound("full","join") on `fn dm(x: T[, a]) -> T` -> `join(x, dm(x[, a])) == full(x[, a])`
//
// Usage:
//   import law;
//   #import law;
//   #insert #run law::emit_proofs();

import std;
import comptime;
import app;

namespace law;

pure fn p() -> app::Plugin {
    return app::Plugin { name: "law", import_mod: "law", produce_call: "law::emit_proofs()" };
}

struct LawSpec {
    kind:    const u8[:] = "",
    target:  const u8[:] = "",
    target2: const u8[:] = "",
}

const idempotent       = LawSpec { kind: "idempotent" };
const commutative      = LawSpec { kind: "commutative" };
const associative      = LawSpec { kind: "associative" };
const order_preserving = LawSpec { kind: "order_preserving" };
pure fn roundtrip(target: const u8[:]) -> LawSpec { return LawSpec { kind: "roundtrip", target: target }; }
pure fn non_malleable(target: const u8[:]) -> LawSpec { return LawSpec { kind: "non_malleable", target: target }; }
pure fn equiv(target: const u8[:]) -> LawSpec { return LawSpec { kind: "equiv", target: target }; }
pure fn conservation(target: const u8[:]) -> LawSpec { return LawSpec { kind: "conservation", target: target }; }
pure fn inflationary(leq_fn: const u8[:]) -> LawSpec { return LawSpec { kind: "inflationary", target: leq_fn }; }
pure fn delta_sound(mut_full: const u8[:], join_fn: const u8[:]) -> LawSpec {
    return LawSpec { kind: "delta_sound", target: mut_full, target2: join_fn };
}

pure fn is_z3_scalar_ty(ty: const u8[:]) -> bool {
    return ty == "i8" || ty == "i16" || ty == "i32" || ty == "i64" ||
           ty == "u8" || ty == "u16" || ty == "u32" || ty == "u64" ||
           ty == "bool" || ty == "U128";
}

// Track 39B-F*: Boundary generators for 128-bit unsigned arithmetic property tests.
const U128_BOUNDARIES: U128[6] = [
    U128 { lo: 0, hi: 0 }, U128 { lo: 1, hi: 0 }, U128 { lo: 0xFFFFFFFFFFFFFFFF, hi: 0 },
    U128 { lo: 0, hi: 1 }, U128 { lo: 0xFFFFFFFFFFFFFFFE, hi: 0xFFFFFFFFFFFFFFFF },
    U128 { lo: 0xFFFFFFFFFFFFFFFF, hi: 0xFFFFFFFFFFFFFFFF },
];

pure fn is_valid_qident(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var seg_start: i64 = 0;
    var i: i64 = 0;
    while i <= s.len {
        if i == s.len || (i + 1 < s.len && s[i] == ':' && s[i + 1] == ':') {
            if !ct_is_valid_ident(s[seg_start..i]) { return false; }
            if i == s.len { return true; }
            i += 2;
            seg_start = i;
        } else {
            i += 1;
        }
    }
    return false;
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

// Emits Z3-decidable proof functions (`@verify_only export fn law_z3_<idx>_<fn>`) via `#insert #run law::emit_proofs();`.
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
        let arg2 = note_field_str(pool, nflds, nv, "target2", "");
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

        // Collect owner's `requires` clauses both as clause text (`req_s`) and as a boolean guard (`req_cond`).
        var req_s: u8[>..] = [];
        var req_cond: u8[>..] = [];
        for c in clauses {
            if c.fn_ == fidx && c.ensures == CLAUSE_REQUIRES {
                let ct = decl_str(pool, c.text);
                format(req_s, " requires ", ct);
                if req_cond.len > 0 { req_cond.append(" && "); }
                format(req_cond, "(", ct, ")");
            }
        }

        var safe_nm: u8[>..] = [];
        sanitize_ident(owner, safe_nm);
        let rty = r_tys[0];

        if kind == "idempotent" {
            if p_tys.len == 1 && p_tys[0] == rty {
                let pn = p_names[0];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                       " ensures result { return ", owner, "(", owner, "(", pn, ")) == ", owner, "(", pn, "); }\n");
                z3_count += 1;
            } else if p_tys.len == 2 && p_tys[0] == p_tys[1] && p_tys[0] == rty {
                if req_s.len > 0 {
                    let p0 = p_names[0];
                    let p1 = p_names[1];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                           ") -> bool requires ", p0, " == ", p1, req_s[..],
                           " ensures result { return ", owner, "(", p0, ", ", p1, ") == ", p0, "; }\n");
                } else {
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0],
                           ") -> bool ensures result { return ", owner, "(a, a) == a; }\n");
                }
                z3_count += 1;
            } else {
                fail(str("@law::idempotent on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), "<law>", 1);
            }
        } else if kind == "roundtrip" {
            if p_tys.len != 1 || !is_valid_qident(arg) {
                fail(str("@law::roundtrip on `", owner, "` requires 1 parameter and valid decode identifier"), "<law>", 1);
            }
            let pn = p_names[0];
            format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                   " ensures result { return ", arg, "(", owner, "(", pn, ")) == ", pn, "; }\n");
            z3_count += 1;
        } else if kind == "non_malleable" {
            if p_tys.len != 1 || !is_valid_qident(arg) {
                fail(str("@law::non_malleable on `", owner, "` requires 1 parameter and valid decode identifier"), "<law>", 1);
            }
            var dec_idx: i64 = -1;
            for fi in 0..fns.len {
                if decl_str(pool, fns[fi].name) == arg { dec_idx = fi; break; }
            }
            if dec_idx < 0 {
                fail(str("@law::non_malleable on `", owner, "` could not find decode function `", arg, "`"), "<law>", 1);
            }
            var dec_rets: i64 = 0;
            var dec_ret0_scalar = false;
            for r in rets {
                if r.fn_ == dec_idx {
                    if dec_rets == 0 && is_z3_scalar_ty(decl_str(pool, r.ty)) { dec_ret0_scalar = true; }
                    dec_rets += 1;
                }
            }
            if dec_rets != 1 {
                fail(str("@law::non_malleable on `", owner, "` decoder `", arg,
                         "` must return T (total) or a fallible POD struct { val: T, ok: bool }"), "<law>", 1);
            }
            let pn = p_names[0];
            var guard_s: u8[>..] = [];
            if req_cond.len > 0 { format(guard_s, "if !(", req_cond[..], ") { return true; } "); }
            if dec_ret0_scalar {
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(raw: ", rty,
                       ") -> bool ensures result { return ", owner, "(", arg, "(raw)) == raw; }\n");
                z3_count += 1;
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "_rt(", pn, ": ", p_tys[0],
                       ") -> bool ensures result { ", guard_s[..], "return ", arg, "(", owner, "(", pn, ")) == ", pn, "; }\n");
                z3_count += 1;
            } else {
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(raw: ", rty,
                       ") -> bool ensures result { let d = ", arg, "(raw); if d.ok { return ", owner,
                       "(d.val) == raw; } return true; }\n");
                z3_count += 1;
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "_rt(", pn, ": ", p_tys[0],
                       ") -> bool ensures result { ", guard_s[..], "let d = ", arg, "(", owner, "(", pn,
                       ")); return d.ok && d.val == ", pn, "; }\n");
                z3_count += 1;
            }
        } else if kind == "equiv" {
            if p_tys.len < 1 || p_tys.len > 2 || !is_valid_qident(arg) {
                fail(str("@law::equiv on `", owner, "` requires 1-2 parameters and valid reference identifier"), "<law>", 1);
            }
            if p_tys.len == 1 {
                let pn = p_names[0];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                       " ensures result { return ", owner, "(", pn, ") == ", arg, "(", pn, "); }\n");
            } else {
                let p0 = p_names[0];
                let p1 = p_names[1];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1], ") -> bool", req_s[..],
                       " ensures result { return ", owner, "(", p0, ", ", p1, ") == ", arg, "(", p0, ", ", p1, "); }\n");
            }
            z3_count += 1;
        } else if kind == "conservation" {
            if p_tys.len != 1 || p_tys[0] != rty || !is_valid_qident(arg) {
                fail(str("@law::conservation on `", owner, "` requires fn(T) -> T and valid measure identifier"), "<law>", 1);
            }
            let pn = p_names[0];
            format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                   " ensures result { return ", arg, "(", owner, "(", pn, ")) == ", arg, "(", pn, "); }\n");
            z3_count += 1;
        } else if kind == "commutative" {
            if p_tys.len != 2 || p_tys[0] != p_tys[1] || req_s.len > 0 {
                fail(str("@law::commutative on `", owner, "` requires total fn(T, T) -> U without requires clauses"), "<law>", 1);
            }
            format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[1],
                   ") -> bool ensures result { return ", owner, "(a, b) == ", owner, "(b, a); }\n");
            z3_count += 1;
        } else if kind == "associative" {
            if p_tys.len != 2 || p_tys[0] != p_tys[1] || p_tys[0] != rty || req_s.len > 0 {
                fail(str("@law::associative on `", owner, "` requires total fn(T, T) -> T without requires clauses"), "<law>", 1);
            }
            format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0], ", c: ", p_tys[0],
                   ") -> bool ensures result { return ", owner, "(", owner, "(a, b), c) == ", owner, "(a, ", owner, "(b, c)); }\n");
            z3_count += 1;
        } else if kind == "inflationary" {
            if !is_valid_qident(arg) {
                fail(str("@law::inflationary on `", owner, "` requires valid `leq` identifier"), "<law>", 1);
            }
            if p_tys.len == 2 && p_tys[0] == p_tys[1] && p_tys[0] == rty {
                let p0 = p_names[0];
                let p1 = p_names[1];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                       ") -> bool", req_s[..], " ensures result { let __law_j = ", owner, "(", p0, ", ", p1,
                       "); return ", arg, "(", p0, ", __law_j) && ", arg, "(", p1, ", __law_j); }\n");
                z3_count += 1;
            } else if p_tys.len == 1 && p_tys[0] == rty {
                let pn = p_names[0];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                       " ensures result { return ", arg, "(", pn, ", ", owner, "(", pn, ")); }\n");
                z3_count += 1;
            } else {
                fail(str("@law::inflationary on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), "<law>", 1);
            }
        } else if kind == "delta_sound" {
            if !is_valid_qident(arg) || !is_valid_qident(arg2) || p_tys.len < 1 || p_tys.len > 2 || p_tys[0] != rty {
                fail(str("@law::delta_sound on `", owner, "` requires fn(T[, A]) -> T and valid (mut_full, join) identifiers"), "<law>", 1);
            }
            if p_tys.len == 1 {
                let pn = p_names[0];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0], ") -> bool", req_s[..],
                       " ensures result { return ", arg2, "(", pn, ", ", owner, "(", pn, ")) == ", arg, "(", pn, "); }\n");
            } else {
                let p0 = p_names[0];
                let p1 = p_names[1];
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                       ") -> bool", req_s[..], " ensures result { return ", arg2, "(", p0, ", ", owner, "(", p0, ", ", p1,
                       ")) == ", arg, "(", p0, ", ", p1, "); }\n");
            }
            z3_count += 1;
        } else if kind == "order_preserving" {
            let ok_int_p = p_tys.len == 1 && (p_tys[0] == "i8" || p_tys[0] == "i16" || p_tys[0] == "i32" || p_tys[0] == "i64" ||
                                              p_tys[0] == "u8" || p_tys[0] == "u16" || p_tys[0] == "u32" || p_tys[0] == "u64");
            let ok_int_r = rty == "i8" || rty == "i16" || rty == "i32" || rty == "i64" ||
                           rty == "u8" || rty == "u16" || rty == "u32" || rty == "u64";
            if !ok_int_p || !ok_int_r || req_cond.len > 0 {
                fail(str("@law::order_preserving on `", owner, "` requires total fn(Int) -> Int without `requires`"), "<law>", 1);
            }
            format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0],
                   ") -> bool ensures result { return (a < b) == (", owner, "(a) < ", owner, "(b)); }\n");
            z3_count += 1;
        } else {
            fail(str("unknown @law kind `", kind, "` on `", owner, "`"), "<law>", 1);
        }
    }

    format(code, "const LAW_Z3_PROOFS: i64 = ", z3_count, ";\n");
    emit(code[..]);
}

// Track 39B-F*: EverParse-style runtime canonical non-malleability fuzzer for byte codecs.
// Given a valid encoded byte buffer `canon`, verifies:
//   1. `decode_reencode(canon, reenc)` succeeds and `reenc == canon` (canonical roundtrip).
//   2. For every 1-bit flip across `canon` (capped at `max_flips` deterministic bit positions)
//      and trailing-byte extensions, either decoding rejects it (`ok == false`) OR re-encoding
//      reproduces the exact mutated bytes (`reenc == mut_buf`, i.e. 0 non-canonical aliases!).
fn check_non_malleable_bytes<F: fn(const u8[:], u8[>..]&) -> bool>(canon: const u8[:], max_flips: i64 = 128) -> bool {
    var reenc: u8[>..] = [];
    if !F(canon, reenc) || reenc[..] != canon { return false; }
    var mut_buf: u8[>..] = [];
    mut_buf.append(canon);
    let total_bits = canon.len * 8;
    let step = if max_flips > 0 && total_bits > max_flips { (total_bits + max_flips - 1) / max_flips } else { 1 };
    var bit: i64 = 0;
    while bit < total_bits {
        let byte_i = bit >> 3;
        let mask: u8 = (1 as u8) << ((bit & 7) as! u8);
        mut_buf[byte_i] ^= mask;
        reenc.clear();
        if F(mut_buf[..], reenc) && reenc[..] != mut_buf[..] {
            return false;
        }
        mut_buf[byte_i] ^= mask;
        bit += step;
    }
    // Trailing junk byte must either be rejected or preserved canonically.
    mut_buf.push(0xA5);
    reenc.clear();
    if F(mut_buf[..], reenc) && reenc[..] != mut_buf[..] {
        return false;
    }
    return true;
}

// Track 39B-F*: HACL*/EverParse streaming-vs-oneshot chunk-boundary parity checker.
// Runs `F(input, chunk_plan, out)` across fixed adversarial chunk sizes `[0, 1, 63, 64, 65, 1024, 1025]`
// plus deterministic pseudo-random cut schedules and checks exact byte equality against `expected`.
fn check_streaming_parity<F: fn(const u8[:], const i64[:], u8[>..]&) -> bool>(input: const u8[:], expected: const u8[:], seed: u64 = 0x9E3779B97F4A7C15) -> bool {
    let fixed_sizes: i64[7] = [0, 1, 63, 64, 65, 1024, 1025];
    var cuts: i64[>..] = [];
    var out: u8[>..] = [];
    for cs in fixed_sizes {
        cuts.clear();
        if cs == 0 {
            cuts.push(0);
            if input.len > 0 { cuts.push(input.len); }
        } else {
            var pos: i64 = 0;
            while pos < input.len {
                let take = if pos + cs <= input.len { cs } else { input.len - pos };
                cuts.push(take);
                pos += take;
            }
            if cuts.len == 0 { cuts.push(0); }
        }
        out.clear();
        if !F(input, cuts[..], out) || out[..] != expected { return false; }
    }
    // 8 deterministic pseudo-random cut schedules (including 0-length chunks).
    var rng: u64 = if seed != 0 { seed } else { 0x9E3779B97F4A7C15 };
    for _ in 0..8 {
        cuts.clear();
        var pos: i64 = 0;
        while pos < input.len {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let raw_take = (rng % 131) as i64;
            let take = if pos + raw_take <= input.len { raw_take } else { input.len - pos };
            cuts.push(take);
            pos += take;
        }
        if cuts.len == 0 { cuts.push(0); }
        out.clear();
        if !F(input, cuts[..], out) || out[..] != expected { return false; }
    }
    return true;
}

// Stage 43E (`CP-140a`): Coq-by-Reflection Exhaustive Finite-Domain Proof Kit (0 TCB!).
// Evaluates a pure property over 100% of a finite domain (`256` u8s, `65,536` u16s, or `65,536` u8 pairs)
// in `<2 ms`, returning `(true, -1)` on total proof or `(false, counterexample)` on the first failure.
fn check_all_u8<F>(label: const u8[:] = "") -> bool, i64 {
    let _ = label;
    for i in 0..256 {
        if !F(i as! u8) { return false, i; }
    }
    return true, -1;
}

fn check_all_u16<F>(label: const u8[:] = "") -> bool, i64 {
    let _ = label;
    for i in 0..65536 {
        if !F(i as! u16) { return false, i; }
    }
    return true, -1;
}

fn check_all_u8_pair<F>(label: const u8[:] = "") -> bool, i64 {
    let _ = label;
    for a in 0..256 {
        for b in 0..256 {
            if !F(a as! u8, b as! u8) { return false, (a << 8) | b; }
        }
    }
    return true, -1;
}

fn prove_all_u8<F>(label: const u8[:]) {
    let ok, cex = check_all_u8(label) { x => F(x) };
    if !ok { check_error("<law>", 1, str("law::prove_all_u8 `", label, "` failed at x=", cex)); }
}

fn prove_all_u16<F>(label: const u8[:]) {
    let ok, cex = check_all_u16(label) { x => F(x) };
    if !ok { check_error("<law>", 1, str("law::prove_all_u16 `", label, "` failed at x=", cex)); }
}

fn prove_all_u8_pair<F>(label: const u8[:]) {
    let ok, cex = check_all_u8_pair(label) { a, b => F(a, b) };
    if !ok {
        check_error("<law>", 1, str("law::prove_all_u8_pair `", label, "` failed at a=", cex >> 8, ", b=", cex & 255));
    }
}

// `53C-SEC-VERIFY` (WireLab): Streaming Chunk-Split Equivalence & Prefix-Monotonicity Law.
// Verifies that a streaming parser/decoder `F(input, cuts, out) -> bool` yields the EXACT same
// accept/reject verdict and canonical byte output across:
//   - whole-buffer 1-shot `[n]`
//   - 1-byte trickle `[1, 1, ..., 1]`
//   - 2-way splits `[k, n - k]` across head/tail boundaries
//   - 3-way splits + zero-length interleaved chunks
//   - 8 deterministic pseudo-random chunk schedules
// When `expect_fail == false && check_prefix_mono == true`, also checks strict truncated prefixes
// never panic and any accepted prefix output is a byte prefix of the whole-buffer canonical output.
fn check_chunk_split_equiv<F: fn(const u8[:], const i64[:], u8[>..]&) -> bool>(
    input: const u8[:], expect_fail: bool = false, check_prefix_mono: bool = true,
    seed: u64 = 0x53C0FFEE12345678
) -> bool {
    let n = input.len;
    var cuts: i64[>..] = [];
    var base_out: u8[>..] = [];
    var out: u8[>..] = [];

    // 1. Whole-buffer 1-shot baseline
    cuts.push(n);
    let ok_base = F(input, cuts[..], base_out);
    if expect_fail {
        if ok_base { return false; }
    } else {
        if !ok_base { return false; }
    }

    // 2. 1-byte trickle (capped at 4096 chunks so huge inputs stay fast)
    if n > 0 && n <= 4096 {
        cuts.clear();
        for _ in 0..n { cuts.push(1); }
        out.clear();
        let ok1 = F(input, cuts[..], out);
        if ok1 != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
    }

    // 3. Exhaustive 2-way splits over head (1..min(n, 64)) and tail (max(64, n-16)..n)
    let head_lim = if n < 64 { n } else { 64 };
    for k in 1..head_lim {
        cuts.clear();
        cuts.push(k);
        cuts.push(n - k);
        out.clear();
        let ok2 = F(input, cuts[..], out);
        if ok2 != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
    }
    if n > 64 {
        let tail_start = if n - 16 > 64 { n - 16 } else { 64 };
        for k in tail_start..n {
            cuts.clear();
            cuts.push(k);
            cuts.push(n - k);
            out.clear();
            let ok2 = F(input, cuts[..], out);
            if ok2 != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
        }
    }

    // 4. 3-way adversarial splits + zero-length interleaved chunks
    if n >= 3 {
        let tri_a: i64[5] = [1, 2, 3, 7, 9];
        let tri_b: i64[5] = [1, 2, 5, 13, 1];
        for idx in 0..5 {
            let a = tri_a[idx];
            let b = tri_b[idx];
            if a + b < n {
                cuts.clear();
                cuts.push(0);
                cuts.push(a);
                cuts.push(0);
                cuts.push(b);
                cuts.push(n - a - b);
                cuts.push(0);
                out.clear();
                let ok3 = F(input, cuts[..], out);
                if ok3 != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
            }
        }
    }

    // 5. 8 deterministic pseudo-random chunk schedules (incl. 0-byte chunks)
    var rng: u64 = if seed != 0 { seed } else { 0x53C0FFEE12345678 };
    for _ in 0..8 {
        cuts.clear();
        var pos: i64 = 0;
        while pos < n {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let raw_take = (rng % 29) as i64;
            let take = if pos + raw_take <= n { raw_take } else { n - pos };
            cuts.push(take);
            pos += take;
        }
        if cuts.len == 0 { cuts.push(0); }
        out.clear();
        let okr = F(input, cuts[..], out);
        if okr != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
    }

    // 6. Strict truncated-prefix monotonicity (never crash; if accepted, output is a prefix of baseline)
    if check_prefix_mono && !expect_fail && n > 0 {
        let p_lens: i64[4] = [0, if n > 1 { 1 } else { 0 }, n / 2, n - 1];
        for pl in p_lens {
            cuts.clear();
            cuts.push(pl);
            out.clear();
            let okp = F(input[0..pl], cuts[..], out);
            if okp {
                if out.len > base_out.len || base_out[0..out.len] != out[..] { return false; }
            }
        }
    }
    return true;
}
