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
const deterministic    = LawSpec { kind: "deterministic" };
pure fn roundtrip(target: const u8[:]) -> LawSpec { return LawSpec { kind: "roundtrip", target: target }; }
pure fn non_malleable(target: const u8[:]) -> LawSpec { return LawSpec { kind: "non_malleable", target: target }; }
pure fn equiv(target: const u8[:]) -> LawSpec { return LawSpec { kind: "equiv", target: target }; }
pure fn conservation(target: const u8[:]) -> LawSpec { return LawSpec { kind: "conservation", target: target }; }
pure fn inflationary(leq_fn: const u8[:]) -> LawSpec { return LawSpec { kind: "inflationary", target: leq_fn }; }
pure fn delta_sound(mut_full: const u8[:], join_fn: const u8[:]) -> LawSpec {
    return LawSpec { kind: "delta_sound", target: mut_full, target2: join_fn };
}
pure fn metamorphic(xform_in: const u8[:], rel_out: const u8[:]) -> LawSpec {
    return LawSpec { kind: "metamorphic", target: xform_in, target2: rel_out };
}
pure fn non_interference(pub_eq: const u8[:] = "", out_eq: const u8[:] = "") -> LawSpec {
    return LawSpec { kind: "non_interference", target: pub_eq, target2: out_eq };
}
// 54B-LAMPORT-REGISTERS-AND-PROOFS: Scoped 21st-Century `@law::proof_step("1.2", "1.1")`
// Emits an isolated `@verify_only` Z3 obligation whose `requires` includes ONLY the step's own `requires`
// plus the cited `by` steps' `ensures` (cutting Z3 path-condition bloat & caching per-step in `z3fn` CAS).
pure fn proof_step(id: const u8[:], by: const u8[:] = "") -> LawSpec {
    return LawSpec { kind: "proof_step", target: id, target2: by };
}

// Runtime + comptime cycle-safe proof-step DAG validator (3-color DFS):
// Rejects empty/duplicate step IDs, unknown citations, unverified (`!has_ensures`) cited steps, and ANY cycle (`1.1 <-> 1.2`)!
struct ProofStepNode {
    id:          const u8[:] = "",
    by_csv:      const u8[:] = "",
    has_ensures: bool        = false,
}

struct ProofDagReport {
    ok:       bool        = false,
    bad_idx:  i64         = -1,
    err_kind: const u8[:] = "",
}

pure fn ps_trim_slice(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b: i64 = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

pure fn ps_find_id(nodes: const ProofStepNode[:], id: const u8[:]) -> i64 {
    for i in 0..nodes.len {
        if ps_trim_slice(nodes[i].id) == id { return i; }
    }
    return -1;
}

// Capture-free 2-pass clause substitution: cited params -> `__ps_t_<k>`, optional `result` -> `call_cited`, `__ps_t_<k>` -> step params.
fn ps_subst_clause(expr: const u8[:], cp_names: const (const u8[:])[:], p_names: const (const u8[:])[:],
                   call_cited: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(expr);
    var tmp: u8[>..] = [];
    for ki in 0..cp_names.len {
        tmp.clear();
        let tag = str("__ps_t_", ki);
        subst_idents(out[..], cp_names[ki], tag[..], "", "", tmp);
        out.clear();
        out.append(tmp[..]);
    }
    if call_cited.len > 0 {
        tmp.clear();
        subst_idents(out[..], "result", call_cited, "", "", tmp);
        out.clear();
        out.append(tmp[..]);
    }
    for ki in 0..cp_names.len {
        tmp.clear();
        let tag = str("__ps_t_", ki);
        subst_idents(out[..], tag[..], p_names[ki], "", "", tmp);
        out.clear();
        out.append(tmp[..]);
    }
}

fn validate_proof_dag(nodes: const ProofStepNode[:]) -> ProofDagReport {
    let n = nodes.len;
    if n == 0 { return ProofDagReport { ok: true, bad_idx: -1, err_kind: "ok" }; }
    // 1. Validate non-empty unique step IDs and every step declares `ensures` (fail-closed on unverified lemmas).
    for i in 0..n {
        let id = ps_trim_slice(nodes[i].id);
        if id.len == 0 { return ProofDagReport { ok: false, bad_idx: i, err_kind: "empty_id" }; }
        if !nodes[i].has_ensures { return ProofDagReport { ok: false, bad_idx: i, err_kind: "unverified_step" }; }
        for j in 0..i {
            if ps_trim_slice(nodes[j].id) == id {
                return ProofDagReport { ok: false, bad_idx: i, err_kind: "duplicate_id" };
            }
        }
    }
    // 2. Build flat adjacency edges from comma-separated `by_csv` citations (reject unknown/empty refs!).
    var head: i64[>..] = [];
    var adj:  i64[>..] = [];
    head.resize(n + 1, 0);
    for i in 0..n {
        head[i] = adj.len;
        let csv = ps_trim_slice(nodes[i].by_csv);
        if csv.len > 0 {
            var p: i64 = 0;
            while p <= csv.len {
                var e = p;
                while e < csv.len && csv[e] != ',' { e += 1; }
                let tok = ps_trim_slice(csv[p..e]);
                if tok.len == 0 {
                    return ProofDagReport { ok: false, bad_idx: i, err_kind: "empty_citation" };
                }
                let tgt = ps_find_id(nodes, tok);
                if tgt < 0 {
                    return ProofDagReport { ok: false, bad_idx: i, err_kind: "unknown_citation" };
                }
                adj.push(tgt);
                p = e + 1;
            }
        }
    }
    head[n] = adj.len;

    // 3. Iterative 3-color DFS (`0=white, 1=gray/visiting, 2=black/done`) rejecting ALL cycles (self, 2-node, N-node).
    var color: u8[>..] = [];
    color.resize(n, 0);
    var stk_u:  i64[>..] = [];
    var stk_ei: i64[>..] = [];
    for s in 0..n {
        if color[s] != 0 { continue; }
        color[s] = 1;
        stk_u.push(s);
        stk_ei.push(head[s]);
        while stk_u.len > 0 {
            let top = stk_u.len - 1;
            let u = stk_u[top];
            let ei = stk_ei[top];
            if ei < head[u + 1] {
                stk_ei[top] = ei + 1;
                let v = adj[ei];
                if color[v] == 1 {
                    return ProofDagReport { ok: false, bad_idx: u, err_kind: "cycle" };
                }
                if color[v] == 0 {
                    color[v] = 1;
                    stk_u.push(v);
                    stk_ei.push(head[v]);
                }
            } else {
                color[u] = 2;
                stk_u.pop();
                stk_ei.pop();
            }
        }
    }
    return ProofDagReport { ok: true, bad_idx: -1, err_kind: "ok" };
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

// Uses canonical `ct_sanitize_ident` from `stdlib/comptime.goose`.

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

pure fn is_order_int_ty(ty: const u8[:]) -> bool {
    return ty == "i8" || ty == "i16" || ty == "i32" || ty == "i64" ||
           ty == "u8" || ty == "u16" || ty == "u32" || ty == "u64" || ty == "U128";
}

pure fn is_byte_buf_ty(ty: const u8[:]) -> bool {
    return ty == "u8[:]" || ty == "const u8[:]" || ty == "u8[>..]";
}

pure fn is_ident_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

// Single-pass lexical identifier substitution for forwarding `requires` clauses across renamed parameters.
// Safely skips string/char literals (with backslash escapes), numeric literals (`0x..`, `0b..`, `1e..`),
// member accesses (`.id`), and namespace prefixes (`ns::`).
fn subst_idents(expr: const u8[:], from0: const u8[:], to0: const u8[:],
                from1: const u8[:], to1: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < expr.len {
        let c = expr[i];
        if c == '"' || c == '\'' {
            let q = c;
            out.push(c);
            i += 1;
            while i < expr.len {
                let ch = expr[i];
                out.push(ch);
                i += 1;
                if ch == '\\' && i < expr.len {
                    out.push(expr[i]);
                    i += 1;
                } else if ch == q {
                    break;
                }
            }
        } else if c >= '0' && c <= '9' {
            while i < expr.len && is_ident_char(expr[i]) {
                out.push(expr[i]);
                i += 1;
            }
        } else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
            let start = i;
            i += 1;
            while i < expr.len && is_ident_char(expr[i]) { i += 1; }
            let tok = expr[start..i];
            let prev_member_or_ns = start > 0 && (expr[start - 1] == '.' || expr[start - 1] == ':');
            let next_ns = i + 1 < expr.len && expr[i] == ':' && expr[i + 1] == ':';
            if !prev_member_or_ns && !next_ns && from0.len > 0 && tok == from0 {
                out.append(to0);
            } else if !prev_member_or_ns && !next_ns && from1.len > 0 && tok == from1 {
                out.append(to1);
            } else {
                out.append(tok);
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
}

pure fn ns_prefix_of(qname: const u8[:]) -> const u8[:] {
    var k = qname.len - 2;
    while k >= 0 {
        if qname[k] == ':' && qname[k + 1] == ':' { return qname[..k + 2]; }
        k -= 1;
    }
    return qname[0..0];
}

// Resolves `<owner_ns>::<arg>` first when `owner` is namespaced and `arg` is bare, then falls back to exact `arg`.
pure fn resolve_target_fn(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:],
                          owner: const u8[:], arg: const u8[:]) -> i64, const u8[:] {
    if arg.len == 0 { return -1, arg; }
    let fi = di_find_fn_in_ns(di, pool, fns, owner, arg);
    if fi >= 0 { return fi, decl_str(pool, fns[fi].name); }
    return -1, arg;
}

// Resolves a bare POD struct/enum type name against `owner_ns` first, then exact match in `structs`/`enums`.
fn resolve_decl_ty(pool: const u8[:], structs: const DeclStruct[:], enums: const DeclEnum[:],
                   owner_ns: const u8[:], ty: const u8[:]) -> const u8[:], i64 {
    if owner_ns.len > 0 && find(ty, "::") < 0 {
        for s in structs {
            let sn = decl_str(pool, s.name);
            if sn.len == owner_ns.len + ty.len && sn[..owner_ns.len] == owner_ns && sn[owner_ns.len..] == ty {
                return sn, 1;
            }
        }
        for e in enums {
            let en = decl_str(pool, e.name);
            if en.len == owner_ns.len + ty.len && en[..owner_ns.len] == owner_ns && en[owner_ns.len..] == ty {
                return en, 2;
            }
        }
    }
    for s in structs {
        let sn = decl_str(pool, s.name);
        if sn == ty { return sn, 1; }
    }
    for e in enums {
        let en = decl_str(pool, e.name);
        if en == ty { return en, 2; }
    }
    return ty, 0;
}

// Formats a resolved qualified type spelling (resolving namespaced POD structs/enums and fixed arrays `T[N]`).
recursive fn format_resolved_ty(pool: const u8[:], structs: const DeclStruct[:], enums: const DeclEnum[:],
                                owner_ns: const u8[:], ty: const u8[:], out: u8[>..]&, depth: i64 = 0) {
    if depth <= 8 && ty.len >= 4 && ty[ty.len - 1] == ']' {
        var lb: i64 = -1;
        var k = ty.len - 2;
        while k > 0 { if ty[k] == '[' { lb = k; break; } k -= 1; }
        if lb > 0 && lb + 1 < ty.len - 1 {
            var all_dig = true;
            for di in lb + 1..ty.len - 1 {
                if ty[di] < '0' || ty[di] > '9' { all_dig = false; break; }
            }
            if all_dig {
                format_resolved_ty(pool, structs, enums, owner_ns, ty[..lb], out, depth + 1);
                out.append(ty[lb..]);
                return;
            }
        }
    }
    let rty, kind = resolve_decl_ty(pool, structs, enums, owner_ns, ty);
    if kind != 0 { out.append(rty); } else { out.append(ty); }
}

recursive fn is_prop_type(pool: const u8[:], structs: const DeclStruct[:], flds: const DeclField[:],
                          enums: const DeclEnum[:], owner_ns: const u8[:], ty: const u8[:], depth: i64) -> bool {
    if depth > 8 || ty.len == 0 { return false; }
    if is_z3_scalar_ty(ty) || ty == "f32" || ty == "f64" { return true; }
    // Byte slice/buffer types are supported at top-level parameter/return positions only (not inside POD fields!).
    if depth == 0 && is_byte_buf_ty(ty) { return true; }
    // Fixed array `Elem[N]`
    if ty.len >= 4 && ty[ty.len - 1] == ']' {
        var lb: i64 = -1;
        var k = ty.len - 2;
        while k > 0 {
            if ty[k] == '[' { lb = k; break; }
            k -= 1;
        }
        if lb > 0 && lb + 1 < ty.len - 1 {
            var all_dig = true;
            for di in lb + 1..ty.len - 1 {
                if ty[di] < '0' || ty[di] > '9' { all_dig = false; break; }
            }
            if all_dig { return is_prop_type(pool, structs, flds, enums, owner_ns, ty[..lb], depth + 1); }
        }
    }
    let rty, dk = resolve_decl_ty(pool, structs, enums, owner_ns, ty);
    let rns = ns_prefix_of(rty);
    if dk == 1 {
        for f in flds {
            if decl_str(pool, f.owner) == rty {
                if !is_prop_type(pool, structs, flds, enums, rns, decl_str(pool, f.ty), depth + 1) { return false; }
            }
        }
        return true;
    }
    if dk == 2 {
        for f in flds {
            let fo = decl_str(pool, f.owner);
            if fo.len > rty.len + 1 && fo[..rty.len] == rty && fo[rty.len] == '.' {
                if !is_prop_type(pool, structs, flds, enums, rns, decl_str(pool, f.ty), depth + 1) { return false; }
            }
        }
        return true;
    }
    return false;
}

pure fn same_prop_ty(a: const u8[:], b: const u8[:]) -> bool {
    return a == b || (is_byte_buf_ty(a) && is_byte_buf_ty(b));
}

pure fn fn_ret0_ty(pool: const u8[:], di: const DeclIndex&, rets: const DeclRet[:],
                   fn_idx: i64, fallback: const u8[:]) -> const u8[:] {
    if fn_idx < 0 { return fallback; }
    let r_lo, r_hi = di_fn_rets(di, fn_idx);
    if r_lo < r_hi { return decl_str(pool, rets[di.ret_idx[r_lo]].ty); }
    return fallback;
}

fn emit_eq_expr(a: const u8[:], ta: const u8[:], b: const u8[:], tb: const u8[:], out: u8[>..]&) {
    if ta == "u8[>..]" { format(out, "(", a, ")[..]"); } else { format(out, "(", a, ")"); }
    out.append(" == ");
    if tb == "u8[>..]" { format(out, "(", b, ")[..]"); } else { format(out, "(", b, ")"); }
}

fn emit_prop_arg(pool: const u8[:], structs: const DeclStruct[:], enums: const DeclEnum[:],
                 owner_ns: const u8[:], var_nm: const u8[:], ty: const u8[:], out: u8[>..]&) {
    if ty == "u8[:]" || ty == "const u8[:]" {
        format(out, "        var __buf_", var_nm, ": u8[>..] = []; derive::arb_any(__rng, __buf_", var_nm, ");\n");
        format(out, "        let ", var_nm, ": ", ty, " = __buf_", var_nm, "[..];\n");
    } else if ty == "u8[>..]" {
        format(out, "        var ", var_nm, ": u8[>..] = []; derive::arb_any(__rng, ", var_nm, ");\n");
    } else {
        var rty_s: u8[>..] = [];
        format_resolved_ty(pool, structs, enums, owner_ns, ty, rty_s);
        format(out, "        var ", var_nm, " = default<", rty_s[..], ">(); derive::arb_any(__rng, ", var_nm, ");\n");
    }
}

// Emits Z3-decidable proof functions (`@verify_only export fn law_z3_<idx>_<fn>`) AND `#if !BUILD_RELEASE`
// `@spec::scenario("law_prop_<fn>", "sim", 16)` property scenarios for non-scalar POD structs/enums/`u8[:]`!
// Fails closed at compile time if any `@law::*` annotation is malformed, has wrong arity, or uses unsupported types.
fn emit_proofs() {
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    let rets = decl_rets();
    let clauses = decl_clauses();
    let structs = decl_structs();
    let flds = decl_fields();
    let enums = decl_enums();
    let nvals = decl_note_vals();
    let nflds = decl_note_fields();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], structs[..], flds[..], fns[..], params[..], rets[..]);

    var code: u8[>..] = [];
    var z3_count: i64 = 0;
    var prop_count: i64 = 0;
    var proof_step_count: i64 = 0;
    var seen_scens: u8[>..] = [];

    // 54B-LAMPORT-REGISTERS-AND-PROOFS: Collect, DAG-validate (cycle-free + verified refs), & emit `@law::proof_step`.
    var ps_nodes: ProofStepNode[>..] = [];
    var ps_fidx:  i64[>..]           = [];
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn != "law::LawSpec" && tn != "LawSpec" { continue; }
        let kind = note_field_str(pool, nflds, nv, "kind", "");
        if kind != "proof_step" { continue; }
        let sid = ps_trim_slice(note_field_str(pool, nflds, nv, "target", ""));
        let sby = ps_trim_slice(note_field_str(pool, nflds, nv, "target2", ""));
        let owner = decl_str(pool, nv.owner);
        let fidx = di_find_fn_exact(di, pool[..], fns[..], owner);
        if fidx < 0 {
            fail(str("@law::proof_step(\"", sid, "\") attached to unknown function `", owner, "`"), "<law:proof_step>", 1);
        }
        var has_ens = false;
        for c in clauses {
            if c.fn_ == fidx && c.ensures == CLAUSE_ENSURES { has_ens = true; break; }
        }
        ps_nodes.push(ProofStepNode { id: sid, by_csv: sby, has_ensures: has_ens });
        ps_fidx.push(fidx);
    }
    if ps_nodes.len > 0 {
        let dag_rep = validate_proof_dag(ps_nodes[..]);
        if !dag_rep.ok {
            let bi = if dag_rep.bad_idx >= 0 && dag_rep.bad_idx < ps_fidx.len { dag_rep.bad_idx } else { 0 };
            let bf = ps_fidx[bi];
            fail(str("@law::proof_step(\"", ps_nodes[bi].id, "\") on `", decl_str(pool, fns[bf].name),
                     "` failed DAG check: ", dag_rep.err_kind),
                 decl_str(pool, fns[bf].file), fns[bf].line);
        }
        for si in 0..ps_nodes.len {
            let fidx = ps_fidx[si];
            let owner = decl_str(pool, fns[fidx].name);
            let ffile = decl_str(pool, fns[fidx].file);
            let fline = fns[fidx].line;
            if (fns[fidx].flags & DECL_PURE) == 0 ||
               (fns[fidx].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 {
                fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") on `", owner,
                         "` requires a non-generic pure function"), ffile, fline);
            }
            var p_names: (const u8[:])[>..] = [];
            var p_tys: (const u8[:])[>..] = [];
            let p_lo, p_hi = di_fn_params(di, fidx);
            for pi in p_lo..p_hi {
                let p = params[di.prm_idx[pi]];
                if (p.isvar & 1) != 0 {
                    fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") on `", owner,
                             "` forbids mutable `&` parameters"), ffile, fline);
                }
                p_names.push(decl_str(pool, p.name));
                p_tys.push(decl_str(pool, p.ty));
            }
            let r_lo, r_hi = di_fn_rets(di, fidx);
            if r_hi - r_lo != 1 || !is_z3_scalar_ty(decl_str(pool, rets[di.ret_idx[r_lo]].ty)) {
                fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") on `", owner, "` requires 1 Z3-scalar return value"), ffile, fline);
            }
            for pt in p_tys {
                if !is_z3_scalar_ty(pt) {
                    fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") on `", owner, "` requires Z3-scalar parameters"), ffile, fline);
                }
            }
            // Build flat, capture-free scoped path guards:
            //   1. Step's own `requires` (`if !(own_req) { return true; }`)
            //   2. For each cited `by` step `k`: bind `__ps_c<k> = cited_k(...)` ONLY when cited `requires` holds
            //      (prevents both calling `cited_k` outside its precondition AND Ex Falso Quodlibet!).
            var guard_stmts: u8[>..] = [];
            for c in clauses {
                if c.fn_ == fidx && c.ensures == CLAUSE_REQUIRES {
                    format(guard_stmts, "if !(", decl_str(pool, c.text), ") { return true; } ");
                }
            }
            let csv = ps_nodes[si].by_csv;
            var cited_idx: i64 = 0;
            if csv.len > 0 {
                var p: i64 = 0;
                while p <= csv.len {
                    var e = p;
                    while e < csv.len && csv[e] != ',' { e += 1; }
                    let tok = ps_trim_slice(csv[p..e]);
                    let ci = ps_find_id(ps_nodes[..], tok);
                    let cfidx = ps_fidx[ci];
                    let cname = decl_str(pool, fns[cfidx].name);
                    var cp_names: (const u8[:])[>..] = [];
                    var cp_tys: (const u8[:])[>..] = [];
                    let c_lo, c_hi = di_fn_params(di, cfidx);
                    for cpi in c_lo..c_hi {
                        let cp = params[di.prm_idx[cpi]];
                        cp_names.push(decl_str(pool, cp.name));
                        cp_tys.push(decl_str(pool, cp.ty));
                    }
                    if cp_tys.len != 0 && cp_tys.len != p_tys.len {
                        fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") cites `", tok, "` with incompatible arity"), ffile, fline);
                    }
                    for ki in 0..cp_tys.len {
                        if cp_tys[ki] != p_tys[ki] {
                            fail(str("@law::proof_step(\"", ps_nodes[si].id, "\") cites `", tok, "` with incompatible parameter type"), ffile, fline);
                        }
                    }
                    var call_cited: u8[>..] = [];
                    format(call_cited, cname, "(");
                    for ki in 0..cp_tys.len {
                        if ki > 0 { call_cited.append(", "); }
                        call_cited.append(p_names[ki]);
                    }
                    call_cited.push(')');
                    let cvar = str("__ps_c_", cited_idx);
                    var creq_all: u8[>..] = [];
                    var sub_r: u8[>..] = [];
                    for c in clauses {
                        if c.fn_ == cfidx && c.ensures == CLAUSE_REQUIRES {
                            ps_subst_clause(decl_str(pool, c.text), cp_names[..], p_names[..], "", sub_r);
                            if creq_all.len > 0 { creq_all.append(" && "); }
                            format(creq_all, "(", sub_r[..], ")");
                        }
                    }
                    var cens_all: u8[>..] = [];
                    var sub_e: u8[>..] = [];
                    for c in clauses {
                        if c.fn_ == cfidx && c.ensures == CLAUSE_ENSURES {
                            ps_subst_clause(decl_str(pool, c.text), cp_names[..], p_names[..], cvar[..], sub_e);
                            if cens_all.len > 0 { cens_all.append(" && "); }
                            format(cens_all, "(", sub_e[..], ")");
                        }
                    }
                    if cens_all.len > 0 {
                        if creq_all.len > 0 {
                            format(guard_stmts, "if ", creq_all[..], " { let ", cvar[..], " = ", call_cited[..],
                                   "; if !(", cens_all[..], ") { return true; } } ");
                        } else {
                            format(guard_stmts, "let ", cvar[..], " = ", call_cited[..],
                                   "; if !(", cens_all[..], ") { return true; } ");
                        }
                    }
                    cited_idx += 1;
                    p = e + 1;
                }
            }
            var ens_all: u8[>..] = [];
            for c in clauses {
                if c.fn_ == fidx && c.ensures == CLAUSE_ENSURES {
                    var sub_e: u8[>..] = [];
                    subst_idents(decl_str(pool, c.text), "result", "__ps_res", "", "", sub_e);
                    if ens_all.len > 0 { ens_all.append(" && "); }
                    format(ens_all, "(", sub_e[..], ")");
                }
            }
            var safe_sid: u8[>..] = [];
            ct_sanitize_ident(ps_nodes[si].id, safe_sid);
            emit_line_dir(code, ffile, fline);
            format(code, "@verify_only export fn law_proof_step_", proof_step_count, "_", safe_sid[..], "(");
            for ki in 0..p_names.len {
                if ki > 0 { code.append(", "); }
                format(code, p_names[ki], ": ", p_tys[ki]);
            }
            format(code, ") -> bool ensures result { ", guard_stmts[..], "let __ps_res = ", owner, "(");
            for ki in 0..p_names.len {
                if ki > 0 { code.append(", "); }
                code.append(p_names[ki]);
            }
            format(code, "); return ", ens_all[..], "; }\n");
            emit_line_reset(code);
            proof_step_count += 1;
        }
    }

    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn != "law::LawSpec" && tn != "LawSpec" { continue; }
        let kind = note_field_str(pool, nflds, nv, "kind", "");
        if kind == "proof_step" { continue; }
        let arg = note_field_str(pool, nflds, nv, "target", "");
        let arg2 = note_field_str(pool, nflds, nv, "target2", "");
        let owner = decl_str(pool, nv.owner);

        let fidx = di_find_fn_exact(di, pool[..], fns[..], owner);
        if fidx < 0 {
            fail(str("@law::", kind, " attached to unknown function `", owner, "`"), "<law:unknown>", 1);
        }
        let ffile = decl_str(pool, fns[fidx].file);
        let fline = fns[fidx].line;

        var p_names: (const u8[:])[>..] = [];
        var p_tys: (const u8[:])[>..] = [];
        let p_lo, p_hi = di_fn_params(di, fidx);
        for pi in p_lo..p_hi {
            let p = params[di.prm_idx[pi]];
            p_names.push(decl_str(pool, p.name));
            p_tys.push(decl_str(pool, p.ty));
        }
        var r_tys: (const u8[:])[>..] = [];
        let r_lo, r_hi = di_fn_rets(di, fidx);
        for ri in r_lo..r_hi {
            r_tys.push(decl_str(pool, rets[di.ret_idx[ri]].ty));
        }
        if r_tys.len != 1 {
            fail(str("@law::", kind, " on `", owner, "` requires exactly 1 return value"), ffile, fline);
        }

        let owner_ns = ns_prefix_of(owner);
        var all_z3 = is_z3_scalar_ty(r_tys[0]);
        for pt in p_tys { if !is_z3_scalar_ty(pt) { all_z3 = false; } }
        if !all_z3 {
            var all_prop = is_prop_type(pool[..], structs[..], flds[..], enums[..], owner_ns, r_tys[0], 0);
            for pt in p_tys {
                if !is_prop_type(pool[..], structs[..], flds[..], enums[..], owner_ns, pt, 0) { all_prop = false; }
            }
            if !all_prop {
                fail(str("@law::", kind, " on `", owner, "` uses unsupported non-POD type"), ffile, fline);
            }
        }

        // Collect owner's `requires` clauses as a boolean guard (`req_cond`) for body path-guards.
        var req_cond: u8[>..] = [];
        for c in clauses {
            if c.fn_ == fidx && c.ensures == CLAUSE_REQUIRES {
                let ct = decl_str(pool, c.text);
                if req_cond.len > 0 { req_cond.append(" && "); }
                format(req_cond, "(", ct, ")");
            }
        }

        var safe_nm: u8[>..] = [];
        ct_sanitize_ident(owner, safe_nm);
        let rty = r_tys[0];
        let targ_idx, targ = resolve_target_fn(di, pool[..], fns[..], owner, arg);
        let _, targ2 = resolve_target_fn(di, pool[..], fns[..], owner, arg2);
        emit_line_dir(code, ffile, fline);

        if all_z3 {
            if kind == "idempotent" {
                if p_tys.len == 1 && p_tys[0] == rty {
                    let pn = p_names[0];
                    var g_s: u8[>..] = [];
                    if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "let __law_y = ", owner, "(", pn, "); ");
                    if req_cond.len > 0 {
                        var ry: u8[>..] = []; subst_idents(req_cond[..], pn, "__law_y", "", "", ry);
                        format(code, "if !(", ry[..], ") { return true; } ");
                    }
                    format(code, "return ", owner, "(__law_y) == __law_y; }\n");
                    z3_count += 1;
                } else if p_tys.len == 2 && p_tys[0] == p_tys[1] && p_tys[0] == rty {
                    var g_s: u8[>..] = [];
                    if req_cond.len > 0 {
                        var ra: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "a", p_names[1], "a", ra);
                        format(g_s, "if !(", ra[..], ") { return true; } ");
                    }
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", owner, "(a, a) == a; }\n");
                    z3_count += 1;
                } else {
                    fail(str("@law::idempotent on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), ffile, fline);
                }
            } else if kind == "roundtrip" {
                if p_tys.len != 1 || !is_valid_qident(arg) {
                    fail(str("@law::roundtrip on `", owner, "` requires 1 parameter and valid decode identifier"), ffile, fline);
                }
                let pn = p_names[0];
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                       ") -> bool ensures result { ", g_s[..], "return ", targ, "(", owner, "(", pn, ")) == ", pn, "; }\n");
                z3_count += 1;
            } else if kind == "non_malleable" {
                if p_tys.len != 1 || !is_valid_qident(arg) {
                    fail(str("@law::non_malleable on `", owner, "` requires 1 parameter and valid decode identifier"), ffile, fline);
                }
                if targ_idx < 0 {
                    fail(str("@law::non_malleable on `", owner, "` could not find decode function `", arg, "`"), ffile, fline);
                }
                let dr_lo, dr_hi = di_fn_rets(di, targ_idx);
                let dec_rets = dr_hi - dr_lo;
                let dec_ret0_scalar = dec_rets > 0 && is_z3_scalar_ty(decl_str(pool, rets[di.ret_idx[dr_lo]].ty));
                if dec_rets != 1 {
                    fail(str("@law::non_malleable on `", owner, "` decoder `", arg,
                             "` must return T (total) or a fallible POD struct { val: T, ok: bool }"), ffile, fline);
                }
                let pn = p_names[0];
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                if dec_ret0_scalar {
                    var g_dec: u8[>..] = [];
                    if req_cond.len > 0 {
                        var rd: u8[>..] = []; subst_idents(req_cond[..], pn, "__law_d", "", "", rd);
                        format(g_dec, "if !(", rd[..], ") { return true; } ");
                    }
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(raw: ", rty,
                           ") -> bool ensures result { let __law_d = ", targ, "(raw); ", g_dec[..],
                           "return ", owner, "(__law_d) == raw; }\n");
                    z3_count += 1;
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "_rt(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", targ, "(", owner, "(", pn, ")) == ", pn, "; }\n");
                    z3_count += 1;
                } else {
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(raw: ", rty,
                           ") -> bool ensures result { let __law_d = ", targ, "(raw); if __law_d.ok { return ", owner,
                           "(__law_d.val) == raw; } return true; }\n");
                    z3_count += 1;
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "_rt(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "let __law_d = ", targ, "(", owner, "(", pn,
                           ")); return __law_d.ok && __law_d.val == ", pn, "; }\n");
                    z3_count += 1;
                }
            } else if kind == "equiv" {
                if p_tys.len < 1 || p_tys.len > 2 || !is_valid_qident(arg) {
                    fail(str("@law::equiv on `", owner, "` requires 1-2 parameters and valid reference identifier"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                if p_tys.len == 1 {
                    let pn = p_names[0];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", owner, "(", pn, ") == ", targ, "(", pn, "); }\n");
                } else {
                    let p0 = p_names[0];
                    let p1 = p_names[1];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                           ") -> bool ensures result { ", g_s[..], "return ", owner, "(", p0, ", ", p1, ") == ", targ, "(", p0, ", ", p1, "); }\n");
                }
                z3_count += 1;
            } else if kind == "conservation" {
                if p_tys.len != 1 || p_tys[0] != rty || !is_valid_qident(arg) {
                    fail(str("@law::conservation on `", owner, "` requires fn(T) -> T and valid measure identifier"), ffile, fline);
                }
                let pn = p_names[0];
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                       ") -> bool ensures result { ", g_s[..], "return ", targ, "(", owner, "(", pn, ")) == ", targ, "(", pn, "); }\n");
                z3_count += 1;
            } else if kind == "commutative" {
                if p_tys.len != 2 || p_tys[0] != p_tys[1] {
                    fail(str("@law::commutative on `", owner, "` requires fn(T, T) -> U"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 {
                    var r_ab: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "a", p_names[1], "b", r_ab);
                    var r_ba: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "b", p_names[1], "a", r_ba);
                    format(g_s, "if !((", r_ab[..], ") && (", r_ba[..], ")) { return true; } ");
                }
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[1],
                       ") -> bool ensures result { ", g_s[..], "return ", owner, "(a, b) == ", owner, "(b, a); }\n");
                z3_count += 1;
            } else if kind == "associative" {
                if p_tys.len != 2 || p_tys[0] != p_tys[1] || p_tys[0] != rty {
                    fail(str("@law::associative on `", owner, "` requires fn(T, T) -> T"), ffile, fline);
                }
                if req_cond.len > 0 {
                    var r1: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "a", p_names[1], "b", r1);
                    var r2: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "b", p_names[1], "c", r2);
                    var r3: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__law_ab", p_names[1], "c", r3);
                    var r4: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "a", p_names[1], "__law_bc", r4);
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0], ", c: ", p_tys[0],
                           ") -> bool ensures result { if !((", r1[..], ") && (", r2[..], ")) { return true; } let __law_ab = ", owner,
                           "(a, b); let __law_bc = ", owner, "(b, c); if !((", r3[..], ") && (", r4[..], ")) { return true; } return ",
                           owner, "(__law_ab, c) == ", owner, "(a, __law_bc); }\n");
                } else {
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0], ", c: ", p_tys[0],
                           ") -> bool ensures result { return ", owner, "(", owner, "(a, b), c) == ", owner, "(a, ", owner, "(b, c)); }\n");
                }
                z3_count += 1;
            } else if kind == "inflationary" {
                if !is_valid_qident(arg) {
                    fail(str("@law::inflationary on `", owner, "` requires valid `leq` identifier"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                if p_tys.len == 2 && p_tys[0] == p_tys[1] && p_tys[0] == rty {
                    let p0 = p_names[0];
                    let p1 = p_names[1];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                           ") -> bool ensures result { ", g_s[..], "let __law_j = ", owner, "(", p0, ", ", p1,
                           "); return ", targ, "(", p0, ", __law_j) && ", targ, "(", p1, ", __law_j); }\n");
                    z3_count += 1;
                } else if p_tys.len == 1 && p_tys[0] == rty {
                    let pn = p_names[0];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", targ, "(", pn, ", ", owner, "(", pn, ")); }\n");
                    z3_count += 1;
                } else {
                    fail(str("@law::inflationary on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), ffile, fline);
                }
            } else if kind == "delta_sound" {
                if !is_valid_qident(arg) || !is_valid_qident(arg2) || p_tys.len < 1 || p_tys.len > 2 || p_tys[0] != rty {
                    fail(str("@law::delta_sound on `", owner, "` requires fn(T[, A]) -> T and valid (mut_full, join) identifiers"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                if p_tys.len == 1 {
                    let pn = p_names[0];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", targ2, "(", pn, ", ", owner, "(", pn, ")) == ", targ, "(", pn, "); }\n");
                } else {
                    let p0 = p_names[0];
                    let p1 = p_names[1];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                           ") -> bool ensures result { ", g_s[..], "return ", targ2, "(", p0, ", ", owner, "(", p0, ", ", p1,
                           ")) == ", targ, "(", p0, ", ", p1, "); }\n");
                }
                z3_count += 1;
            } else if kind == "order_preserving" {
                if p_tys.len != 1 || !is_order_int_ty(p_tys[0]) || !is_order_int_ty(rty) {
                    fail(str("@law::order_preserving on `", owner, "` requires fn(Int|U128) -> Int|U128"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 {
                    var ra: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "a", "", "", ra);
                    var rb: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "b", "", "", rb);
                    format(g_s, "if !((", ra[..], ") && (", rb[..], ")) { return true; } ");
                }
                let cmp_p = if p_tys[0] == "U128" { "((a.hi < b.hi) || (a.hi == b.hi && a.lo < b.lo))" } else { "(a < b)" };
                if rty == "U128" {
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "let __ra = ", owner, "(a); let __rb = ", owner,
                           "(b); return ", cmp_p, " == ((__ra.hi < __rb.hi) || (__ra.hi == __rb.hi && __ra.lo < __rb.lo)); }\n");
                } else {
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(a: ", p_tys[0], ", b: ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", cmp_p, " == (", owner, "(a) < ", owner, "(b)); }\n");
                }
                z3_count += 1;
            } else if kind == "deterministic" {
                if p_tys.len < 1 || p_tys.len > 2 {
                    fail(str("@law::deterministic on `", owner, "` requires 1 or 2 parameters"), ffile, fline);
                }
                var g_s: u8[>..] = [];
                if req_cond.len > 0 { format(g_s, "if !(", req_cond[..], ") { return true; } "); }
                if p_tys.len == 1 {
                    let pn = p_names[0];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                           ") -> bool ensures result { ", g_s[..], "return ", owner, "(", pn, ") == ", owner, "(", pn, "); }\n");
                } else {
                    let p0 = p_names[0]; let p1 = p_names[1];
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0], ", ", p1, ": ", p_tys[1],
                           ") -> bool ensures result { ", g_s[..], "return ", owner, "(", p0, ", ", p1, ") == ", owner, "(", p0, ", ", p1, "); }\n");
                }
                z3_count += 1;
            } else if kind == "metamorphic" {
                if p_tys.len != 1 || !is_valid_qident(arg) || !is_valid_qident(arg2) {
                    fail(str("@law::metamorphic on `", owner, "` requires fn(T) -> U and valid (xform_in, rel_out) identifiers"), ffile, fline);
                }
                let pn = p_names[0];
                var g1: u8[>..] = [];
                var g2: u8[>..] = [];
                if req_cond.len > 0 {
                    format(g1, "if !(", req_cond[..], ") { return true; } ");
                    var rtx: u8[>..] = []; subst_idents(req_cond[..], pn, "__law_tx", "", "", rtx);
                    format(g2, "if !(", rtx[..], ") { return true; } ");
                }
                format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", pn, ": ", p_tys[0],
                       ") -> bool ensures result { ", g1[..], "let __law_tx = ", targ, "(", pn, "); ", g2[..],
                       "return ", targ2, "(", owner, "(", pn, "), ", owner, "(__law_tx)); }\n");
                z3_count += 1;
            } else if kind == "non_interference" {
                let has_out = arg2.len > 0;
                if has_out && !is_valid_qident(arg2) {
                    fail(str("@law::non_interference on `", owner, "` has invalid out_eq identifier"), ffile, fline);
                }
                if arg.len == 0 {
                    if p_tys.len != 2 {
                        fail(str("@law::non_interference() on `", owner, "` without pub_eq requires fn(Pub, Sec) -> Out"), ffile, fline);
                    }
                    let p0 = p_names[0]; let p1 = p_names[1];
                    var g_s: u8[>..] = [];
                    if req_cond.len > 0 {
                        var r1: u8[>..] = []; subst_idents(req_cond[..], p1, "__law_s1", "", "", r1);
                        var r2: u8[>..] = []; subst_idents(req_cond[..], p1, "__law_s2", "", "", r2);
                        format(g_s, "if !((", r1[..], ") && (", r2[..], ")) { return true; } ");
                    }
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(", p0, ": ", p_tys[0],
                           ", __law_s1: ", p_tys[1], ", __law_s2: ", p_tys[1], ") -> bool ensures result { ", g_s[..],
                           "let __y1 = ", owner, "(", p0, ", __law_s1); let __y2 = ", owner, "(", p0, ", __law_s2); return ");
                    if has_out { format(code, targ2, "(__y1, __y2)"); } else { code.append("__y1 == __y2"); }
                    code.append("; }\n");
                } else {
                    if p_tys.len != 1 || !is_valid_qident(arg) {
                        fail(str("@law::non_interference(pub_eq) on `", owner, "` requires fn(T) -> Out and valid pub_eq identifier"), ffile, fline);
                    }
                    var g_s: u8[>..] = [];
                    if req_cond.len > 0 {
                        var ra: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__law_a", "", "", ra);
                        var rb: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__law_b", "", "", rb);
                        format(g_s, "if !((", ra[..], ") && (", rb[..], ")) { return true; } ");
                    }
                    format(code, "@verify_only export fn law_z3_", z3_count, "_", safe_nm[..], "(__law_a: ", p_tys[0],
                           ", __law_b: ", p_tys[0], ") -> bool ensures result { ", g_s[..],
                           "if !", targ, "(__law_a, __law_b) { return true; } let __y1 = ", owner,
                           "(__law_a); let __y2 = ", owner, "(__law_b); return ");
                    if has_out { format(code, targ2, "(__y1, __y2)"); } else { code.append("__y1 == __y2"); }
                    code.append("; }\n");
                }
                z3_count += 1;
            } else {
                fail(str("unknown @law kind `", kind, "` on `", owner, "`"), ffile, fline);
            }
        } else {
            // 53C-DST-LAW-SYNERGY: Non-scalar POD structs, enums, and `u8[:]`/`u8[>..]` auto-emit
            // `#if !BUILD_RELEASE @spec::scenario("law_prop_<fn>", "sim", 16)` driving `derive::arb_*` +
            // `law::check_non_malleable_bytes` + shrinking (0 B under `--release`, auto-discovered by `goose test`!).
            var sc_nm = str("law_prop_", safe_nm[..]);
            if find(seen_scens[..], str("\n", sc_nm[..], "\n")[..]) >= 0 {
                sc_nm = str("law_prop_", safe_nm[..], "_", kind);
            }
            if find(seen_scens[..], str("\n", sc_nm[..], "\n")[..]) >= 0 {
                sc_nm = str("law_prop_", prop_count, "_", safe_nm[..]);
            }
            if seen_scens.len == 0 { seen_scens.push('\n'); }
            seen_scens.append(sc_nm[..]); seen_scens.push('\n');

            var arg_code: u8[>..] = [];
            var call_code: u8[>..] = [];
            var pred_expr: u8[>..] = [];
            var req_guard: u8[>..] = [];
            let fn_prop_nm = str("law_prop_", prop_count, "_", safe_nm[..]);

            if kind == "idempotent" {
                if p_tys.len == 1 && same_prop_ty(p_tys[0], rty) {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                    format(call_code, "        let __v1 = ", owner, "(", p_names[0], ");\n");
                    let v1_in = if rty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__v1[..]" } else { "__v1" };
                    if req_cond.len > 0 {
                        var rv1: u8[>..] = []; subst_idents(req_cond[..], p_names[0], v1_in, "", "", rv1);
                        format(call_code, "        if !(", rv1[..], ") { continue; }\n");
                    }
                    format(call_code, "        let __v2 = ", owner, "(", v1_in, ");\n");
                    emit_eq_expr("__v2", rty, "__v1", rty, pred_expr);
                } else if p_tys.len == 2 && p_tys[0] == p_tys[1] && same_prop_ty(p_tys[0], rty) {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    if req_cond.len > 0 {
                        subst_idents(req_cond[..], p_names[1], p_names[0], "", "", req_guard);
                    }
                    format(call_code, "        let __v1 = ", owner, "(", p_names[0], ", ", p_names[0], ");\n");
                    emit_eq_expr("__v1", rty, p_names[0], p_tys[0], pred_expr);
                } else {
                    fail(str("@law::idempotent on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), ffile, fline);
                }
            } else if kind == "roundtrip" {
                if p_tys.len != 1 || !is_valid_qident(arg) {
                    fail(str("@law::roundtrip on `", owner, "` requires 1 parameter and valid decode identifier"), ffile, fline);
                }
                var dec_rty: const u8[:] = p_tys[0];
                if targ_idx >= 0 {
                    let dr_lo, dr_hi = di_fn_rets(di, targ_idx);
                    if dr_lo < dr_hi { dec_rty = decl_str(pool, rets[di.ret_idx[dr_lo]].ty); }
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                format(call_code, "        let __enc = ", owner, "(", p_names[0], ");\n");
                let enc_arg = if rty == "u8[>..]" { "__enc[..]" } else { "__enc" };
                format(call_code, "        let __dec = ", targ, "(", enc_arg, ");\n");
                emit_eq_expr("__dec", dec_rty, p_names[0], p_tys[0], pred_expr);
            } else if kind == "non_malleable" {
                if p_tys.len != 1 || !is_valid_qident(arg) || targ_idx < 0 {
                    fail(str("@law::non_malleable on `", owner, "` requires 1 parameter and known decode function `", arg, "`"), ffile, fline);
                }
                let dr_lo, dr_hi = di_fn_rets(di, targ_idx);
                let dec_rets = dr_hi - dr_lo;
                let dec_r0_ty: const u8[:] = if dec_rets > 0 { decl_str(pool, rets[di.ret_idx[dr_lo]].ty) } else { pool[0..0] };
                if dec_rets != 1 && dec_rets != 2 {
                    fail(str("@law::non_malleable on `", owner, "` decoder `", arg, "` must return T, (T, bool), or { val: T, ok: bool }"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                if is_byte_buf_ty(rty) {
                    let cs = if rty == "u8[>..]" { "__canon[..]" } else { "__canon" };
                    let rs = if rty == "u8[>..]" { "__r[..]" } else { "__r" };
                    format(call_code, "        let __canon = ", owner, "(", p_names[0], ");\n");
                    if dec_rets == 2 {
                        let dv_in = if dec_r0_ty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__v[..]" } else { "__v" };
                        format(call_code, "        let __dv, __dok = ", targ, "(", cs, ");\n",
                               "        var __rt_ok = __dok && (");
                        emit_eq_expr("__dv", dec_r0_ty, p_names[0], p_tys[0], call_code);
                        call_code.append(");\n");
                        format(call_code, "        let __nm_ok = __rt_ok && law::check_non_malleable_bytes(", cs, ") { __raw, __reenc =>\n",
                               "            let __v, __ok = ", targ, "(__raw);\n",
                               "            if !__ok { false } else {\n",
                               "                let __r = ", owner, "(", dv_in, ");\n",
                               "                __reenc.append(", rs, ");\n",
                               "                true\n            }\n        };\n");
                    } else if same_prop_ty(dec_r0_ty, p_tys[0]) {
                        let dv_in = if dec_r0_ty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__v[..]" } else { "__v" };
                        format(call_code, "        let __dv = ", targ, "(", cs, ");\n",
                               "        var __rt_ok = ");
                        emit_eq_expr("__dv", dec_r0_ty, p_names[0], p_tys[0], call_code);
                        call_code.append(";\n");
                        format(call_code, "        let __nm_ok = __rt_ok && law::check_non_malleable_bytes(", cs, ") { __raw, __reenc =>\n",
                               "            let __v = ", targ, "(__raw);\n",
                               "            let __r = ", owner, "(", dv_in, ");\n",
                               "            __reenc.append(", rs, ");\n",
                               "            true\n        };\n");
                    } else {
                        format(call_code, "        let __d = ", targ, "(", cs, ");\n",
                               "        var __rt_ok = __d.ok && (");
                        emit_eq_expr("__d.val", p_tys[0], p_names[0], p_tys[0], call_code);
                        call_code.append(");\n");
                        format(call_code, "        let __nm_ok = __rt_ok && law::check_non_malleable_bytes(", cs, ") { __raw, __reenc =>\n",
                               "            let __dr = ", targ, "(__raw);\n",
                               "            if !__dr.ok { false } else {\n",
                               "                let __r = ", owner, "(__dr.val);\n",
                               "                __reenc.append(", rs, ");\n",
                               "                true\n            }\n        };\n");
                    }
                    pred_expr.append("__nm_ok");
                } else {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__raw", rty, arg_code);
                    if dec_rets == 2 {
                        format(call_code, "        let __dv, __dok = ", targ, "(", owner, "(", p_names[0], "));\n",
                               "        let __rv, __rok = ", targ, "(__raw);\n",
                               "        let __nm_ok = __dok && (");
                        emit_eq_expr("__dv", dec_r0_ty, p_names[0], p_tys[0], call_code);
                        call_code.append(") && (!__rok || (");
                        emit_eq_expr(str(owner, "(__rv)")[..], rty, "__raw", rty, call_code);
                        call_code.append("));\n");
                    } else if same_prop_ty(dec_r0_ty, p_tys[0]) {
                        format(call_code, "        let __dv = ", targ, "(", owner, "(", p_names[0], "));\n",
                               "        let __re = ", owner, "(", targ, "(__raw));\n",
                               "        let __nm_ok = (");
                        emit_eq_expr("__dv", dec_r0_ty, p_names[0], p_tys[0], call_code);
                        call_code.append(") && (");
                        emit_eq_expr("__re", rty, "__raw", rty, call_code);
                        call_code.append(");\n");
                    } else {
                        format(call_code, "        let __d = ", targ, "(", owner, "(", p_names[0], "));\n",
                               "        let __dr = ", targ, "(__raw);\n",
                               "        let __nm_ok = __d.ok && (");
                        emit_eq_expr("__d.val", p_tys[0], p_names[0], p_tys[0], call_code);
                        call_code.append(") && (!__dr.ok || (");
                        emit_eq_expr(str(owner, "(__dr.val)")[..], rty, "__raw", rty, call_code);
                        call_code.append("));\n");
                    }
                    pred_expr.append("__nm_ok");
                }
            } else if kind == "equiv" {
                if p_tys.len < 1 || p_tys.len > 2 || !is_valid_qident(arg) {
                    fail(str("@law::equiv on `", owner, "` requires 1-2 parameters and valid reference identifier"), ffile, fline);
                }
                if p_tys.len == 1 {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                    format(call_code, "        let __lhs = ", owner, "(", p_names[0], ");\n");
                    format(call_code, "        let __rhs = ", targ, "(", p_names[0], ");\n");
                } else {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[1], p_tys[1], arg_code);
                    if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                    format(call_code, "        let __lhs = ", owner, "(", p_names[0], ", ", p_names[1], ");\n");
                    format(call_code, "        let __rhs = ", targ, "(", p_names[0], ", ", p_names[1], ");\n");
                }
                emit_eq_expr("__lhs", rty, "__rhs", rty, pred_expr);
            } else if kind == "conservation" {
                if p_tys.len != 1 || !same_prop_ty(p_tys[0], rty) || !is_valid_qident(arg) {
                    fail(str("@law::conservation on `", owner, "` requires fn(T) -> T and valid measure identifier"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                format(call_code, "        let __st1 = ", owner, "(", p_names[0], ");\n");
                let st1_in = if rty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__st1[..]" } else { "__st1" };
                format(call_code, "        let __m1 = ", targ, "(", st1_in, ");\n");
                format(call_code, "        let __m0 = ", targ, "(", p_names[0], ");\n");
                pred_expr.append("__m1 == __m0");
            } else if kind == "commutative" {
                if p_tys.len != 2 || p_tys[0] != p_tys[1] {
                    fail(str("@law::commutative on `", owner, "` requires fn(T, T) -> U"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[1], p_tys[1], arg_code);
                if req_cond.len > 0 {
                    var r_sw: u8[>..] = []; subst_idents(req_cond[..], p_names[0], p_names[1], p_names[1], p_names[0], r_sw);
                    format(req_guard, "(", req_cond[..], ") && (", r_sw[..], ")");
                }
                format(call_code, "        let __ab = ", owner, "(", p_names[0], ", ", p_names[1], ");\n");
                format(call_code, "        let __ba = ", owner, "(", p_names[1], ", ", p_names[0], ");\n");
                emit_eq_expr("__ab", rty, "__ba", rty, pred_expr);
            } else if kind == "associative" {
                if p_tys.len != 2 || p_tys[0] != p_tys[1] || !same_prop_ty(p_tys[0], rty) {
                    fail(str("@law::associative on `", owner, "` requires fn(T, T) -> T"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__a", p_tys[0], arg_code);
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__b", p_tys[0], arg_code);
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__c", p_tys[0], arg_code);
                if req_cond.len > 0 {
                    var r1: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__a", p_names[1], "__b", r1);
                    var r2: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__b", p_names[1], "__c", r2);
                    format(req_guard, "(", r1[..], ") && (", r2[..], ")");
                }
                format(call_code, "        let __ab = ", owner, "(__a, __b);\n");
                format(call_code, "        let __bc = ", owner, "(__b, __c);\n");
                let ab_in = if rty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__ab[..]" } else { "__ab" };
                let bc_in = if rty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__bc[..]" } else { "__bc" };
                if req_cond.len > 0 {
                    var r3: u8[>..] = []; subst_idents(req_cond[..], p_names[0], ab_in, p_names[1], "__c", r3);
                    var r4: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__a", p_names[1], bc_in, r4);
                    format(call_code, "        if !((", r3[..], ") && (", r4[..], ")) { continue; }\n");
                }
                format(call_code, "        let __lhs = ", owner, "(", ab_in, ", __c);\n");
                format(call_code, "        let __rhs = ", owner, "(__a, ", bc_in, ");\n");
                emit_eq_expr("__lhs", rty, "__rhs", rty, pred_expr);
            } else if kind == "inflationary" {
                if !is_valid_qident(arg) {
                    fail(str("@law::inflationary on `", owner, "` requires valid `leq` identifier"), ffile, fline);
                }
                if p_tys.len == 2 && p_tys[0] == p_tys[1] && p_tys[0] == rty {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[1], p_tys[1], arg_code);
                    if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                    format(call_code, "        let __j = ", owner, "(", p_names[0], ", ", p_names[1], ");\n");
                    format(pred_expr, targ, "(", p_names[0], ", __j) && ", targ, "(", p_names[1], ", __j)");
                } else if p_tys.len == 1 && p_tys[0] == rty {
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                    format(call_code, "        let __j = ", owner, "(", p_names[0], ");\n");
                    format(pred_expr, targ, "(", p_names[0], ", __j)");
                } else {
                    fail(str("@law::inflationary on `", owner, "` requires fn(T) -> T or fn(T, T) -> T"), ffile, fline);
                }
            } else if kind == "delta_sound" {
                if !is_valid_qident(arg) || !is_valid_qident(arg2) || p_tys.len < 1 || p_tys.len > 2 || p_tys[0] != rty {
                    fail(str("@law::delta_sound on `", owner, "` requires fn(T[, A]) -> T and valid (mut_full, join) identifiers"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if p_tys.len == 2 { emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[1], p_tys[1], arg_code); }
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                if p_tys.len == 1 {
                    format(call_code, "        let __lhs = ", targ2, "(", p_names[0], ", ", owner, "(", p_names[0], "));\n");
                    format(call_code, "        let __rhs = ", targ, "(", p_names[0], ");\n");
                } else {
                    format(call_code, "        let __lhs = ", targ2, "(", p_names[0], ", ", owner, "(", p_names[0], ", ", p_names[1], "));\n");
                    format(call_code, "        let __rhs = ", targ, "(", p_names[0], ", ", p_names[1], ");\n");
                }
                emit_eq_expr("__lhs", rty, "__rhs", rty, pred_expr);
            } else if kind == "deterministic" {
                if p_tys.len < 1 || p_tys.len > 2 {
                    fail(str("@law::deterministic on `", owner, "` requires 1 or 2 parameters"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if p_tys.len == 2 { emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[1], p_tys[1], arg_code); }
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                if p_tys.len == 1 {
                    format(call_code, "        let __r1 = ", owner, "(", p_names[0], ");\n");
                    format(call_code, "        let __r2 = ", owner, "(", p_names[0], ");\n");
                } else {
                    format(call_code, "        let __r1 = ", owner, "(", p_names[0], ", ", p_names[1], ");\n");
                    format(call_code, "        let __r2 = ", owner, "(", p_names[0], ", ", p_names[1], ");\n");
                }
                emit_eq_expr("__r1", rty, "__r2", rty, pred_expr);
            } else if kind == "metamorphic" {
                if p_tys.len != 1 || !is_valid_qident(arg) || !is_valid_qident(arg2) {
                    fail(str("@law::metamorphic on `", owner, "` requires fn(T) -> U and valid (xform_in, rel_out) identifiers"), ffile, fline);
                }
                emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                if req_cond.len > 0 { req_guard.append(req_cond[..]); }
                let tx_rty = fn_ret0_ty(pool[..], di, rets[..], targ_idx, p_tys[0]);
                let tx_in = if tx_rty == "u8[>..]" && p_tys[0] != "u8[>..]" { "__tx[..]" } else { "__tx" };
                let tx_kw = if tx_rty == "u8[>..]" && p_tys[0] == "u8[:]" { "var" } else { "let" };
                format(call_code, "        ", tx_kw, " __tx = ", targ, "(", p_names[0], ");\n");
                if req_cond.len > 0 {
                    var rtx: u8[>..] = []; subst_idents(req_cond[..], p_names[0], tx_in, "", "", rtx);
                    format(call_code, "        if !(", rtx[..], ") { continue; }\n");
                }
                let y1_in = if rty == "u8[>..]" { "__y1[..]" } else { "__y1" };
                let y2_in = if rty == "u8[>..]" { "__y2[..]" } else { "__y2" };
                format(call_code, "        let __y1 = ", owner, "(", p_names[0], ");\n");
                format(call_code, "        let __y2 = ", owner, "(", tx_in, ");\n");
                format(pred_expr, targ2, "(", y1_in, ", ", y2_in, ")");
            } else if kind == "non_interference" {
                let has_out = arg2.len > 0;
                if has_out && !is_valid_qident(arg2) {
                    fail(str("@law::non_interference on `", owner, "` has invalid out_eq identifier"), ffile, fline);
                }
                if arg.len == 0 {
                    if p_tys.len != 2 {
                        fail(str("@law::non_interference() on `", owner, "` without pub_eq requires fn(Pub, Sec) -> Out"), ffile, fline);
                    }
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, p_names[0], p_tys[0], arg_code);
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__s1", p_tys[1], arg_code);
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__s2", p_tys[1], arg_code);
                    if req_cond.len > 0 {
                        var r1: u8[>..] = []; subst_idents(req_cond[..], p_names[1], "__s1", "", "", r1);
                        var r2: u8[>..] = []; subst_idents(req_cond[..], p_names[1], "__s2", "", "", r2);
                        format(req_guard, "(", r1[..], ") && (", r2[..], ")");
                    }
                    format(call_code, "        let __y1 = ", owner, "(", p_names[0], ", __s1);\n");
                    format(call_code, "        let __y2 = ", owner, "(", p_names[0], ", __s2);\n");
                } else {
                    if p_tys.len != 1 || !is_valid_qident(arg) {
                        fail(str("@law::non_interference(pub_eq) on `", owner, "` requires fn(T) -> Out and valid pub_eq identifier"), ffile, fline);
                    }
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__a", p_tys[0], arg_code);
                    emit_prop_arg(pool[..], structs[..], enums[..], owner_ns, "__b", p_tys[0], arg_code);
                    if req_cond.len > 0 {
                        var ra: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__a", "", "", ra);
                        var rb: u8[>..] = []; subst_idents(req_cond[..], p_names[0], "__b", "", "", rb);
                        format(req_guard, "(", ra[..], ") && (", rb[..], ") && ", targ, "(__a, __b)");
                    } else {
                        format(req_guard, targ, "(__a, __b)");
                    }
                    format(call_code, "        let __y1 = ", owner, "(__a);\n");
                    format(call_code, "        let __y2 = ", owner, "(__b);\n");
                }
                if has_out {
                    let y1_in = if rty == "u8[>..]" { "__y1[..]" } else { "__y1" };
                    let y2_in = if rty == "u8[>..]" { "__y2[..]" } else { "__y2" };
                    format(pred_expr, targ2, "(", y1_in, ", ", y2_in, ")");
                } else {
                    emit_eq_expr("__y1", rty, "__y2", rty, pred_expr);
                }
            } else {
                fail(str("@law::", kind, " on `", owner, "` is not supported for non-scalar types"), ffile, fline);
            }

            // Emit `#if !BUILD_RELEASE` `@spec::scenario` (0 B under `--release`) with deterministic shrinking!
            code.append("#if !BUILD_RELEASE {\n");
            format(code, "@spec::scenario(\"", sc_nm[..], "\", \"sim\", 16)\n");
            format(code, "fn ", fn_prop_nm[..], "(__law_ctx: spec::ScenarioCtx&) {\n");
            code.append("    var __rng: u64 = __law_ctx.seed ^ 0x9E3779B97F4A7C15;\n");
            code.append("    var __ok = true;\n");
            code.append("    var __checked: i64 = 0;\n");
            code.append("    var __fail_trial: i64 = -1;\n");
            code.append("    for __ti in 0..64 {\n");
            code.append("        if __checked >= 16 { break; }\n");
            code.append(arg_code[..]);
            if req_guard.len > 0 {
                format(code, "        if !(", req_guard[..], ") { continue; }\n");
            }
            code.append(call_code[..]);
            code.append("        __checked += 1;\n");
            format(code, "        if !(", pred_expr[..], ") {\n");
            // Deterministic shrink on byte-slice 1st arg via `law::shrink_i64` toward minimal failing prefix length!
            if p_tys.len == 1 && (p_tys[0] == "u8[:]" || p_tys[0] == "const u8[:]") &&
               (kind == "roundtrip" || kind == "equiv" || kind == "idempotent" || kind == "deterministic" || kind == "metamorphic") {
                let p0n = p_names[0];
                format(code, "            let __min_len = law::shrink_i64(__buf_", p0n, ".len) { __sl =>\n");
                if p_tys[0] == "u8[:]" {
                    format(code, "                var __sc: u8[>..] = []; __sc.append(__buf_", p0n, "[0..__sl]);\n",
                           "                let __sub: u8[:] = __sc[..];\n");
                } else {
                    format(code, "                let __sub: const u8[:] = __buf_", p0n, "[0..__sl];\n");
                }
                if req_cond.len > 0 {
                    var rsub: u8[>..] = []; subst_idents(req_cond[..], p0n, "__sub", "", "", rsub);
                    format(code, "                if !(", rsub[..], ") { true } else {\n");
                }
                if kind == "roundtrip" {
                    let ea = if rty == "u8[>..]" { "__e[..]" } else { "__e" };
                    let drty = fn_ret0_ty(pool[..], di, rets[..], targ_idx, p_tys[0]);
                    format(code, "                    let __e = ", owner, "(__sub); let __d = ", targ, "(", ea, ");\n",
                           "                    ");
                    emit_eq_expr("__d", drty, "__sub", p_tys[0], code);
                    code.append("\n");
                } else if kind == "idempotent" {
                    let f1a = if rty == "u8[>..]" { "__f1[..]" } else { "__f1" };
                    let f1_kw = if rty == "u8[>..]" && p_tys[0] == "u8[:]" { "var" } else { "let" };
                    format(code, "                    ", f1_kw, " __f1 = ", owner, "(__sub);\n");
                    if req_cond.len > 0 {
                        var rf1: u8[>..] = []; subst_idents(req_cond[..], p0n, f1a, "", "", rf1);
                        format(code, "                    if !(", rf1[..], ") { true } else { let __f2 = ", owner, "(", f1a, "); ");
                        emit_eq_expr("__f2", rty, "__f1", rty, code);
                        code.append(" }\n");
                    } else {
                        format(code, "                    let __f2 = ", owner, "(", f1a, ");\n                    ");
                        emit_eq_expr("__f2", rty, "__f1", rty, code);
                        code.append("\n");
                    }
                } else if kind == "deterministic" {
                    format(code, "                    let __a = ", owner, "(__sub); let __b = ", owner, "(__sub);\n",
                           "                    ");
                    emit_eq_expr("__a", rty, "__b", rty, code);
                    code.append("\n");
                } else if kind == "metamorphic" {
                    let tx_rty2 = fn_ret0_ty(pool[..], di, rets[..], targ_idx, p_tys[0]);
                    let txa = if tx_rty2 == "u8[>..]" && p_tys[0] != "u8[>..]" { "__tx[..]" } else { "__tx" };
                    let tx_kw2 = if tx_rty2 == "u8[>..]" && p_tys[0] == "u8[:]" { "var" } else { "let" };
                    let y1a = if rty == "u8[>..]" { "__a[..]" } else { "__a" };
                    let y2a = if rty == "u8[>..]" { "__b[..]" } else { "__b" };
                    format(code, "                    ", tx_kw2, " __tx = ", targ, "(__sub);\n");
                    if req_cond.len > 0 {
                        var rtx2: u8[>..] = []; subst_idents(req_cond[..], p0n, txa, "", "", rtx2);
                        format(code, "                    if !(", rtx2[..], ") { true } else { let __a = ", owner,
                               "(__sub); let __b = ", owner, "(", txa, "); ", targ2, "(", y1a, ", ", y2a, ") }\n");
                    } else {
                        format(code, "                    let __a = ", owner, "(__sub); let __b = ", owner, "(", txa, ");\n",
                               "                    ", targ2, "(", y1a, ", ", y2a, ")\n");
                    }
                } else {
                    format(code, "                    let __a = ", owner, "(__sub); let __b = ", targ, "(__sub);\n",
                           "                    ");
                    emit_eq_expr("__a", rty, "__b", rty, code);
                    code.append("\n");
                }
                if req_cond.len > 0 { code.append("                }\n"); }
                code.append("            };\n");
                format(code, "            __fail_trial = __min_len;\n");
            } else {
                code.append("            __fail_trial = __ti;\n");
            }
            code.append("            __ok = false;\n");
            code.append("            break;\n");
            code.append("        }\n");
            code.append("    }\n");
            format(code, "    if !__ok { let _ = spec::scenario_then(__law_ctx, str(\"", sc_nm[..], " cex=\", __fail_trial)[..], false); }\n");
            format(code, "    else { let _ = spec::scenario_then(__law_ctx, \"", sc_nm[..], "\", __checked > 0); }\n");
            code.append("}\n}\n");
            prop_count += 1;
        }
        emit_line_reset(code);
    }

    format(code, "const LAW_Z3_PROOFS: i64 = ", z3_count, ";\n");
    format(code, "const LAW_PROP_SCENARIOS: i64 = ", prop_count, ";\n");
    format(code, "const LAW_PROOF_STEPS: i64 = ", proof_step_count, ";\n");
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
// Delegates directly to `check_chunk_split_equiv` (which covers 1-shot, 1-byte trickle, 2-way,
// 3-way+zero chunks, `[64, 65, 1024, 1025]` block boundaries, & 8 PRNG schedules) after checking `expected`.
fn check_streaming_parity<F: fn(const u8[:], const i64[:], u8[>..]&) -> bool>(
    input: const u8[:], expected: const u8[:], seed: u64 = 0x9E3779B97F4A7C15
) -> bool {
    let one: i64[1] = [input.len];
    var out: u8[>..] = [];
    if !F(input, one[..], out) || out[..] != expected { return false; }
    return check_chunk_split_equiv(input, false, false, seed) { inp, cuts, o => F(inp, cuts, o) };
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

    // 4. Leading-zero + 3-way adversarial splits + hash-block boundary schedules `[64, 65, 1024, 1025]`
    cuts.clear();
    cuts.push(0);
    if n > 0 { cuts.push(n); }
    out.clear();
    let okz = F(input, cuts[..], out);
    if okz != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }

    let blk_sizes: i64[5] = [63, 64, 65, 1024, 1025];
    for cs in blk_sizes {
        if cs >= n { continue; }
        cuts.clear();
        var pos: i64 = 0;
        while pos < n {
            let take = if pos + cs <= n { cs } else { n - pos };
            cuts.push(take);
            pos += take;
        }
        out.clear();
        let okb = F(input, cuts[..], out);
        if okb != ok_base || (!expect_fail && out[..] != base_out[..]) { return false; }
    }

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
