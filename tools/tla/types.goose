// Stage 50A-2 (`CP-175b`): Unified 3-Stage TLA+ Type & `TypeOK` Inference Engine (`tools/tla/types.goose`).
// Replaces ad-hoc type walkers with ONE shared 3-pass pipeline feeding `smt_init_types`, `--lift`,
// `50B` `--lift-gpu`, and `goose tla infer-types [--emit-typeok] [--emit-apalache-types]`:
//   Pass 1: HM + Row Unification (`Init` <-> `Next` <-> invariants) respecting Snowcat `@type:`/`@typeAlias:`
//   Pass 2: Symbolic Domain Lattice (`CONSTANT`-preserving widening, tagged record unions, dynamic-domain funs)
//   Pass 3: `tla_sts1` grounding (`<5 ms`, 0 BFS) + Z3 1-induction (`PROVED_INDUCTIVE` vs `REACHABLE_IN_CFG`)

import std, vals, front, interp;

const TY_UNK:    i64 = 0;
const TY_INT:    i64 = 1;
const TY_BOOL:   i64 = 2;
const TY_STR:    i64 = 3;
const TY_REAL:   i64 = 4;
const TY_SET:    i64 = 5;
const TY_SEQ:    i64 = 6;
const TY_FUN:    i64 = 7;
const TY_REC:    i64 = 8;
const TY_TUPLE:  i64 = 9;
const TY_UNION:  i64 = 10;

struct InferredField {
    var_idx:  i64 = -1,
    fname:    i64 = -1,
    kind:     i64 = TY_UNK,
    elem_k:   i64 = TY_UNK,
}

struct InferredVarType {
    var_idx:      i64  = -1,
    kind:         i64  = TY_UNK,
    elem_k:       i64  = TY_UNK,
    val_k:        i64  = TY_UNK,
    dom_node:     i64  = -1,  // AST node of symbolic domain (e.g. `0..N`, `Nodes`, `BOOLEAN`, `[D -> R]`)
    dyn_dom_node: i64  = -1,  // dynamic-domain superset `U` for `\E D \in SUBSET U : f \in [D -> R]`
    has_int_lo:   bool = false,
    has_int_hi:   bool = false,
    int_lo:       i64  = 0,
    int_hi:       i64  = 0,
    int_widened:  bool = false,
    from_annot:   bool = false,
    bit_width:    i64  = 64,
}

var ty_vars:   InferredVarType[>..] = [];
var ty_fields: InferredField[>..]   = [];

fn ty_trim(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

// Parse Snowcat / Apalache `@type:` string (resolving `@typeAlias:` `$name` references) into `(kind, elem_k, val_k)`.
recursive fn ty_parse_snowcat(raw: const u8[:], depth: i64 = 8) -> i64, i64, i64 {
    if depth <= 0 { return TY_UNK, TY_UNK, TY_UNK; }
    let t = ty_trim(raw);
    if t.len == 0 { return TY_UNK, TY_UNK, TY_UNK; }
    if t[0] == '$' {
        let resolved = type_alias_for(t[1..]);
        if resolved.len > 0 { return ty_parse_snowcat(resolved, depth - 1); }
    }
    if t == "Int" || t == "int" || t == "i64" || t == "i32" || t == "u64" || t == "u32" { return TY_INT, TY_UNK, TY_UNK; }
    if t == "Real" || t == "real" || t == "f64" || t == "f32" { return TY_REAL, TY_UNK, TY_UNK; }
    if t == "Bool" || t == "bool" || t == "BOOLEAN" { return TY_BOOL, TY_UNK, TY_UNK; }
    if t == "Str" || t == "str" || t == "STRING" { return TY_STR, TY_UNK, TY_UNK; }
    if starts_with(t, "Set(") && t[t.len - 1] == ')' {
        let ek, _, _ = ty_parse_snowcat(t[4..t.len - 1]);
        return TY_SET, ek, TY_UNK;
    }
    if starts_with(t, "Seq(") && t[t.len - 1] == ')' {
        let ek, _, _ = ty_parse_snowcat(t[4..t.len - 1]);
        return TY_SEQ, ek, TY_UNK;
    }
    if starts_with(t, "Array(") && t[t.len - 1] == ')' {
        let inner = t[6..t.len - 1];
        let cm = find_byte(inner, ',');
        if cm > 0 {
            let kk, _, _ = ty_parse_snowcat(inner[..cm]);
            let vk, _, _ = ty_parse_snowcat(inner[cm + 1..]);
            return TY_FUN, kk, vk;
        }
        return TY_FUN, TY_INT, TY_INT;
    }
    if t[0] == '[' && t[t.len - 1] == ']' {
        let inner = ty_trim(t[1..t.len - 1]);
        let arr = find_bytes(inner, "->");
        if arr > 0 {
            let kk, _, _ = ty_parse_snowcat(inner[..arr]);
            let vk, _, _ = ty_parse_snowcat(inner[arr + 2..]);
            return TY_FUN, kk, vk;
        }
        return TY_REC, TY_UNK, TY_UNK;
    }
    let arr = find_bytes(t, "->");
    if arr > 0 {
        let kk, _, _ = ty_parse_snowcat(t[..arr]);
        let vk, _, _ = ty_parse_snowcat(t[arr + 2..]);
        return TY_FUN, kk, vk;
    }
    if starts_with(t, "<<") && t.len >= 4 && t[t.len - 2] == '>' && t[t.len - 1] == '>' {
        return TY_TUPLE, TY_UNK, TY_UNK;
    }
    if t[0] == '{' && t[t.len - 1] == '}' { return TY_REC, TY_UNK, TY_UNK; }
    return TY_UNK, TY_UNK, TY_UNK;
}

fn ty_add_field(vi: i64, fnm: i64, k: i64, ek: i64) {
    for i in 0..ty_fields.len {
        if ty_fields[i].var_idx == vi && ty_fields[i].fname == fnm {
            if ty_fields[i].kind == TY_UNK && k != TY_UNK { ty_fields[i].kind = k; ty_fields[i].elem_k = ek; }
            return;
        }
    }
    ty_fields.push(InferredField { var_idx: vi, fname: fnm, kind: k, elem_k: ek });
}

fn ty_unify_kind(cur_k: i64, new_k: i64) -> i64 {
    if new_k == TY_UNK { return cur_k; }
    if cur_k == TY_UNK { return new_k; }
    if cur_k == new_k { return cur_k; }
    if cur_k == TY_UNION || new_k == TY_UNION { return TY_UNION; }
    if (cur_k == TY_INT && new_k == TY_REAL) || (cur_k == TY_REAL && new_k == TY_INT) { return TY_REAL; }
    if (cur_k == TY_REC && new_k == TY_FUN) || (cur_k == TY_FUN && new_k == TY_REC) { return TY_REC; }
    // Josh Vera #89 fix: widen conflicting kinds to TY_UNION instead of silently keeping cur_k!
    return TY_UNION;
}

// Pass 1 helper: infer `(kind, elem_k, val_k)` of an AST expression node.
recursive fn ty_infer_expr(n: i64, depth: i64) -> i64, i64, i64 {
    if n < 0 || depth <= 0 { return TY_UNK, TY_UNK, TY_UNK; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_NUM { return TY_INT, TY_UNK, TY_UNK; }
    if k == N_CONSTV {
        let cvk = vk(nd.a);
        if cvk == V_BOOL { return TY_BOOL, TY_UNK, TY_UNK; }
        if cvk == V_INT { return TY_INT, TY_UNK, TY_UNK; }
        if cvk == V_STR || cvk == V_MVAL { return TY_STR, TY_UNK, TY_UNK; }
        if cvk == V_SET {
            if vlen(nd.a) > 0 {
                let e0 = vk(velem(nd.a, 0));
                if e0 == V_BOOL { return TY_SET, TY_BOOL, TY_UNK; }
                if e0 == V_STR || e0 == V_MVAL { return TY_SET, TY_STR, TY_UNK; }
                if e0 == V_FUN { return TY_SET, TY_REC, TY_UNK; }
            }
            return TY_SET, TY_INT, TY_UNK;
        }
        if cvk == V_FUN {
            if vlen(nd.a) >= 2 && vk(velem(nd.a, 0)) == V_STR { return TY_REC, TY_STR, TY_INT; }
            let vk0 = if vlen(nd.a) >= 2 && vk(velem(nd.a, 1)) == V_BOOL { TY_BOOL } else { TY_INT };
            return TY_FUN, TY_INT, vk0;
        }
    }
    if k == N_VAR {
        if nd.a >= 0 && nd.a < ty_vars.len {
            return ty_vars[nd.a].kind, ty_vars[nd.a].elem_k, ty_vars[nd.a].val_k;
        }
        return TY_UNK, TY_UNK, TY_UNK;
    }
    if k == N_PRIME { return ty_infer_expr(nd.a, depth - 1); }
    if k == N_DEF {
        if defs[nd.a].is_rec { return TY_UNK, TY_UNK, TY_UNK; }
        return ty_infer_expr(defs[nd.a].body, depth - 1);
    }
    if k == N_PLUS || k == N_MINUS || k == N_STAR || k == N_DIV || k == N_MOD || k == N_POW {
        let lk, _, _ = ty_infer_expr(nd.a, depth - 1);
        let rk, _, _ = ty_infer_expr(nd.b, depth - 1);
        if lk == TY_REAL || rk == TY_REAL { return TY_REAL, TY_UNK, TY_UNK; }
        return TY_INT, TY_UNK, TY_UNK;
    }
    if k == N_AND || k == N_OR || k == N_NOT || k == N_IMPLIES || k == N_EQUIV
        || k == N_EQ || k == N_NEQ || k == N_IN || k == N_NOTIN || k == N_SUBEQ
        || k == N_LT || k == N_GT || k == N_LE || k == N_GE {
        return TY_BOOL, TY_UNK, TY_UNK;
    }
    if k == N_DOTDOT || k == N_NAT || k == N_INTSET { return TY_SET, TY_INT, TY_UNK; }
    if k == N_REALSET { return TY_SET, TY_REAL, TY_UNK; }
    if k == N_STRSET { return TY_SET, TY_STR, TY_UNK; }
    if k == N_SEQSET {
        let sk, ek, _ = ty_infer_expr(nd.a, depth - 1);
        return TY_SET, TY_SEQ, if sk == TY_SET { ek } else { TY_INT };
    }
    if k == N_SETENUM {
        var ek = TY_UNK;
        for i in 0..nd.n {
            let ck, _, _ = ty_infer_expr(kid(n, i), depth - 1);
            ek = ty_unify_kind(ek, ck);
        }
        return TY_SET, ek, TY_UNK;
    }
    if k == N_CUP || k == N_CAP || k == N_SETMINUS {
        let _, e1, _ = ty_infer_expr(nd.a, depth - 1);
        let _, e2, _ = ty_infer_expr(nd.b, depth - 1);
        return TY_SET, ty_unify_kind(e1, e2), TY_UNK;
    }
    if k == N_TUPLE {
        if nd.n == 0 { return TY_SEQ, TY_UNK, TY_UNK; }
        let ek, _, _ = ty_infer_expr(kid(n, 0), depth - 1);
        return TY_SEQ, ek, TY_UNK;
    }
    if k == N_CIRC {
        let _, e1, _ = ty_infer_expr(nd.a, depth - 1);
        let _, e2, _ = ty_infer_expr(nd.b, depth - 1);
        return TY_SEQ, ty_unify_kind(e1, e2), TY_UNK;
    }
    if k == N_REC || k == N_RECSET { return TY_REC, TY_STR, TY_UNK; }
    if k == N_FUNC || k == N_FUNCSET {
        let vk0, _, _ = ty_infer_expr(nd.a, depth - 1);
        return TY_FUN, TY_INT, if vk0 != TY_UNK { vk0 } else { TY_INT };
    }
    if k == N_EXCEPT { return ty_infer_expr(nd.a, depth - 1); }
    if k == N_IF {
        let tk, te, tv = ty_infer_expr(nd.b, depth - 1);
        let fk, fe, fv = ty_infer_expr(nd.c, depth - 1);
        return ty_unify_kind(tk, fk), ty_unify_kind(te, fe), ty_unify_kind(tv, fv);
    }
    return TY_UNK, TY_UNK, TY_UNK;
}

fn ty_record_int_lit(vi: i64, val: i64) {
    if !ty_vars[vi].has_int_lo || val < ty_vars[vi].int_lo { ty_vars[vi].int_lo = val; ty_vars[vi].has_int_lo = true; }
    if !ty_vars[vi].has_int_hi || val > ty_vars[vi].int_hi { ty_vars[vi].int_hi = val; ty_vars[vi].has_int_hi = true; }
}

// Pass 1 & 2 walker: unify variable assignments (`v = e`, `v' = e`, `v \in S`, `v' \in S`) & record row fields.
recursive fn ty_walk_constraints(n: i64, depth: i64) {
    if n < 0 || depth <= 0 { return; }
    let nd = nodes[n];
    let k = nd.k;
    if k == N_DEF {
        if !defs[nd.a].is_rec { ty_walk_constraints(defs[nd.a].body, depth - 1); }
        return;
    }
    if k == N_APPLY {
        let d = defs[nd.a];
        if !d.is_rec { ty_walk_constraints(d.body, depth - 1); }
        // Recurse into N_APPLY arguments so `Do(x' = x + 1)` widens `x`!
        for i in 0..nd.n {
            let kn = kid(n, i);
            ty_walk_constraints(kn, depth - 1);
            var vi: i64 = -1;
            if nodes[kn].k == N_VAR { vi = nodes[kn].a; }
            else if nodes[kn].k == N_PRIME && nodes[nodes[kn].a].k == N_VAR { vi = nodes[nodes[kn].a].a; }
            if vi >= 0 && vi < ty_vars.len {
                if nodes[kn].k == N_PRIME || (i < d.np && param_is_primed(d.body, params[d.p0 + i], 16)) {
                    ty_vars[vi].int_widened = true;
                }
            }
        }
        return;
    }
    if k == N_CASE {
        for i in 0..nd.n {
            let arm = nodes[kid(n, i)];
            ty_walk_constraints(arm.b, depth - 1);
        }
        return;
    }
    if k == N_LET {
        for i in 0..nd.n { ty_walk_constraints(nodes[kid(n, i)].b, depth - 1); }
        ty_walk_constraints(nd.a, depth - 1);
        return;
    }
    if k == N_EXCEPT {
        ty_walk_constraints(nd.a, depth - 1);
        for i in 0..nd.n { ty_walk_constraints(nodes[kid(n, i)].b, depth - 1); }
        return;
    }
    if k == N_AND || k == N_OR {
        for i in 0..nd.n { ty_walk_constraints(kid(n, i), depth - 1); }
        return;
    }
    if k == N_IMPLIES || k == N_EQUIV {
        ty_walk_constraints(nd.a, depth - 1);
        ty_walk_constraints(nd.b, depth - 1);
        return;
    }
    if k == N_NOT {
        ty_walk_constraints(nd.a, depth - 1);
        return;
    }
    if k == N_EXISTS || k == N_FORALL {
        ty_walk_constraints(nd.a, depth - 1);
        return;
    }
    if k == N_IF {
        ty_walk_constraints(nd.b, depth - 1);
        ty_walk_constraints(nd.c, depth - 1);
        return;
    }
    if k == N_EQ || k == N_IN {
        var vi: i64 = -1;
        let la = nd.a;
        if nodes[la].k == N_VAR { vi = nodes[la].a; }
        else if nodes[la].k == N_PRIME && nodes[nodes[la].a].k == N_VAR { vi = nodes[nodes[la].a].a; }
        if vi >= 0 && vi < ty_vars.len {
            let rhs = nd.b;
            if k == N_EQ {
                let rk, re, rv = ty_infer_expr(rhs, 12);
                if !ty_vars[vi].from_annot {
                    ty_vars[vi].kind = ty_unify_kind(ty_vars[vi].kind, rk);
                    ty_vars[vi].elem_k = ty_unify_kind(ty_vars[vi].elem_k, re);
                    ty_vars[vi].val_k = ty_unify_kind(ty_vars[vi].val_k, rv);
                }
                if nodes[rhs].k == N_NUM && vk(nodes[rhs].a) == V_INT {
                    ty_record_int_lit(vi, vint(nodes[rhs].a));
                } else if nodes[rhs].k == N_CONSTV && vk(nodes[rhs].a) == V_INT {
                    ty_record_int_lit(vi, vint(nodes[rhs].a));
                } else if rk == TY_INT || nodes[rhs].k == N_EXCEPT || nodes[rhs].k == N_APPLY || nodes[rhs].k == N_CASE || nodes[rhs].k == N_LET {
                    // Pass 2 Symbolic Domain Lattice widening: non-literal integer / compound expr widens finite range to Int/Nat!
                    ty_vars[vi].int_widened = true;
                }
                if nodes[rhs].k == N_REC {
                    for fi in 0..nodes[rhs].n {
                        let fnd = nodes[kid(rhs, fi)];
                        let fk, fe, _ = ty_infer_expr(fnd.b, 8);
                        ty_add_field(vi, fnd.a, fk, fe);
                    }
                } else if nodes[rhs].k == N_CONSTV && vk(nodes[rhs].a) == V_FUN && vlen(nodes[rhs].a) >= 2 && vk(velem(nodes[rhs].a, 0)) == V_STR {
                    let fv = nodes[rhs].a;
                    for fi in 0..vlen(fv) / 2 {
                        let fnm = velem(fv, 2 * fi);
                        let fval = velem(fv, 2 * fi + 1);
                        let fk = if vk(fval) == V_BOOL { TY_BOOL } else if vk(fval) == V_STR { TY_STR } else { TY_INT };
                        ty_add_field(vi, fnm, fk, TY_UNK);
                    }
                }
            } else {
                // `v \in S` — capture symbolic domain `S` for Pass 2 `TypeOK` emission!
                if ty_vars[vi].dom_node < 0 { ty_vars[vi].dom_node = rhs; }
                if nodes[rhs].k == N_DOTDOT {
                    let lo_v, lo_ok = ty_const_int(nodes[rhs].a, 8);
                    let hi_v, hi_ok = ty_const_int(nodes[rhs].b, 8);
                    if lo_ok && hi_ok && hi_v >= lo_v {
                        ty_record_int_lit(vi, lo_v);
                        ty_record_int_lit(vi, hi_v);
                    } else {
                        ty_vars[vi].int_widened = true;
                    }
                } else {
                    ty_vars[vi].int_widened = true;
                }
                let sk, se, sv = ty_infer_expr(rhs, 12);
                if !ty_vars[vi].from_annot {
                    if sk == TY_SET && se != TY_UNK {
                        ty_vars[vi].kind = ty_unify_kind(ty_vars[vi].kind, se);
                        if se == TY_SEQ && sv != TY_UNK { ty_vars[vi].elem_k = ty_unify_kind(ty_vars[vi].elem_k, sv); }
                    } else if nodes[rhs].k == N_FUNCSET {
                        ty_vars[vi].kind = ty_unify_kind(ty_vars[vi].kind, TY_FUN);
                        let _, dk, _ = ty_infer_expr(nodes[rhs].a, 8);
                        let _, vk0, _ = ty_infer_expr(nodes[rhs].b, 8);
                        ty_vars[vi].elem_k = ty_unify_kind(ty_vars[vi].elem_k, dk);
                        ty_vars[vi].val_k = ty_unify_kind(ty_vars[vi].val_k, vk0);
                    } else if nodes[rhs].k == N_SUBSET {
                        ty_vars[vi].kind = ty_unify_kind(ty_vars[vi].kind, TY_SET);
                        let _, ek, _ = ty_infer_expr(nodes[rhs].a, 8);
                        ty_vars[vi].elem_k = ty_unify_kind(ty_vars[vi].elem_k, ek);
                    } else if nodes[rhs].k == N_RECSET {
                        ty_vars[vi].kind = ty_unify_kind(ty_vars[vi].kind, TY_REC);
                        for fi in 0..nodes[rhs].n {
                            let fnd = nodes[kid(rhs, fi)];
                            let _, fe, _ = ty_infer_expr(fnd.b, 8);
                            ty_add_field(vi, fnd.a, fe, TY_UNK);
                        }
                    }
                }
            }
        }
    }
    if k == N_INDEX && nodes[nd.a].k == N_VAR {
        let vi = nodes[nd.a].a;
        if vi >= 0 && vi < ty_vars.len && !ty_vars[vi].from_annot && ty_vars[vi].kind == TY_UNK {
            ty_vars[vi].kind = TY_FUN;
            ty_vars[vi].elem_k = TY_INT;
            ty_vars[vi].val_k = TY_INT;
        }
        return;
    }
    if k == N_IN && nodes[nd.b].k == N_VAR {
        let vi = nodes[nd.b].a;
        if vi >= 0 && vi < ty_vars.len && !ty_vars[vi].from_annot && ty_vars[vi].kind == TY_UNK {
            ty_vars[vi].kind = TY_SET;
            let ek, _, _ = ty_infer_expr(nd.a, 8);
            ty_vars[vi].elem_k = if ek != TY_UNK { ek } else { TY_INT };
        }
    }
}

recursive fn ty_kind_snowcat_name(k: i64, ek: i64, vk0: i64, out: u8[>..]&) {
    if k == TY_BOOL { out.append("Bool"); return; }
    if k == TY_REAL { out.append("Real"); return; }
    if k == TY_STR { out.append("Str"); return; }
    if k == TY_SET {
        out.append("Set(");
        ty_kind_snowcat_name(if ek != TY_UNK { ek } else { TY_INT }, TY_UNK, TY_UNK, out);
        out.push(')');
        return;
    }
    if k == TY_SEQ {
        out.append("Seq(");
        ty_kind_snowcat_name(if ek != TY_UNK { ek } else { TY_INT }, TY_UNK, TY_UNK, out);
        out.push(')');
        return;
    }
    if k == TY_FUN {
        ty_kind_snowcat_name(if ek != TY_UNK { ek } else { TY_INT }, TY_UNK, TY_UNK, out);
        out.append(" -> ");
        ty_kind_snowcat_name(if vk0 != TY_UNK { vk0 } else { TY_INT }, TY_UNK, TY_UNK, out);
        return;
    }
    if k == TY_REC { out.append("[_ : Int]"); return; }
    if k == TY_UNION { out.append("Any"); return; }
    out.append("Int");
}

fn ty_kind_tla_domain(v: const InferredVarType&, out: u8[>..]&) {
    if v.kind == TY_UNION { out.append("Any"); return; }
    if v.kind == TY_BOOL { out.append("BOOLEAN"); return; }
    if v.kind == TY_REAL { out.append("Real"); return; }
    if v.kind == TY_STR { out.append("STRING"); return; }
    if v.kind == TY_SET {
        out.append("SUBSET ");
        if v.elem_k == TY_STR { out.append("STRING"); }
        else if v.elem_k == TY_BOOL { out.append("BOOLEAN"); }
        else { out.append("Int"); }
        return;
    }
    if v.kind == TY_SEQ {
        out.append("Seq(");
        if v.elem_k == TY_STR { out.append("STRING"); }
        else if v.elem_k == TY_BOOL { out.append("BOOLEAN"); }
        else { out.append("Int"); }
        out.push(')');
        return;
    }
    if v.kind == TY_FUN {
        out.append("[Int -> ");
        if v.val_k == TY_BOOL { out.append("BOOLEAN"); }
        else if v.val_k == TY_STR { out.append("STRING"); }
        else { out.append("Int"); }
        out.push(']');
        return;
    }
    if v.kind == TY_REC {
        var cnt: i64 = 0;
        out.push('[');
        for f in ty_fields {
            if f.var_idx != v.var_idx { continue; }
            if cnt > 0 { out.append(", "); }
            let fnm = if vk(f.fname) == V_STR { vstr(f.fname) } else { name_text(f.fname) };
            out.append(fnm);
            out.append(": ");
            if f.kind == TY_BOOL { out.append("BOOLEAN"); }
            else if f.kind == TY_STR { out.append("STRING"); }
            else { out.append("Int"); }
            cnt += 1;
        }
        if cnt == 0 { out.append("_: Int"); }
        out.push(']');
        return;
    }
    if !v.int_widened && v.has_int_lo && v.has_int_hi && v.int_lo >= 0 && v.int_hi <= 65536 {
        format(out, v.int_lo, "..", v.int_hi);
        return;
    }
    out.append("Int");
}

// Compute compact bit-width for `50B` `--lift-gpu` `soa struct StateNW` packing.
pure fn ty_bit_width(v: const InferredVarType&) -> i64 {
    if v.kind == TY_BOOL { return 1; }
    if v.kind == TY_INT && !v.int_widened && v.has_int_lo && v.has_int_hi && v.int_lo >= 0 {
        let span = v.int_hi - v.int_lo + 1;
        if span <= 2 { return 1; }
        if span <= 4 { return 2; }
        if span <= 16 { return 4; }
        if span <= 256 { return 8; }
        if span <= 65536 { return 16; }
        return 32;
    }
    return 64;
}

recursive fn ty_const_int(n: i64, depth: i64) -> i64, bool {
    if n < 0 || depth <= 0 { return 0, false; }
    let nd = nodes[n];
    if (nd.k == N_NUM || nd.k == N_CONSTV) && vk(nd.a) == V_INT { return vint(nd.a), true; }
    if nd.k == N_PLUS || nd.k == N_MINUS {
        let la, ok_a = ty_const_int(nd.a, depth - 1);
        let rb, ok_b = ty_const_int(nd.b, depth - 1);
        if ok_a && ok_b {
            if nd.k == N_PLUS && !((rb > 0 && la > 9223372036854775807 - rb) || (rb < 0 && la < (-9223372036854775807 - 1) - rb)) {
                return la + rb, true;
            }
            if nd.k == N_MINUS && !((rb < 0 && la > 9223372036854775807 + rb) || (rb > 0 && la < (-9223372036854775807 - 1) + rb)) {
                return la - rb, true;
            }
        }
        return 0, false;
    }
    if nd.k == N_DEF && !defs[nd.a].is_rec { return ty_const_int(defs[nd.a].body, depth - 1); }
    return 0, false;
}

struct TyIntGuard {
    vi:    i64  = -1,
    is_hi: bool = false, // false = lower bound (v >= bound), true = upper bound (v <= bound)
    bound: i64  = 0,
}

// Pass 2b (`53B-TLA-GPU1`): Sound guarded `[lo, hi]` interval narrowing for `TY_INT` variables
// whose arithmetic assignments (`v' = v + c`, `v' = v - c`, `v' = e % M`, constants, `v' \in a..b`)
// are ALL bounded by enclosing action guards (fail-closed to `int_widened = true` on any unguarded update).
fn ty_narrow_guarded_intervals() {
    let n = ty_vars.len;
    if n == 0 { return; }
    var g_lo: i64[>..] = []; g_lo.resize(n, 0);
    var g_hi: i64[>..] = []; g_hi.resize(n, 0);
    var g_has_lo: bool[>..] = []; g_has_lo.resize(n, false);
    var g_has_hi: bool[>..] = []; g_has_hi.resize(n, false);
    var g_unsafe: bool[>..] = []; g_unsafe.resize(n, false);
    var g_saw_init: bool[>..] = []; g_saw_init.resize(n, false);
    var guards: TyIntGuard[>..] = [];

    fn rec_bound(vi: i64, lo: i64, hi: i64) {
        if !g_has_lo[vi] || lo < g_lo[vi] { g_lo[vi] = lo; g_has_lo[vi] = true; }
        if !g_has_hi[vi] || hi > g_hi[vi] { g_hi[vi] = hi; g_has_hi[vi] = true; }
    }

    fn collect_guard(gn: i64) {
        if gn < 0 { return; }
        let nd = nodes[gn];
        if nd.k == N_LT || nd.k == N_LE || nd.k == N_GT || nd.k == N_GE || nd.k == N_EQ {
            let la = nd.a; let rb = nd.b;
            let lc, lok = ty_const_int(la, 8);
            let rc, rok = ty_const_int(rb, 8);
            if nodes[la].k == N_VAR && rok && nodes[la].a >= 0 && nodes[la].a < n {
                let vi = nodes[la].a;
                if nd.k == N_LT && rc > (-9223372036854775807 - 1) { guards.push(TyIntGuard { vi: vi, is_hi: true, bound: rc - 1 }); }
                else if nd.k == N_LE { guards.push(TyIntGuard { vi: vi, is_hi: true, bound: rc }); }
                else if nd.k == N_GT && rc < 9223372036854775807 { guards.push(TyIntGuard { vi: vi, is_hi: false, bound: rc + 1 }); }
                else if nd.k == N_GE { guards.push(TyIntGuard { vi: vi, is_hi: false, bound: rc }); }
                else if nd.k == N_EQ {
                    guards.push(TyIntGuard { vi: vi, is_hi: false, bound: rc });
                    guards.push(TyIntGuard { vi: vi, is_hi: true, bound: rc });
                }
            } else if nodes[rb].k == N_VAR && lok && nodes[rb].a >= 0 && nodes[rb].a < n {
                let vi = nodes[rb].a;
                if nd.k == N_GT && lc > (-9223372036854775807 - 1) { guards.push(TyIntGuard { vi: vi, is_hi: true, bound: lc - 1 }); }
                else if nd.k == N_GE { guards.push(TyIntGuard { vi: vi, is_hi: true, bound: lc }); }
                else if nd.k == N_LT && lc < 9223372036854775807 { guards.push(TyIntGuard { vi: vi, is_hi: false, bound: lc + 1 }); }
                else if nd.k == N_LE { guards.push(TyIntGuard { vi: vi, is_hi: false, bound: lc }); }
                else if nd.k == N_EQ {
                    guards.push(TyIntGuard { vi: vi, is_hi: false, bound: lc });
                    guards.push(TyIntGuard { vi: vi, is_hi: true, bound: lc });
                }
            }
        } else if nd.k == N_IN && nodes[nd.a].k == N_VAR && nodes[nd.a].a >= 0 && nodes[nd.a].a < n && nodes[nd.b].k == N_DOTDOT {
            let vi = nodes[nd.a].a;
            let lo_v, lo_ok = ty_const_int(nodes[nd.b].a, 8);
            let hi_v, hi_ok = ty_const_int(nodes[nd.b].b, 8);
            if lo_ok && hi_ok && hi_v >= lo_v {
                guards.push(TyIntGuard { vi: vi, is_hi: false, bound: lo_v });
                guards.push(TyIntGuard { vi: vi, is_hi: true, bound: hi_v });
            }
        }
    }

    fn active_guard_hi(vi: i64) -> i64, bool {
        var found = false;
        var best: i64 = 0;
        for g in guards {
            if g.vi == vi && g.is_hi && (!found || g.bound < best) { best = g.bound; found = true; }
        }
        return best, found;
    }

    fn active_guard_lo(vi: i64) -> i64, bool {
        var found = false;
        var best: i64 = 0;
        for g in guards {
            if g.vi == vi && !g.is_hi && (!found || g.bound > best) { best = g.bound; found = true; }
        }
        return best, found;
    }

    fn mark_all_unsafe() {
        for v in 0..n { g_unsafe[v] = true; }
    }

    recursive fn mark_vars_unsafe(ni: i64, only_primed: bool, depth: i64) {
        if ni < 0 { return; }
        if depth <= 0 { mark_all_unsafe(); return; }
        let nd = nodes[ni];
        if nd.k == N_PRIME {
            if nodes[nd.a].k == N_VAR && nodes[nd.a].a >= 0 && nodes[nd.a].a < n {
                g_unsafe[nodes[nd.a].a] = true;
            } else {
                mark_vars_unsafe(nd.a, false, depth - 1);
            }
            return;
        }
        if !only_primed && nd.k == N_VAR && nd.a >= 0 && nd.a < n {
            g_unsafe[nd.a] = true;
            return;
        }
        if nd.k == N_DEF {
            if defs[nd.a].is_rec { mark_all_unsafe(); return; }
            mark_vars_unsafe(defs[nd.a].body, only_primed, depth - 1);
            return;
        }
        if nd.k == N_APPLY {
            if defs[nd.a].is_rec { mark_all_unsafe(); return; }
            for i in 0..nd.n { mark_vars_unsafe(kid(ni, i), false, depth - 1); }
            mark_vars_unsafe(defs[nd.a].body, only_primed, depth - 1);
            return;
        }
        if !node_raw_kids(ni) {
            for i in 0..nd.n { mark_vars_unsafe(kid(ni, i), only_primed, depth - 1); }
        }
        if a_ref(ni) { mark_vars_unsafe(nd.a, only_primed, depth - 1); }
        if b_ref(nd.k) { mark_vars_unsafe(nd.b, only_primed, depth - 1); }
        if nd.k == N_IF && nd.c >= 0 { mark_vars_unsafe(nd.c, only_primed, depth - 1); }
    }

    recursive fn walk_init(ni: i64, depth: i64) {
        if ni < 0 { return; }
        if depth <= 0 { mark_all_unsafe(); return; }
        let nd = nodes[ni];
        if nd.k == N_DEF {
            if defs[nd.a].is_rec { mark_all_unsafe(); return; }
            walk_init(defs[nd.a].body, depth - 1);
            return;
        }
        if nd.k == N_AND || nd.k == N_OR {
            for i in 0..nd.n { walk_init(kid(ni, i), depth - 1); }
            return;
        }
        if nd.k == N_EQ && nodes[nd.a].k == N_VAR && nodes[nd.a].a >= 0 && nodes[nd.a].a < n {
            let vi = nodes[nd.a].a;
            g_saw_init[vi] = true;
            let cv, ok = ty_const_int(nd.b, 8);
            if ok { rec_bound(vi, cv, cv); } else { g_unsafe[vi] = true; }
            return;
        }
        if nd.k == N_IN && nodes[nd.a].k == N_VAR && nodes[nd.a].a >= 0 && nodes[nd.a].a < n {
            let vi = nodes[nd.a].a;
            g_saw_init[vi] = true;
            if nodes[nd.b].k == N_DOTDOT {
                let lo_v, lo_ok = ty_const_int(nodes[nd.b].a, 8);
                let hi_v, hi_ok = ty_const_int(nodes[nd.b].b, 8);
                if lo_ok && hi_ok && hi_v >= lo_v { rec_bound(vi, lo_v, hi_v); }
                else { g_unsafe[vi] = true; }
            } else {
                g_unsafe[vi] = true;
            }
            return;
        }
        // Fail-closed on any unhandled Init construct (N_IF, N_EXISTS, N_APPLY, reversed EQ, etc.).
        mark_vars_unsafe(ni, false, depth - 1);
    }

    recursive fn walk_next(ni: i64, depth: i64) {
        if ni < 0 { return; }
        if depth <= 0 { mark_all_unsafe(); return; }
        let nd = nodes[ni];
        if nd.k == N_DEF {
            if defs[nd.a].is_rec { mark_all_unsafe(); return; }
            walk_next(defs[nd.a].body, depth - 1);
            return;
        }
        if nd.k == N_APPLY {
            let d = defs[nd.a];
            if d.is_rec { mark_all_unsafe(); return; }
            if nd.n == 0 { walk_next(d.body, depth - 1); return; }
            mark_vars_unsafe(ni, true, depth - 1);
            return;
        }
        if nd.k == N_AND {
            let saved = guards.len;
            for i in 0..nd.n { collect_guard(kid(ni, i)); }
            for i in 0..nd.n { walk_next(kid(ni, i), depth - 1); }
            guards.resize(saved, TyIntGuard {});
            return;
        }
        if nd.k == N_OR {
            for i in 0..nd.n { walk_next(kid(ni, i), depth - 1); }
            return;
        }
        if nd.k == N_IF {
            let saved = guards.len;
            collect_guard(nd.a);
            walk_next(nd.b, depth - 1);
            guards.resize(saved, TyIntGuard {});
            walk_next(nd.c, depth - 1);
            return;
        }
        if nd.k == N_EXISTS || nd.k == N_FORALL {
            walk_next(nd.a, depth - 1);
            return;
        }
        if nd.k == N_UNCHANGED { return; }
        if nd.k == N_EQ && nodes[nd.a].k == N_PRIME && nodes[nodes[nd.a].a].k == N_VAR {
            let vi = nodes[nodes[nd.a].a].a;
            if vi < 0 || vi >= n { return; }
            let rhs = nd.b;
            let cv, cok = ty_const_int(rhs, 8);
            if cok { rec_bound(vi, cv, cv); return; }
            if nodes[rhs].k == N_VAR && nodes[rhs].a == vi { return; }
            if nodes[rhs].k == N_MOD {
                let m, mok = ty_const_int(nodes[rhs].b, 8);
                if mok && m > 0 { rec_bound(vi, 0, m - 1); return; }
            }
            if nodes[rhs].k == N_PLUS || nodes[rhs].k == N_MINUS {
                let r = nodes[rhs];
                var delta: i64 = 0;
                var has_delta = false;
                if r.k == N_PLUS {
                    let c2, ok2 = ty_const_int(r.b, 8);
                    let c1, ok1 = ty_const_int(r.a, 8);
                    if nodes[r.a].k == N_VAR && nodes[r.a].a == vi && ok2 { delta = c2; has_delta = true; }
                    else if nodes[r.b].k == N_VAR && nodes[r.b].a == vi && ok1 { delta = c1; has_delta = true; }
                } else {
                    let c2, ok2 = ty_const_int(r.b, 8);
                    if nodes[r.a].k == N_VAR && nodes[r.a].a == vi && ok2 && c2 > (-9223372036854775807 - 1) {
                        delta = -c2; has_delta = true;
                    }
                }
                if has_delta {
                    if delta == 0 { return; }
                    if delta > 0 {
                        let ghi, hok = active_guard_hi(vi);
                        if hok && ghi <= 9223372036854775807 - delta {
                            if !g_has_hi[vi] || ghi + delta > g_hi[vi] { g_hi[vi] = ghi + delta; g_has_hi[vi] = true; }
                            return;
                        }
                    } else {
                        let glo, lok = active_guard_lo(vi);
                        if lok && glo >= (-9223372036854775807 - 1) - delta {
                            if !g_has_lo[vi] || glo + delta < g_lo[vi] { g_lo[vi] = glo + delta; g_has_lo[vi] = true; }
                            return;
                        }
                    }
                }
            }
            g_unsafe[vi] = true;
            return;
        }
        if nd.k == N_IN && nodes[nd.a].k == N_PRIME && nodes[nodes[nd.a].a].k == N_VAR {
            let vi = nodes[nodes[nd.a].a].a;
            if vi < 0 || vi >= n { return; }
            if nodes[nd.b].k == N_DOTDOT {
                let lo_v, lo_ok = ty_const_int(nodes[nd.b].a, 8);
                let hi_v, hi_ok = ty_const_int(nodes[nd.b].b, 8);
                if lo_ok && hi_ok && hi_v >= lo_v { rec_bound(vi, lo_v, hi_v); return; }
            }
            g_unsafe[vi] = true;
            return;
        }
        // Fail-closed on any unhandled Next node (N_IMPLIES, N_NOT, N_EQUIV, N_CASE, N_LET, RHS N_PRIME, etc.).
        mark_vars_unsafe(ni, true, depth - 1);
    }

    walk_init(init_n, 24);
    walk_next(next_n, 24);
    for v in 0..n {
        if ty_vars[v].kind != TY_INT || ty_vars[v].from_annot { continue; }
        // Fail-closed: any unsafe Next/Init update (including N_APPLY args) forces `int_widened = true`!
        if g_unsafe[v] {
            ty_vars[v].int_widened = true;
            continue;
        }
        if !ty_vars[v].int_widened { continue; }
        if g_saw_init[v] && g_has_lo[v] && g_has_hi[v] && g_lo[v] <= g_hi[v] {
            let span_u: u64 = (g_hi[v] as! u64) - (g_lo[v] as! u64);
            if span_u <= 1048576 {
                ty_vars[v].has_int_lo = true;
                ty_vars[v].has_int_hi = true;
                ty_vars[v].int_lo = g_lo[v];
                ty_vars[v].int_hi = g_hi[v];
                ty_vars[v].int_widened = false;
            }
        }
    }
}

// Run unified 3-stage type inference across loaded TLA+ module (`Init`, `Next`, `invariants`).
fn infer_module_types() {
    ty_vars.clear();
    ty_fields.clear();
    for v in 0..nv {
        var iv = InferredVarType { var_idx: v };
        // Seed from explicit `\* @type:` Snowcat annotations if present.
        for ti in 0..var_type_names.len {
            if var_type_names[ti] == var_names[v] {
                let raw = var_type_buf[var_type_off[ti]..var_type_off[ti] + var_type_len[ti]];
                let k, ek, vk0 = ty_parse_snowcat(raw);
                iv.kind = k; iv.elem_k = ek; iv.val_k = vk0;
                iv.from_annot = true;
                break;
            }
        }
        ty_vars.push(iv);
    }
    // Pass 1 & 2: two fixpoint rounds of HM+Row unification across Init <-> Next <-> Invariants.
    for _ in 0..2 {
        ty_walk_constraints(init_n, 24);
        ty_walk_constraints(next_n, 24);
        for d in invariants { ty_walk_constraints(defs[d].body, 16); }
    }
    ty_narrow_guarded_intervals();
    for v in 0..ty_vars.len {
        if ty_vars[v].kind == TY_UNK { ty_vars[v].kind = TY_INT; }
        ty_vars[v].bit_width = ty_bit_width(ty_vars[v]);
    }
}

fn emit_inferred_typeok(out: u8[>..]&) {
    out.append("TypeOK ==\n");
    for v in 0..ty_vars.len {
        if ty_vars[v].kind == TY_UNION {
            out.append("    /\\ TRUE \\* ");
            out.append(name_text(var_names[v]));
            out.append(" has mixed union type\n");
            continue;
        }
        out.append("    /\\ ");
        out.append(name_text(var_names[v]));
        out.append(" \\in ");
        ty_kind_tla_domain(ty_vars[v], out);
        out.push('\n');
    }
}

fn emit_inferred_apalache_types(out: u8[>..]&) {
    for v in 0..ty_vars.len {
        out.append("\\* @type: ");
        out.append(name_text(var_names[v]));
        out.append(": ");
        ty_kind_snowcat_name(ty_vars[v].kind, ty_vars[v].elem_k, ty_vars[v].val_k, out);
        out.append(";\n");
    }
}

fn ty_json_esc(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else { out.push(c); }
    }
    out.push('"');
}

fn emit_inferred_types_json(status: const u8[:], out: u8[>..]&) {
    out.append("{\"schema\":\"gfork.tla_types.v1\",\"status\":");
    ty_json_esc(out, status);
    out.append(",\"vars\":[");
    for v in 0..ty_vars.len {
        if v > 0 { out.push(','); }
        var sn: u8[>..] = [];
        ty_kind_snowcat_name(ty_vars[v].kind, ty_vars[v].elem_k, ty_vars[v].val_k, sn);
        var dom: u8[>..] = [];
        ty_kind_tla_domain(ty_vars[v], dom);
        out.append("{\"name\":"); ty_json_esc(out, name_text(var_names[v]));
        out.append(",\"snowcat\":"); ty_json_esc(out, sn[..]);
        out.append(",\"domain\":"); ty_json_esc(out, dom[..]);
        format(out, ",\"bits\":", ty_vars[v].bit_width, "}");
    }
    out.append("]}\n");
}
