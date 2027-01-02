// Goose compiler — the per-node codegen implementations (the CgX / CgAny /
// CgStmt virtuals): the pass reads top to bottom here; the shared machinery
// is CodeGen's, codegen.h and the codegen_*.h it lists. CgX yields a C
// expression for fixed-class values, CgAny routes any value to a destination
// (all branches of a control construct reach the same one, §4.3), CgStmt
// emits statement position.
#pragma once

namespace goose {

GOOSE_IMPL string ConstFor::CgX(CodeGen &cg) { cg.Fail(line, "internal: unexpanded const for"); }
GOOSE_IMPL void ConstFor::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: unexpanded const for"); }
GOOSE_IMPL void ConstFor::CgStmt(CodeGen &cg) { cg.Fail(line, "internal: unexpanded const for"); }
GOOSE_IMPL string ConstIf::CgX(CodeGen &cg) {
    if (lowered) return lowered->CgX(cg);
    cg.Fail(line, "internal: unexpanded const if");
}
GOOSE_IMPL void ConstIf::CgAny(CodeGen &cg, const Dst &d) {
    if (lowered) { lowered->CgAny(cg, d); return; }
    cg.Fail(line, "internal: unexpanded const if");
}
GOOSE_IMPL void ConstIf::CgStmt(CodeGen &cg) {
    if (lowered) { lowered->CgStmt(cg); return; }
    cg.Fail(line, "internal: unexpanded const if");
}
GOOSE_IMPL string ConstAssert::CgX(CodeGen &cg) { cg.Fail(line, "internal: unexpanded const assert"); }
GOOSE_IMPL void ConstAssert::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: unexpanded const assert"); }
GOOSE_IMPL void ConstAssert::CgStmt(CodeGen &cg) { cg.Fail(line, "internal: unexpanded const assert"); }
GOOSE_IMPL string ConstQuery::CgX(CodeGen &cg) {
    if (resolved) return resolved->CgX(cg);
    cg.Fail(line, "internal: unexpanded const if query");
}
GOOSE_IMPL void ConstQuery::CgAny(CodeGen &cg, const Dst &d) {
    if (resolved) { resolved->CgAny(cg, d); return; }
    cg.Fail(line, "internal: unexpanded const if query");
}
GOOSE_IMPL void ConstQuery::CgStmt(CodeGen &cg) {
    if (resolved) { resolved->CgStmt(cg); return; }
    cg.Fail(line, "internal: unexpanded const if query");
}
GOOSE_IMPL string StrInterp::CgX(CodeGen &cg) {
    if (lowered) return lowered->CgX(cg);
    cg.Fail(line, "internal: unlowered string interpolation");
}
GOOSE_IMPL void StrInterp::CgAny(CodeGen &cg, const Dst &d) {
    if (lowered) { lowered->CgAny(cg, d); return; }
    cg.Fail(line, "internal: unlowered string interpolation");
}
GOOSE_IMPL void StrInterp::CgStmt(CodeGen &cg) {
    if (lowered) { lowered->CgStmt(cg); return; }
    cg.Fail(line, "internal: unlowered string interpolation");
}

// ---- CgX ------------------------------------------------------------------

GOOSE_IMPL string IntLit::CgX(CodeGen &) {
    // A u64-typed value above i64.max has negative bits; emit it unsigned.
    if (val < 0 && exprtype && exprtype->kind == TY_INT && exprtype->intstorage == IS_U64)
        return cat((uint64_t)val, "ULL");
    return CodeGen::IntStr(val);
}

GOOSE_IMPL string FltLit::CgX(CodeGen &) {
    return CodeGen::FltStr(val, exprtype && exprtype->kind == TY_FLT &&
                                exprtype->fltstorage == FS_F32);
}

GOOSE_IMPL string BoolLit::CgX(CodeGen &) { return val ? "1" : "0"; }

GOOSE_IMPL string NullLit::CgX(CodeGen &cg) {
    if (exprtype && IsIndexOpt(exprtype)) return cg.IndexNullX(exprtype);
    if (exprtype && exprtype->kind == TY_REF && cg.IsResz(exprtype->ref->sub)) {
        auto t = cg.T();
        cg.L("gs_rref ", t, " = { 0, 0 };");
        return t;
    }
    return "NULL";
}

GOOSE_IMPL string StrLit::CgX(CodeGen &cg) {
    auto et = exprtype;
    if (et->kind == TY_SLICE) {
        auto t = cg.T();
        cg.L(cg.CT(et), " ", t, " = { ", cg.StrRaw(val), ", ", val.size(), " };");
        return t;
    }
    // A fixed u8[k] or static-capacity u8[..k] array value.
    assert(et->kind == TY_ARRAY && (et->arr->akind == A_FIXED || et->arr->akind == A_LIMITED));
    auto t = cg.T();
    cg.FixedLocal(et, t, et->arr->akind == A_LIMITED ? "{0}" : "");
    if (et->arr->akind == A_LIMITED) cg.L(t, ".len = ", val.size(), ";");
    if (!val.empty())
        cg.L("GS_MEMCPY(", t, ".e, ", cg.StrRaw(val), ", ", val.size(), ");");
    return t;
}

GOOSE_IMPL string Ident::CgX(CodeGen &cg) {
    if (constresolved) return constresolved->CgX(cg);
    if (genericint) return CodeGen::IntStr(*genericint);
    assert(vdef);   // Named-function values never reach runtime.
    auto x = cg.LoadLoc(cg.VarLoc(vdef), exprtype, line);
    // A struct moved out of its variable leaves the linear values there empty
    // (TypeCheck::ConsumeVar): a reference to the variable finds none.
    if (linearmove && vdef->type && !vdef->type->lq) {
        auto v = cg.Snapshot(exprtype, x);
        cg.EmitLinearEmpty(cg.VarLoc(vdef).s, vdef->type);
        return v;
    }
    // A literal parameter (§7.7) is passed at its nominal type and read at
    // the type each use adapted it to; the call-site check made the
    // conversion exact. A named constant is read likewise at the type its
    // use adapted its value to.
    if ((vdef->unsized || vdef->constlit) && exprtype && vdef->type) {
        auto narrower = (exprtype->kind == TY_INT && vdef->type->kind == TY_INT &&
                         exprtype->intstorage != IS_VARINT &&
                         exprtype->intstorage != vdef->type->intstorage) ||
                        (exprtype->kind == TY_FLT && vdef->type->kind == TY_FLT &&
                         exprtype->fltstorage != vdef->type->fltstorage);
        if (narrower) return cat("((", cg.CT(exprtype), ")", x, ")");
    }
    return x;
}

GOOSE_IMPL string Unary::CgX(CodeGen &cg) {
    if (op == T_BITAND) {
        // Where the checker decayed the reference (an operand, a value
        // destination, a rendered value, a construct's branch with no
        // reference destination), `&x` reads as its pointee (§3.8); a whole
        // array's `&x` at a slice destination reads as that slice (§3.10).
        if (exprtype && exprtype->kind != TY_REF)
            return cg.LoadLoc(cg.GenLoc(child), exprtype, line);
        return cg.GenRefVal(child, line);
    }
    if ((op == T_MINUS || op == T_BITNOT) && exprtype &&
        (exprtype->kind == TY_STRUCT || exprtype->kind == TY_ARRAY)) {
        auto x = cg.GenVal(child);
        auto tv = cg.T();
        cg.FixedLocal(exprtype, tv);
        cg.GenElemwiseNegInto(exprtype, line, x, tv, op == T_BITNOT);
        return tv;
    }
    auto x = cg.GenX(child);
    switch (op) {
        case T_MINUS:
            if (child->exprtype->kind == TY_FLT) return cat("(-", x, ")");
            return cat("gs_neg_", cg.IntSfx(child->exprtype->intstorage), "(", x,
                       cg.OvfLocArgs(child->exprtype->intstorage, line), ")");
        case T_NOT: {
            auto ct = child->exprtype;
            if (ct->kind == TY_REF && cg.IsResz(ct->ref->sub))
                return cat("(", x, ".hdr == 0)");
            return cat("(uint8_t)(!", x, ")");
        }
        case T_BITNOT: {
            // At the operand's type (§6.1): exprtype is the slot the result
            // lands in, which can be wider. The cast undoes C's promotion to
            // int for the narrow types.
            auto ot = cg.OperandT(child->exprtype);
            return cat("(", cg.IntCT(ot->intstorage), ")(~(", x, "))");
        }
        default: assert(false); return x;
    }
}

GOOSE_IMPL string Binary::CgX(CodeGen &cg) {
    if (op == T_DOTEQ || op == T_DOTNEQ) {
        // Reference identity: the addresses (a fat reference's header
        // pointer); null is the null address. A relative reference variable
        // holds an offset, which loads as the address it encodes (§3.9).
        auto side = [&](Node *n) -> string {
            if (Is<NullLit>(n)) return "NULL";
            string x;
            TypeExpr *t = n->exprtype;
            if (auto id = Is<Ident>(n); id && id->vdef && id->vdef->type->kind == TY_REF) {
                t = id->vdef->type;
                auto lv = cg.VarLoc(id->vdef);
                x = t->ref->lenstorage >= 0 ? cg.LoadLoc(lv, t, line) : lv.s;
            } else {
                x = cg.GenX(n);
            }
            return t->kind == TY_REF && cg.IsResz(t->ref->sub) ? cat(x, ".hdr") : x;
        };
        auto lx = side(left);
        auto l = cg.T();
        cg.L("void *", l, " = (void *)(", lx, ");");
        auto r = side(right);
        return cat("(uint8_t)((void *)(", l, ") ", op == T_DOTEQ ? "==" : "!=", " (void *)(", r, "))");
    }
    if (op == T_ANDAND || op == T_OROR) {
        auto l = cg.GenTruth(left);
        auto t = cg.T();
        cg.L("uint8_t ", t, " = (uint8_t)(", l, " != 0);");
        // In a loop that can be straight-line code, a right operand that can
        // neither fail nor have an effect runs whatever the left gave,
        // combined with & or | on the two 0/1 values: a C compiler can
        // if-convert that, and vectorize the loop, where it keeps the branch
        // of a short circuit. Elsewhere the early branch is as good, and
        // better ahead of a branch that stays (docs/implementation.md §6.11).
        // A condition takes the short circuit as branches (GenBranch).
        if (cg.SpeculativeForm(this)) {
            auto r = cg.GenTruth(right);
            return cat("(uint8_t)(", t, op == T_ANDAND ? " & " : " | ", "(uint8_t)(", r,
                       " != 0))");
        }
        // Short-circuit with left-to-right statement emission: the right
        // operand's statements may only run when the left allows. So may
        // the restores of the temporaries it builds on data stacks, which
        // are dead once its truth value is taken.
        cg.L("if (", op == T_ANDAND ? t : cat("!", t), ") {");
        cg.ind++;
        cg.PushSc(CodeGen::SC_PLAIN);
        auto r = cg.GenTruth(right);
        cg.L(t, " = (uint8_t)(", r, " != 0);");
        cg.PopSc();
        cg.ind--;
        cg.L("}");
        return t;
    }
    auto lt = cg.OperandT(left->exprtype);
    // Null tests (§3.8).
    if (op == T_EQ || op == T_NEQ) {
        auto lnull = Is<NullLit>(left) != nullptr, rnull = Is<NullLit>(right) != nullptr;
        if (lnull || rnull) {
            if (lnull && rnull) return op == T_EQ ? "1" : "0";
            auto other = lnull ? right : left;
            // A narrowed optional variable's exprtype may already be the
            // decayed pointee; the null test reads the reference itself.
            string x;
            TypeExpr *ot = other->exprtype;
            if (auto id = Is<Ident>(other); id && id->vdef && IsOptional(id->vdef->type)) {
                auto lv = cg.VarLoc(id->vdef);
                ot = id->vdef->type;
                if (ot->ref->lenstorage >= 0) {
                    // A relative reference holds an offset, 0 when null; a
                    // varint one holds its encoding, not an address (§3.9).
                    string faddr, off;
                    cg.RelParts(lv, faddr, off);
                    return cat("(", off, op == T_EQ ? " == 0)" : " != 0)");
                }
                x = lv.s;
            } else {
                x = cg.GenX(other);
            }
            if (ot->kind == TY_INT) {
                // An optional index, or one narrowed: a null of its width.
                auto null = lnull ? left : right;
                if (IsIndexOpt(null->exprtype)) ot = null->exprtype;
                return cat("(", x, op == T_EQ ? " == " : " != ", cg.IndexNullX(ot), ")");
            }
            auto addr = ot->kind == TY_REF && cg.IsResz(ot->ref->sub)
                            ? cat(x, ".hdr") : x;
            return cat("(", addr, op == T_EQ ? " == NULL)" : " != NULL)");
        }
    }
    auto rt = cg.OperandT(right->exprtype);
    if ((op == T_EQ || op == T_NEQ) &&
        ((lt->kind == TY_ENUM && rt->kind == TY_VARIANT) ||
         (lt->kind == TY_VARIANT && rt->kind == TY_ENUM))) {
        auto et = lt->kind == TY_ENUM ? lt : rt;
        auto operand = [&](Node *n, TypeExpr *from, bool first) {
            if (from->kind == TY_ENUM)
                return first ? cg.GenOperandVal(n, cg.HasStmts(right)) : cg.GenVal(n);
            auto build = [&](const Dst &d) { cg.GenAny(n, d); };
            if (cg.IsBytesT(et)) {
                string stk;
                auto base = cg.BytesTemp(stk);
                cg.GenAdtAdapted(from, et, Dst { DK_STACK, stk, et }, n->line, build);
                return base;
            }
            auto value = cg.T();
            cg.FixedLocal(et, value);
            cg.GenAdtAdapted(from, et, Dst { DK_LVALUE, value, et }, n->line, build);
            return value;
        };
        auto l = operand(left, lt, true);
        auto r = operand(right, rt, false);
        auto eq = cg.GenEquality(et, l, r);
        return op == T_EQ ? eq : cat("(uint8_t)(!", eq, ")");
    }
    // Resizable operands compare as element ranges through their views.
    if ((op == T_EQ || op == T_NEQ) && cg.IsResz(cg.OperandT(left->exprtype))) {
        if (left->exprtype->kind != right->exprtype->kind ||
            cg.OperandT(left->exprtype)->kind != TY_ARRAY)
            cg.Fail(line, "comparing resizable structs is unsupported");
        auto la = cg.GenLoc(left);
        if (la.t->kind == TY_REF) cg.DerefLoc(la);
        // The left view is read before the right operand runs.
        auto lvw = cg.ArrayView(la);
        auto le = cg.T(), ln = cg.T();
        cg.L(lvw.typedelems ? cg.CT(lvw.elem) : string("uint8_t"), " *", le, " = ", lvw.elems,
             ";");
        cg.L("int64_t ", ln, " = ", lvw.len, ";");
        lvw.elems = le;
        lvw.len = ln;
        auto ra = cg.GenLoc(right);
        if (ra.t->kind == TY_REF) cg.DerefLoc(ra);
        auto rvw = cg.ArrayView(ra);
        auto eq = cg.GenRangeEq(lvw.elem, lvw.elems, lvw.len, rvw.elems, rvw.len);
        return op == T_EQ ? eq : cat("(uint8_t)(!", eq, ")");
    }
    // A composite with self-relative fields is not copyable. Equality reads
    // it in its original storage, as it does a bytes value; save its address
    // before the right operand runs, not a copy of its relative offsets.
    string l, r;
    if ((op == T_EQ || op == T_NEQ) && cg.HasSelfRelRef(lt)) {
        auto fix = cg.IsFix(lt);
        auto value = [&](Node *n) {
            // A spliced reference return can have the context's decayed
            // exprtype. Receive the reference, not a copy of its pointee.
            auto ib = Is<InlineBlock>(n);
            auto rt = ib && ib->spec && ib->spec->rets.size() == 1
                          ? ib->spec->rets[0] : nullptr;
            if (rt && IsPlainRef(rt)) {
                auto p = cg.T();
                cg.FixedLocal(rt, p);
                cg.GenAny(n, Dst { DK_LVALUE, p, rt });
                return fix ? cat("(*", p, ")") : cat("((uint8_t *)", p, ")");
            }
            // A call's reference result to a bytes value is its pointer
            // already (CallVal0); GenVal would construct a copy (GenPtr).
            auto c = Is<Call>(n);
            if (!fix && c && c->rettypes.size() == 1 && IsPlainRef(c->rettypes[0]))
                return cat("((uint8_t *)", cg.GenX(n), ")");
            return fix ? cg.GenVal(n) : cg.GenPureVal(n);
        };
        auto x = value(left);
        auto p = cg.T();
        if (fix) {
            cg.L("const ", cg.CT(lt), " *", p, " = &(", x, ");");
            l = cat("(*", p, ")");
        } else {
            cg.L("uint8_t *", p, " = ", x, ";");
            l = p;
        }
        r = value(right);
    } else {
        // Copyable fixed operands are read before later statements (§2).
        // A hoisted divisor can select the failure arm of FixedDivX
        // without using the dividend. The checks of a debug build, which
        // stay in the dividend's text (§3.15), must run first.
        auto loopdiv = (op == T_DIV || op == T_MOD) && lt->kind == TY_INT && !cg.divmagic.empty();
        l = cg.GenOperandVal(left, loopdiv || cg.HasStmts(right));
        r = cg.GenVal(right);
    }
    if (exprtype && (exprtype->kind == TY_STRUCT || exprtype->kind == TY_ARRAY))
        return cg.GenElemwise(this, l, r);
    auto isint = lt->kind == TY_INT && lt->intstorage != IS_VARINT;
    auto isflt = lt->kind == TY_FLT;
    // Operands were unified by the typechecker; casting to the common C type
    // realizes any implicit widening (and truncates nothing).
    auto ct = isint || isflt ? cg.CT(lt) : "";
    auto lc = isint || isflt ? cat("(", ct, ")(", l, ")") : l;
    auto rc = isint || isflt ? cat("(", ct, ")(", r, ")") : r;
    switch (op) {
        case T_PLUS: case T_MINUS: case T_MUL: case T_DIV: case T_MOD: {
            // Elementwise math on identical struct/fixed-array types (§6.1).
            if (!isint && !isflt) return cg.GenElemwise(this, l, r);
            auto x = [&](bool arm) {
                return cg.ArithX(op, lt, l, r, line, nonneg, safediv, "", "", nochk, arm);
            };
            CodeGen::Division dv;
            return CodeGen::AsDivision(this, dv) ? cg.FixedDivX(dv, l, x, line) : x(false);
        }
        case T_LT: case T_GT: case T_LTEQ: case T_GTEQ: {
            const char *o = op == T_LT ? " < " : op == T_GT ? " > "
                            : op == T_LTEQ ? " <= " : " >= ";
            return cat("(uint8_t)(", lc, o, rc, ")");
        }
        case T_EQ: case T_NEQ: {
            if (isint || isflt) {
                auto eq = cat("(", lc, " == ", rc, ")");
                return op == T_EQ ? cat("(uint8_t)", eq) : cat("(uint8_t)(!", eq, ")");
            }
            auto eq = cg.GenEquality(lt, l, r);
            return op == T_EQ ? eq : cat("(uint8_t)(!", eq, ")");
        }
        case T_BITAND: case T_BITOR: case T_XOR: case T_SHL: case T_SHR:
            return cg.ArithX(op, lt, l, r, line, nonneg);
        default: assert(false); return l;
    }
}

GOOSE_IMPL string Dot::CgX(CodeGen &cg) {
    if (colidx >= 0) return cg.GenColumn(this);
    if (variantconst) {
        auto et = exprtype;
        auto ei = einst;
        auto vi = ei->en->VariantIndex(variantconst);
        if (et->kind == TY_ENUM && !et->enu->varmode) {
            auto t = cg.T();
            cg.FixedLocal(et, t, cg.HasUninitSlots(et) ? "{0}" : "");
            cg.L(t, ".tag = ", cg.TagConst(ei, vi), ";");
            return t;
        }
        cg.Fail(line, "variant constant in a non-fixed context reached GenX");
    }
    if (member >= 0) {   // .len / .cap property.
        auto lv = cg.GenLoc(obj);
        if (lv.t->kind == TY_REF) cg.DerefLoc(lv);
        if (lv.t->kind == TY_ARRAY && member == B_CAP) {
            assert(lv.t->arr->akind == A_LIMITED);
            return cg.LimitedCap(lv);
        }
        auto v = cg.ArrayView(lv);
        return cat("(", v.len, ")");
    }
    auto lv = cg.GenLoc(this);
    return cg.LoadLoc(lv, exprtype, line);
}

GOOSE_IMPL string Index::CgX(CodeGen &cg) {
    auto lv = cg.GenLocNow(this);
    return cg.LoadLoc(lv, exprtype, line);
}

GOOSE_IMPL string SliceExpr::CgX(CodeGen &cg) {
    auto s = cg.GenSlice(this);
    if (!cg.IsStaticLimited(exprtype)) return s;
    // The range constructing a static-capacity limited array (§4.2).
    CodeGen::Loc slv;
    slv.val = true;
    slv.s = s;
    cg.BailIfWorker();
    slv.t = cg.ast.SliceOf(exprtype->arr->sub, line);
    return cg.AdaptToFixed(slv, exprtype, line);
}
// `as` range-checks in debug builds (GS_RANGE and friends are identity
// casts unless the C is compiled with -DGS_DEBUG=1, and a failing check
// names the value, the target type and the cast's location); `as!` always
// wraps or truncates (§6.3). A conversion to a float is never checked: it
// rounds like float arithmetic does, and beyond f32's range it is an
// infinity.
GOOSE_IMPL string AsCast::CgX(CodeGen &cg) {
    // Into an index or bound type: the value converted is checked against
    // the array first, in every build (§3.11). A narrower width then
    // converts as any `as` does; what it wraps to is still in range.
    auto x = totype->ix && !nobc ? cg.IndexTypeCheck(cg.GenPure(child), totype, line)
                                 : cg.GenX(child);
    auto st = child->exprtype;
    auto tt = totype;
    // u64 is the one source whose values exceed the int64 range the checks
    // compute in; it gets unsigned-compare variants.
    auto su64 = st->kind == TY_INT && st->intstorage == IS_U64;
    if (tt->kind == TY_INT) {
        auto is = tt->intstorage;
        auto tct = cg.IntCT(is);
        auto named = [&] { return cat("\"", IntStorageName(is), "\", ", cg.DebugLocArgs(line)); };
        if (st->kind == TY_BOOL) return cat("(", tct, ")(", x, ")");   // 0 or 1 fits every integer
        if (st->kind == TY_FLT) {
            if (unchecked) return cat("(", tct, ")gs_f2iwrap(", x, ")");
            auto f32 = IsF32(st) ? "1" : "0";
            if (is == IS_U64)
                return cat("(uint64_t)GS_F2U(", x, ", ", f32, ", ", cg.DebugLocArgs(line), ")");
            auto [lo, hi] = IntRange(is);
            return cat("(", tct, ")GS_F2I(", x, ", ", f32, ", ", cg.IntStr(lo), ", ",
                       cg.IntStr(hi), ", ", named(), ")");
        }
        if (unchecked || nochk || cg.TEq(st, tt)) return cat("(", tct, ")(", x, ")");
        if (su64) {
            // From u64: value-preserving iff it does not exceed the target's
            // maximum (all targets' maxima fit an unsigned compare).
            if (is == IS_U64) return cat("(", x, ")");
            auto hi = IntRange(is).second;
            return cat("(", tct, ")GS_RANGE_U(", x, ", ", (uint64_t)hi, "ULL, ", named(), ")");
        }
        // The source is at most i64.max, so a u64 target is its 0..i64.max
        // part (IntRange); a source whose every value fits needs no check.
        auto [slo, shi] = IntRange(st->intstorage);
        auto [lo, hi] = IntRange(is);
        if (slo >= lo && shi <= hi) return cat("(", tct, ")(", x, ")");
        return cat("(", tct, ")GS_RANGE((int64_t)(", x, "), ", cg.IntStr(lo), ", ",
                   cg.IntStr(hi), ", ", named(), ")");
    }
    assert(tt->kind == TY_FLT);
    if (tt->fltstorage == FS_F32) return cat("(float)(", x, ")");
    return cat("(double)(", x, ")");
}

GOOSE_IMPL string Call::CgX(CodeGen &cg) {
    if (lowered) return cg.GenX(lowered);
    if (builtin == B_TUPLE_CTOR && defaultinit) return defaultinit->CgX(cg);
    // A result adapted to an ADT converts into a temporary (CgAny).
    if (cg.AdtFrom(this)) return cg.CtlValX(this);
    auto rets = cg.EmitCall(this, Dst {});
    assert(!rets.empty());
    return cg.CallVal0(this, rets[0]);
}

// Fixed struct/variant/ADT literal as a C value: a temporary the caller
// copies from. Values containing relative references are built at their
// destination instead (FixedLitAt), since offsets from a temporary would
// not survive the copy.
GOOSE_IMPL string StructLit::CgX(CodeGen &cg) {
    auto tv = cg.T();
    cg.FixedLocal(exprtype, tv, cg.HasUninitSlots(exprtype) ? "{0}" : "");
    cg.StructLitAt(this, tv, false);
    return tv;
}

GOOSE_IMPL string ArrayLit::CgX(CodeGen &cg) { return cg.GenFixedArrayLit(this); }

GOOSE_IMPL string Block::CgX(CodeGen &cg) { return cg.CtlValX(this); }
GOOSE_IMPL string IfExpr::CgX(CodeGen &cg) { return lowered ? lowered->CgX(cg) : cg.CtlValX(this); }
GOOSE_IMPL string TryExpr::CgX(CodeGen &cg) { return lowered->CgX(cg); }
GOOSE_IMPL string StructUpdate::CgX(CodeGen &cg) { return lowered->CgX(cg); }
GOOSE_IMPL string IsExpr::CgX(CodeGen &cg) { return lowered->CgX(cg); }
GOOSE_IMPL string MatchExpr::CgX(CodeGen &cg) {
    if (lowered) return lowered->CgX(cg);
    return cg.CtlValX(this);
}
GOOSE_IMPL string EarlyBlock::CgX(CodeGen &cg) { return cg.CtlValX(this); }
GOOSE_IMPL string LoopExpr::CgX(CodeGen &cg) { return cg.CtlValX(this); }
GOOSE_IMPL string InlineBlock::CgX(CodeGen &cg) { return cg.CtlValX(this); }

// Statements and compile-time-only nodes have no value expression.
GOOSE_IMPL string While::CgX(CodeGen &cg) { cg.Fail(line, "internal: While as value"); }
GOOSE_IMPL string ForLoop::CgX(CodeGen &cg) { cg.Fail(line, "internal: ForLoop as value"); }
GOOSE_IMPL string Return::CgX(CodeGen &cg) { return cg.DivergeX(this); }
GOOSE_IMPL string Break::CgX(CodeGen &cg) { return cg.DivergeX(this); }
GOOSE_IMPL string Continue::CgX(CodeGen &cg) { return cg.DivergeX(this); }
GOOSE_IMPL string Defer::CgX(CodeGen &cg) { cg.Fail(line, "internal: Defer as value"); }
GOOSE_IMPL string Yield::CgX(CodeGen &cg) { return cg.GenYield(this); }
GOOSE_IMPL string RangeExpr::CgX(CodeGen &cg) { cg.Fail(line, "internal: RangeExpr as value"); }
GOOSE_IMPL string FunVal::CgX(CodeGen &cg) { cg.Fail(line, "internal: FunVal as value"); }
GOOSE_IMPL string SelfRef::CgX(CodeGen &cg) { cg.Fail(line, "internal: self as value"); }
GOOSE_IMPL string VarDecl::CgX(CodeGen &cg) { cg.Fail(line, "internal: VarDecl as value"); }
GOOSE_IMPL string Assign::CgX(CodeGen &cg) { cg.Fail(line, "internal: Assign as value"); }
GOOSE_IMPL string IncDec::CgX(CodeGen &cg) { cg.Fail(line, "internal: IncDec as value"); }
GOOSE_IMPL string FnDecl::CgX(CodeGen &cg) { cg.Fail(line, "internal: FnDecl as value"); }
GOOSE_IMPL string StructDecl::CgX(CodeGen &cg) { cg.Fail(line, "internal: decl as value"); }
GOOSE_IMPL string EnumDecl::CgX(CodeGen &cg) { cg.Fail(line, "internal: decl as value"); }
GOOSE_IMPL string AliasDecl::CgX(CodeGen &cg) { cg.Fail(line, "internal: decl as value"); }

// ---- CgAny ----------------------------------------------------------------

GOOSE_IMPL void Block::CgAny(CodeGen &cg, const Dst &d) {
    // A self-call's arguments, bound in front of the base case inlined in
    // its place (optimize_basecase.h).
    auto first = cg.GenInlineArgs(this);
    cg.PushSc(CodeGen::SC_PLAIN);
    cg.L("{");
    cg.ind++;
    cg.GenBlockInner(this, d, first);
    cg.PopSc();
    cg.ind--;
    cg.L("}");
}

GOOSE_IMPL void IfExpr::CgAny(CodeGen &cg, const Dst &d) {
    if (lowered) { lowered->CgAny(cg, d); return; }
    if (contract == 1 && nobc && !cg.ast.propmode) return;
    // Generalized pre-branch load speculation (`54A-CG-SPMD-BCE-SPEC`):
    // When BCE's `ProbeExpr` proved every bounds check in both arms holds in the
    // pre-branch flow (before `CondFacts` and without `!in_par_write` data race),
    // evaluate both scalar arms unconditionally and emit branchless `?:` inside
    // straight-line loops so Clang/GCC if-convert and auto-vectorize.
    if (contract == 0 && nobc && !flat && elseb && d.k == DK_LVALUE && !d.pool && d.t &&
        (IsIntT(d.t) || d.t->kind == TY_FLT || d.t->kind == TY_BOOL) &&
        cg.InStraightLoop()) {
        Node *te = thenb && thenb->stmts.empty() ? thenb->tail : nullptr;
        Node *ee = nullptr;
        if (auto eb = Is<Block>(elseb)) { if (eb->stmts.empty()) ee = eb->tail; }
        else ee = elseb;
        int budget = 24;
        if (te && ee &&
            cg.Speculatable(cond, true, true, budget) &&
            cg.Speculatable(te, true, false, budget) &&
            cg.Speculatable(ee, true, false, budget)) {
            auto c = cg.GenTruth(cond);
            auto ct = cg.T(), tv = cg.T(), ev = cg.T();
            auto dt = cg.CT(d.t);
            cg.L("uint8_t ", ct, " = (uint8_t)(", c,
                 cond->exprtype->kind == TY_BOOL ? ");" : " != 0);");
            cg.L(dt, " ", tv, " = (", dt, ")(", cg.GenXD(te, d.t), ");");
            cg.L(dt, " ", ev, " = (", dt, ")(", cg.GenXD(ee, d.t), ");");
            cg.L(d.s, " = ", ct, " ? ", tv, " : ", ev, ";");
            return;
        }
    }
    // Both arms starting with the same bounds check (same array, same index,
    // nothing before it): one check ahead of the branch, after the
    // condition, reporting the line of the arm that is taken. The arms'
    // accesses are then plain addresses, which lets the C compiler merge
    // their stores into one of a select instead of keeping the branch.
    auto ta = !flat && elseb ? cg.LeadingCheck(thenb) : nullptr;
    auto ea = ta ? cg.LeadingCheck(elseb) : nullptr;
    auto hoist = ea && cg.SameCheck(ta, ea);
    // A && or || condition, or an inlined bool call, branches to the arm it
    // selects (GenBranch).
    string lbl;
    if (!hoist && cg.BranchChain(cond)) {
        lbl = cg.Lbl();
        cg.GenBranch(cond, flat, lbl);
    }
    auto c = lbl.empty() ? cg.GenTruth(cond) : "";
    if (flat) {
        // The else cannot complete normally, so the then-block's contents
        // follow it in this C block, a scope without braces of its own: a
        // run of guards nests no C blocks, however long.
        cg.L(lbl.empty() ? cat("if (!(", c, ")) {") : "{");
        cg.ind++;
        cg.PushSc(CodeGen::SC_PLAIN);
        if (auto b = Is<Block>(elseb)) cg.GenBlockInner(b, d);
        else cg.GenAny(elseb, d);
        cg.cscopes.back().saves.clear();   // Its end is never reached.
        cg.PopSc();
        cg.ind--;
        cg.L("}");
        if (!lbl.empty()) cg.L(lbl, ":;");
        cg.PushSc(CodeGen::SC_PLAIN);
        cg.GenBlockInner(thenb, d);
        cg.PopSc();
        return;
    }
    if (hoist) {
        cg.BailIfWorker();
        auto ct = cg.T();
        // An optional's truth is its reference, whose address a cast alone
        // would cut to its low byte.
        cg.L("uint8_t ", ct, " = (uint8_t)(", c,
             cond->exprtype->kind == TY_BOOL ? ");" : " != 0);");
        c = ct;
        cg.EmitHoistedCheck(ta, ea, c);
        ta->nobc = ea->nobc = true;
    }
    cg.L(lbl.empty() ? cat("if (", c, ") {") : "{");
    cg.ind++;
    cg.PushSc(CodeGen::SC_PLAIN);
    cg.GenBlockInner(thenb, d);
    auto thenj = cg.termjump;
    cg.PopSc();
    cg.ind--;
    if (elseb) {
        string endlbl;
        if (lbl.empty()) {
            cg.L("} else {");
        } else {
            endlbl = cg.Lbl();
            cg.L("}");
            cg.L("goto ", endlbl, ";");
            cg.L(lbl, ":;");
            cg.L("{");
        }
        cg.ind++;
        cg.PushSc(CodeGen::SC_PLAIN);
        cg.termjump = false;
        if (auto b = Is<Block>(elseb)) cg.GenBlockInner(b, d);
        else cg.GenAny(elseb, d);
        auto elsej = cg.termjump;
        cg.PopSc();
        cg.ind--;
        cg.L("}");
        if (!endlbl.empty()) cg.L(endlbl, ":;");
        cg.termjump = endlbl.empty() && thenj && elsej;
    } else {
        cg.L("}");
        if (!lbl.empty()) cg.L(lbl, ":;");
        cg.termjump = false;
    }
    // A body can be emitted more than once (element-run twins).
    if (hoist) ta->nobc = ea->nobc = false;
}

GOOSE_IMPL void TryExpr::CgAny(CodeGen &cg, const Dst &d) { lowered->CgAny(cg, d); }
GOOSE_IMPL void StructUpdate::CgAny(CodeGen &cg, const Dst &d) { lowered->CgAny(cg, d); }
GOOSE_IMPL void IsExpr::CgAny(CodeGen &cg, const Dst &d) { lowered->CgAny(cg, d); }

GOOSE_IMPL void MatchExpr::CgAny(CodeGen &cg, const Dst &d) {
    if (lowered) { lowered->CgAny(cg, d); return; }
    auto st = scrutinee->exprtype;
    TypeExpr *enumtype = nullptr;
    auto isref = false;
    if (st->kind == TY_REF && st->ref->sub->kind == TY_ENUM) {
        enumtype = st->ref->sub;
        isref = true;
    } else if (st->kind == TY_ENUM) {
        enumtype = st;
    }
    auto hasguard = false;
    for (auto &arm : arms) if (arm.guard) hasguard = true;

    if (!enumtype && !IsIntT(st)) {   // Byte-slice / string match (Stage 32D: O(1) length-switch + prefix-trie + load_le64).
        auto sd = cg.T(), slen = cg.T();
        if (st->kind == TY_SLICE) {
            auto sx = cg.GenPure(scrutinee);
            cg.L("const uint8_t *", sd, " = (const uint8_t *)(", sx, ".data);");
            cg.L("int64_t ", slen, " = ", sx, ".len;");
        } else {
            auto lv = cg.GenLoc(scrutinee);
            if (lv.t->kind == TY_REF) cg.DerefLoc(lv);
            auto v = cg.ArrayView(lv);
            cg.L("const uint8_t *", sd, " = (const uint8_t *)(", v.elems, ");");
            cg.L("int64_t ", slen, " = ", v.len, ";");
        }
        // Strict-aliasing-safe 8/4/2/1-byte little-endian word-compare expression (0 memcmp calls!).
        auto word_eq = [&](const string &base, const string &off_expr, const string &lit) -> string {
            if (lit.empty()) return "1";
            string out;
            size_t pos = 0;
            auto addr = [&](size_t o) -> string {
                if (off_expr.empty()) return o ? cat(base, " + ", o) : base;
                return o ? cat(base, " + (", off_expr, ") + ", o) : cat(base, " + (", off_expr, ")");
            };
            while (pos < lit.size()) {
                if (!out.empty()) out += " && ";
                size_t rem = lit.size() - pos;
                if (rem >= 8) {
                    uint64_t w = 0;
                    for (size_t k = 0; k < 8; k++) w |= (uint64_t)(uint8_t)lit[pos + k] << (k * 8);
                    char hex[32];
                    snprintf(hex, sizeof(hex), "0x%llxULL", (unsigned long long)w);
                    Append(out, "gs_pm_le64(", addr(pos), ") == ", hex);
                    pos += 8;
                } else if (rem >= 4) {
                    uint32_t w = 0;
                    for (size_t k = 0; k < 4; k++) w |= (uint32_t)(uint8_t)lit[pos + k] << (k * 8);
                    char hex[24];
                    snprintf(hex, sizeof(hex), "0x%xU", (unsigned)w);
                    Append(out, "gs_pm_le32(", addr(pos), ") == ", hex);
                    pos += 4;
                } else if (rem >= 2) {
                    uint16_t w = (uint16_t)((uint8_t)lit[pos] | ((uint16_t)(uint8_t)lit[pos + 1] << 8));
                    char hex[16];
                    snprintf(hex, sizeof(hex), "0x%xU", (unsigned)w);
                    Append(out, "gs_pm_le16(", addr(pos), ") == (uint16_t)", hex);
                    pos += 2;
                } else {
                    Append(out, "(", addr(pos), ")[0] == (uint8_t)", (unsigned)(uint8_t)lit[pos]);
                    pos += 1;
                }
            }
            return out;
        };
        auto is_exact_arm = [](const MatchArm &arm) {
            if (arm.pat.kind != P_LIST || arm.guard || arm.strpats.empty()) return false;
            for (auto &sp : arm.strpats) if (!sp.capnames.empty()) return false;
            return true;
        };
        auto end_lbl = cg.Lbl();
        for (size_t i = 0; i < arms.size(); ) {
            // Group contiguous unguarded exact-literal arms into an O(1) `switch (slen)` + byte-trie!
            size_t run_end = i;
            while (run_end < arms.size() && is_exact_arm(arms[run_end])) run_end++;
            size_t total_exact = 0;
            for (size_t k = i; k < run_end; k++) total_exact += arms[k].strpats.size();
            if (total_exact >= 2) {
                map<size_t, vector<pair<string, size_t>>> by_len;
                for (size_t k = i; k < run_end; k++)
                    for (auto &sp : arms[k].strpats)
                        by_len[sp.lits[0].size()].push_back({ sp.lits[0], k });
                // Emit shared arm-body labels when an arm has multiple patterns in different buckets.
                unordered_map<size_t, string> arm_lbl;
                for (size_t k = i; k < run_end; k++)
                    if (arms[k].strpats.size() > 1) arm_lbl[k] = cg.Lbl();
                auto emit_hit = [&](size_t ai) {
                    if (arm_lbl.count(ai)) {
                        cg.L("goto ", arm_lbl[ai], ";");
                    } else {
                        cg.L("{");
                        cg.ind++;
                        cg.PushSc(CodeGen::SC_PLAIN);
                        cg.GenAt(arms[ai].body, d);
                        cg.PopSc();
                        cg.ind--;
                        cg.L("}");
                        cg.L("goto ", end_lbl, ";");
                    }
                };
                auto emit_linear_items = [&](const vector<pair<string, size_t>> &items) {
                    for (auto &[lit, ai] : items) {
                        if (lit.empty()) {
                            emit_hit(ai);
                        } else {
                            cg.L("if (", word_eq(sd, "", lit), ") {");
                            cg.ind++;
                            emit_hit(ai);
                            cg.ind--;
                            cg.L("}");
                        }
                    }
                };
                function<void(const vector<pair<string, size_t>> &, size_t)> emit_trie =
                    [&](const vector<pair<string, size_t>> &items, size_t len) {
                        if (items.size() <= 2 || len == 0) { emit_linear_items(items); return; }
                        // Pick the byte column with the highest distinct-byte fanout for O(1) trie split.
                        size_t best_col = 0, best_distinct = 1;
                        for (size_t col = 0; col < len; col++) {
                            bool seen[256] = {};
                            size_t dist = 0;
                            for (auto &[lit, _] : items) {
                                auto b = (uint8_t)lit[col];
                                if (!seen[b]) { seen[b] = true; dist++; }
                            }
                            if (dist > best_distinct) {
                                best_distinct = dist;
                                best_col = col;
                                if (dist == items.size()) break;
                            }
                        }
                        if (best_distinct <= 1) { emit_linear_items(items); return; }
                        map<uint8_t, vector<pair<string, size_t>>> buckets;
                        for (auto &it : items) buckets[(uint8_t)it.first[best_col]].push_back(it);
                        cg.L("switch (", sd, "[", best_col, "]) {");
                        for (auto &[b, sub] : buckets) {
                            cg.L("case ", (unsigned)b, ": {");
                            cg.ind++;
                            emit_trie(sub, len);
                            cg.L("break;");
                            cg.ind--;
                            cg.L("}");
                        }
                        cg.L("default: break;");
                        cg.L("}");
                    };
                cg.L("switch (", slen, ") {");
                for (auto &[len, items] : by_len) {
                    cg.L("case ", len, "LL: {");
                    cg.ind++;
                    emit_trie(items, len);
                    cg.L("break;");
                    cg.ind--;
                    cg.L("}");
                }
                cg.L("default: break;");
                cg.L("}");
                if (!arm_lbl.empty()) {
                    auto after_exact = cg.Lbl();
                    cg.L("goto ", after_exact, ";");
                    for (size_t k = i; k < run_end; k++) {
                        if (!arm_lbl.count(k)) continue;
                        cg.L(arm_lbl[k], ": {");
                        cg.ind++;
                        cg.PushSc(CodeGen::SC_PLAIN);
                        cg.GenAt(arms[k].body, d);
                        cg.PopSc();
                        cg.ind--;
                        cg.L("}");
                        cg.L("goto ", end_lbl, ";");
                    }
                    cg.L(after_exact, ":;");
                }
                i = run_end;
                continue;
            }
            auto &arm = arms[i++];
            if (arm.pat.kind == P_WILDCARD && !arm.guard) {
                cg.L("{");
                cg.ind++;
                cg.PushSc(CodeGen::SC_PLAIN);
                cg.GenAt(arm.body, d);
                cg.PopSc();
                cg.ind--;
                cg.L("}");
                break;
            }
            auto take = cg.T();
            cg.L("{");
            cg.ind++;
            cg.L("uint8_t ", take, " = 0;");
            auto emit_guarded_body = [&]() {
                if (arm.guard) {
                    cg.PushSc(CodeGen::SC_PLAIN);
                    auto gx = cg.GenPure(arm.guard);
                    cg.L("if (", gx, ") {");
                    cg.ind++;
                    cg.PushSc(CodeGen::SC_PLAIN);
                    cg.L(take, " = 1;");
                    cg.GenAt(arm.body, d);
                    cg.PopSc();
                    cg.ind--;
                    cg.L("}");
                    cg.PopSc();
                } else {
                    cg.PushSc(CodeGen::SC_PLAIN);
                    cg.L(take, " = 1;");
                    cg.GenAt(arm.body, d);
                    cg.PopSc();
                }
            };
            if (arm.pat.kind == P_WILDCARD) {
                emit_guarded_body();
            } else if (arm.strpats.size() == 1 && !arm.strpats[0].capnames.empty()) {
                auto &sp = arm.strpats[0];
                auto k = sp.capnames.size();
                int64_t minlen = 0;
                for (auto &l : sp.lits) minlen += (int64_t)l.size();
                auto ok = cg.T(), endv = cg.T(), pos = cg.T();
                cg.L("uint8_t ", ok, " = ", slen, " >= ", minlen, "LL;");
                if (!sp.lits[0].empty())
                    cg.L("if (", ok, ") ", ok, " = (", word_eq(sd, "", sp.lits[0]), ");");
                cg.L("int64_t ", endv, " = ", slen, " - ", sp.lits[k].size(), "LL;");
                if (!sp.lits[k].empty())
                    cg.L("if (", ok, ") ", ok, " = (", word_eq(sd, endv, sp.lits[k]), ");");
                cg.L("int64_t ", pos, " = ", sp.lits[0].size(), "LL;");
                vector<string> cap_s(k), cap_l(k);
                for (size_t j = 0; j + 1 < k; j++) {
                    cap_s[j] = cg.T(); cap_l[j] = cg.T();
                    auto &sep = sp.lits[j + 1];
                    cg.L("int64_t ", cap_s[j], " = ", pos, ", ", cap_l[j], " = 0;");
                    cg.L("if (", ok, ") {");
                    cg.ind++;
                    auto lim = cg.T(), fnd = cg.T(), q = cg.T();
                    cg.L("int64_t ", lim, " = ", endv, " - ", sep.size(), "LL, ", fnd, " = -1;");
                    if (sep.size() == 1) {
                        cg.L("if (", lim, " >= ", pos, ") {");
                        cg.ind++;
                        cg.L("const void *", q, " = memchr(", sd, " + ", pos, ", ",
                             (unsigned)(uint8_t)sep[0], ", (size_t)(", lim, " - ", pos, " + 1));");
                        cg.L("if (", q, ") ", fnd, " = (int64_t)((const uint8_t *)", q, " - ", sd, ");");
                        cg.ind--;
                        cg.L("}");
                    } else {
                        cg.L("for (int64_t ", q, " = ", pos, "; ", q, " <= ", lim, "; ", q, "++) {");
                        cg.ind++;
                        cg.L("if (", word_eq(sd, q, sep), ") { ", fnd, " = ", q, "; break; }");
                        cg.ind--;
                        cg.L("}");
                    }
                    cg.L("if (", fnd, " < 0) ", ok, " = 0;");
                    cg.L("else { ", cap_l[j], " = ", fnd, " - ", pos, "; ", pos, " = ", fnd,
                         " + ", sep.size(), "LL; }");
                    cg.ind--;
                    cg.L("}");
                }
                cap_s[k - 1] = pos;
                cap_l[k - 1] = cat("(", endv, " - ", pos, ")");
                auto cap_ptr = [&](size_t j) { return cat("(", sd, " ? ", sd, " + ", cap_s[j], " : NULL)"); };
                // Typed captures (`${id: i64}`, `${p: 1..=65535}`, `${ok: bool}`): parse & validate before committing!
                vector<string> parsed_vars(k);
                for (size_t j = 0; j < k; j++) {
                    if (j >= sp.caps.size() || sp.caps[j].kind == 0) continue;
                    auto &sc = sp.caps[j];
                    parsed_vars[j] = cg.T();
                    if (sc.kind == 1) {
                        auto rng = IntRange((IntStorage)sc.int_storage);
                        int64_t lo = sc.has_range ? sc.rlo : rng.first;
                        int64_t hi = sc.has_range ? sc.rhi : rng.second;
                        cg.L("int64_t ", parsed_vars[j], " = 0;");
                        cg.L("if (", ok, ") ", ok, " = gs_pm_parse_i64(", cap_ptr(j), ", ",
                             cap_l[j], ", ", cg.IntStr(lo), ", ", cg.IntStr(hi), ", &", parsed_vars[j], ");");
                    } else if (sc.kind == 2) {
                        uint64_t hi = sc.has_range ? (uint64_t)sc.rhi
                                                   : (sc.int_storage == IS_U64 ? UINT64_MAX : (uint64_t)IntRange((IntStorage)sc.int_storage).second);
                        cg.L("uint64_t ", parsed_vars[j], " = 0;");
                        cg.L("if (", ok, ") ", ok, " = gs_pm_parse_u64(", cap_ptr(j), ", ",
                             cap_l[j], ", ", (unsigned long long)hi, "ULL, &", parsed_vars[j], ");");
                        if (sc.has_range && sc.rlo > 0)
                            cg.L("if (", ok, " && ", parsed_vars[j], " < ", (unsigned long long)sc.rlo, "ULL) ", ok, " = 0;");
                    } else if (sc.kind == 3) {
                        cg.L("uint8_t ", parsed_vars[j], " = 0;");
                        cg.L("if (", ok, ") {");
                        cg.ind++;
                        cg.L("if (", cap_l[j], " == 4 && gs_pm_le32(", sd, " + ", cap_s[j], ") == 0x65757274U) ", parsed_vars[j], " = 1;");
                        cg.L("else if (", cap_l[j], " == 5 && gs_pm_le32(", sd, " + ", cap_s[j], ") == 0x736c6166U && (", sd, " + ", cap_s[j], ")[4] == 'e') ", parsed_vars[j], " = 0;");
                        cg.L("else ", ok, " = 0;");
                        cg.ind--;
                        cg.L("}");
                    }
                }
                cg.L("if (", ok, ") {");
                cg.ind++;
                size_t bind_i = 0;
                for (size_t j = 0; j < k; j++) {
                    bool is_wild = j < sp.caps.size() && sp.caps[j].is_wild;
                    if (is_wild) continue;
                    auto cap = arm.captures[bind_i++];
                    auto bn = cg.LocalName(cap);
                    if (j < sp.caps.size() && sp.caps[j].kind != 0) {
                        cg.L(cg.CT(cap->type), " ", bn, " = (", cg.CT(cap->type), ")", parsed_vars[j], ";");
                    } else {
                        cg.L(cg.CT(cap->type), " ", bn, " = { (uint8_t *)", cap_ptr(j),
                             ", ", cap_l[j], " };");
                    }
                    cg.vnames[cap] = bn;
                }
                emit_guarded_body();
                cg.ind--;
                cg.L("}");
            } else {
                string c;
                for (auto &sp : arm.strpats) {
                    if (!c.empty()) c += " || ";
                    auto &lit = sp.lits[0];
                    if (lit.empty()) Append(c, "(", slen, " == 0)");
                    else Append(c, "(", slen, " == ", lit.size(), "LL && ", word_eq(sd, "", lit), ")");
                }
                cg.L("if (", c, ") {");
                cg.ind++;
                emit_guarded_body();
                cg.ind--;
                cg.L("}");
            }
            cg.L("if (", take, ") goto ", end_lbl, ";");
            cg.ind--;
            cg.L("}");
        }
        cg.L(end_lbl, ":;");
        cg.termjump = false;
        return;
    }

    if (!enumtype) {   // Integer match.
        auto x = cg.GenPure(scrutinee);
        // Compare at the scrutinee's type (unsigned scrutinees compare
        // unsigned; pattern constants carry that type's value bits).
        auto sct = cg.CT(scrutinee->exprtype);
        auto k = [&](int64_t v) { return cat("(", sct, ")", cg.IntStr(v)); };
        auto xs = cat("(", sct, ")(", x, ")");
        auto range_cond = [&](const MatchArm &arm) {
            auto several = arm.ranges.size() > 1;
            string c;
            for (auto &r : arm.ranges) {
                if (!c.empty()) c += " || ";
                if (r.hi == r.lo) Append(c, xs, " == ", k(r.lo));
                else Append(c, several ? "(" : "", xs, " >= ", k(r.lo), " && ", xs, " <= ",
                            k(r.hi), several ? ")" : "");
            }
            return c;
        };
        if (!hasguard) {
            auto first = true;
            for (size_t i = 0; i < arms.size(); i++) {
                auto &arm = arms[i];
                // CheckMatch proved the arms exhaustive, so the last arm needs no test
                // (eliminating a redundant branch and -Wmaybe-uninitialized on value matches).
                if (arm.pat.kind == P_WILDCARD || i + 1 == arms.size()) {
                    cg.L(first ? "{" : "} else {");
                } else {
                    cg.L(first ? "" : "} else ", "if (", range_cond(arm), ") {");
                }
                first = false;
                cg.ind++;
                cg.PushSc(CodeGen::SC_PLAIN);
                cg.GenAt(arm.body, d);
                cg.PopSc();
                cg.ind--;
            }
            cg.L("}");
            cg.termjump = false;
            return;
        }
        auto end_lbl = cg.Lbl();
        for (size_t i = 0; i < arms.size(); i++) {
            auto &arm = arms[i];
            if (!arm.guard && i + 1 == arms.size()) {
                cg.L("{");
                cg.ind++;
                cg.PushSc(CodeGen::SC_PLAIN);
                cg.GenAt(arm.body, d);
                cg.PopSc();
                cg.ind--;
                cg.L("}");
                break;
            }
            auto take = cg.T();
            cg.L("{");
            cg.ind++;
            cg.L("uint8_t ", take, " = 0;");
            if (arm.pat.kind != P_WILDCARD) {
                cg.L("if (", range_cond(arm), ") {");
                cg.ind++;
            }
            cg.PushSc(CodeGen::SC_PLAIN);
            if (arm.guard) {
                auto gx = cg.GenPure(arm.guard);
                cg.L("if (", gx, ") {");
                cg.ind++;
                cg.PushSc(CodeGen::SC_PLAIN);
                cg.L(take, " = 1;");
                cg.GenAt(arm.body, d);
                cg.PopSc();
                cg.ind--;
                cg.L("}");
            } else {
                cg.L(take, " = 1;");
                cg.GenAt(arm.body, d);
            }
            cg.PopSc();
            if (arm.pat.kind != P_WILDCARD) {
                cg.ind--;
                cg.L("}");
            }
            cg.L("if (", take, ") goto ", end_lbl, ";");
            cg.ind--;
            cg.L("}");
        }
        cg.L(end_lbl, ":;");
        cg.termjump = false;
        return;
    }
    auto varmode = enumtype->enu->varmode;
    auto ei = cg.EIOf(enumtype);
    string p, sv, tag;
    if (varmode || isref) {
        if (cg.IsResz(enumtype)) {
            auto lv = cg.GenLoc(scrutinee);
            if (lv.t->kind == TY_REF) cg.DerefLoc(lv);
            p = lv.s;   // Tag inspection needs only the owner's byte base.
        } else if (isref) {
            auto x = cg.GenPure(scrutinee);
            p = varmode ? x : cat("((uint8_t *)", x, ")");
        } else {
            p = cg.GenPtr(scrutinee);
        }
        tag = varmode ? cat("*(", cg.IntCT(cg.TagStore(ei->en)), " *)", p)
                      : cat("((", cg.CT(enumtype), " *)", p, ")->tag");
    } else {
        // The value is read twice, for its tag and for an arm's binder, which
        // the arm copies first thing: a variable needs no copy of its own.
        sv = cg.GenX(scrutinee);
        if (!cg.IsCName(sv)) sv = cg.Snapshot(scrutinee->exprtype, sv);
        tag = cat(sv, ".tag");
    }
    auto bind_enum = [&](MatchArm &arm) {
        if (!arm.binder) return;
        auto variant = arm.variants[0];     // A binder's arm matches one variant.
        auto vi = ei->en->VariantIndex(variant);
        auto vt = cg.VariantType(enumtype, vi);
        auto bn = cg.LocalName(arm.binder);
        string payload = varmode
            ? cat("(", p, " + ", cg.PayloadAt(ei, vi), ")")
            : (isref ? cat("((uint8_t *)&((", cg.CT(enumtype), " *)", p, ")->u.v_",
                           cg.Sanitize(variant->name), ")")
                     : "");
        if (arm.pat.byref) {
            // Variable-mode payloads only (§8.1).
            if (cg.IsBytesT(vt)) cg.L("uint8_t *", bn, " = ", payload, ";");
            else cg.L(cg.CT(vt), " *", bn, " = (", cg.CT(vt), " *)(", payload, ");");
        } else if (cg.IsBytesT(vt)) {
            // By-value copy of a variable payload onto its own stack.
            auto stk = cg.AllocStk(true);
            cg.L("uint8_t *", bn, " = ", cg.Top(stk), ";");
            cg.SaveBase(true, stk, bn);
            cg.vstk[arm.binder] = stk;
            auto sz = cg.T();
            cg.L("int64_t ", sz, " = ", cg.SizeX(vt, payload), ";");
            cg.Reserve(stk, sz);
            cg.L("GS_MEMCPY(", cg.Top(stk), ", ", payload, ", (size_t)", sz, ");");
            cg.Bump(stk, sz);
        } else if (cg.VariantEmpty(ei, vi)) {
            cg.FixedLocal(vt, bn, "{0}");
        } else if (!payload.empty()) {
            cg.FixedLocal(vt, bn, cat("*(", cg.CT(vt), " *)(", payload, ")"), true);
        } else {
            cg.FixedLocal(vt, bn, cat(sv, ".u.v_", cg.Sanitize(variant->name)), true);
        }
        cg.vnames[arm.binder] = bn;
    };
    if (!hasguard) {
        cg.L("switch (", tag, ") {");
        auto haswild = false;
        for (auto &arm : arms) {
            if (arm.pat.kind == P_WILDCARD) {
                haswild = true;
                cg.L("default: {");
            } else {
                string cases;
                for (auto v : arm.variants)
                    Append(cases, "case ", cg.TagConst(ei, ei->en->VariantIndex(v)), ": ");
                cg.L(cases, "{");
            }
            cg.ind++;
            cg.PushSc(CodeGen::SC_PLAIN);
            bind_enum(arm);
            cg.GenAt(arm.body, d);
            cg.PopSc();
            cg.ind--;
            cg.L("} break;");
        }
        if (!haswild)
            cg.L("default: GS_UNREACHABLE(", cg.DebugLocArgs(line), ");");
        cg.L("}");
        cg.termjump = false;
        return;
    }
    auto end_lbl = cg.Lbl();
    for (size_t i = 0; i < arms.size(); i++) {
        auto &arm = arms[i];
        if (!arm.guard && arm.pat.kind == P_WILDCARD && i + 1 == arms.size()) {
            cg.L("{");
            cg.ind++;
            cg.PushSc(CodeGen::SC_PLAIN);
            bind_enum(arm);
            cg.GenAt(arm.body, d);
            cg.PopSc();
            cg.ind--;
            cg.L("}");
            break;
        }
        auto take = cg.T();
        cg.L("{");
        cg.ind++;
        cg.L("uint8_t ", take, " = 0;");
        if (arm.pat.kind != P_WILDCARD) {
            string c;
            for (auto v : arm.variants) {
                if (!c.empty()) c += " || ";
                Append(c, tag, " == ", cg.TagConst(ei, ei->en->VariantIndex(v)));
            }
            cg.L("if (", c, ") {");
            cg.ind++;
        }
        cg.PushSc(CodeGen::SC_PLAIN);
        bind_enum(arm);
        if (arm.guard) {
            auto gx = cg.GenPure(arm.guard);
            cg.L("if (", gx, ") {");
            cg.ind++;
            cg.PushSc(CodeGen::SC_PLAIN);
            cg.L(take, " = 1;");
            cg.GenAt(arm.body, d);
            cg.PopSc();
            cg.ind--;
            cg.L("}");
        } else {
            cg.L(take, " = 1;");
            cg.GenAt(arm.body, d);
        }
        cg.PopSc();
        if (arm.pat.kind != P_WILDCARD) {
            cg.ind--;
            cg.L("}");
        }
        cg.L("if (", take, ") goto ", end_lbl, ";");
        cg.ind--;
        cg.L("}");
    }
    bool haswild = false;
    for (auto &arm : arms) if (arm.pat.kind == P_WILDCARD && !arm.guard) haswild = true;
    if (!haswild)
        cg.L("GS_UNREACHABLE(", cg.DebugLocArgs(line), ");");
    cg.L(end_lbl, ":;");
    cg.termjump = false;
}

GOOSE_IMPL void EarlyBlock::CgAny(CodeGen &cg, const Dst &d) {
    cg.PushSc(CodeGen::SC_BLOCK);
    auto si = (int)cg.cscopes.size() - 1;
    cg.cscopes[si].pm_block = pm_block;
    cg.cscopes[si].brklbl = cg.Lbl();
    cg.L("{");
    cg.ind++;
    cg.EnterDst(si, d);
    cg.GenBlockInner(body, d);
    auto brk = cg.cscopes.back().usedbrk;
    auto lbl = cg.cscopes.back().brklbl;
    cg.PopSc();
    cg.ind--;
    cg.L("}");
    if (brk) cg.L(lbl, ":;");
    cg.termjump = false;
}

GOOSE_IMPL void LoopExpr::CgAny(CodeGen &cg, const Dst &d) {
    CodeGen::ViewScope vs(cg, hoistrefs, hoistfields);
    cg.GenLoopBody({}, body, d);
}

GOOSE_IMPL void InlineBlock::CgAny(CodeGen &cg, const Dst &d) {
    // The body delivers the callee's own result type; one the call site
    // adapted to an ADT converts on the way out.
    if (auto from = cg.AdtFrom(this)) {
        cg.GenAdtAdapted(from, exprtype, d, line, [&](const Dst &nd) { EmitBody(cg, nd); });
        return;
    }
    // A call passed where a slice is expected was checked as that slice
    // (§3.10), while the body returns the array itself. The array is built
    // where the call would have put its result, a temporary of the caller's
    // scope, and sliced whole: the body's own scopes release their storage
    // when it exits, before the slice is used.
    auto rt = spec && spec->rets.size() == 1 ? spec->rets[0] : nullptr;
    auto want = d.t ? d.t : exprtype;
    if (d.k != DK_DISCARD && rt && rt->kind == TY_ARRAY && want->kind == TY_SLICE) {
        CodeGen::Loc lv;
        if (cg.IsResz(rt)) {
            string stk;
            auto h = cg.RzTemp(rt, stk);
            EmitBody(cg, Dst { DK_STACK, stk, rt, cg.RzLenLv(rt, h) });
            lv = cg.RzTempLoc(rt, h, stk);
        } else if (cg.IsBytesT(rt)) {
            string stk;
            auto base = cg.BytesTemp(stk);
            EmitBody(cg, Dst { DK_STACK, stk, rt });
            lv = cg.BytesLoc(base, rt, CodeGen::Loc {});
        } else {
            lv.t = rt;
            lv.val = true;
            lv.s = cg.T();
            cg.FixedLocal(rt, lv.s);
            EmitBody(cg, Dst { DK_LVALUE, lv.s, rt });
        }
        auto x = cg.LoadLoc(lv, want, line);
        if (d.k == DK_LVALUE) cg.L(d.s, " = ", x, ";");
        else cg.EmitValStore(d.s, want, x);
        return;
    }
    // A named variable array holding self-relative references, which an
    // element run cannot take as a copy, is built in place in the value
    // form, and its length prefix slid out after (EnsureEr for a call).
    if (d.k == DK_STACK && !d.lenlv.empty() && rt && rt->kind == TY_ARRAY &&
        rt->arr->akind == A_VAR) {
        auto vd = cg.NamedResult(body, sf, 1, 0);
        if (vd && vd->type && !cg.IsResz(vd->type) && cg.HasSelfRelRef(vd->type)) {
            auto base = cg.T();
            cg.L("uint8_t *", base, " = ", cg.Top(d.s), ";");
            EmitBody(cg, Dst { DK_STACK, d.s, rt });
            cg.EmitSlidePrefix(base, rt->arr, d.s, d.lenlv);
            return;
        }
    }
    EmitBody(cg, d);
}

GOOSE_IMPL void InlineBlock::EmitBody(CodeGen &cg, const Dst &d) {
    auto named = cg.OpenIbNrvo(this, d);
    auto fixednamed = named ? nullptr : cg.OpenIbFixed(this, d);
    // The named result's elements sit at d from its declaration on.
    if (named) cg.openat[d.s]++;
    // The callee's own locals and statement temporaries keep their ordinary
    // inner scopes.
    auto first = cg.GenInlineArgs(body);
    if (sf->iscororesult) cg.MayAbort(line, AB_RESULT);
    cg.PushSc(CodeGen::SC_IB);
    auto si = (int)cg.cscopes.size() - 1;
    cg.cscopes[si].ib = this;
    cg.cscopes[si].brklbl = cg.Lbl();
    cg.PushSc(CodeGen::SC_PLAIN);
    cg.L("{");
    cg.ind++;
    cg.EnterDst(si, d);
    // The named result is in front of the value any other return builds.
    if (named) cg.cscopes[si].open0--;
    cg.GenBlockInner(body, d, first, si);
    cg.PopSc();
    cg.ind--;
    cg.L("}");
    auto brk = cg.cscopes.back().usedbrk;
    auto lbl = cg.cscopes.back().brklbl;
    cg.PopSc();
    if (brk) cg.L(lbl, ":;");
    if (named) {
        cg.nrvo.erase(named);
        cg.openat[d.s]--;
    }
    if (fixednamed) {
        cg.ibfixed.erase(fixednamed);
        cg.vnames.erase(fixednamed);
    }
    cg.termjump = false;
}

GOOSE_IMPL void Call::CgAny(CodeGen &cg, const Dst &d) {
    if (lowered) return cg.GenAny(lowered, d);
    if (builtin == B_TUPLE_CTOR) return cg.GenAny(defaultinit, d);
    // A call that does not return fits any destination, whatever result type
    // it declares (§7.3): its value never exists, so nothing is stored.
    if (d.k != DK_DISCARD && NeverReturns()) {
        cg.EmitCall(this, Dst {});
        return;
    }
    // A result bound for a stack slot (a branch's value, say) is constructed
    // there as anywhere else, which is what copies in a resizable result
    // built behind a header of its own, or a returned reference's pointee.
    if (d.k == DK_STACK) {
        cg.GenConstruct(this, d.s, d.t, d.lenlv);
        return;
    }
    // A result the checker adapted to an ADT arrives as the callee's type.
    if (auto from = cg.AdtFrom(this)) {
        cg.GenAdtAdapted(from, exprtype, d, line, [&](const Dst &nd) { cg.GenCallAs(this, from, nd); });
        return;
    }
    // A result of another array representation bound for a static-capacity
    // limited array is copied in under its capacity check, as any other
    // value is (LeafAny). The checker types a call stored there as the
    // limited array itself, but a call an inlined body returns keeps its
    // callee's type, a u8[>..] say, whose result has no lvalue to land in.
    if (d.k == DK_LVALUE && !d.pool && cg.GenIntoLimited(this, d.t, d.s, true)) return;
    auto rets = cg.EmitCall(this, d);
    // A fixed-value result wires into the lvalue here; a channel-passed one
    // was written in place. A varint-typed one is the i64 it will encode to,
    // and one typed as a relative reference (a branch's value for such a
    // slot, CtlValX) the plain reference it will encode. A relative lvalue --
    // an element of default<Rel[N]>()'s temporary, copied into place later --
    // takes the encoding.
    if (!rets.empty() && !rets[0].empty() && !cg.IsVoidT(exprtype) &&
        !(d.t && cg.ZeroField(d.t)) &&
        (!cg.IsBytesT(exprtype) || IsVarintT(exprtype) || exprtype->kind == TY_REF)) {
        auto r0 = cg.CallVal0(this, rets[0], d.t);
        if (d.k == DK_LVALUE && d.t && IsRelRef(d.t))
            cg.EmitRelStoreAt(cat("(uint8_t *)&", d.s), d.t, r0, line, false);
        else if (d.k == DK_LVALUE && r0 != d.s) cg.L(d.s, " = ", r0, ";");
    }
}

GOOSE_IMPL void IntLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void FltLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void BoolLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void StrLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void NullLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void Ident::CgAny(CodeGen &cg, const Dst &d) {
    if (constresolved) { constresolved->CgAny(cg, d); return; }
    cg.LeafAny(this, d);
}
GOOSE_IMPL void ArrayLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void StructLit::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void Unary::CgAny(CodeGen &cg, const Dst &d) {
    // An elementwise negation writes its members straight into a plain
    // destination, as Binary's does below.
    if (d.k == DK_LVALUE && (op == T_MINUS || op == T_BITNOT) && exprtype &&
        (exprtype->kind == TY_STRUCT || exprtype->kind == TY_ARRAY)) {
        cg.GenElemwiseNegInto(exprtype, line, cg.GenVal(child), d.s, op == T_BITNOT);
        return;
    }
    cg.LeafAny(this, d);
}
GOOSE_IMPL void Binary::CgAny(CodeGen &cg, const Dst &d) {
    // An elementwise result (struct/fixed-array typed, §6.1) writes its
    // members straight into a plain destination — including one that aliases
    // an operand (see GenElemwiseInto).
    if (d.k == DK_LVALUE && exprtype &&
        (exprtype->kind == TY_STRUCT || exprtype->kind == TY_ARRAY)) {
        string l, r;
        cg.ElemwiseOperands(this, l, r);
        cg.GenElemwiseInto(exprtype, op, line, l, r, d.s,
                           cg.OperandT(left->exprtype)->kind != exprtype->kind,
                           cg.OperandT(right->exprtype)->kind != exprtype->kind);
        return;
    }
    cg.LeafAny(this, d);
}
GOOSE_IMPL void Dot::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void Index::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void SliceExpr::CgAny(CodeGen &cg, const Dst &d) {
    // A slice stored in a variable of its own type is built in the variable.
    if (d.k == DK_LVALUE && !d.pool && d.t && d.t->kind == TY_SLICE &&
        exprtype->kind == TY_SLICE) {
        auto dct = cg.CT(d.t);
        if (dct == cg.CT(exprtype) && CodeGen::IsCName(d.s)) {
            cg.GenSlice(this, d.s);
            return;
        }
    }
    cg.LeafAny(this, d);
}
GOOSE_IMPL void AsCast::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }
GOOSE_IMPL void RangeExpr::CgAny(CodeGen &cg, const Dst &d) { cg.LeafAny(this, d); }

// Statement nodes reached with a discard destination just emit themselves.
GOOSE_IMPL void While::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void ForLoop::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Return::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Break::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Continue::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Defer::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Yield::CgAny(CodeGen &cg, const Dst &d) {
    if (cg.IsVoidT(exprtype) || d.k == DK_DISCARD) cg.GenYield(this);
    else cg.LeafAny(this, d);
}
GOOSE_IMPL void FunVal::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: FunVal emitted"); }
GOOSE_IMPL void SelfRef::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: self emitted"); }
GOOSE_IMPL void VarDecl::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void Assign::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void IncDec::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void FnDecl::CgAny(CodeGen &cg, const Dst &) { cg.GenStmt2(this); }
GOOSE_IMPL void StructDecl::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: decl emitted"); }
GOOSE_IMPL void EnumDecl::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: decl emitted"); }
GOOSE_IMPL void AliasDecl::CgAny(CodeGen &cg, const Dst &) { cg.Fail(line, "internal: decl emitted"); }

// ---- CgStmt ---------------------------------------------------------------

GOOSE_IMPL void VarDecl::CgStmt(CodeGen &cg) {
    if (!lowered_stmts.empty()) {
        for (auto s : lowered_stmts) cg.GenStmt(s);
        return;
    }
    // Multi-name binding from one call: wire the call's channels straight
    // into the locals.
    if (names.size() > 1 && inits.size() == 1) {
        auto c = Is<Call>(inits[0]);
        assert(c);
        vector<Dst> dsts;
        for (auto d : defs) {
            if (cg.ZeroField(d->type) && CodeGen::CanEraseZeroVar(d)) {
                cg.erasedvars.insert(d);
                dsts.push_back(Dst {});
            } else if (cg.IsResz(d->type) || cg.IsBytesT(d->type)) {
                dsts.push_back(cg.DeclStackLocal(d, true));
            } else {
                auto name = cg.LocalName(d);
                cg.FixedLocal(d->type, name, "", true);
                cg.vnames[d] = name;
                dsts.push_back(Dst { DK_LVALUE, name, d->type });
            }
        }
        cg.EmitCallInto(c, dsts);
        return;
    }
    for (size_t i = 0; i < defs.size(); i++)
        cg.BindLocal(defs[i], i < inits.size() ? inits[i] : nullptr, !inline_arg);
}

static bool HasDefer(Node *n) {
    if (!n || Is<FnDecl>(n)) return false;
    if (Is<Defer>(n)) return true;
    auto found = false;
    RunChildren(n, [&](Node *c) { found = found || HasDefer(c); });
    return found;
}

GOOSE_IMPL void Assign::CgStmt(CodeGen &cg) {
    // A plain store of a value that runs nothing (QuietValue) uses its
    // destination as soon as it is resolved.
    auto quiet = op == T_ASSIGN && !pointee && cg.QuietValue(rhs) && !cg.HasStmts(lval);
    auto yields = HasYield(rhs);
    auto lv = quiet || !cg.StableDest(lval) ? cg.GenLocNow(lval) : cg.GenLoc(lval);
    if (pointee) cg.DerefLoc(lv);
    if (op == T_ASSIGN && cg.ZeroField(lv.t)) {
        cg.GenAny(rhs, Dst {});
        return;
    }
    // A whole row of an soa array is stored to each of its columns.
    if (!lv.colbase.empty()) {
        if (op != T_ASSIGN) cg.Fail(line, "internal: compound assignment to a row of an soa array");
        auto t = cg.T();
        cg.FixedLocal(lv.t, t, cg.GenXD(rhs, lv.t));
        cg.ColScatter(lv.t, lv.colbase, lv.colix, t);
        return;
    }
    // Resolve the destination before the RHS can rebind a reference or
    // change an index used by its C lvalue expression. A resizable one is
    // also its count and its stack, which a reference that can be rebound
    // spells as `r.hdr->len` and `r.stk`. Stacks that top caching names
    // cannot move and keep their spelling, so the cached tops still apply.
    // A destination neither can move, or that a quiet value cannot move, is
    // stored to as it is spelled (StableDest). A yielding RHS suspends and
    // resumes past anything declared ahead of it, so its destination is not
    // pinned into a C temporary (CheckSuspension restricts it to a non-ref
    // local or a `frame#` field path).
    assert(!yields || (lv.val && !pointee && cg.StableDest(lval)));
    if (!yields) {
        if (lv.val) {
            if (!quiet && (lv.viaref || lv.ispref || !cg.StableDest(lval))) {
                auto p = cg.T();
                cg.L(lv.ispref ? string("gs_pref") : cg.CT(lv.t), " *", p, " = &(", lv.s, ");");
                lv.s = cat("(*", p, ")");
            }
        } else if (!cg.IsResz(lv.t)) {
            auto p = cg.T();
            cg.L("uint8_t *", p, " = ", lv.s, ";");
            lv.s = p;
        } else if (lv.viaref && !lv.lenlv.empty()) {
            auto p = cg.T();
            cg.L("gs_i64 *", p, " = &(", lv.lenlv, ");");
            lv.lenlv = cat("(*", p, ")");
        }
        if (lv.viaref && cg.IsResz(lv.t) && !lv.stk.empty() && !cg.CacheableStk(lv.stk)) {
            auto s = cg.T();
            cg.L("gs_stack *", s, " = ", lv.stk, ";");
            lv.stk = s;
        }
    }
    if (op == T_DOTASSIGN) { cg.GenRebind(this, lv); return; }
    // Read the old value before the RHS runs, as for scalar compound math,
    // where the RHS runs statements that could change it. Aggregates use
    // the ordinary elementwise lowering, with both operands evaluated
    // before writing any member of the destination.
    // A yielding RHS keeps this snapshot in the frame at each suspension
    // (TypeCheck::CheckSuspension), independently of the target itself.
    if (op != T_ASSIGN) {
        assert(lv.val);
        if (cg.IsVoidT(rhs->exprtype)) {   // It cannot complete (§7.3).
            cg.GenAny(rhs, Dst {});
            return;
        }
        auto old = cg.HasStmts(rhs) ? cg.Snapshot(lv.t, lv.s) : lv.s;
        if (coroold) cg.vnames[coroold] = old;
        if (lv.t->kind == TY_STRUCT || lv.t->kind == TY_ARRAY) {
            auto r = cg.GenPureVal(rhs);
            cg.GenElemwiseInto(lv.t, op, line, old, r, lv.s, false,
                               cg.OperandT(rhs->exprtype)->kind != lv.t->kind);
            return;
        }
        // The old value and the operand, which reaches the target's type
        // implicitly, take part as they are, the C conversions doing the
        // widening. A `/=` or `%=` divides by the magic number of a divisor a
        // loop fixed, as `/` and `%` do.
        auto r = cg.GenX(rhs);
        auto x = [&](bool arm) {
            return cg.ArithX(op, lv.t, old, r, line, false, safediv, old, cat("(", r, ")"), nochk, arm);
        };
        CodeGen::Division dv;
        cg.L(lv.s, " = ", CodeGen::AsDivision(this, dv) ? cg.FixedDivX(dv, old, x, line) : x(false),
             ";");
        return;
    }
    // Plain assignment, by the target's representation (§4.4).
    auto t = lv.t;
    if (IsRelRef(t)) {
        // Relative-reference slot: encode from the plain reference value.
        cg.GenRelAssign(lv, lval, rhs, line);
        return;
    }
    if (cg.IsResz(t)) {
        // Whole-resizable assignment: clear (top back to the value start),
        // then construct the new contents in place (§4.4). An exit taken
        // while they are built leaves the array empty (Abandoning).
        if (cg.IsFrameObj(t) && lv.val) {
            assert(!lv.stk.empty());
            auto th = cg.FoTailHdr(t, lv.s);
            cg.L(cg.TopW(lv.stk), " = ", th, ".base;");
            CodeGen::Abandoning ab(cg, { lv.stk, cat(th, ".base"), cat(th, ".len") });
            cg.GenConstruct(rhs, lv.stk, lv.t, lv.s);
            return;
        }
        assert(!lv.val && !lv.stk.empty() && !lv.lenlv.empty());
        cg.L(cg.TopW(lv.stk), " = ", lv.s, ";");
        // A frame object's type here is the tail of a value that is not one,
        // whose fixed fields lie in front of the tail's elements.
        if (cg.IsFrameObj(t)) {
            CodeGen::Abandoning ab(cg, { lv.stk, cat("(", lv.s, ") + ", cg.FoBytesPrefix(t)),
                                         lv.lenlv });
            cg.GenFoAsBytes(rhs, lv.stk, t, lv.lenlv);
        } else {
            CodeGen::Abandoning ab(cg, { lv.stk, lv.s, lv.lenlv });
            cg.GenConstruct(rhs, lv.stk, lv.t, lv.lenlv);
        }
        return;
    }
    if (!lv.val) {
        // Bytes-class fixed-capacity array [..]: copy contents within cap.
        assert(t->kind == TY_ARRAY && t->arr->akind == A_LIMITED);
        string srcstk;
        auto src = cg.GenPtr(rhs, &srcstk);
        auto nn = cg.T();
        cg.L("int64_t ", nn, " = (int64_t)*(gs_u32 *)(", src, " + 4);");
        cg.L("if (GS_UNLIKELY(", nn, " > ", cg.LimitedCap(lv), ")) ", cg.AbortCall("GS_E_CAPACITY", line, AB_CAPACITY), ";");
        cg.L("*(gs_u32 *)((", lv.s, ") + 4) = (uint32_t)", nn, ";");
        cg.L("GS_MEMCPY((", lv.s, ") + 8, ", src, " + 8, (size_t)(", nn, " * ",
          cg.FixedSize(t->arr->sub), "));");
        return;
    }
    // A small aggregate variable goes out as one store of its width, as a
    // pushed element does (StoreWhole); TinyCC copies a struct assignment
    // with string moves.
    if (Is<Ident>(rhs) && !lv.ispref && cg.WholeStore(t) &&
        (t->kind != TY_ARRAY || t->arr->akind == A_FIXED)) {
        auto x = cg.GenXD(rhs, t);
        if (CodeGen::IsCName(x)) cg.StoreWhole(cat("&", lv.s), t, x);
        else cg.L(lv.s, " = ", x, ";");
        return;
    }
    // A block's exit value is complete before its defers run (§6.6), but
    // the assignment happens after them. They can read or write the target.
    if ((cg.IsCtl(rhs) || Is<Call>(rhs)) && HasDefer(rhs)) {
        auto tmp = cg.T();
        cg.FixedLocal(t, tmp);
        cg.GenAny(rhs, cg.FreshLv(tmp, t));
        cg.L(lv.s, " = ", tmp, ";");
    } else {
        cg.GenAny(rhs, Dst { DK_LVALUE, lv.s, lv.t });
    }
}

GOOSE_IMPL void IncDec::CgStmt(CodeGen &cg) {
    auto lv = cg.GenLoc(lval);
    if (lv.t->kind == TY_REF) cg.DerefLoc(lv);
    assert(lv.val);
    cg.L(lv.s, " = ", cg.ArithX(op == T_INC ? T_PLUS : T_MINUS, lv.t, lv.s, "1", line, false, false, "", "", nochk), ";");
}

GOOSE_IMPL void FnDecl::CgStmt(CodeGen &) {}   // Nested declarations are separate specs.
GOOSE_IMPL void While::CgStmt(CodeGen &cg) {
    Dst d;
    CodeGen::ViewScope vs(cg, hoistrefs, hoistfields);
    if (countdown) {
        // `while v > 0 { v--; ... }` runs v's value at entry times: counted
        // up as j, the iteration's v is that value minus 1 minus j, which is
        // where the decrement would have left it (optimize_loops.h).
        auto c = Is<Binary>(cond);
        auto var = Is<Ident>(c->op == T_GT ? c->left : c->right);
        auto lv = cg.GenLoc(var);
        auto ct = cg.CT(var->vdef->type);
        auto n = cg.T(), j = cg.T();
        cg.L("/* loop shape: countdown counted up */");
        cg.L(ct, " ", n, " = ", lv.s, ";");
        cg.GenLoopBody([&]() { cg.L(lv.s, " = (", ct, ")(", n, " - 1 - ", j, ");"); }, body, d,
                       cat("for (", ct, " ", j, " = 0; ", j, " < ", n, "; ", j, "++) {"), nullptr,
                       1);
        return;
    }
    cg.GenLoopBody([&]() {
        // The loop scope has no allocations yet, so a plain goto exits
        // cleanly; the condition's own are restored ahead of each branch.
        auto si = (int)cg.cscopes.size() - 1;
        assert(cg.cscopes[si].saves.empty());
        cg.GenBranch(cond, false, cg.cscopes[si].brklbl);
        cg.cscopes[si].usedbrk = true;
    }, body, d, "", cond);
}

GOOSE_IMPL void ForLoop::CgStmt(CodeGen &cg) {
    if (Outlined()) {
        cg.GenParFork(this);
        return;
    }
    if (suspends) return cg.GenCoroFor(this);
    if (cg.BulkDefaultLoop(this)) return;
    auto d = Dst {};
    CodeGen::ReduceLocals accs(cg, this);
    CodeGen::ViewScope vs(cg, hoistrefs, hoistfields);
    auto iv = cg.LocalName(vdef);
    auto ix = idxdef ? cg.LocalName(idxdef) : "";
    if (iterkind == IK_RANGE || iterkind == IK_COUNT) {
        // The loop variable runs at the range's own type: narrow counters
        // stay narrow through the body (§6.5). A binder whose type ends
        // where the range does (`for i: u8 in 0..256`) is a copy of a counter
        // of the range's own, wider type, which cannot overflow at the end.
        auto r = Is<RangeExpr>(iter);
        auto ct = r ? r->exprtype : iter->exprtype;
        auto ict = cg.CT(ct);
        string lov = "0";
        if (r) {
            auto lo = cg.GenX(r->lo);
            lov = cg.T();
            cg.L(ict, " ", lov, " = ", lo, ";");
        }
        auto hi = cg.GenX(r ? r->hi : iter);
        auto hiv = cg.T();
        cg.L(ict, " ", hiv, " = ", hi, ";");
        CodeGen::ChunkScope checks(cg, this, lov, hiv);
        auto sepix = idxdef && idxdef->refwrite;
        auto gi = sepix ? cg.T() : ix;
        if (!gi.empty()) cg.L("int64_t ", gi, " = 0;");
        auto wide = ct->intstorage != vdef->type->intstorage || vdef->refwrite;
        auto ctr = wide ? cg.T() : iv;
        auto nbinds = 0;
        auto bind = [&]() {
            if (backwards) {
                // Decrement only after the test: lov may be the type's minimum.
                cg.L(ctr, "--;");
                if (!gi.empty())
                    cg.L(gi, " = (int64_t)((uint64_t)", ctr, " - (uint64_t)", lov, ");");
            }
            auto rep = nbinds++ > 0;
            if (wide) {
                if (rep) {
                    iv = cg.Unique2(cg.Sanitize(vdef->name));
                    cg.vnames[vdef] = iv;
                }
                cg.L(cg.CT(vdef->type), " ", iv, " = (", cg.CT(vdef->type), ")", ctr, ";");
            }
            if (sepix) {
                if (rep) {
                    ix = cg.Unique2(cg.Sanitize(idxdef->name));
                    cg.vnames[idxdef] = ix;
                }
                cg.L("int64_t ", ix, " = ", gi, ";");
            }
        };
        auto step = cat(ctr, "++", gi.empty() ? "" : cat(", ", gi, "++"));
        if (auto k = cg.BlockSize(this)) {
            auto lit = r ? Is<IntLit>(r->lo) : nullptr;
            auto fromzero = !r || (lit && !lit->uns && lit->val == 0);
            auto hilit = Is<IntLit>(r ? r->hi : iter);
            auto whole = fromzero && hilit && !hilit->uns && hilit->val % k == 0;
            cg.L(ict, " ", ctr, " = ", lov, ";");
            cg.GenBlocked(this, k, cg.AtLeastLeft(ct, hiv, ctr, k, fromzero), step, bind,
                          cat(ctr, " < ", hiv), !whole);
            return;
        }
        // A `simd for` the compiler makes the lanes of itself, where its body
        // allows (codegen_spmd.h); elsewhere the C compiler's to vectorize.
        if ((par & PF_SIMD) && gi.empty() && !wide) {
            auto lit = r ? Is<IntLit>(r->lo) : nullptr;
            auto fromzero = !r || (lit && !lit->uns && lit->val == 0);
            if (!cg.SpmdLoop(this, ct, ctr, lov, hiv, fromzero, [&](const string &head, const string &) {
                    cg.GenLoopBody(bind, body, d, head, nullptr, 0, { vdef, idxdef });
                }).empty()) {
                cg.spmdlowered = true;
                cg.fnsimd = CodeGen::SL_LANES;
                return;
            }
        } else if (par & PF_SIMD) {
            cg.SpmdNote(this, cat("not lowered: a binder of a type of its own, or an index binder "
                                  "(line ", line.line, ")"));
        }
        // Stage 38A W3: Hoist GS_GROW_CHECK out of simple unconditional counted scalar-push loops
        // (0% tax vs 2.5x Clang -O2 LICM miss). Strictly requires: no early exit (`return`/`break`/`continue`/
        // `defer`/`try`/`yield`), unconditional top-level `a.push(...)` (`branch_depth == 0`), scalar-only
        // body ops, and zero pre-loop C side-effects before eligibility is confirmed.
        string hoisted_stk;
        if (!par && body) {
            Call *push_call = nullptr;
            bool ok_hoist = true;
            int branch_depth = 0;
            function<void(Node *)> scan_hoist = [&](Node *x) {
                if (!ok_hoist || !x) return;
                if (Is<While>(x) || Is<ForLoop>(x) || Is<LoopExpr>(x) || Is<ArrayLit>(x) ||
                    Is<StrInterp>(x) || Is<StructLit>(x) || Is<InlineBlock>(x) ||
                    Is<Return>(x) || Is<Break>(x) || Is<Continue>(x) || Is<Defer>(x) ||
                    Is<EarlyBlock>(x) || Is<Yield>(x) || Is<FunVal>(x) ||
                    Is<StructUpdate>(x) || Is<TryExpr>(x) || Is<ConstIf>(x)) { ok_hoist = false; return; }
                if (auto u = Is<Unary>(x); u && u->op == T_BITAND) { ok_hoist = false; return; }
                if (auto vd = Is<VarDecl>(x)) {
                    for (auto d0 : vd->defs)
                        if (d0 && d0->type && !IsIntT(d0->type) && d0->type->kind != TY_FLT && d0->type->kind != TY_BOOL)
                            { ok_hoist = false; return; }
                }
                if (auto a = Is<Assign>(x)) {
                    if (!a->lval || !a->lval->exprtype ||
                        (!IsIntT(a->lval->exprtype) && a->lval->exprtype->kind != TY_FLT && a->lval->exprtype->kind != TY_BOOL))
                        { ok_hoist = false; return; }
                }
                if (auto cl = Is<Call>(x)) {
                    if (cl->builtin == B_PUSH && branch_depth == 0 && !push_call) { push_call = cl; }
                    else { ok_hoist = false; return; }
                }
                auto b_op = Is<Binary>(x);
                bool is_branch = Is<IfExpr>(x) || Is<MatchExpr>(x) || Is<IsExpr>(x) ||
                                 (b_op && (b_op->op == T_ANDAND || b_op->op == T_OROR));
                if (is_branch) branch_depth++;
                RunChildren(x, scan_hoist);
                if (is_branch) branch_depth--;
            };
            scan_hoist(body);
            if (ok_hoist && push_call) {
                auto pan = push_call->ArgNodes();
                if (pan.size() >= 2) if (auto rid = Is<Ident>(pan[0]); rid && rid->vdef) {
                    auto vt = rid->vdef->type;
                    if (vt && vt->kind == TY_REF && vt->ref) vt = vt->ref->sub;
                    if (vt && vt->kind == TY_ARRAY && vt->arr &&
                        (vt->arr->akind == A_GROW || vt->arr->akind == A_GROWSHRINK) &&
                        !IsColsArr(vt)) {
                        auto et = vt->arr->sub;
                        int64_t esz = et ? cg.FixedSize(et) : 0;
                        if (esz > 0 && (IsIntT(et) || et->kind == TY_FLT || et->kind == TY_BOOL)) {
                            auto lv = cg.VarLoc(rid->vdef);
                            if (lv.t && lv.t->kind == TY_REF) {
                                if (lv.aliaspath || lv.t->ref->lenstorage >= 0) lv.stk.clear();
                                else cg.DerefLoc(lv);
                            }
                            if (!lv.stk.empty() && !cg.hoisted_grow_stks.count(lv.stk)) {
                                hoisted_stk = lv.stk;
                                cg.L("#if GS_GROW_CHECK");
                                cg.L("if (", hiv, " > ", lov, ") {");
                                cg.ind++;
                                cg.ReserveMul(hoisted_stk, cat("((uint64_t)", hiv, " - (uint64_t)", lov, ")"), esz);
                                cg.ind--;
                                cg.L("}");
                                cg.L("#endif");
                                cg.hoisted_grow_stks.insert(hoisted_stk);
                            }
                        }
                    }
                }
            }
        }
        if (!(par & PF_SIMD) && cg.IterationsIndependent(this)) cg.loophint = "GS_IVDEP";
        cg.GenLoopBody(bind, body, d,
            backwards
                ? cat("for (", ict, " ", ctr, " = ", hiv, "; ", ctr, " > ", lov, "; ) {")
                : cg.SimdHead(this, cat("for (", ict, " ", ctr, " = ", lov, "; ", ctr, " < ", hiv,
                                        "; ", step, ") {")),
            nullptr, 0, { vdef, idxdef });
        if (!hoisted_stk.empty()) cg.hoisted_grow_stks.erase(hoisted_stk);
        return;
    }
    // Arrays and slices. The length re-reads each iteration (growth during
    // iteration is legal, §5.2); element access goes through the view. The
    // location's text is spelled into the loop, so the references and slices
    // on its path are loaded again each iteration, with the checks of the
    // path's indices, and the sequence is walked where it lies: the checker
    // keeps the arrays those lie in from shrinking in the body
    // (HoldForSequence). What GenLoc reads into a C variable on the way is
    // not loaded again, though it should be: the array under an index that
    // calls something, and a slice's elements (the expected failures
    // for_repointed_call_index and for_repointed_slice_element).
    auto lv = cg.GenLoc(iter, true);
    if (lv.t->kind == TY_REF) cg.DerefLoc(lv);
    auto v = cg.ArrayView(lv);
    CodeGen::ChunkScope checks(cg, this, "0", v.len);
    // Where BCE proved the body cannot resize it, both halves of the view are
    // loop-invariant. Only a length that is an actual memory load is worth
    // spelling as a local: that is the one the C backend cannot hoist for
    // itself, since an element store in the body might alias it. A resizable
    // owned here keeps its length in a frame header (C.2) -- an ordinary local
    // the backend already knows nothing aliases, and hoisting it by hand only
    // lengthens a live range.
    auto memlen = v.len.find('*') != string::npos || v.len.find("->") != string::npos;
    auto hoist = [&]() {
        auto nv = cg.T();
        cg.L("int64_t ", nv, " = ", v.len, ";");
        auto bv = cg.T();
        if (v.typedelems) cg.L(cg.CT(v.elem), " *", bv, " = ", v.elems, ";");
        else cg.L("uint8_t *", bv, " = (uint8_t *)(", v.elems, ");");
        v.len = nv;
        v.elems = bv;
    };
    if (fixedlen && memlen) hoist();
    // A body that re-points a slice on the path, or rebinds a reference on it,
    // moves the walk to the elements the path leads to now, as the length read
    // again does: the next iteration takes the element at its index there. An
    // array's elements, and a resizable's, stay where they are otherwise.
    auto moves = !fixedlen && (lv.t->kind == TY_SLICE || lv.viaref);
    // An index binder of a type of its own, or bound to a writable reference,
    // is a copy of the i64 counter.
    auto typedix = idxdef && (idxdef->type->intstorage != IS_I64 || idxdef->refwrite);
    auto gi = ix.empty() || typedix ? cg.T() : ix;
    auto nixbinds = 0;
    auto bindix = [&]() {
        if (!typedix) return;
        if (nixbinds++) {
            ix = cg.Unique2(cg.Sanitize(idxdef->name));
            cg.vnames[idxdef] = ix;
        }
        cg.L(cg.CT(idxdef->type), " ", ix, " = (", cg.CT(idxdef->type), ")", gi, ";");
    };
    auto et = vdef->type;
    // An element that is a reference binds as the reference it holds, by
    // `&x` too (the checker's binding type), decoded if relative (§3.9).
    auto held = v.elem->kind == TY_REF;
    auto fixedarr = lv.t->kind == TY_ARRAY && lv.t->arr->akind == A_FIXED;
    // A small constant the length never exceeds (BCE's lenbound: a limited
    // array's capacity, say) bounds the loop instead, which the C compiler
    // can unroll whole; the length is still tested at the top of every
    // iteration. A length known to equal it is one the C compiler mostly
    // knows as well (a fixed array's, one an assert compared), and the
    // constant there only changes how it vectorizes, not always for the
    // better, so such a loop stays as it is.
    auto bound = cat("(", v.len, ")");
    auto exitlen = false;
    auto setbound = [&]() {
        if (fixedarr || lenbound < 0 || lenexact || lenbound > CodeGen::MAXTRIPBOUND ||
            CountNodes(body) > CodeGen::MAXTRIPBODY)
            return;
        bound = cat(lenbound);
        exitlen = true;
        cg.L("/* loop shape: trip count bounded by ", lenbound, " */");
    };
    auto testlen = [&]() {
        if (!exitlen) return;
        auto si = (int)cg.cscopes.size() - 1;
        cg.L("if (", gi, " >= (", v.len, ")) goto ", cg.cscopes[si].brklbl, ";");
        cg.cscopes[si].usedbrk = true;
    };
    if (IsColsArr(lv.t)) {
        // The rows of an soa array, each gathered from its columns where the
        // body binds it by value; the columns stay where they are.
        auto cb = cg.T();
        cg.L("uint8_t *", cb, " = (uint8_t *)(", v.elems, ");");
        auto rowv = iv;
        cg.GenLoopBody([&]() {
            bindix();
            cg.FixedLocal(et, rowv, cg.ColGather(v.elem, cb, gi), true);
            cg.vnames[vdef] = rowv;
        }, body, d, cat("for (int64_t ", gi, " = 0; ", gi, " < (", v.len, "); ", gi, "++) {"), nullptr, 0,
           { vdef, idxdef });
        return;
    }
    if (!cg.IsFix(v.elem)) {
        // Sequential walk, &-binding only; the cursor advances in the
        // increment clause so `continue` behaves.
        auto p = cg.T();
        cg.L("uint8_t *", p, " = (uint8_t *)(", v.elems, ");");
        if (idxdef) cg.cursors[idxdef] = p;
        // Where the elements moved, the cursor walks from their start again.
        string at;
        if (moves) {
            at = cg.T();
            cg.L("uint8_t *", at, " = ", p, ";");
        }
        setbound();
        cg.GenLoopBody([&]() {
            testlen();
            if (moves) {
                auto e = cg.T();
                cg.L("uint8_t *", e, " = (uint8_t *)(", cg.ArrayView(lv).elems, ");");
                cg.L("if (", e, " != ", at, ") {");
                cg.ind++;
                cg.L(at, " = ", e, ";");
                cg.L(p, " = ", e, ";");
                auto k = cg.T();
                cg.L("for (int64_t ", k, " = 0; ", k, " < ", gi, "; ", k, "++) ", p, " += ",
                     cg.SizeX(v.elem, p), ";");
                cg.ind--;
                cg.L("}");
            }
            bindix();
            if (held) {
                CodeGen::Loc el;
                el.t = v.elem;
                el.s = p;
                auto vct = cg.CT(et), val = cg.LoadLoc(el, et, line);
                cg.L(vct, " ", iv, " = ", val, ";");
            } else if (!vdef->copybind) {
                cg.L("uint8_t *", iv, " = ", p, ";");
            }
        }, body, d,
            cat("for (int64_t ", gi, " = 0; ", gi, " < ", bound, "; ", gi, "++, ", p,
                " += ", cg.SizeX(v.elem, p), ") {"), nullptr, 0, { vdef, idxdef });
        return;
    }
    auto esz = cg.FixedSize(v.elem);
    auto nbinds = 0;
    string at;   // The cursor of a pointer walk (below), if the loop is one.
    auto bind = [&]() {
        // Each copy of a body run in blocks binds the element under a name of
        // its own: an aggregate's declaration moves to the top of the
        // function (HoistAggregateDecls).
        if (nbinds++) {
            iv = cg.Unique2(cg.Sanitize(vdef->name));
            cg.vnames[vdef] = iv;
        }
        bindix();
        // The start of the elements behind a varint length prefix is a
        // statement's (RawArrayView), which runs again where they can move.
        auto elems = moves ? cg.ArrayView(lv).elems : v.elems;
        string elem = !at.empty() ? (v.typedelems ? cat("(*", at, ")")
                                                  : cat("(*(", cg.CT(v.elem), " *)", at, ")"))
                      : v.typedelems
                          ? cat(elems, "[", gi, "]")
                          : cat("(*(", cg.CT(v.elem), " *)((", elems, ") + ", gi, " * ",
                                esz, "))");
        if (!vdef->copybind && !held) {
            cg.L(cg.CT(et), " ", iv, " = &", elem, ";");
        } else if (IsRelRef(v.elem)) {
            // A relative-reference element bound by value: the binding is the
            // decoded pointer, as indexing the array would give (§3.9).
            CodeGen::Loc el;
            el.t = v.elem;
            el.s = elem;
            el.val = true;
            auto vct = cg.CT(et), val = cg.LoadLoc(el, et, line);
            cg.L(vct, " ", iv, " = ", val, ";");
        } else {
            cg.FixedLocal(et, iv, elem, true);
            cg.vnames[vdef] = iv;
        }
    };
    // A `simd for` over a sequence, lowered where its body allows
    // (codegen_spmd.h): the counter is the index, and the element at it the
    // binder's.
    if ((par & PF_SIMD) && !moves && !typedix && !held) {
        if (!cg.SpmdLoop(this, cg.ast.inttypes[IS_I64], gi, "0", v.len, true, [&](const string &head, const string &) {
                cg.GenLoopBody(bind, body, d, head, nullptr, 0, { vdef, idxdef });
            }, &v).empty()) {
            cg.spmdlowered = true;
            cg.fnsimd = CodeGen::SL_LANES;
            return;
        }
    } else if (par & PF_SIMD) {
        cg.SpmdNote(this, cat("not lowered: a sequence that can move, or a binder of a type of its "
                              "own (line ", line.line, ")"));
    }
    // Blocks of iterations need the count fixed at entry: a length the body
    // cannot change, of elements that stay where they are. A loop known to
    // be shorter than two blocks is better off without them.
    if (!moves && (fixedlen || fixedarr)) {
        if (auto k = cg.BlockSize(this); k && (lenbound < 0 || lenbound >= 2 * k)) {
            cg.L("int64_t ", gi, " = 0;");
            cg.GenBlocked(this, k, cat("(", v.len, ") - ", gi, " >= ", k), cat(gi, "++"), bind,
                          cat(gi, " < (", v.len, ")"), !fixedarr || cg.ArrSize(lv.t->arr) % k != 0);
            return;
        }
    }
    setbound();
    // A body that calls a recursive function keeps what the loop needs in
    // callee-saved registers or spills it. With no index binder, elements
    // that stay where they are and a count the body cannot change, a cursor
    // walks the elements up to their end there: two values to keep rather
    // than the elements, the length and an index, and the end spills as a
    // value the loop only reads, where a count left would be stored back
    // every iteration. Elsewhere the index is the shape the C compiler reads
    // best: from a cursor clang can no longer tell the element from another
    // one of the same array (n-body's planet from the ones after it), nor
    // keep the other one's fields in registers. A fixed array's length is a
    // constant and keeps the index too. An empty sequence's elements may be
    // NULL, and NULL + 0 is undefined in C, so the end is only computed for a
    // sequence that has some. The test is `<`: with `!=`, clang loses the
    // bound it knows on a short loop's trip count and no longer unrolls it.
    if (!idxdef && fixedlen && !fixedarr && !exitlen && CodeGen::CallsRecursive(body)) {
        if (!memlen) hoist();
        at = v.elems;
        auto endp = cg.T();
        cg.L("if (", v.len, " > 0) {");
        cg.ind++;
        cg.GenLoopBody(bind, body, d,
            cg.SimdHead(this, v.typedelems
                ? cat("for (", cg.CT(v.elem), " *", endp, " = ", at, " + ", v.len, "; ", at,
                      " < ", endp, "; ", at, "++) {")
                : cat("for (uint8_t *", endp, " = ", at, " + ", v.len, " * ", esz, "; ", at,
                      " < ", endp, "; ", at, " += ", esz, ") {")),
            nullptr, 0, { vdef, idxdef });
        cg.ind--;
        cg.L("}");
        return;
    }
    if (!exitlen && !(par & PF_SIMD) && cg.IterationsIndependent(this)) cg.loophint = "GS_IVDEP";
    cg.GenLoopBody([&]() {
        testlen();
        bind();
    }, body, d,
       backwards ? cat("for (int64_t ", gi, " = ", v.len, "; ", gi, "-- > 0; ) {")
                 : cg.SimdHead(this, cat("for (int64_t ", gi, " = 0; ", gi, " < ", bound, "; ", gi,
                                         "++) {")),
       nullptr, 0, { vdef, idxdef });
}

GOOSE_IMPL void Return::CgStmt(CodeGen &cg) {
    if (finishes) return cg.GenCoroFinish(this);
    // Exiting an inlined body?
    for (auto i = (int)cg.cscopes.size() - 1; i >= 0; i--) {
        if (cg.cscopes[i].kind == CodeGen::SC_IB && cg.cscopes[i].ib->sf == target) {
            // A function with several results is never inlined (Optimizer::Scan).
            assert(vals.size() <= 1);
            cg.EmitExitRestores(i, vals.empty() ? "" : cg.GenExitValue(vals[0], i));
            cg.cscopes[i].usedbrk = true;
            cg.L("goto ", cg.cscopes[i].brklbl, ";");
            cg.termjump = true;
            return;
        }
        if (cg.cscopes[i].kind == CodeGen::SC_FN) break;
    }
    if (cg.curspec && target == cg.curspec->sf) {
        cg.GenNormalReturn(vals);
        return;
    }
    cg.GenFromReturn(this);
}

GOOSE_IMPL void Break::CgStmt(CodeGen &cg) { cg.GenBreakPath(val, pm_exit); }
GOOSE_IMPL void Defer::CgStmt(CodeGen &cg) { cg.RegisterDefer(this); }
GOOSE_IMPL void Yield::CgStmt(CodeGen &cg) { cg.GenYield(this); }
GOOSE_IMPL void Continue::CgStmt(CodeGen &cg) {
    auto si = -1;
    for (auto i = (int)cg.cscopes.size() - 1; i >= 0; i--) {
        if (cg.cscopes[i].kind == CodeGen::SC_LOOP) { si = i; break; }
        if (cg.cscopes[i].kind == CodeGen::SC_FN) break;
    }
    assert(si >= 0);
    // Through the loop scope itself: the label is past the body's own
    // restores, and a local declared after this point has no base yet.
    cg.EmitExitRestores(si);
    cg.cscopes[si].usedcnt = true;
    cg.L("goto ", cg.cscopes[si].cntlbl, ";");
    cg.termjump = true;
}

// Everything else in statement position evaluates for effect.
GOOSE_IMPL void IntLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void FltLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void BoolLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void StrLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void NullLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Ident::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void ArrayLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void StructLit::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Unary::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Binary::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Dot::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Index::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void SliceExpr::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void AsCast::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void RangeExpr::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Call::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void Block::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void IfExpr::CgStmt(CodeGen &cg) { if (lowered) lowered->CgStmt(cg); else cg.GenAny(this, Dst {}); }
GOOSE_IMPL void TryExpr::CgStmt(CodeGen &cg) { lowered->CgStmt(cg); }
GOOSE_IMPL void StructUpdate::CgStmt(CodeGen &cg) { lowered->CgStmt(cg); }
GOOSE_IMPL void IsExpr::CgStmt(CodeGen &cg) { lowered->CgStmt(cg); }
GOOSE_IMPL void MatchExpr::CgStmt(CodeGen &cg) { if (lowered) lowered->CgStmt(cg); else cg.GenAny(this, Dst {}); }
GOOSE_IMPL void EarlyBlock::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void LoopExpr::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void InlineBlock::CgStmt(CodeGen &cg) { cg.GenAny(this, Dst {}); }
GOOSE_IMPL void FunVal::CgStmt(CodeGen &cg) { cg.Fail(line, "internal: FunVal statement"); }
GOOSE_IMPL void SelfRef::CgStmt(CodeGen &cg) { cg.Fail(line, "internal: self statement"); }
GOOSE_IMPL void StructDecl::CgStmt(CodeGen &) {}
GOOSE_IMPL void EnumDecl::CgStmt(CodeGen &) {}
GOOSE_IMPL void AliasDecl::CgStmt(CodeGen &) {}

}  // namespace goose
