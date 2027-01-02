// Goose compiler — codegen's soa structs (definitions of CodeGen members,
// codegen.h; docs/design/soa_structs.md): an array of a `soa struct`
// keeps each column in a run of its own inside the one region the array owns.
// The header is the ordinary resizable's { base, len }, base being column 0's
// address; column k >= 1 is in the word at base - 8k, below column 0 (the
// runtime's gs_cols_place writes those words where it places the columns).
// The data stack's top is not touched: the columns have their rows reserved,
// so a push stores to each column and counts.
#pragma once

namespace goose {

// The columns of the row struct `row`: which of its fields have a run (the
// others have no bytes), their element sizes, and the name of the table the
// runtime places them by.
GOOSE_IMPL const CodeGen::ColInfo &CodeGen::Cols(TypeExpr *row) {
    auto si = SI(row);
    auto it = colinfos.find(si);
    if (it != colinfos.end()) return it->second;
    ColInfo ci;
    auto &fields = si->st->fields;
    ci.idx.assign(fields.size(), -1);
    for (size_t i = 0; i < fields.size(); i++) {
        if (fields[i].ispad || ZeroField(si->ftypes[i])) continue;
        ci.idx[i] = (int)ci.fld.size();
        ci.fld.push_back((int)i);
        ci.sz.push_back(FixedSize(si->ftypes[i]));
    }
    if (ci.fld.empty() || ci.fld.size() > 32)
        Fail(row->line, cat("soa struct ", si->st->name, " needs between 1 and 32 fields "
                            "that take bytes"));
    ci.szname = Unique(cat("gs_colsz_", Mangle(row)));
    string t;
    for (auto s : ci.sz) Append(t, t.empty() ? "" : ", ", s);
    StaticData(data, cat("const int64_t ", ci.szname, "[]"), cat("{ ", t, " }"));
    return colinfos[si] = ci;
}

// Column k's address, given column 0's (128-byte aligned by gs_cols_place).
// Guarded on non-null base for k >= 1 so empty SOA arrays (`base == NULL`, `len == 0`) never deref `NULL - 8k`.
GOOSE_IMPL string CodeGen::ColPtr(const string &base, int k) {
    if (k == 0) return cat("((uint8_t *)GS_ASSUME_ALIGNED((", base, "), 128))");
    return cat("((", base, ") ? (uint8_t *)GS_ASSUME_ALIGNED((*(uint8_t **)((uint8_t *)(", base, ") - ", 8 * k,
               ")), 128) : (uint8_t *)0)");
}

// Field f of the row at index `ix`, as a C lvalue in its column.
GOOSE_IMPL string CodeGen::ColLv(TypeExpr *row, const string &base, const string &ix, int f) {
    auto &ci = Cols(row);
    auto ft = SI(row)->ftypes[f];
    return cat("(((", CT(ft), " *)(", ColPtr(base, ci.idx[f]), "))[", ix, "])");
}

// The row at `ix` as a C value of the row struct, read from every column.
GOOSE_IMPL string CodeGen::ColGather(TypeExpr *row, const string &base, const string &ix) {
    auto &ci = Cols(row);
    auto si = SI(row);
    string init;
    for (auto f : ci.fld)
        Append(init, init.empty() ? "" : ", ", ".", Sanitize(si->st->fields[f].name), " = ",
               ColLv(row, base, ix, f));
    return cat("((", CT(row), "){ ", init, " })");
}

// Stores the row value `val` (a C name of the row type) at `ix`, the last
// column first: a row past the end of the region faults in the guard gap
// before it can overwrite another column.
GOOSE_IMPL void CodeGen::ColScatter(TypeExpr *row, const string &base, const string &ix,
                                const string &val) {
    auto &ci = Cols(row);
    auto si = SI(row);
    for (auto k = (int)ci.fld.size() - 1; k >= 0; k--) {
        auto f = ci.fld[k];
        L(ColLv(row, base, ix, f), " = ", val, ".", Sanitize(si->st->fields[f].name), ";");
    }
}

// An index at which a column's run is addressed from: the bounds check of
// `ix` (a bounds-checked row index, already an expression of no side effect)
// and the array's base are read once, so every column shares them.
GOOSE_IMPL CodeGen::Loc CodeGen::ColRowLoc(const Loc &lv, TypeExpr *row, const string &base,
                                       const string &ix) {
    Loc r;
    r.t = row;
    r.val = true;
    r.stk = lv.stk;
    r.viaref = lv.viaref;
    r.colbase = T();
    r.colix = T();
    L("uint8_t *", r.colbase, " = (uint8_t *)(", base, ");");
    L("int64_t ", r.colix, " = ", ix, ";");
    r.s = ColGather(row, r.colbase, r.colix);   // An rvalue: a row is stored by ColScatter.
    return r;
}

// Places the columns of the array of type `arr` at the top of stack `stk`,
// where its header `hdr` was pointed; `write` false only finds the base again
// for a header whose columns another call placed (GenConstruct).
GOOSE_IMPL void CodeGen::EmitColsPlace(TypeExpr *arr, const string &hdr,
                                   const string &at, bool write) {
    auto &ci = Cols(arr->arr->sub);
    L(hdr, ".base = gs_cols_place(", at, ", ", ci.fld.size(), ", ", ci.szname, ", ",
      write ? 1 : 0, ");");
}

// Places an soa array at the top of `stk` as a copy of the one at
// `srcbase` with `srclen` rows, behind header `hdr` (the count is the
// caller's).
GOOSE_IMPL void CodeGen::EmitColsCopy(TypeExpr *arr, const string &hdr, const string &stk,
                                  const string &srcbase, const string &srclen) {
    auto &ci = Cols(arr->arr->sub);
    auto at = T();
    L("uint8_t *", at, " = ", Top(stk), ";");
    EmitColsPlace(arr, hdr, at, true);
    ReserveCols(cat(hdr, ".base"), ci.fld.size(), srclen);
    for (auto k = (int)ci.fld.size() - 1; k >= 0; k--)
        L("if (", srclen, ") memcpy(", ColPtr(cat(hdr, ".base"), k), ", ", ColPtr(srcbase, k),
          ", (size_t)((", srclen, ") * ", ci.sz[k], "));");
}

// Serializes an soa array's columns contiguously onto `stk` (column-major) for
// thread spawn packets and queue/mailbox messages.
GOOSE_IMPL void CodeGen::EmitColsPack(TypeExpr *arr, const string &srcbase,
                                      const string &srclen, const string &stk) {
    auto &ci = Cols(arr->arr->sub);
    auto b = T(), n = T();
    L("uint8_t *", b, " = (uint8_t *)(", srcbase, ");");
    L("int64_t ", n, " = ", srclen, ";");
    for (size_t k = 0; k < ci.fld.size(); k++) {
        ReserveMul(stk, n, ci.sz[k]);
        L("if (", n, ") { GS_MEMCPY(", Top(stk), ", ", ColPtr(b, (int)k),
          ", (size_t)(", n, " * ", ci.sz[k], ")); }");
        Bump(stk, cat("(", n, " * ", ci.sz[k], ")"));
    }
}

// Places an soa array's columns at `at` and unpacks `cntexpr` column-major rows
// from `srcptr` without advancing the stack's top (columns copied last-to-first
// for guard-page fault symmetry). `hdr` may be empty when returning directly.
GOOSE_IMPL void CodeGen::EmitColsUnpack(string &out, const string &pad, TypeExpr *arr,
                                        const string &hdr, const string &cnt, const string &at,
                                        const string &srcptr, const string &cntexpr) {
    auto &ci = Cols(arr->arr->sub);
    Append(out, pad, "uint8_t *gs_cb = gs_cols_place(", at, ", ", ci.fld.size(), ", ",
           ci.szname, ", 1);\n");
    if (!hdr.empty()) Append(out, pad, hdr, ".base = gs_cb;\n");
    Append(out, pad, "int64_t gs_cn = ", cntexpr, ";\n",
           pad, "GS_COLS_CHECK(gs_cb, ", ci.fld.size(), ", gs_cn);\n",
           pad, cnt, " = gs_cn;\n",
           pad, "if (gs_cn) {\n",
           pad, "    const uint8_t *gs_cp = ", srcptr, ";\n");
    int64_t off_sum = 0;
    vector<int64_t> col_off(ci.fld.size(), 0);
    for (size_t k = 0; k < ci.fld.size(); k++) { col_off[k] = off_sum; off_sum += ci.sz[k]; }
    for (auto k = (int)ci.fld.size() - 1; k >= 0; k--) {
        Append(out, pad, "    GS_MEMCPY(", ColPtr("gs_cb", k),
               ", gs_cp + gs_cn * ", col_off[k], ", (size_t)(gs_cn * ", ci.sz[k], "));\n");
    }
    Append(out, pad, "}\n");
}

// What a scope that declares the value of type t, whose header's base is
// `base` and which starts at the top of `stk`, restores the stack to: the top
// as it is now, where the value's columns are placed higher up than that.
GOOSE_IMPL string CodeGen::ColsWatermark(TypeExpr *t, const string &base, const string &stk) {
    if (!IsColsArr(t) && !(IsFrameObj(t) && (IsColsArr(FoTailArr(t)) || ReszElemAlign(t) > 1))) return base;
    auto wm = T();
    L("uint8_t *", wm, " = ", Top(stk), ";");
    return wm;
}

// The header of the soa array local `name` of type t (an array, or a frame
// object ending in one), noted with the scope that declares it, which a call
// that can reach trim_memory hands to the runtime.
GOOSE_IMPL void CodeGen::SaveColsNote(bool forlocal, TypeExpr *t, const string &name) {
    if (!IsColsArr(t) && !(IsFrameObj(t) && IsColsArr(FoTailArr(t)))) return;
    auto hdr = IsColsArr(t) ? name : FoTailHdr(t, name);
    for (auto i = (int)cscopes.size() - 1; i >= 0; i--) {
        if (forlocal && cscopes[i].kind == SC_STMT) continue;
        cscopes[i].colhdrs.push_back(hdr);
        return;
    }
}

// Before a call that can reach trim_memory (SFunction::readsalltops): notes
// every soa array live in this function, and the globals', and returns the
// mark to release them to after the call (gs_cols_release); empty if none.
GOOSE_IMPL string CodeGen::EmitColsNotes() {
    vector<string> hdrs;
    for (auto &sc : cscopes) for (auto &h : sc.colhdrs) hdrs.push_back(h);
    for (auto &[vd, name] : gnames) {
        auto t = vd->type;
        if (!t || vd->reusable) continue;
        if (IsColsArr(t)) hdrs.push_back(name);
        else if (IsFrameObj(t) && IsColsArr(FoTailArr(t))) hdrs.push_back(FoTailHdr(t, name));
    }
    if (hdrs.empty()) return "";
    auto m = T();
    L("int ", m, " = gs_cols_mark();");
    for (auto &h : hdrs) L("gs_cols_note(&", h, ");");
    return m;
}

// The slice of the column a Dot names (Dot::colidx): a view of the run, as
// long as the array.
GOOSE_IMPL string CodeGen::GenColumn(Dot *d) {
    auto lv = GenLoc(d->obj);
    if (lv.t->kind == TY_REF) DerefLoc(lv);
    auto row = lv.t->arr->sub;
    auto &ci = Cols(row);
    if (ci.idx[d->colidx] < 0)
        Fail(d->line, cat("column ", d->name, " has no bytes, so it has no slice"));
    auto v = ArrayView(lv);
    auto cb = T(), len = T(), t = T();
    L("uint8_t *", cb, " = (uint8_t *)(", v.elems, ");");
    L("int64_t ", len, " = ", v.len, ";");
    auto ft = SI(row)->ftypes[d->colidx];
    auto sct = CT(d->exprtype), ect = CT(ft);
    auto colk = ci.idx[d->colidx];
    auto cptr = colk == 0 ? cat("(", ect, " *)(", ColPtr(cb, 0), ")")
                          : cat("((", len, ") > 0 ? (", ect, " *)(", ColPtr(cb, colk), ") : (", ect, " *)0)");
    L(sct, " ", t, " = { ", cptr, ", ", len, " };");
    return t;
}

// The row value `n`, evaluated before any column is written, as a C name.
// (Pool-relative references in it are offsets from the pool, which a column
// holds as a field does: ElemValue would have it built where it stays.)
GOOSE_IMPL string CodeGen::RowValue(Node *n, TypeExpr *row) {
    auto x = GenXD(n, row);
    return Is<Ident>(n) && IsCName(x) ? x : Snapshot(row, x);
}

// A row operation on an array of an soa struct: push, pop, pop_n, resize,
// clear and append, each a loop or a store per column (the checker keeps
// every other member off it).
GOOSE_IMPL vector<string> CodeGen::EmitColsOp(Call *c, vector<Node *> &an, Line ln) {
    auto lv = RecvLoc(an[0]);
    auto v = ArrayView(lv);
    auto row = lv.t->arr->sub;
    auto &ci = Cols(row);
    auto last = (int)ci.fld.size() - 1;
    auto si = SI(row);
    NoteLen(lv.stk, v.lenlv, lv.lenroot);
    auto base = [&]() {
        auto b = T();
        L("uint8_t *", b, " = (uint8_t *)(", v.elems, ");");
        return b;
    };
    switch ((BuiltinKind)c->builtin) {
        case B_PUSH: {
            // The row is evaluated before its place is claimed, as any pushed
            // element is, then stored column by column.
            auto ev = RowValue(an[1], row);
            auto n = T();
            L("int64_t ", n, " = ", v.len, ";");
            auto b = base();
            ReserveCols(b, ci.fld.size(), cat(n, " + 1"));
            ColScatter(row, b, n, ev);
            L(v.lenlv, "++;");
            return {};
        }
        case B_POP: {
            auto n = T();
            L("int64_t ", n, " = ", v.len, " - 1;");
            if (!c->nobc) L("if (", n, " < 0) ", AbortCall("GS_E_POP", ln, AB_POP), ";");
            L(v.lenlv, " = ", n, ";");
            auto t = T();
            FixedLocal(row, t, ColGather(row, base(), n));
            return { t };
        }
        case B_POP_N: {
            auto nn = GenPure(an[1]);
            auto ol = T();
            L("int64_t ", ol, " = ", v.len, ";");
            if (!c->nobc)
                L("if ((uint64_t)(", nn, ") > (uint64_t)", ol, ") ", AbortCall("GS_E_POPN", ln, AB_POPN), ";");
            L(v.lenlv, " = ", ol, " - (int64_t)(", nn, ");");
            return {};
        }
        case B_CLEAR:
            L(v.lenlv, " = 0;");
            return {};
        case B_RESIZE: {
            auto nn = GenPure(an[1]);
            string fv;
            if (an.size() > 2) fv = RowValue(an[2], row);
            auto ol = T();
            L("int64_t ", ol, " = ", v.len, ";");
            if (!c->nobc) L("if ((int64_t)(", nn, ") < 0) ", AbortCall("GS_E_RESIZENEG", ln, AB_RESIZE), ";");
            L("if (", nn, " < ", ol, ") {");
            ind++;
            L(v.lenlv, " = ", nn, ";");
            ind--;
            L("} else if (", nn, " > ", ol, ") {");
            ind++;
            if (fv.empty()) {
                L(AbortCall("GS_E_RESIZEFILL", ln), ";");
            } else {
                auto fr = fv;
                auto b = base();
                ReserveCols(b, ci.fld.size(), nn);
                auto iv = T();
                // The last column first, so a length past the region's rows
                // faults before it overwrites another column.
                for (auto k = last; k >= 0; k--) {
                    auto f = ci.fld[k];
                    L("for (int64_t ", iv, " = ", ol, "; ", iv, " < ", nn, "; ", iv, "++) ",
                      ColLv(row, b, iv, f), " = ", fr, ".", Sanitize(si->st->fields[f].name), ";");
                }
                L(v.lenlv, " = ", nn, ";");
            }
            ind--;
            L("}");
            return {};
        }
        case B_APPEND: {
            if (auto al = Is<ArrayLit>(an[1])) {
                // A literal of rows: stored past the end, then counted.
                auto ol = T();
                L("int64_t ", ol, " = ", v.len, ";");
                ColsFillLit(al, row, base(), ol);
                L(v.lenlv, " = ", ol, " + ", LitCount(al), ";");
                return {};
            }
            auto sl = GenLoc(an[1]);
            if (sl.t->kind == TY_REF) DerefLoc(sl);
            auto sv = ArrayView(sl);
            auto ol = T(), nn = T();
            L("int64_t ", ol, " = ", v.len, ";");
            L("int64_t ", nn, " = ", sv.len, ";");
            auto b = base();
            ReserveCols(b, ci.fld.size(), cat(ol, " + ", nn));
            auto sb = T();
            L("uint8_t *", sb, " = (uint8_t *)(", sv.elems, ");");
            for (auto k = last; k >= 0; k--)
                L("if (", nn, ") memmove((uint8_t *)", ColPtr(b, k), " + ", ol, " * ", ci.sz[k],
                  ", ", ColPtr(sb, k), ", (size_t)(", nn, " * ", ci.sz[k], "));");
            L(v.lenlv, " = ", ol, " + ", nn, ";");
            return {};
        }
        default: Fail(ln, "internal: a member the checker should keep off an soa array");
    }
    return {};
}

// The rows of the array literal `al` stored from row `from` on: each element
// evaluated, then scattered, or the one fill row to every row.
GOOSE_IMPL void CodeGen::ColsFillLit(ArrayLit *al, TypeExpr *row, const string &base, const string &from) {
    auto &ci = Cols(row);
    auto si = SI(row);
    ReserveCols(base, ci.fld.size(), cat("(", from, ") + ", LitCount(al)));
    if (al->fillval) {
        FillScope fill(*this, al->fillval, row);
        auto fr = RowValue(al->fillval, row);
        auto n = T(), iv = T();
        L("int64_t ", n, " = ", from, " + ", LitCount(al), ";");
        for (auto k = (int)ci.fld.size() - 1; k >= 0; k--) {
            auto f = ci.fld[k];
            L("for (int64_t ", iv, " = ", from, "; ", iv, " < ", n, "; ", iv, "++) ",
              ColLv(row, base, iv, f), " = ", fr, ".", Sanitize(si->st->fields[f].name), ";");
        }
        return;
    }
    int64_t k = 0;
    for (auto e : al->elems) {
        auto ev = RowValue(e, row);
        ColScatter(row, base, cat("(", from, ") + ", k++), ev);
    }
}

// An soa array being constructed (GenConstruct): `[]` places the columns at
// the top of `stk`, where the header's base was pointed; any other source (a
// call, or a branch building one) places them wherever it builds, and the
// header's base is found again from the place the construction began.
GOOSE_IMPL bool CodeGen::GenColsConstruct(Node *n, const string &stk, TypeExpr *t,
                                      const string &lenlv) {
    if (colsnext) {
        colsnext = false;
        return false;
    }
    if (!IsColsArr(t) || lenlv.empty()) return false;
    if (lenlv.size() < 4 || lenlv.compare(lenlv.size() - 4, 4, ".len") != 0)
        Fail(n->line, "internal: an soa array constructed through a reference");
    auto hdr = lenlv.substr(0, lenlv.size() - 4);
    // The header's base is where the construction begins (the caller pointed
    // it at the stack's top), whatever the top is by the time a call returns.
    auto at = T();
    L("uint8_t *", at, " = ", hdr, ".base;");
    if (auto al = Is<ArrayLit>(n)) {
        EmitColsPlace(t, hdr, at, true);
        L(lenlv, " = 0;");
        if (al->fillval || !al->elems.empty()) {
            auto cb = T();
            L("uint8_t *", cb, " = ", hdr, ".base;");
            ColsFillLit(al, t->arr->sub, cb, "0");
            L(lenlv, " = ", LitCount(al), ";");
        }
        return true;
    }
    colsnext = true;
    GenConstruct(n, stk, t, lenlv);
    colsnext = false;
    EmitColsPlace(t, hdr, at, false);
    return true;
}

}  // namespace goose
