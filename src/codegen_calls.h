// Goose compiler — codegen's calls (definitions of CodeGen members,
// codegen.h): calls to specializations by the C.3 convention, extern
// functions (§7.10), function values spliced inline (§7.6), and case-function
// dispatch (§8.2).
#pragma once

namespace goose {

// ------------------------------------------------------------------
// Calls. Returns one entry per return value: a C expression for fixed
// values, the value's base pointer for bytes-class ones. d0 is the
// preferred destination for the first return (in-place construction);
// alldst supplies destinations for every return (multi-value receives).

// A variable array that arrived at `base` in value form ([len][elems])
// where the receiver wanted an element run: the count goes to lenlv and
// the elements slide down over the prefix, whose bytes the stack top
// gives back.
GOOSE_IMPL void CodeGen::EmitSlidePrefix(const string &base, IntStorage ls, const string &stk,
                                     const string &lenlv) {
    string metasz, count;
    if (ls == IS_VARINT) {
        metasz = cat("GS_ULEB_SIZE(", base, ")");
        count = cat("GS_ULEB_READ(", base, ")");
    } else {
        metasz = cat(IntSize(ls));
        count = cat("(int64_t)*(", IntCT(ls), " *)", base);
    }
    auto ms = T();
    L("int64_t ", ms, " = ", metasz, ";");
    L(lenlv, " = ", count, ";");
    L("memmove(", base, ", ", base, " + ", ms, ", (size_t)(", Top(stk), " - ", base,
      " - ", ms, "));");
    L(TopW(stk), " -= ", ms, ";");
}

GOOSE_IMPL vector<string> CodeGen::EmitCall(Call *c, Dst d0, vector<Dst> *alldst) {
    // An element-run destination for a variable-array result: builtins
    // and tag dispatch have no element-run form, so take the value form
    // and slide its length prefix out -- a builtin builds the value in the
    // receiver's layout, a dispatch's arms in their own. The arms of a
    // dispatch of resizable results emit the run themselves (EmitDispatch).
    // Specialization calls route to an element-run twin (or the same
    // fallback) inside EmitSpecCall, and a function value's tail
    // construction honors the destination as-is.
    if (d0.k == DK_STACK && !d0.lenlv.empty() && d0.t && d0.t->kind == TY_ARRAY &&
        d0.t->arr->akind == A_VAR) {
        auto vt = c->builtin >= 0 ? d0.t : nullptr;
        if (!c->dispatch.empty() && !c->dispatch[0]->rets.empty()) {
            auto rt = c->dispatch[0]->rets[0];
            if (rt->kind == TY_ARRAY && rt->arr->akind == A_VAR) vt = rt;
        }
        if (vt) {
            auto base = T();
            L("uint8_t *", base, " = ", Top(d0.s), ";");
            auto rets = c->builtin >= 0 ? EmitBuiltin(c, Dst { DK_STACK, d0.s, vt })
                                        : EmitDispatch(c, Dst { DK_STACK, d0.s, vt }, alldst);
            EmitSlidePrefix(base, LenStore(vt->arr), d0.s, d0.lenlv);
            return rets;
        }
    }
    if (c->builtin >= 0) return EmitBuiltin(c, d0);
    if (c->fvbody) return EmitFvCall(c, d0);
    if (!c->dispatch.empty()) return EmitDispatch(c, d0, alldst);
    assert(c->spec);
    if (c->spec->sf->isextern) return EmitExternCall(c, c->spec);
    return EmitSpecCall(c, c->spec, d0, alldst);
}

// A call whose every return value has a destination: bytes results land
// there directly, and a fixed result that came back as a C value is
// assigned to its lvalue (a channel the callee wrote itself needs nothing).
// A reference result whose destination wants the pointee's value (Dst::t,
// a binding the checker decayed) loads through the reference.
GOOSE_IMPL void CodeGen::EmitCallInto(Call *c, vector<Dst> &dsts) {
    auto rets = EmitCall(c, dsts.empty() ? Dst {} : dsts[0], &dsts);
    for (size_t i = 0; i < dsts.size() && i < rets.size(); i++) {
        if (dsts[i].k != DK_LVALUE || rets[i].empty() || (dsts[i].t && ZeroField(dsts[i].t))) continue;
        if (NeedsDeref(c->rettypes[i], dsts[i].t)) {
            Loc lv;
            lv.t = c->rettypes[i];
            lv.val = true;
            lv.s = rets[i];
            L(dsts[i].s, " = ", LoadLoc(lv, dsts[i].t, c->line), ";");
        } else if (rets[i] != dsts[i].s) {
            L(dsts[i].s, " = ", rets[i], ";");
        }
    }
}

// A call to an extern fn (§7.10): the C function directly, or through the
// pointer the runtime bound from its shared library, each argument in its
// C type, no calling-convention extras but the location a runtime entry
// point may take (SFunction::takesloc); a fixed result lands in a
// temporary like any other C value.
GOOSE_IMPL vector<string> CodeGen::EmitExternCall(Call *c, FnSpec *sp) {
    if (std::find(usedexterns.begin(), usedexterns.end(), sp) == usedexterns.end()) {
        BailIfWorker();
        usedexterns.push_back(sp);
    }
    auto callee = sp->sf->dylib.empty() ? sp->sf->cname : DlCall(sp);
    auto an = CallArgNodes(c, sp->argtypes.size());
    string argstr;
    // A builder argument (`u8[>..]&`, or a value holding one) is appended
    // to by the C side through its stack's top, so a cached top is written
    // back before the call and read again after it, as for a call into
    // Goose code.
    // An extern that reads every top (SFunction::readsalltops) sees none of
    // them through its arguments, so all cached ones are written back too;
    // CollectSpecs makes every caller up the chain do the same.
    auto grows = sp->sf->readsalltops;
    for (size_t i = 0; i < an.size(); i++) {
        auto pt = sp->argtypes[i];
        if (i) argstr += ", ";
        auto x = pt->kind == TY_REF ? GenX(an[i]) : GenXD(an[i], pt);
        argstr += Snapshot(pt, x);
        if (HoldsFatRef(pt)) grows = true;
    }
    if (sp->sf->takesloc) Append(argstr, an.empty() ? "" : ", ", CallerLoc(c->line));
    auto colsmark = sp->sf->readsalltops ? EmitColsNotes() : string();
    if (grows) MarkFlush();
    vector<string> rets;
    if (sp->rets.empty()) {
        L(callee, "(", argstr, ");");
    } else {
        auto r0 = T();
        L(CT(sp->rets[0]), " ", r0, " = ", callee, "(", argstr, ");");
        rets.push_back(r0);
    }
    if (grows) MarkReload();
    if (!colsmark.empty()) L("gs_cols_release(", colsmark, ");");
    return rets;
}

// The C prototype of an extern fn, from its Goose declaration (§7.10); for
// one bound from a shared library, the declaration of the pointer it is
// called through, which gs_dl_bind fills, and the function calls go through
// to reach it, which leaves the call out of clang's function-type check
// (GS_DL_CALL).
GOOSE_IMPL string CodeGen::ExternProto(FnSpec *sp) {
    auto dynamic = !sp->sf->dylib.empty();
    auto ret = sp->rets.empty() ? string("void") : CT(sp->rets[0]);
    string s = dynamic ? ((multitu || splitbuild) ? "GS_PROGRAM_SHARED " : "static ") : "";
    s += ret;
    if (dynamic) Append(s, " (*", DlSlot(sp), ")(");
    else Append(s, " ", sp->sf->cname, "(");
    string params, args;
    for (size_t i = 0; i < sp->argtypes.size(); i++) {
        if (i) {
            s += ", ";
            params += ", ";
            args += ", ";
        }
        s += CT(sp->argtypes[i]);
        Append(params, CT(sp->argtypes[i]), " a", i);
        Append(args, "a", i);
    }
    if (sp->argtypes.empty()) s += "void", params = "void";
    s += ");\n";
    if (dynamic)
        Append(s, "static ", (multitu || splitbuild) ? "GS_INLINE " : "", "GS_DL_CALL ",
               ret, " ", DlCall(sp), "(", params, ") { ",
               sp->rets.empty() ? "" : "return ", DlSlot(sp), "(", args, "); }\n");
    return s;
}

// The arguments the callee's parameters take (Call::ArgNodes): the
// function-value arguments that follow them are compile-time only.
GOOSE_IMPL vector<Node *> CodeGen::CallArgNodes(Call *c, size_t nparams) {
    auto an = c->ArgNodes();
    an.resize(nparams);
    return an;
}

// One argument by the parameter's calling convention; appends to args.
GOOSE_IMPL bool CodeGen::EmitArg(FnSpec *sp, const vector<Node *> &an, size_t i,
                             vector<string> &args, bool later) {
    auto node = an[i];
    auto pt = sp->argtypes[i];
    if (EraseZeroParam(sp, i)) {
        GenAny(node, Dst {});
        return false;
    }
    if (IsPoolParam(sp, i)) {
        PushArg(args, pt, true, GenPrefVal(node));
        return false;
    }
    if (IsResz(pt)) {
        // By-value resizable argument: construct into a fresh slot and
        // pass the header (or frame object) by value with its stack
        // (§7.2, C.3).
        string stk;
        auto h = RzTemp(pt, stk);
        GenConstruct(node, stk, pt, RzLenLv(pt, h));
        args.push_back(h);
        args.push_back(stk);
        return false;
    }
    if (IsBytesT(pt)) {
        // By-value nonfixed argument: construct into a fresh slot (§7.2).
        string stk;
        auto base = BytesTemp(stk);
        GenConstruct(node, stk, pt);
        args.push_back(base);
        return false;
    }
    // A relative reference parameter takes the argument's offset (§3.9). The
    // `in pool` form's is the same in the callee's copy; a self-relative one
    // can only be null, which is zero wherever it is.
    if (IsRelRef(pt)) {
        auto t = T();
        L(CT(pt), " ", t, ";");
        EmitRelStoreAt(cat("(uint8_t *)&", t), pt, GenX(node), node->line, true, RelValue(node));
        args.push_back(t);
        return false;
    }
    // A variable of this function's own at its only use: the callee takes
    // its storage, which nothing reads again, rather than a copy (§7.2).
    // Named nowhere else, it is neither another argument nor where the
    // call's results go.
    if (PtrAbi(pt) && MovableArg(sp, node, pt)) {
        args.push_back(cat("&", GenX(node)));
        return false;
    }
    // A variable no one else can write while the callee runs, for a
    // parameter the callee only reads: the callee reads it where it lies.
    // The caller may still write it, as the call's result. Not to a callee
    // that builds a result at its location (NeedsResultLocation), which may
    // be this very variable, while it still reads its parameter. Without
    // `later`, stable_later prints otherwise; without ParamUnwritten,
    // fixed_pointer_abi's bump; without BuildsAtLocation, its
    // swapped_rel (StableArg has its own).
    if (!later && PtrAbi(pt) && ParamUnwritten(sp, i) && !BuildsAtLocation(sp) &&
        StableArg(node, pt)) {
        args.push_back(cat("&", GenX(node)));
        return true;
    }
    if (DiesAtCall(node, pt)) {
        // Built in a temporary of its own, which the callee may have.
        auto tv = T();
        FixedLocal(pt, tv);
        GenAny(node, FreshLv(tv, pt));
        args.push_back(cat("&", tv));
        return false;
    }
    // A value read before later arguments that run statements lands in a
    // temp, as one passed by its address always does; otherwise C copies
    // the expression's value into the parameter at the call (GenOperandVal).
    // A root descriptor never changes once made, so one named outright
    // passes the members it holds now.
    auto x = GenXD(node, pt);
    auto named = splitroots.count(sp->params[i]) && !NamedRootDesc(x).empty();
    auto value = !named && (later || PtrAbi(pt) || (HasStmts(node) && !IsCName(x)))
                 ? Snapshot(pt, x) : x;
    if (PtrAbi(pt)) args.push_back(cat("&", value));
    else if (splitroots.count(sp->params[i])) PushRootMembers(args, pt, value);
    else PushArg(args, pt, false, value);
    return false;
}

// A variable named once in its function, outside any loop it is not
// declared in, and not in a deferred body or a nested function, which may
// run later or more than once: nothing reads it after that one use. There
// is no other use to order it against, and no reference into the variable
// without naming it. An Ident reached twice through a shared subtree counts
// twice. Last uses after earlier ones, or on one branch, are not found.
// Without the loop check, fixed_pointer_abi's loop_bump prints otherwise.
// No test fails without counting a use in a deferred body or a nested
// function twice (a nested function's variable is captured, which
// MovableArg declines as well). Without a match binder's or a for loop's
// variable's declloop, fewer uses are single: it costs copies, not values.
GOOSE_IMPL const set<const Ident *> &CodeGen::SingleUses(FnSpec *sp) {
    auto it = singleuses.find(sp);
    if (it != singleuses.end()) return it->second;
    struct U { int n = 0; const Ident *id = nullptr; int useloop = 0; int declloop = 0; };
    unordered_map<const VarDef *, U> u;
    int loops = 0;
    function<void(Node *, int, bool)> walk = [&](Node *n, int loop, bool hidden) {
        if (!n) return;
        if (auto id = Is<Ident>(n); id && id->vdef) {
            auto &e = u[id->vdef];
            e.n += hidden ? 2 : 1;
            e.id = id;
            e.useloop = loop;
        }
        if (auto vd = Is<VarDecl>(n))
            for (auto v : vd->defs) u[v].declloop = loop;
        if (auto m = Is<MatchExpr>(n); m && !m->lowered)
            for (auto &a : m->arms) {
                if (a.binder) u[a.binder].declloop = loop;
                for (auto c : a.captures) u[c].declloop = loop;
            }
        auto inner = loop;
        if (Is<While>(n) || Is<LoopExpr>(n) || Is<ForLoop>(n)) inner = ++loops;
        if (auto f = Is<ForLoop>(n)) {
            if (f->vdef) u[f->vdef].declloop = inner;
            if (f->idxdef) u[f->idxdef].declloop = inner;
        }
        auto h = hidden || Is<Defer>(n) || Is<FunVal>(n) || Is<FnDecl>(n);
        RunChildren(n, [&](Node *c) { walk(c, inner, h); });
    };
    if (sp->body) walk(sp->body, 0, false);
    auto &out = singleuses[sp];
    for (auto &[v, e] : u)
        if (e.n == 1 && e.useloop == e.declloop) out.insert(e.id);
    return out;
}

// A callee that builds a result at its destination (NeedsResultLocation),
// piece by piece while it may still read its arguments.
GOOSE_IMPL bool CodeGen::BuildsAtLocation(FnSpec *sp) {
    for (auto rt : sp->rets) if (NeedsResultLocation(rt)) return true;
    return false;
}

// An argument whose storage the callee can have for its by-pointer
// parameter (PtrAbi) in place of the copy it is owed: a variable of this
// function at its only use (SingleUses), whose storage is this function's
// to give -- a local in its frame or on a data stack, or a parameter, which
// arrives as a pointer to a copy the caller made for it unless it is one
// its callers may lend a variable of their own for (ParamUnwritten) -- that
// nothing else reaches: not a global, captured or a pool, and not bound to
// a writable reference. A result built in place (NeedsResultLocation) is
// written piece by piece while the callee may still read its argument, so
// such a callee gets a copy.
//
// Without SingleUses, last_use_moves and fixed_pointer_abi print otherwise;
// without ParamUnwritten, movable_lent_param; in copy_elision_guards,
// without captured, captured_moved; without both isglobal and ownerspec
// (either is enough), global_once. No test fails without BuildsAtLocation or refwrite
// (a destination or a writable reference names the variable a second time,
// which SingleUses declines), nor without reusable, the type, splitroots,
// refalias or fvptr, alone or all at once (#341).
GOOSE_IMPL bool CodeGen::MovableArg(FnSpec *sp, Node *n, TypeExpr *pt) {
    auto id = Is<Ident>(n);
    if (noelide || !id || !id->vdef || !curspec) return false;
    if (BuildsAtLocation(sp)) return false;
    auto v = id->vdef;
    if (v->isglobal || v->ownerspec != curspec || v->captured || v->refwrite || v->reusable ||
        !v->type || !TEq(v->type, pt) || splitroots.count(v) || refalias.count(v))
        return false;
    if (v->isparam ? !fvptr.count(v) : fvptr.count(v) > 0) return false;
    if (v->isparam) {
        auto pi = std::find(curspec->params.begin(), curspec->params.end(), v);
        if (pi == curspec->params.end() ||
            ParamUnwritten(curspec, (size_t)(pi - curspec->params.begin())))
            return false;
    }
    return SingleUses(curspec).count(id) > 0;
}

// A by-pointer parameter whose storage the callee never writes, so that it
// can be the caller's own variable: not `var` (§4.4), never written through
// a writable reference, nor captured, and no assignment, `++` or `&` in the
// body rooted at it -- which the optimizer's rewrites, a tail recursion's
// rebinding of the parameters (optimize_tre.h) among them, may make.
//
// Without both isvar and the writes (either is enough for a `var`
// parameter the body changes), fixed_pointer_abi's bump prints otherwise;
// isvar alone is checked by last_use_moves' C shapes. Without captured,
// large_fixed_values fails. No test fails without isextern, refwrite,
// reusable or IsPoolParam, nor without the writes alone, which only an
// optimizer rewrite could make to a parameter that is not `var` (#341).
// Without ConsumedParam, a consumed parameter is lent and MovableArg copies
// it where it is handed on: a copy, not a value, and no test notices.
// Variables of `sp` to whose storage (or part of it) a writable reference or
// writable slice is formed anywhere in `sp->body`, even on a field or element
// where VarDef::refwrite is not set.
GOOSE_IMPL const set<const VarDef *> &CodeGen::WritableAliased(FnSpec *sp) {
    auto it = writablealiased.find(sp);
    if (it != writablealiased.end()) return it->second;
    auto &out = writablealiased[sp];
    auto mark = [&](Node *lv) {
        if (auto v = RootVarOf(lv)) out.insert(v);
    };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n) return;
        if (auto u = Is<Unary>(n); u && u->op == T_BITAND && (!u->exprtype || !u->exprtype->cq))
            mark(u->child);
        else if (auto se = Is<SliceExpr>(n); se && (!se->exprtype || !se->exprtype->cq))
            mark(se->obj);
        else if (auto fl = Is<ForLoop>(n);
                 fl && fl->vdef && !fl->vdef->copybind && (!fl->vdef->type || !fl->vdef->type->cq))
            mark(fl->iter);
        else if (auto m = Is<MatchExpr>(n); m && !m->lowered) {
            for (auto &arm : m->arms)
                if (arm.pat.byref && arm.binder && (!arm.binder->type || !arm.binder->type->cq))
                    mark(m->scrutinee);
        } else if (auto vd = Is<VarDecl>(n); vd && vd->byref) {
            for (size_t k = 0; k < vd->defs.size() && k < vd->inits.size(); k++)
                if (vd->defs[k] && (!vd->defs[k]->type || !vd->defs[k]->type->cq))
                    mark(vd->inits[k]);
        } else if (auto a = Is<Assign>(n);
                   a && a->op == T_DOTASSIGN && (!a->lval->exprtype || !a->lval->exprtype->cq)) {
            mark(a->rhs);
        } else if (auto c = Is<Call>(n); c && !c->fmtspecs.empty()) {
            auto writes = false;
            for (auto &fs : c->fmtspecs) {
                auto fsp = fs.second;
                writes = writes ||
                         (fsp && fsp->argtypes.size() > 1 && fsp->argtypes[1]->kind == TY_REF &&
                          !fsp->argtypes[1]->cq && fsp->roots.size() > 1 &&
                          fsp->roots[1].writable);
            }
            if (writes) {
                auto an = c->ArgNodes();
                for (size_t k = c->builtin == B_FORMAT ? 1 : 0; k < an.size(); k++) mark(an[k]);
            }
        }
        // Whole-array-to-writable-slice coercion (no SliceExpr node).
        if (n->exprtype && n->exprtype->kind == TY_SLICE && !n->exprtype->cq)
            if (auto v = RootVarOf(n);
                v && v->type && v->type->kind != TY_SLICE && v->type->kind != TY_REF)
                out.insert(v);
        RunChildren(n, walk);
    };
    if (sp && sp->body) walk(sp->body);
    return out;
}

GOOSE_IMPL bool CodeGen::ParamUnwritten(FnSpec *sp, size_t i) {
    auto it = unwrittenparams.find(sp);
    if (it == unwrittenparams.end()) {
        auto &aliased = WritableAliased(sp);
        vector<bool> ok(sp->params.size(), false);
        for (size_t p = 0; p < sp->params.size(); p++) {
            auto v = sp->params[p];
            // One handed on to a `var` parameter takes a copy of its own,
            // so that it can be handed on with no other (ConsumedParam).
            ok[p] = sp->body && !sp->sf->isextern && v && !v->isvar && !v->captured &&
                    !v->refwrite && !v->reusable && !aliased.count(v) &&
                    PtrAbi(sp->argtypes[p]) && !IsPoolParam(sp, p) && !ConsumedParam(sp, v);
        }
        auto written = [&](Node *lv) {
            auto v = RootVarOf(lv);
            for (size_t p = 0; p < sp->params.size(); p++)
                if (v && v == sp->params[p]) ok[p] = false;
        };
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto a = Is<Assign>(n)) written(a->lval);
            else if (auto x = Is<IncDec>(n)) written(x->lval);
            else if (auto u = Is<Unary>(n); u && u->op == T_BITAND) written(u->child);
            else if (auto c = Is<Call>(n); c && c->builtin >= 0) {
                auto an = c->ArgNodes();
                if (!an.empty() && (builtindefs[c->builtin].flags & BF_WRITE)) written(an[0]);
                if ((c->builtin == B_TO_BYTES || c->builtin == B_THREAD_WAIT) && an.size() > 1)
                    written(an[1]);
            }
            RunChildren(n, walk);
        };
        if (sp->body) walk(sp->body);
        it = unwrittenparams.emplace(sp, ok).first;
    }
    return i < it->second.size() && it->second[i];
}

// A variable of this function holding a value of the parameter's type, as
// a C object of its own (a by-reference binding has a reference type), that
// only this function's own statements can write: not a global, not one a
// nested function or function value reaches, never bound to a writable
// reference (§4.4). While its function waits on a call, nothing writes it.
//
// Without both isglobal and ownerspec (either is enough), fixed_pointer_abi's
// writes_global prints otherwise; in copy_elision_guards, without captured,
// captured_lent; without refwrite, ref_lent. No test fails without reusable,
// istemp, resulttemp, the type or fvptr, alone or the first four at once
// (#341).
GOOSE_IMPL bool CodeGen::StableArg(Node *n, TypeExpr *pt) {
    auto id = Is<Ident>(n);
    if (noelide || !id || !id->vdef || !curspec) return false;
    auto v = id->vdef;
    if (v->isglobal || v->ownerspec != curspec || v->captured || v->refwrite || v->reusable ||
        v->istemp || v->resulttemp || !v->type || !TEq(v->type, pt) ||
        WritableAliased(curspec).count(v))
        return false;
    // A parameter arrives as a pointer to its storage; any other variable
    // is one in this frame or on a data stack.
    return v->isparam || !fvptr.count(v);
}

// A read-only by-pointer parameter that this spec hands, at its only use
// (SingleUses), to a parameter that changes it: a `var` one, or one its own
// callee consumes so. Its callers then give it storage of its own rather
// than lend a variable (ParamUnwritten), and MovableArg may hand that on.
// Within a recursive cycle, a spec still being looked at consumes nothing
// yet, which only costs a copy. Whether the hand-off then happens is
// MovableArg's to say at the call; where it does not, the copy is made
// there instead of at this spec's callers. A wrong answer here costs a copy,
// not a value (ParamUnwritten), and no test notices one.
GOOSE_IMPL bool CodeGen::ConsumedParam(FnSpec *sp, const VarDef *v) {
    if (!sp || !sp->body || !v || v->isvar || !v->isparam) return false;
    auto it = consumedparams.find(sp);
    if (it != consumedparams.end()) return it->second.count(v) > 0;
    consumedparams[sp];   // In progress: nothing yet.
    auto &single = SingleUses(sp);
    set<const VarDef *> found;
    function<void(Node *)> walk = [&](Node *n) {
        if (!n || Is<FunVal>(n) || Is<FnDecl>(n) || Is<Defer>(n)) return;
        if (auto c = Is<Call>(n); c && c->spec && c->builtin < 0 && !c->spec->sf->isextern) {
            auto an = CallArgNodes(c, c->spec->params.size());
            for (size_t i = 0; i < an.size(); i++) {
                auto id = Is<Ident>(an[i]);
                auto p = c->spec->params[i];
                if (!id || !id->vdef || !id->vdef->isparam || id->vdef->isvar || !p ||
                    !PtrAbi(c->spec->argtypes[i]) || !single.count(id))
                    continue;
                if (std::find(sp->params.begin(), sp->params.end(), id->vdef) == sp->params.end())
                    continue;
                if (p->isvar || ConsumedParam(c->spec, p)) found.insert(id->vdef);
            }
        }
        RunChildren(n, walk);
    };
    walk(sp->body);
    auto &out = consumedparams[sp];
    out = found;
    return out.count(v) > 0;
}

// §7.3 for a fixed result of an inlined body (OpenIbNrvo has the
// variable-size ones): where the destination is fresh, nothing reads it
// before the block's value is complete there, so the local the returns hand
// back (NamedResult: no other return reads it) can live there from its
// declaration on. A chain of inlined setters then works in one variable.
// Without d.fresh, fixed_pointer_abi's reads_global and through_ref print
// otherwise at -O2; without the `return ... from` check, its outer2 and
// outer3. No test fails without d.pool, NeedsResultLocation, ibfixed,
// refalias, reusable or the defer check (fixed_pointer_abi's pick_deferred
// was written for it), alone or all but refalias at once (#341).
GOOSE_IMPL const VarDef *CodeGen::OpenIbFixed(InlineBlock *ib, const Dst &d) {
    if (d.k != DK_LVALUE || !d.fresh || d.pool || !d.t || !PtrAbi(d.t) ||
        NeedsResultLocation(d.t))
        return nullptr;
    if (!ib->spec || ib->spec->rets.size() != 1 || !TEq(ib->spec->rets[0], d.t)) return nullptr;
    auto vd = NamedResult(ib->body, ib->sf, 1, 0);
    if (!vd || !vd->type || !TEq(vd->type, d.t) || ibfixed.count(vd) || refalias.count(vd) ||
        vd->reusable)
        return nullptr;
    // A deferred body runs after a return of another value has overwritten
    // the local's storage, and may read the local. A `return ... from` past
    // this block (to the function, or to an inlined body around it) builds
    // its value in place at a destination that may be this very storage
    // (the function's gs_r0, say), reading the local as it goes; NamedResult
    // only looks at the returns to this block.
    auto unsafe = false;
    vector<SFunction *> inner { ib->sf };
    function<void(Node *)> walk = [&](Node *n) {
        if (!n || unsafe) return;
        if (Is<Defer>(n)) unsafe = true;
        if (auto r = Is<Return>(n);
            r && std::find(inner.begin(), inner.end(), r->target) == inner.end())
            unsafe = true;
        auto nested = Is<InlineBlock>(n);
        if (nested) inner.push_back(nested->sf);
        RunChildren(n, walk);
        if (nested) inner.pop_back();
    };
    walk(ib->body);
    if (unsafe) return nullptr;
    ibfixed[vd] = d.s;
    return vd;
}

// An argument whose value is built where the caller puts it, in a
// temporary nothing else holds, which the callee can then have: a call's
// result (EmitSpecCall's or EmitDispatch's own temporary), an inlined body's
// value (OpenIbFixed) or a struct literal (LeafAny), received as the type it
// was checked as. One adapted on the way (AdtFrom), or reaching a
// relative-reference type's slot, is left to the ordinary snapshot.
// No test fails without any one of the conditions after PtrAbi, nor
// without all of them but the call's AdtFrom at once (#341).
GOOSE_IMPL bool CodeGen::DiesAtCall(Node *n, TypeExpr *pt) {
    if (noelide || !PtrAbi(pt) || NeedsResultLocation(pt)) return false;
    // An inlined call's value and a literal are built where they are put
    // (OpenIbFixed, LeafAny).
    if ((Is<InlineBlock>(n) || Is<StructLit>(n)) && !AdtFrom(n))
        return n->exprtype && TEq(n->exprtype, pt);
    auto c = Is<Call>(n);
    if (!c || c->builtin >= 0 || c->fvbody || AdtFrom(n)) return false;
    if (c->dispatch.empty() && (!c->spec || c->spec->sf->isextern)) return false;
    return c->rettypes.size() == 1 && TEq(c->rettypes[0], pt) && c->exprtype &&
           TEq(c->exprtype, pt);
}

// A free variable of the callee, from the caller's frame (or passed on).
GOOSE_IMPL void CodeGen::EmitFvArg(FnSpec *callee, const VarDef *orig_fv, const VarDef *fv, vector<string> &args) {
    if (orig_fv && orig_fv->type && ZeroField(orig_fv->type) && CanEraseZeroVar(orig_fv)) return;
    auto name = VName(fv);
    // gs_init_globals has no curspec, and its locals no ownerspec.
    auto ours = fv->ownerspec == curspec;
    if (fv->reusable) {
        // A pool local of ours: assemble; a passed-through one: forward.
        if (ours) {
            auto &p = vpool[fv];
            auto t = T();
            L("gs_pref ", t, " = { &", name, ", ", vstk[fv], ", &", p.first, ", ",
              p.second, " };");
            PushArg(args, fv->type, true, t);
        } else {
            PushArg(args, fv->type, true, name);
        }
        return;
    }
    if (IsResz(fv->type)) {
        args.push_back(fvptr.count(fv) ? name : cat("&", name));
        args.push_back(ours ? vstk[fv] : cat(name, "_stk"));
        return;
    }
    if (IsBytesT(fv->type)) {
        args.push_back(name);
        return;
    }
    if (FvByValue(fv)) {
        args.push_back(fvptr.count(fv) ? cat("(*", name, ")") : name);
        return;
    }
    if (ParRestrictSliceFv(callee, orig_fv)) {
        PushArg(args, fv->type, false, fvptr.count(fv) ? cat("(*", name, ")") : name);
        return;
    }
    args.push_back(fvptr.count(fv) ? name : cat("&", name));
}

// Where a bytes-class return value goes: the destination's own stack where
// it has one, a temporary otherwise, and the address its bytes start at,
// which is that stack's top before the call writes anything.
GOOSE_IMPL string CodeGen::BytesResultBase(const Dst &dd, string &stk) {
    if (dd.k == DK_STACK) stk = dd.s;
    else BytesTemp(stk);
    auto base = T();
    L("uint8_t *", base, " = ", Top(stk), ";");
    return base;
}

// The call of a par for's chunk function (Parser::ParseParFor): the pool runs it
// over chunks of [args[0], args[1]), through a thunk that unpacks what the chunk
// function captured, which the call packs into a struct of its own as it makes
// the call. The loop's range is the only argument that differs from one chunk to
// the next; the rest is what any call of a nested function passes.
GOOSE_IMPL void CodeGen::EmitParCall(Call *c, FnSpec *sp, const vector<string> &args, string &retout,
                                 bool declret) {
    BailIfWorker();
    auto &ki = sinfo[sp];
    if (ki.needssp)
        Fail(c->line, "a par for body cannot make a growable value or call a function that does: "
                      "no data stack stands behind a pool thread");
    usespar = true;
    // The chunk function's parameters as C declarations: "type name", split at the commas
    // that no parenthesis holds.
    auto params = SigParams(sp, false);
    vector<string> decls;
    int depth = 0;
    size_t from = 0;
    for (size_t i = 0; i <= params.size(); i++) {
        if (i < params.size() && params[i] == '(') depth++;
        if (i < params.size() && params[i] == ')') depth--;
        if (i == params.size() || (params[i] == ',' && !depth)) {
            auto d = params.substr(from, i - from);
            d.erase(0, d.find_first_not_of(' '));
            decls.push_back(d);
            from = i + 1;
        }
    }
    assert(decls.size() == args.size() && args.size() >= 2);
    // The grain: the loop's index steps one element of each array it stores to, and a chunk
    // starts at a multiple of the iterations that fill whole 64-byte cache lines of each.
    int64_t grain = 1;
    if (auto it = ast.parwrites.find(sp); it != ast.parwrites.end())
        for (auto t : it->second) {
            int64_t sz = IsFix(t) ? FixedSize(t) : 1;
            if (sz < 1) sz = 1;
            // 64 / gcd(64, sz): the gcd of a power of two with sz is sz's lowest set bit, at most 64.
            grain = std::max<int64_t>(grain, 64 / std::min<int64_t>(64, sz & -sz));
        }
    auto n = nparthunks++;
    auto env = cat("gs_parenv_", n), thunk = cat("gs_parthunk_", n);
    string fields, call;
    for (size_t i = 2; i < decls.size(); i++) {
        auto d = decls[i];
        auto at = d.size();
        while (at > 0 && (isalnum((unsigned char)d[at - 1]) || d[at - 1] == '_')) at--;
        auto type = d.substr(0, at);
        for (auto q = type.find("__restrict "); q != string::npos; q = type.find("__restrict "))
            type.erase(q, 11);
        Append(fields, "    ", type, "f", i, ";\n");
        Append(call, ", e->f", i);
    }
    if (sp->sf->parreduce != RED_NONE) {
        auto rt = sp->rets[ki.cret];
        auto rct = CT(rt);
        int64_t rsz = IsFix(rt) ? FixedSize(rt) : 8;
        int64_t pad = 64 - ((rsz + 1) & 63);
        if (pad == 64) pad = 0;
        string slotpad = pad > 0 ? cat(" uint8_t pad[", pad, "];") : "";
        Append(fields, "    struct { ", rct, " val; uint8_t ran;", slotpad, " } slots[1024];\n");
        Append(parthunks, "typedef struct {\n    void *gl;\n", fields, "} ", env, ";\n",
               "static void ", thunk, "(void *e_, int64_t chunk, int64_t lo, int64_t hi) {\n    ",
               env, " *e = (", env, " *)e_;\n    gs_gl = e->gl;\n    e->slots[chunk].val = ",
               ki.cname, "(lo, hi", call, ");\n    e->slots[chunk].ran = 1;\n}\n\n");
        auto t = T(), nc = T(), ci = T(), mc = T();
        L(env, " ", t, ";");
        L(t, ".gl = gs_gl;");
        L("int64_t ", mc, " = GS_PAR_MAX_CHUNKS();");
        L("for (int64_t ", ci, " = 0; ", ci, " < ", mc, "; ", ci, "++) ", t, ".slots[", ci, "].ran = 0;");
        for (size_t i = 2; i < args.size(); i++) L(t, ".f", i, " = ", args[i], ";");
        L("int64_t ", nc, " = GS_PAR_FOR_C(", thunk, ", &", t, ", ", args[0], ", ", args[1], ", ",
          grain, ");");
        if (declret) {
            retout = T();
            L(rct, " ", retout, " = ", ReduceIdentity(sp->sf->parreduce, rt), ";");
        } else {
            L(retout, " = ", ReduceIdentity(sp->sf->parreduce, rt), ";");
        }
        L("for (int64_t ", ci, " = 0; ", ci, " < ", nc, "; ", ci, "++) {");
        ind++;
        L("if (", t, ".slots[", ci, "].ran) {");
        ind++;
        EmitReduceStep(sp->sf->parreduce, rt, retout, cat(t, ".slots[", ci, "].val"));
        ind--;
        L("}");
        ind--;
        L("}");
        return;
    }
    Append(parthunks, "typedef struct {\n    void *gl;\n", fields, "} ", env, ";\n",
           "static void ", thunk, "(void *e_, int64_t lo, int64_t hi) {\n    ", env, " *e = (",
           env, " *)e_;\n    gs_gl = e->gl;\n    ", ki.cname, "(lo, hi", call, ");\n}\n\n");
    auto t = T();
    L(env, " ", t, ";");
    L(t, ".gl = gs_gl;");
    for (size_t i = 2; i < args.size(); i++) L(t, ".f", i, " = ", args[i], ";");
    L("GS_PAR_FOR(", thunk, ", &", t, ", ", args[0], ", ", args[1], ", ", grain, ");");
}

GOOSE_IMPL string CodeGen::JoinArgs(const vector<string> &args) {
    string s;
    for (size_t i = 0; i < args.size(); i++) Append(s, i ? ", " : "", args[i]);
    return s;
}

// Appends the trailing calling-convention arguments (stack pointer and source
// location), syncs the stacks the callee can reach, emits the C call, and
// checks for a long-distance return.
GOOSE_IMPL void CodeGen::EmitSpecInvoke(Call *c, FnSpec *sp, const string &callee, vector<string> &args,
                                    const vector<Node *> &an, Line ln, string &retout,
                                    bool declret) {
    auto &ki = SInfo(sp);
    if (ki.needssp) {
        NoStackAcrossCycleCall(sp, ln);
        NoteStackCall(sp, ln);
        args.push_back(SpTop());
    }
    if (ki.located) args.push_back(CallerLoc(ln));
    auto argstr = JoinArgs(args);
    auto reach = SyncReach(sp, args, an);
    auto colsmark = ki.readsalltops ? EmitColsNotes() : string();
    MarkFlush(reach);
    if (sp->sf->coro) L("GS_CORO_SCRIBBLE();");
    if (c && sp->sf->ispar) {
        EmitParCall(c, sp, args, retout, declret);
    } else if (ki.cret >= 0) {
        if (declret) {
            retout = T();
            L(CT(sp->rets[ki.cret]), " ", retout, " = ", callee, "(", argstr, ");");
        } else {
            L(retout, " = ", callee, "(", argstr, ");");
        }
    } else {
        L(callee, "(", argstr, ");");
    }
    MarkReload(reach);
    if (!colsmark.empty()) L("gs_cols_release(", colsmark, ");");
    // Checked before the result is fixed up: a call that unwound left none,
    // and a value in flight to a target may sit behind its reserved prefix,
    // where a fixup would move it from where the target's catch finds it.
    if (ki.hasrf) EmitRfCheck(sp);
}

GOOSE_IMPL vector<string> CodeGen::EmitSpecCall(Call *c, FnSpec *sp, Dst d0, vector<Dst> *alldst) {
    const auto &sm = ro_sinfo ? *ro_sinfo : sinfo;
    assert(sm.count(sp));
    auto &ki = sm.at(sp);
    auto an = CallArgNodes(c, sp->params.size());
    string ername, slidebase;
    Dst slide;
    // Set when the destination's length storage differs from the callee's
    // return type: the value arrives as an element run (or, without a run
    // twin, in the callee's own layout) and gets the destination's prefix
    // written in front of it after the call.
    string reprefixbase, reprefixcnt;
    Dst reprefix;
    vector<string> args;
    // Whether the arguments after each one run statements (EmitArg).
    vector<bool> later(an.size() + 1, false);
    for (size_t i = an.size(); i-- > 0;) later[i] = later[i + 1] || HasStmts(an[i]);
    // Whether an argument is a variable of the caller's that the callee
    // reads where it lies (EmitArg), which a result must not overwrite.
    auto lent = false;
    for (size_t i = 0; i < an.size(); i++) lent |= EmitArg(sp, an, i, args, later[i + 1]);
    for (auto fv : ki.freevars) EmitFvArg(sp, fv, c->FreeVarArg(fv), args);
    vector<string> retex(sp->rets.size());
    for (size_t i = 0; i < sp->rets.size(); i++) {
        auto rt = sp->rets[i];
        if (EraseZeroSpec(sp) && ZeroField(rt)) { retex[i] = cat("((", CT(rt), "){0})"); continue; }
        Dst dd = alldst && i < alldst->size() ? (*alldst)[i]
                                              : (i == 0 ? d0 : Dst {});
        if (IsResz(rt)) {
            // Elements land at the destination's top; the count returns
            // through the length channel (into the receiver's header, or
            // a temporary one).
            string stk, lenlv;
            if (dd.k == DK_STACK && !dd.lenlv.empty()) {
                stk = dd.s;
                lenlv = dd.lenlv;
                retex[i] = "";
            } else {
                auto h = RzTemp(rt, stk);
                lenlv = RzLenLv(rt, h);
                retex[i] = h;
            }
            args.push_back(stk);
            args.push_back(cat("&", lenlv));
        } else if (i == 0 && dd.k == DK_STACK && !dd.lenlv.empty() && rt->kind == TY_ARRAY &&
                   rt->arr->akind == A_VAR) {
            // An element-run receiver of a variable-array result: use the
            // callee's element-run twin when it can have one; otherwise
            // take the value form and slide its length prefix out.
            auto er = EnsureEr(sp);
            if (!er.empty()) {
                ername = er;
                args.push_back(dd.s);
                args.push_back(cat("&", dd.lenlv));
                retex[i] = "";
            } else {
                slide = dd;
                slidebase = T();
                L("uint8_t *", slidebase, " = ", Top(dd.s), ";");
                args.push_back(dd.s);
                retex[i] = "";
            }
        } else if (i == 0 && NeedsReprefix(dd, rt)) {
            // A T[] result landing in a slot of another length storage
            // (a T[varint] field, say): the callee cannot write the
            // destination's layout, so its elements are taken raw and the
            // prefix is put in front of them afterwards (EmitReprefix).
            reprefix = dd;
            reprefixbase = T();
            L("uint8_t *", reprefixbase, " = ", Top(dd.s), ";");
            auto er = EnsureEr(sp);
            if (!er.empty()) {
                ername = er;
                reprefixcnt = T();
                L("int64_t ", reprefixcnt, " = 0;");
                // The run lands behind the destination's prefix: claim
                // those bytes now and patch the count in afterwards.
                Reserve(dd.s, cat(PrefixBytes(LenStore(dd.t->arr))));
                Bump(dd.s, cat(PrefixBytes(LenStore(dd.t->arr))));
                args.push_back(dd.s);
                args.push_back(cat("&", reprefixcnt));
            } else {
                args.push_back(dd.s);
            }
            retex[i] = reprefixbase;
        } else if (IsBytesT(rt)) {
            string stk;
            retex[i] = BytesResultBase(dd, stk);
            args.push_back(stk);
        } else if ((int)i != ki.cret) {
            // A reference the destination loads through lands in a
            // temporary first (EmitCallInto). The callee builds a PtrAbi
            // result in place (GenNormalReturn), so only a fresh destination
            // takes one directly. An argument the callee reads where it
            // lies (StableArg) may be that destination, which a result
            // written before the callee's last read of it would change.
            // Without `lent`, lent_result_unfresh prints otherwise; without dd.fresh, fixed_pointer_abi's
            // from_global.
            auto ptrabi = PtrAbi(rt) && !NeedsResultLocation(rt);
            if (dd.k == DK_LVALUE && !NeedsDeref(rt, dd.t) &&
                (ptrabi || (lent && !NeedsResultLocation(rt))
                    ? dd.fresh && dd.t && TEq(rt, dd.t)
                    : !NeedsResultLocation(rt) || (dd.t && TEq(rt, dd.t)))) {
                retex[i] = dd.s;
                args.push_back(cat("&", dd.s));
            } else {
                auto tv = T();
                FixedLocal(rt, tv);
                retex[i] = tv;
                args.push_back(cat("&", tv));
            }
        }
    }
    string cretout;
    EmitSpecInvoke(c, sp, ername.empty() ? ki.cname : ername, args, an, c->line,
                   ki.cret >= 0 ? retex[ki.cret] : cretout, true);
    if (!reprefixbase.empty()) EmitReprefix(sp, reprefix, reprefixbase, reprefixcnt);
    if (!slidebase.empty()) {
        // Value form arrived as [len][elems]; slide the prefix out and
        // report the count (the one caller-side copy of this fallback).
        EmitSlidePrefix(slidebase, LenStore(sp->rets[0]->arr), slide.s, slide.lenlv);
    }
    return retex;
}

// Whether a variable-array result of type rt reaches d as a value slot of a
// T[] of another length storage (a T[varint] field, say), whose layout the
// callee cannot write: the slot's prefix goes in front of the elements
// after the call (EmitReprefix).
GOOSE_IMPL bool CodeGen::NeedsReprefix(const Dst &d, TypeExpr *rt) {
    return d.k == DK_STACK && d.lenlv.empty() && d.t && d.t->kind == TY_ARRAY &&
           d.t->arr->akind == A_VAR && rt->kind == TY_ARRAY && rt->arr->akind == A_VAR &&
           LenStore(d.t->arr) != LenStore(rt->arr);
}

// The elements of a variable-array call result sit at `base` -- raw (the
// count in `cnt`, written after prefix bytes reserved before the call) or,
// when `cnt` is empty, behind the callee's own prefix -- and the
// destination wants its own prefix in front of them. The run form only
// patches the reserved bytes; the value form moves the elements by the
// difference in prefix sizes, the same cost as the value-form slide.
GOOSE_IMPL void CodeGen::EmitReprefix(FnSpec *sp, const Dst &dd, const string &base,
                                  const string &cnt) {
    auto ls = LenStore(dd.t->arr);
    if (!cnt.empty()) {
        EmitPrefixPatch(base, ls, dd.s, cnt, cat(base, " + ", PrefixBytes(ls)));
        return;
    }
    auto srcls = LenStore(sp->rets[0]->arr);
    auto count = T();
    auto oms = T();
    if (srcls == IS_VARINT) {
        L("int64_t ", count, " = GS_ULEB_READ(", base, ");");
        L("int64_t ", oms, " = GS_ULEB_SIZE(", base, ");");
    } else {
        L("int64_t ", count, " = (int64_t)*(", IntCT(srcls), " *)", base, ";");
        L("int64_t ", oms, " = ", IntSize(srcls), ";");
    }
    auto ms = T();
    string writepref;
    EmitLenCheck(ls, count);
    if (ls == IS_VARINT) {
        auto tmp = T();
        L("uint8_t ", tmp, "[10];");
        L("int64_t ", ms, " = gs_uleb_write(", tmp, ", (uint64_t)", count, ");");
        writepref = cat("GS_MEMCPY(", base, ", ", tmp, ", (size_t)", ms, ");");
    } else {
        L("int64_t ", ms, " = ", IntSize(ls), ";");
        writepref = cat("*(", IntCT(ls), " *)", base, " = (", IntCT(ls), ")", count, ";");
    }
    L("if (", ms, " > ", oms, ") { GS_RESERVE(", dd.s, ", ", Top(dd.s), ", (", ms, " - ", oms, ")); }");
    L("memmove(", base, " + ", ms, ", ", base, " + ", oms, ", (size_t)(", Top(dd.s), " - ",
      base, " - ", oms, "));");
    L(writepref);
    L(TopW(dd.s), " += ", ms, " - ", oms, ";");
}

GOOSE_IMPL void CodeGen::EmitRfCheck(FnSpec *callee) {
    if (norfcheck) return;
    L("if (gs_rf) {");
    ind++;
    auto caught = curspec && callee->needs.count(curspec);
    if (caught) {
        auto tid = fromids[curspec];
        EnsureFromChannels(curspec);
        L("if (gs_rf == ", tid, ") {");
        ind++;
        // The propagation ends here, so restore the "nothing in flight"
        // state every other exit path relies on.
        L("gs_rf = 0;");
        string retv;
        for (size_t i = 0; i < curspec->rets.size(); i++) {
            auto rt = curspec->rets[i];
            if (EraseZeroSpec(curspec) && ZeroField(rt)) continue;
            if (NeedsResultLocation(rt)) continue;   // The channel names the receiver itself.
            auto lret = cat("gs_lret_", tid, "_", i);
            // The value is on our destination, behind anything the calls it
            // unwound had built there: down to where our caller expects it.
            if (IsBytesT(rt))
                LandValue(cat("gs_dst", i), DstTop0(i), cat("gs_fval_", tid, "_", i), rt, lret);
            if (IsResz(rt)) {
                L("*gs_rl", i, " = ", lret, ";");   // The count, or the frame object.
                continue;
            }
            if (IsBytesT(rt)) continue;
            if ((int)i == curinfo->cret) retv = lret;
            else L("*gs_r", i, " = ", lret, ";");
        }
        Epilogue(retv);
        ind--;
        L("} else {");
        ind++;
        if (curinfo && curinfo->hasrf) PropagateReturn("");
        else L("gs_panic(\"unexpected long-distance return\");");
        ind--;
        L("}");
    } else if (curinfo && curinfo->hasrf) {
        PropagateReturn("");
    } else {
        L("gs_panic(\"unexpected long-distance return\");");
    }
    ind--;
    L("}");
    termjump = false;
}

// Calling a function value: the checked body instance is spliced inline
// (§7.6); its parameters are ordinary locals of this function.
GOOSE_IMPL vector<string> CodeGen::EmitFvCall(Call *c, Dst d0) {
    auto et = c->fvbody->exprtype;
    auto wantsval = !IsVoidT(et);
    // The call was checked against its destination and the body's value
    // without one, so the two can be different array or slice types
    // (FitsAt): an array where a slice is expected (§3.10), any array or
    // slice constructing an array of another kind (§4.2). The body then
    // builds its value as its own type in a temporary, which is sliced whole
    // or copied as the type the destination names, the call's where it names
    // none: the call's value is a copy (§4.1), so a slice of it never points
    // into a variable the body names. A bytes-class value is wanted only on
    // a stack; anywhere else it goes unused.
    auto want = d0.t ? d0.t : c->exprtype;
    auto adapt = wantsval && (want->kind == TY_ARRAY || want->kind == TY_SLICE) &&
                 !TEq(want, et) && (IsFix(want) || d0.k == DK_STACK);
    string rv, stk;
    Dst d = d0;
    if (wantsval && !IsBytesT(et) && (adapt || d0.k != DK_LVALUE)) {
        rv = T();
        FixedLocal(et, rv);
        d = Dst { DK_LVALUE, rv, et };
    } else if (wantsval && IsResz(et) && (adapt || d0.k != DK_STACK)) {
        rv = RzTemp(et, stk);
        d = Dst { DK_STACK, stk, et, RzLenLv(et, rv) };
    } else if (wantsval && IsBytesT(et) && (adapt || d0.k != DK_STACK)) {
        rv = BytesTemp(stk);
        d = Dst { DK_STACK, stk, et };
    } else if (wantsval && d0.k == DK_LVALUE) {
        rv = d0.s;
    }
    PushSc(SC_PLAIN);
    L("{");
    ind++;
    for (size_t i = 0; i < c->fvparams.size(); i++)
        BindLocal(c->fvparams[i], i < c->args.size() ? c->args[i] : nullptr);
    for (auto st : c->fvbody->stmts) GenStmt(st);
    if (c->fvbody->tail) {
        if (wantsval) GenAny(c->fvbody->tail, d);
        else GenAny(c->fvbody->tail, Dst {});
    }
    PopSc();
    ind--;
    L("}");
    termjump = false;
    if (!wantsval) return {};
    if (adapt) {
        Loc lv;
        if (IsResz(et)) {
            lv = RzTempLoc(et, rv, stk);
        } else if (IsBytesT(et)) {
            lv = BytesLoc(rv, et, Loc {});
        } else {
            lv.t = et;
            lv.val = true;
            lv.s = rv;
        }
        if (d0.k == DK_STACK) {
            if (IsFix(want)) EmitValStore(d0.s, want, LoadLoc(lv, want, c->line));
            else ConstructFromLoc(lv, want, d0.s, d0.lenlv, c->line);
            return {};
        }
        rv = LoadLoc(lv, want, c->line);
        if (d0.k == DK_LVALUE) {
            L(d0.s, " = ", rv, ";");
            rv = d0.s;
        }
    }
    // A value built on the stack destination is complete there, as the type
    // the destination names: nothing is left for the construction around the
    // call to store (ConstructCall), whose type can be another where an
    // inlined callee's `return` hands the call, checked as the callee's
    // result type, the caller's destination.
    if (rv.empty()) return {};
    return { rv };
}

// Case-function tag dispatch (§8.2): switch on the tag, call the matching
// specialization with the payload, sharing all other argument slots and
// return channels across the arms.
GOOSE_IMPL vector<string> CodeGen::EmitDispatch(Call *c, Dst d0, vector<Dst> *alldst) {
    auto sp0 = c->dispatch[0];
    auto an = CallArgNodes(c, sp0->params.size());
    // Unified 1D & multi-position (2D/ND) Case-Function tag dispatch.
    vector<int> dpos = c->dispatchargs;
    if (dpos.empty()) dpos.push_back(c->dispatcharg);
    size_t nd = dpos.size();
    vector<TypeExpr *> dets(nd);
    vector<bool> disref(nd, false);
    vector<decltype(EIOf(dets[0]))> deis(nd);
    vector<size_t> dcnt(nd);
    vector<int64_t> dts(nd);
    vector<string> dp(nd), dcopied(nd), dsv(nd), dtag(nd);
    vector<vector<string>> dsnap(nd);
    vector<int> pos_to_k(an.size(), -1);
    for (size_t k = 0; k < nd; k++) {
        int p = dpos[k];
        pos_to_k[p] = (int)k;
        auto st = an[p]->exprtype;
        if (st->kind == TY_REF && st->ref->sub->kind == TY_ENUM) {
            dets[k] = st->ref->sub; disref[k] = true;
        } else {
            assert(st->kind == TY_ENUM);
            dets[k] = st;
        }
        deis[k] = EIOf(dets[k]);
        dcnt[k] = deis[k]->en->variants.size();
        dts[k] = TagSize(deis[k]->en);
        dsnap[k].resize(dcnt[k]);
    }
    auto decode_idxs = [&](size_t flat, vector<size_t> &idxs) {
        idxs.assign(nd, 0);
        size_t rem = flat;
        for (int k = (int)nd - 1; k >= 0; k--) {
            idxs[k] = rem % dcnt[k];
            rem /= dcnt[k];
        }
    };
    // Evaluate every argument in source order; dispatched positions take a minimal
    // snapshot (wholecopy only when some case takes a variable-size variant by value).
    vector<vector<string>> shared(an.size());
    for (size_t i = 0; i < an.size(); i++) {
        int k = pos_to_k[i];
        if (k < 0) {
            [[maybe_unused]] auto lent = EmitArg(sp0, an, i, shared[i], true);
            assert(!lent);
            continue;
        }
        auto sn = an[i];
        auto et = dets[k];
        auto ei = deis[k];
        if (et->enu->varmode) {
            if (disref[k]) {
                auto x = GenX(sn);
                dp[k] = T();
                L(CT(sn->exprtype), " ", dp[k], " = ", x, ";");
            } else {
                dp[k] = GenPtr(sn);
            }
            dtag[k] = cat("*(", IntCT(TagStore(ei->en)), " *)", dp[k]);
            bool wholecopy = false;
            vector<bool> need_snap(dcnt[k], false);
            vector<size_t> idxs;
            for (size_t flat = 0; flat < c->dispatch.size(); flat++) {
                decode_idxs(flat, idxs);
                auto vi = idxs[k];
                if (c->dispatch[flat]->argtypes[i]->kind == TY_REF) continue;
                if (IsBytesT(VariantType(et, (int)vi))) wholecopy = true;
                else if (!VariantEmpty(ei, vi)) need_snap[vi] = true;
            }
            if (wholecopy) {
                string stk;
                dcopied[k] = BytesTemp(stk);
                auto sz = T();
                L("int64_t ", sz, " = ", SizeX(et, dp[k]), ";");
                Reserve(stk, sz);
                L("GS_MEMCPY(", Top(stk), ", ", dp[k], ", (size_t)", sz, ");");
                Bump(stk, sz);
            } else {
                for (size_t vi = 0; vi < dcnt[k]; vi++) {
                    if (!need_snap[vi]) continue;
                    auto vt = VariantType(et, (int)vi);
                    dsnap[k][vi] = T();
                    FixedLocal(vt, dsnap[k][vi], "{0}");
                    auto tagk = TagConst(ei, (int)vi), vct = CT(vt);
                    L("if (", dtag[k], " == ", tagk, ") ", dsnap[k][vi], " = *(", vct, " *)(",
                      dp[k], " + ", dts[k], ");");
                }
            }
        } else {
            auto value = GenXD(sn, et);
            dsv[k] = T();
            FixedLocal(et, dsv[k], value);
            dtag[k] = cat(dsv[k], ".tag");
        }
    }
    // Shared return channels.
    vector<string> retex(sp0->rets.size()), dststk(sp0->rets.size()), dstlen(sp0->rets.size());
    Dst reprefix;
    for (size_t i = 0; i < sp0->rets.size(); i++) {
        auto rt = sp0->rets[i];
        if (EraseZeroSpec(sp0) && ZeroField(rt)) { retex[i] = cat("((", CT(rt), "){0})"); continue; }
        Dst dd = alldst && i < alldst->size() ? (*alldst)[i] : (i == 0 ? d0 : Dst {});
        if (IsResz(rt)) {
            if (dd.k == DK_STACK && !dd.lenlv.empty()) {
                dststk[i] = dd.s;
                dstlen[i] = dd.lenlv;
            } else {
                auto h = RzTemp(rt, dststk[i]);
                dstlen[i] = RzLenLv(rt, h);
                retex[i] = h;
            }
        } else if (IsBytesT(rt)) {
            string stk;
            retex[i] = BytesResultBase(dd, stk);
            dststk[i] = stk;
            if (i == 0 && NeedsReprefix(dd, rt)) reprefix = dd;
        } else if (NeedsResultLocation(rt) && dd.k == DK_LVALUE && TEq(rt, dd.t)) {
            retex[i] = dd.s;
        } else {
            auto tv = T();
            FixedLocal(rt, tv);
            retex[i] = tv;
        }
    }
    if (nd == 1) {
        L("switch (", dtag[0], ") {");
    } else {
        string flat_tag = cat("(int64_t)(", dtag[0], ")");
        for (size_t k = 1; k < nd; k++)
            flat_tag = cat("((", flat_tag, ") * ", dcnt[k], "LL + (int64_t)(", dtag[k], "))");
        auto ftag_v = T();
        L("int64_t ", ftag_v, " = ", flat_tag, ";");
        L("switch (", ftag_v, ") {");
    }
    vector<size_t> idxs;
    for (size_t flat = 0; flat < c->dispatch.size(); flat++) {
        auto sp = c->dispatch[flat];
        auto &ki = SInfo(sp);
        decode_idxs(flat, idxs);
        if (nd == 1) L("case ", TagConst(deis[0], (int)flat), ": {");
        else L("case ", flat, "LL: {");
        ind++;
        PushSc(SC_PLAIN);
        vector<string> vargs(nd);
        for (size_t k = 0; k < nd; k++) {
            int p = dpos[k];
            auto et = dets[k];
            auto ei = deis[k];
            auto vi = idxs[k];
            auto vt = VariantType(et, (int)vi);
            auto byref = sp->argtypes[p]->kind == TY_REF;
            string payload = et->enu->varmode ? cat("(", byref ? dp[k] : dcopied[k], " + ", dts[k], ")") : "";
            if (byref) {
                if (IsBytesT(vt)) vargs[k] = payload;
                else {
                    auto tv = T();
                    L(CT(vt), " *", tv, " = (", CT(vt), " *)(", payload, ");");
                    vargs[k] = tv;
                }
            } else if (IsBytesT(vt)) {
                vargs[k] = payload;
            } else if (VariantEmpty(ei, vi)) {
                auto tv = T();
                FixedLocal(vt, tv, "{0}");
                vargs[k] = tv;
            } else if (!dsnap[k][vi].empty()) {
                vargs[k] = dsnap[k][vi];
            } else if (!payload.empty()) {
                auto tv = T();
                FixedLocal(vt, tv, cat("*(", CT(vt), " *)(", payload, ")"));
                vargs[k] = tv;
            } else {
                auto tv = T();
                FixedLocal(vt, tv, cat(dsv[k], ".u.v_", Sanitize(ei->en->variants[vi].name)));
                vargs[k] = tv;
            }
        }
        vector<string> args;
        for (size_t i = 0; i < an.size(); i++) {
            int k = pos_to_k[i];
            if (k < 0) {
                if (EraseZeroParam(sp, i)) continue;
                if (shared[i].empty() && ZeroField(sp->argtypes[i]))
                    args.push_back(cat("((", CT(sp->argtypes[i]), "){0})"));
                else
                    args.insert(args.end(), shared[i].begin(), shared[i].end());
                continue;
            }
            if (EraseZeroParam(sp, i)) continue;
            auto pt = sp->argtypes[i];
            if (IsResz(pt)) Fail(c->line, "resizable by-value dispatch payloads are unsupported");
            if (PtrAbi(pt)) args.push_back(cat("&", vargs[k]));
            else PushArg(args, pt, IsPoolParam(sp, i), vargs[k]);
        }
        for (auto fv : ki.freevars) EmitFvArg(sp, fv, c->FreeVarArg(fv), args);
        for (size_t i = 0; i < sp->rets.size(); i++) {
            if (EraseZeroSpec(sp) && ZeroField(sp->rets[i])) continue;
            if (IsResz(sp->rets[i])) {
                args.push_back(dststk[i]);
                args.push_back(cat("&", dstlen[i]));
            } else if (IsBytesT(sp->rets[i])) args.push_back(dststk[i]);
            else if ((int)i != ki.cret) args.push_back(cat("&", retex[i]));
        }
        string cretout;
        EmitSpecInvoke(nullptr, sp, ki.cname, args, an, c->line,
                       ki.cret >= 0 ? retex[ki.cret] : cretout, false);
        PopSc();
        ind--;
        L("} break;");
    }
    L("default: GS_UNREACHABLE(", LocArgs(c->line), ");");
    L("}");
    if (reprefix.t) EmitReprefix(sp0, reprefix, retex[0], "");
    return retex;
}

}  // namespace goose
