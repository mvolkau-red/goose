// Goose compiler — TypeCheck template helpers used across multiple
// typecheck_*.h translation units. Included at the end of typecheck.h.
#pragma once

namespace goose {

template<typename F> void TypeCheck::ForOperands(Node *n, F f) {
    if (auto c = Is<Call>(n)) {
        // A lowered coroutine call runs as its block (CheckLoweredCall),
        // whose StructLit holds the cloned arguments; the original callee
        // and args remain as written for diagnostics (#600).
        if (c->lowered) return;
        auto builtin = c->builtin >= 0;
        auto member = builtin && (BuiltinByKind(c->builtin).flags & BF_MEMBER);
        auto repl = builtin && c->builtin == B_REPLACE;
        auto render = builtin && (c->builtin == B_PRINT || c->builtin == B_EPRINT ||
                                  c->builtin == B_STR || c->builtin == B_FORMAT);
        auto first = true;
        auto kind = [&]() {
            auto k = first && member ? HK_RECEIVER
                     : first && repl ? HK_LOCATION
                     : render        ? HK_NONE
                                     : HK_VALUE;
            first = false;
            return k;
        };
        if (auto d = Is<Dot>(c->callee)) f(d->obj, kind());
        for (auto a : c->args) f(a, kind());
        return;
    }
    if (auto ix = Is<Index>(n)) {
        f(ix->obj, HK_ELEMS);
        f(ix->idx, HK_VALUE);
        return;
    }
    if (auto se = Is<SliceExpr>(n)) {
        f(se->obj, HK_ELEMS);
        if (se->lo) f(se->lo, HK_VALUE);
        if (se->hi) f(se->hi, HK_VALUE);
        return;
    }
    if (auto b = Is<Binary>(n)) {
        f(b->left, HK_VIEW);
        f(b->right, HK_VALUE);
        return;
    }
    if (auto a = Is<Assign>(n)) {
        f(a->lval, HK_LOCATION);
        f(a->rhs, HK_VALUE);
        return;
    }
    if (auto al = Is<ArrayLit>(n)) {
        for (auto e : al->elems) f(e, HK_VALUE);
        if (al->fillval) f(al->fillval, HK_VALUE);
        if (al->fillcount) f(al->fillcount, HK_VALUE);
        if (al->capexpr) f(al->capexpr, HK_VALUE);
        return;
    }
    if (auto sl = Is<StructLit>(n)) {
        for (auto &fi : sl->inits) f(fi.val, HK_VALUE);
        return;
    }
    if (auto r = Is<Return>(n)) {
        for (auto v : r->vals) f(v, HK_VALUE);
        return;
    }
    if (auto vd = Is<VarDecl>(n)) {
        for (auto i : vd->inits) f(i, HK_VALUE);
        return;
    }
    if (Is<Unary>(n) || Is<AsCast>(n) || Is<Dot>(n) || Is<IncDec>(n) || Is<Break>(n)) {
        n->Children([&](Node *ch) { f(ch, HK_VALUE); });
        return;
    }
    if (auto fl = Is<ForLoop>(n)) {
        if (!Is<RangeExpr>(fl->iter)) f(fl->iter, HK_SEQUENCE);
        return;
    }
}

template<typename F>
void TypeCheck::HoldAs(Node *n, const Val &v, HoldKind kind, Node *parent, const char *render,
                       F f) {
    if (!v.type || kind == HK_NONE) return;
    auto t = v.type;
    auto hold = [&](Val hv, bool location = false, bool elems = false) {
        f(Held { n, std::move(hv), location, render, elems });
    };
    switch (kind) {
        case HK_LOCATION: {
            Held h { n, v, true, render };
            h.replaced = Is<Call>(parent) != nullptr;
            f(h);
            return;
        }
        case HK_ELEMS: {
            auto d = IsPlainRef(t) ? DecayRef(v) : v;
            TypeExpr *elem = d.type->kind == TY_ARRAY ? d.type->arr->sub
                             : d.type->kind == TY_SLICE ? d.type->sub : nullptr;
            if (!elem) return;
            if (IsTemp(d.Root())) d.Set(d.Root(), true);
            d.type = ast.SliceOf(elem, n->line);
            hold(d, false, true);
            return;
        }
        case HK_RECEIVER: {
            auto c = (Call *)parent;
            auto rt = IsPlainRef(t) ? t->ref->sub : t;
            TypeExpr *elem = rt->kind == TY_ARRAY ? rt->arr->sub
                             : rt->kind == TY_SLICE ? rt->sub : nullptr;
            auto held = v;
            auto elems = c->builtin == B_TO_BYTES || rt->kind == TY_SLICE;
            if (elems) {
                if (!elem) return;
                held.type = ast.SliceOf(elem, n->line);
            } else if (held.type->kind != TY_REF) {
                held.type = ast.RefTo(rt, n->line);
            }
            if (IsTemp(held.Root()) && t->kind != TY_REF && t->kind != TY_SLICE)
                held.Set(held.Root(), true);
            hold(held, false, elems);
            return;
        }
        case HK_SEQUENCE:
            HoldForSequence((ForLoop *)parent, v, f);
            return;
        default: break;
    }
    if (IsRefOrSlice(t)) {
        hold(v);
        return;
    }
    if (kind == HK_VIEW && t->kind == TY_ARRAY && ClassOf(t) != SC_FIXED) {
        auto view = v;
        view.type = ast.SliceOf(t->arr->sub, n->line);
        hold(view, false, true);
    }
    if (HoldsPlainRef(t)) {
        vector<TypeExpr *> pointees;
        RefPointees(t, pointees);
        auto held = v;
        held.TakeAlts(ContentsOf(v));
        for (auto pt : pointees) {
            held.type = ast.RefTo(pt, n->line);
            hold(held);
        }
    }
}

template<typename F> void TypeCheck::HoldForSequence(ForLoop *fl, const Val &v, F f) {
    if (fl->iterkind != IK_ARRAY && fl->iterkind != IK_SLICE) return;
    auto hold = [&](Node *n, Val hv, bool reread) {
        for (auto &a : hv.alts)
            if (IsTemp(a.root)) a.exact = true;
        f(Held { .node = n, .v = std::move(hv), .loop = fl, .reread = reread });
    };
    auto unwrap = [](Node *n) {
        auto u = Is<Unary>(n);
        if (u && u->op == T_BITAND && (Is<Ident>(u->child) || Is<Dot>(u->child) ||
                                       Is<Index>(u->child)) &&
            u->child->exprtype && u->child->exprtype->kind != TY_REF)
            return u->child;
        return n;
    };
    auto path = unwrap(fl->iter);
    if (!Is<Ident>(path)) {
        auto seq = v;
        if (IsPlainRef(seq.type) && seq.type->ref->sub->kind != TY_SLICE) seq = DecayRef(seq);
        auto st = seq.type;
        if (st->kind != TY_ARRAY) {
            hold(fl->iter, seq, false);
        } else if (ClassOf(st) != SC_RESIZABLE) {
            seq.type = ast.SliceOf(st->arr->sub, fl->iter->line);
            hold(fl->iter, seq, false);
        }
    }
    for (auto n = path;;) {
        Node *obj;
        if (auto d = Is<Dot>(n); d && !d->variantconst) obj = d->obj;
        else if (auto ix = Is<Index>(n)) obj = ix->obj;
        else break;
        auto ov = nodevals.find(obj);
        if (n->exprtype && IsRefOrSlice(n->exprtype) && ov) {
            auto slot = DecayRef(*ov);
            slot.byteview = false;
            slot.type = ast.SliceOf(LoadType(n->exprtype), n->line);
            hold(n, slot, true);
        }
        n = unwrap(obj);
    }
}

template<typename F> void TypeCheck::HeldOperands(F f) {
    for (auto &e : cur.nodepath) {
        auto own = e.discovering || (!checkowncall && &e == &cur.nodepath.back() && Is<Call>(e.node));
        auto i = 0;
        ForOperands(e.node, [&](Node *ch, HoldKind kind) {
            auto at = i++;
            if (at >= e.pos) return;
            auto cv = nodevals.find(ch);
            if (!cv) return;
            if (ch == cur.renderarg && cur.rendering) {
                HoldAs(ch, *cv, HK_VIEW, e.node, cur.rendering, f);
                if (ch == cur.renderwhere) {
                    auto where = *cv;
                    where.type = ast.RefTo(where.type, ch->line);
                    f(Held { ch, std::move(where), false, cur.rendering });
                }
                for (auto &w : cur.renderwalks) {
                    auto walked = w;
                    walked.type = ast.RefTo(w.type, ch->line);
                    f(Held { .node = ch, .v = std::move(walked), .render = cur.rendering,
                             .inplace = true });
                }
                return;
            }
            if (own) return;
            HoldAs(ch, *cv, kind, e.node, nullptr, f);
        });
    }
}

template<typename F> void TypeCheck::LaterOperands(F f) {
    for (size_t k = 0; k < cur.nodepath.size(); k++) {
        auto &e = cur.nodepath[k];
        auto last = k + 1 == cur.nodepath.size();
        auto i = 0;
        ForOperands(e.node, [&](Node *ch, HoldKind) {
            auto at = i++;
            if (at > e.pos || (last && at == e.pos)) f(ch, e.frame);
        });
        if (auto c = Is<Call>(e.node); c && c->trailing) f(c->trailing, e.frame);
        if (!last) AfterHead(e.node, cur.nodepath[k + 1].node, [&](Node *p) { f(p, e.frame); });
    }
}

template<typename F> void TypeCheck::AfterHead(Node *n, Node *next, F f) {
    if (auto fi = Is<IfExpr>(n)) {
        if (next != fi->cond) return;
        f(fi->thenb);
        if (fi->elseb) f(fi->elseb);
    } else if (auto m = Is<MatchExpr>(n)) {
        if (next != m->scrutinee) return;
        for (auto &arm : m->arms) f(arm.body);
    } else if (auto fl = Is<ForLoop>(n)) {
        auto r = Is<RangeExpr>(fl->iter);
        if (r && next == r->lo) f(r->hi);
        if (next == fl->iter || (r && (next == r->lo || next == r->hi))) f(fl->body);
    } else if (auto w = Is<While>(n)) {
        if (next == w->cond) f(w->body);
    }
}

template<typename F> Val TypeCheck::CheckJoin(Node *x, TypeExpr *expected, F check) {
    if ((expected && expected->kind != TY_VOID) || joinpath == x) return check(expected);
    auto entry = SaveFlow();
    auto warnbase = cur.pendingwarnings.size();
    auto growbase = cur.growlog.size();
    Val v;
    {
        struct Probe {
            TypeCheck &tc;
            JoinPathScope js;
            Probe(TypeCheck &t, Node *n) : tc(t), js(t, n) { tc.cur.joinprobes++; }
            ~Probe() { tc.cur.joinprobes--; }
        } probe(*this, x);
        v = check(expected);
    }
    if (v.joinslice && !v.joinhasslice) {
        if (argpath != x) NoArrayJoin(v);
        if (!WarningsHeld()) FlushWarnings();
        return v;
    }
    if (v.joinslice) {
        RestoreFlow(entry);
        cur.pendingwarnings.resize(warnbase);
        cur.growlog.resize(growbase);
        DestScope ds(*this, Dest {});
        SlotScope ss(*this, false);
        return check(v.type);
    }
    if (!WarningsHeld()) FlushWarnings();
    if (v.implicitcopy && argpath != x) ImplicitCopyError(v.implicitcopy);
    if (v.type && (IsIntT(v.type) || v.type->kind == TY_FLT)) RetypeBranches(x, v.type);
    return TempCopy(v);
}

template<typename F>
void TypeCheck::InParamDefault(Call *c, const MatchInfo &mi, FnSpec *env, size_t param, F f) {
    EachDefaultInPlace([&](Frame &fr) {
        if (fr.defaultfn == mi.sf && fr.defaultparam == (int)param)
            Error(c, cat("the default of parameter ", mi.sf->params[param].name, " of ",
                         mi.sf->qname, " leads to this call, which takes it again (§7.1)"));
    });
    DefaultScope ds(*this, env, c->line);
    auto &fr = frames.back();
    fr.defaultfn = mi.sf;
    fr.defaultparam = (int)param;
    if (auto it = declsiteof.find({ mi.env, mi.sf }); mi.sf->isnested && it != declsiteof.end())
        fr.defaultsite = it->second;
    f();
}

}  // namespace goose
