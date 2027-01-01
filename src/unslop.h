// Phase 40 Step 0 (Track 40-Unslop): Read-only Zero-FP Proof-Carrying Compiler `--unslop`
// & `goose query unslop` (Tier-1 proven_lossless rules U1-U5, pre-optimizer, 0 hot-upstream edits).
#pragma once

namespace unslop_detail {

inline string NormPath(string_view p) {
    string s(p);
    for (char &ch : s) if (ch == '\\') ch = '/';
    if (s.size() >= 2 && s[0] == '.' && s[1] == '/') s.erase(0, 2);
    return s;
}

inline string LowerPath(string_view p) {
    string s = NormPath(p);
    for (char &ch : s) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
    return s;
}

inline string RelFilePath(const string &cwd_lo, string_view p) {
    string s = NormPath(p);
    if (!cwd_lo.empty()) {
        string lo = LowerPath(s);
        if (lo.size() > cwd_lo.size() + 1 && lo[cwd_lo.size()] == '/' &&
            lo.compare(0, cwd_lo.size(), cwd_lo) == 0)
            return s.substr(cwd_lo.size() + 1);
    }
    return s;
}

inline bool FnPatTargetsNs(const string &pat, string_view ns) {
    if (ns.empty() || pat.empty() || pat == "*") return false;
    size_t cc = pat.rfind("::");
    return cc != string::npos && pat.substr(0, cc) == ns;
}

inline string CurrentCwdLo() {
    std::error_code cwd_ec;
    string cwd_norm = NormPath(filesystem::current_path(cwd_ec).string());
    while (!cwd_norm.empty() && cwd_norm.back() == '/') cwd_norm.pop_back();
    return LowerPath(cwd_norm);
}

inline bool IsTestPath(string_view p, bool include_bench = false) {
    string lo = LowerPath(p);
    if (lo.rfind("test/", 0) == 0 || lo.find("/test/") != string::npos ||
        (lo.size() >= 11 && lo.compare(lo.size() - 11, 11, "_test.goose") == 0))
        return true;
    if (!include_bench) return false;
    return lo.find("_verify.") != string::npos ||
           lo.rfind("bench/", 0) == 0 || lo.find("/bench/") != string::npos;
}

inline bool SkipFile(const Ast &ast, int fi) {
    if (fi < 0 || fi >= (int)ast.sources.size() || ast.runsites.count(fi) > 0) return true;
    if (fi == 0) return false;
    return ast.StdlibFile(fi) || ast.FetchedOrBuiltinFile(fi);
}

inline bool FnPatMatches(const string &pat, const string &leaf, const string &qname) {
    if (pat.empty() || pat == "*") return true;
    if (pat.back() == '*') {
        string pref = pat.substr(0, pat.size() - 1);
        return leaf.rfind(pref, 0) == 0 || qname.rfind(pref, 0) == 0;
    }
    if (leaf == pat || qname == pat) return true;
    return qname.size() > pat.size() + 2 &&
           qname.compare(qname.size() - pat.size(), pat.size(), pat) == 0 &&
           qname[qname.size() - pat.size() - 1] == ':' &&
           qname[qname.size() - pat.size() - 2] == ':';
}

inline bool TypeHoldsLinear(const TypeExpr *t, unordered_set<const TypeExpr *> &seen) {
    if (!t || !seen.insert(t).second) return false;
    if (t->lq) return true;
    if (t->kind == TY_REF || t->kind == TY_SLICE) return false;
    if (t->kind == TY_ARRAY && t->arr) return TypeHoldsLinear(t->arr->sub, seen);
    if (t->kind == TY_STRUCT && t->struc && t->struc->inst) {
        if (t->struc->inst->holdslinear) return true;
        for (auto ft : t->struc->inst->ftypes) if (TypeHoldsLinear(ft, seen)) return true;
    } else if (t->kind == TY_ENUM && t->enu && t->enu->inst) {
        for (auto &vf : t->enu->inst->vftypes)
            for (auto ft : vf) if (TypeHoldsLinear(ft, seen)) return true;
    } else if (t->kind == TY_VARIANT && t->var) {
        return TypeHoldsLinear(t->var->adt, seen);
    }
    return false;
}

inline bool IsMutRefOrSlice(const TypeExpr *t) {
    return t && (t->kind == TY_REF || t->kind == TY_SLICE) && !t->cq;
}

inline bool IsEmptyArrayLitInit(const VarDecl *vd) {
    if (!vd || vd->type || vd->inits.empty()) return false;
    for (auto in : vd->inits) {
        if (auto al = Is<ArrayLit>(in); al && al->elems.empty() && !al->fillval && !al->capexpr)
            return true;
    }
    return false;
}

inline bool IsSignedFixedInt(const TypeExpr *t) {
    return t && t->kind == TY_INT && !IsUnsigned(t->intstorage) && t->intstorage != IS_VARINT;
}

inline bool SafeSignedLitBinOp(int op, int64_t a, int64_t b, IntStorage is) {
    auto [lo, hi] = IntRange(is);
    auto in_r = [&](int64_t v) { return v >= lo && v <= hi; };
    if (op == T_PLUS) {
        if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) return false;
        return in_r(a + b);
    }
    if (op == T_MINUS) {
        if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) return false;
        return in_r(a - b);
    }
    if (op == T_MUL) {
        if (a == 0 || b == 0) return in_r(0);
        if ((a == -1 && b == INT64_MIN) || (b == -1 && a == INT64_MIN)) return false;
        int64_t p = (int64_t)((uint64_t)a * (uint64_t)b);
        if (p / a != b) return false;
        return in_r(p);
    }
    return false;
}

inline bool TypeContainsLimitedArray(const TypeExpr *t, unordered_set<const TypeExpr *> &seen) {
    if (!t || !seen.insert(t).second) return false;
    if (t->kind == TY_REF || t->kind == TY_SLICE) return false;
    if (t->kind == TY_ARRAY && t->arr) {
        if (t->arr->akind == A_LIMITED) return true;
        return TypeContainsLimitedArray(t->arr->sub, seen);
    }
    if (t->kind == TY_STRUCT && t->struc && t->struc->inst) {
        for (auto ft : t->struc->inst->ftypes)
            if (TypeContainsLimitedArray(ft, seen)) return true;
    } else if (t->kind == TY_ENUM && t->enu && t->enu->inst) {
        for (auto &vf : t->enu->inst->vftypes)
            for (auto ft : vf) if (TypeContainsLimitedArray(ft, seen)) return true;
    } else if (t->kind == TY_VARIANT && t->var) {
        return TypeContainsLimitedArray(t->var->adt, seen);
    }
    return false;
}

inline bool HasLimitedArray(const TypeExpr *t) {
    unordered_set<const TypeExpr *> seen;
    return TypeContainsLimitedArray(t, seen);
}

inline bool IsPureInitExpr(Node *n) {
    if (!n) return true;
    if (Is<IntLit>(n) || Is<FltLit>(n) || Is<BoolLit>(n) || Is<NullLit>(n) ||
        Is<StrLit>(n) || Is<Ident>(n)) return true;
    if (auto u = Is<Unary>(n)) {
        if (u->op == T_MINUS && IsSignedFixedInt(u->exprtype)) {
            auto il = Is<IntLit>(u->child);
            if (!il || il->val == IntRange(u->exprtype->intstorage).first) return false;
        }
        return IsPureInitExpr(u->child);
    }
    if (auto b = Is<Binary>(n)) {
        if (b->op == T_DIV || b->op == T_MOD || b->op == T_SHL || b->op == T_SHR) return false;
        if ((b->op == T_PLUS || b->op == T_MINUS || b->op == T_MUL) &&
            IsSignedFixedInt(b->exprtype) && !b->nochk) {
            auto li = Is<IntLit>(b->left);
            auto ri = Is<IntLit>(b->right);
            if (!li || !ri || !SafeSignedLitBinOp(b->op, li->val, ri->val, b->exprtype->intstorage))
                return false;
        }
        return IsPureInitExpr(b->left) && IsPureInitExpr(b->right);
    }
    if (auto c = Is<AsCast>(n)) {
        if (c->totype && c->totype->ix && !c->nobc) return false;
        return c->unchecked && IsPureInitExpr(c->child);
    }
    if (auto d = Is<Dot>(n)) return IsPureInitExpr(d->obj);
    if (auto sl = Is<StructLit>(n)) {
        if (sl->sinst && sl->sinst->st && !sl->sinst->st->invariants.empty()) return false;
        if (HasLimitedArray(sl->exprtype)) return false;
        for (auto &f : sl->inits) if (!IsPureInitExpr(f.val)) return false;
        return true;
    }
    if (auto al = Is<ArrayLit>(n)) {
        if (al->capexpr || al->fillcount || HasLimitedArray(al->exprtype)) return false;
        if (al->fillval && !IsPureInitExpr(al->fillval)) return false;
        for (auto e : al->elems) if (!IsPureInitExpr(e)) return false;
        return true;
    }
    return false;
}

inline bool IsValidSpec(const FnSpec *sp) {
    return sp && !sp->isfunval && !sp->failed && !sp->stale && !sp->layoutcheck &&
           !sp->exemplar && sp->body && sp->sf;
}

struct VarUsage { int reads = 0, writes = 0, addrof = 0; };

// Peels outer wrappers (Index, Dot field/SoA col, SliceExpr, &x, implicit AsCast) before
// dispatching into value-producing control-flow/calls so `(if c { a[..] } else { b })[0] = 1` marks both.
inline void MarkVarFlow(Node *x, bool wr, unordered_map<const VarDef *, VarUsage> &usage) {
    while (x) {
        if (auto ix = Is<Index>(x)) { x = ix->obj; continue; }
        if (auto d = Is<Dot>(x)) {
            if (d->IsField() || d->colidx >= 0) { x = d->obj; continue; }
            return;
        }
        if (auto sl = Is<SliceExpr>(x)) { x = sl->obj; continue; }
        if (auto u = Is<Unary>(x); u && u->op == T_BITAND) { x = u->child; continue; }
        if (auto ac = Is<AsCast>(x); ac && ac->implicit) { x = ac->child; continue; }
        break;
    }
    if (!x) return;
    if (auto ie = Is<IfExpr>(x)) {
        if (ie->lowered) { MarkVarFlow(ie->lowered, wr, usage); return; }
        MarkVarFlow(ie->thenb, wr, usage);
        MarkVarFlow(ie->elseb, wr, usage);
        return;
    }
    if (auto b = Is<Block>(x)) { MarkVarFlow(b->tail, wr, usage); return; }
    if (auto me = Is<MatchExpr>(x)) {
        if (me->lowered) { MarkVarFlow(me->lowered, wr, usage); return; }
        for (auto &arm : me->arms) MarkVarFlow(arm.body, wr, usage);
        return;
    }
    if (auto eb = Is<EarlyBlock>(x)) {
        MarkVarFlow(eb->body, wr, usage);
        for (auto br : eb->breaks) if (br) MarkVarFlow(br->val, wr, usage);
        return;
    }
    if (auto ib = Is<InlineBlock>(x)) { MarkVarFlow(ib->body, wr, usage); return; }
    if (auto te = Is<TryExpr>(x)) {
        if (te->lowered) { MarkVarFlow(te->lowered, wr, usage); return; }
        MarkVarFlow(te->expr, wr, usage);
        MarkVarFlow(te->dflt, wr, usage);
        return;
    }
    if (auto ci = Is<ConstIf>(x)) {
        if (ci->lowered) MarkVarFlow(ci->lowered, wr, usage);
        return;
    }
    if (auto lp = Is<LoopExpr>(x)) {
        for (auto br : lp->breaks) if (br) MarkVarFlow(br->val, wr, usage);
        return;
    }
    if (auto c = Is<Call>(x)) {
        if (c->fvbody) { MarkVarFlow(c->fvbody, wr, usage); return; }
        if (c->lowered) { MarkVarFlow(c->lowered, wr, usage); return; }
        if (c->builtin == B_SELECT) {
            auto an = c->ArgNodes();
            if (an.size() >= 3) {
                MarkVarFlow(an[1], wr, usage);
                MarkVarFlow(an[2], wr, usage);
            }
            return;
        }
    }
    VarDef *rv = nullptr;
    if (auto id = Is<Ident>(x)) rv = id->vdef ? id->vdef : id->bound;
    else rv = RootVarOf(x);
    if (rv) {
        usage[rv].reads++;
        if (wr) usage[rv].writes++; else usage[rv].addrof++;
    }
}

inline void WalkUsage(Node *n, unordered_map<const VarDef *, VarUsage> &usage, set<TypeExpr *> &seen_types) {
    if (!n) return;
    auto mark = [&](Node *x, bool wr) { MarkVarFlow(x, wr, usage); };
    NodeNamedArrays(n, seen_types, [&](VarDef *v, bool) { if (v) usage[v].reads++; });
    if (auto id = Is<Ident>(n)) {
        if (id->vdef) usage[id->vdef].reads++;
        if (id->bound) usage[id->bound].reads++;
        return;
    }
    if (auto a = Is<Assign>(n)) {
        if (auto lid = Is<Ident>(a->lval)) {
            if (auto lv = lid->vdef ? lid->vdef : lid->bound) {
                usage[lv].writes++;
                if (a->op != T_ASSIGN) usage[lv].reads++;
            }
        } else {
            mark(a->lval, true);
            WalkUsage(a->lval, usage, seen_types);
        }
        if (a->lval && IsMutRefOrSlice(a->lval->exprtype)) mark(a->rhs, false);
        WalkUsage(a->rhs, usage, seen_types);
        return;
    }
    if (auto inc = Is<IncDec>(n)) {
        mark(inc->lval, true);
        if (!Is<Ident>(inc->lval)) WalkUsage(inc->lval, usage, seen_types);
        return;
    }
    if (auto u = Is<Unary>(n)) {
        if (u->op == T_BITAND && (!u->synth || u->writes)) mark(u->child, false);
        WalkUsage(u->child, usage, seen_types);
        return;
    }
    if (auto sl = Is<SliceExpr>(n)) {
        if (!sl->cmpview && sl->exprtype && !sl->exprtype->cq) mark(sl->obj, false);
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto vd = Is<VarDecl>(n)) {
        if (vd->byref) {
            for (auto d : vd->defs) if (d && IsMutRefOrSlice(d->type)) {
                for (auto in : vd->inits) mark(in, false);
                break;
            }
        } else {
            for (size_t k = 0; k < vd->defs.size() && k < vd->inits.size(); k++)
                if (vd->defs[k] && IsMutRefOrSlice(vd->defs[k]->type)) mark(vd->inits[k], false);
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto fl = Is<ForLoop>(n)) {
        if (fl->byref && (!fl->vdef || !fl->vdef->type || !fl->vdef->type->cq)) mark(fl->iter, false);
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto me = Is<MatchExpr>(n); me && !me->lowered) {
        for (auto &arm : me->arms) {
            if (arm.pat.byref || RPatHasByRef(arm.pat.rpat) ||
                (arm.binder && IsMutRefOrSlice(arm.binder->type))) {
                mark(me->scrutinee, false);
                break;
            }
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto sl = Is<StructLit>(n)) {
        const vector<TypeExpr *> *ftypes = nullptr;
        if (sl->sinst) ftypes = &sl->sinst->ftypes;
        else if (sl->einst && sl->variant && sl->einst->en)
            ftypes = &sl->einst->vftypes[sl->einst->en->VariantIndex(sl->variant)];
        if (ftypes) {
            for (size_t k = 0; k < sl->inits.size() && k < sl->fieldindices.size(); k++) {
                int fi = sl->fieldindices[k];
                if (fi >= 0 && fi < (int)ftypes->size() && IsMutRefOrSlice((*ftypes)[fi]))
                    mark(sl->inits[k].val, false);
            }
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto su = Is<StructUpdate>(n); su && !su->lowered) {
        if (su->exprtype && su->exprtype->kind == TY_STRUCT && su->exprtype->struc && su->exprtype->struc->inst) {
            auto *si = su->exprtype->struc->inst;
            for (auto &in : su->inits)
                for (size_t fi = 0; fi < si->st->fields.size() && fi < si->ftypes.size(); fi++)
                    if (si->st->fields[fi].name == in.name && IsMutRefOrSlice(si->ftypes[fi]))
                        mark(in.val, false);
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto al = Is<ArrayLit>(n)) {
        if (al->exprtype && al->exprtype->kind == TY_ARRAY && al->exprtype->arr &&
            IsMutRefOrSlice(al->exprtype->arr->sub)) {
            if (al->fillval) mark(al->fillval, false);
            for (auto e : al->elems) mark(e, false);
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto r = Is<Return>(n)) {
        if (r->targetspec) {
            for (size_t k = 0; k < r->vals.size() && k < r->targetspec->rets.size(); k++)
                if (IsMutRefOrSlice(r->targetspec->rets[k])) mark(r->vals[k], false);
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto y = Is<Yield>(n)) {
        if (y->val && IsMutRefOrSlice(y->val->exprtype)) mark(y->val, false);
        for (auto &k : y->kept) if (k.var) {
            usage[k.var].reads++;
            if (k.load) usage[k.var].writes++;
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    if (auto c = Is<Call>(n)) {
        auto an = c->ArgNodes();
        if (c->builtin >= 0) {
            auto fl = BuiltinByKind(c->builtin).flags;
            if ((fl & BF_WRITE) && !an.empty()) mark(c->FirstArg(), true);
            if ((fl & BF_OUTARG) && an.size() >= 2) mark(an[1], true);
            if (c->builtin == B_CT_CSWAP) {
                if (an.size() >= 2) mark(an[1], true);
                if (an.size() >= 3) mark(an[2], true);
            }
            if (c->builtin == B_MOVE_FROM && an.size() >= 2) mark(an[1], true);
            if ((c->builtin == B_TAKE || c->builtin == B_REPLACE || c->builtin == B_RESUME ||
                 c->builtin == B_RAW_SLICE || c->builtin == B_RAW_SLICE_MUT) && !an.empty()) mark(an[0], true);
            if (!an.empty() && an[0] && an[0]->exprtype) {
                const TypeExpr *a0t = an[0]->exprtype;
                if (a0t->kind == TY_REF && a0t->ref && a0t->ref->sub) a0t = a0t->ref->sub;
                if (a0t->kind == TY_ARRAY && a0t->arr && IsMutRefOrSlice(a0t->arr->sub)) {
                    if ((c->builtin == B_PUSH || c->builtin == B_ALLOC_INDEX || c->builtin == B_ALLOC_REF) && an.size() >= 2)
                        mark(an[1], false);
                    if (c->builtin == B_RESIZE && an.size() >= 3) mark(an[2], false);
                }
                if (c->builtin == B_REPLACE && an.size() >= 2 && IsMutRefOrSlice(an[0]->exprtype))
                    mark(an[1], false);
                if (c->builtin == B_RESUME && an.size() >= 2 && a0t->kind == TY_STRUCT &&
                    a0t->struc && a0t->struc->st && a0t->struc->st->coro &&
                    IsMutRefOrSlice(a0t->struc->st->coro->resumetype))
                    mark(an[1], false);
            }
        }
        auto mark_mut_args = [&](const vector<VarDef *> &params) {
            for (size_t k = 0; k < params.size() && k < an.size(); k++)
                if (params[k] && IsMutRefOrSlice(params[k]->type)) mark(an[k], false);
        };
        if (c->spec) mark_mut_args(c->spec->params);
        if (!c->fvparams.empty()) {
            for (size_t k = 0; k < c->fvparams.size() && k < an.size(); k++)
                if (c->fvparams[k] && IsMutRefOrSlice(c->fvparams[k]->type)) mark(an[k], false);
        }
        for (auto dsp : c->dispatch) if (dsp) mark_mut_args(dsp->params);
        for (auto &fs : c->fmtspecs) {
            if (fs.second && fs.second->params.size() >= 2 && IsMutRefOrSlice(fs.second->params[1]->type))
                for (auto a : an) mark(a, false);
        }
        if (c->callee && c->callee->exprtype && c->callee->exprtype->kind == TY_FN && c->callee->exprtype->fn) {
            auto &ptypes = c->callee->exprtype->fn->args;
            for (size_t k = 0; k < ptypes.size() && k < an.size(); k++)
                if (IsMutRefOrSlice(ptypes[k])) mark(an[k], false);
        }
        RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
        return;
    }
    RunChildren(n, [&](Node *ch) { WalkUsage(ch, usage, seen_types); });
}

inline void CollectLexicalNames(Node *n, unordered_set<string> &names) {
    if (!n) return;
    if (auto id = Is<Ident>(n)) { names.insert(string(id->name)); return; }
    if (auto fd = Is<FnDecl>(n); fd && fd->sf) {
        for (auto r : fd->sf->requires_) CollectLexicalNames(r, names);
        for (auto e : fd->sf->ensures_) CollectLexicalNames(e, names);
        for (auto cr : fd->sf->const_requires) CollectLexicalNames(cr, names);
        CollectLexicalNames(fd->sf->body, names);
        return;
    }
    n->Children([&](Node *ch) { CollectLexicalNames(ch, names); });
}

// Collect lexical names exempted from U1/U2 (contracts, ConstIf/ConstFor arms, uncalled nested fns)
// and real plain user VarDecl locations (excluding destructuring `pat` & compiler-lowered VarDecls).
inline void ScanParsedFn(const SFunction *sf, unordered_set<string> &exempt,
                         set<tuple<int, int, int>> &plain_vds) {
    if (!sf) return;
    function<void(const SFunction *, bool)> scan_sf = [&](const SFunction *cur, bool record_vds) {
        for (auto r : cur->requires_) CollectLexicalNames(r, exempt);
        for (auto e : cur->ensures_) CollectLexicalNames(e, exempt);
        for (auto cr : cur->const_requires) CollectLexicalNames(cr, exempt);
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (Is<ConstIf>(n) || Is<ConstFor>(n)) { CollectLexicalNames(n, exempt); return; }
            if (auto fd = Is<FnDecl>(n); fd && fd->sf) {
                if (fd->sf->specs.empty()) CollectLexicalNames(fd, exempt);
                else scan_sf(fd->sf, false);
                return;
            }
            if (record_vds) {
                if (auto vd = Is<VarDecl>(n); vd && !vd->pat && !vd->isglobal && !vd->results &&
                    !vd->synthetic_header && !vd->inline_arg && vd->coroparam < 0 && vd->line.line > 0)
                    plain_vds.insert({ vd->line.fileidx, vd->line.line, vd->line.col });
            }
            n->Children(walk);
        };
        walk(cur->body);
    };
    scan_sf(sf, true);
}

inline bool IsParsedUserTerminator(Node *st, const SFunction *sf,
                                   const unordered_set<string> &user_abort_exit_keys) {
    if (!st) return false;
    if (auto r = Is<Return>(st)) return !r->implicit;
    if (auto br = Is<Break>(st)) return !br->pm_exit;
    if (Is<Continue>(st)) return true;
    if (auto c = Is<Call>(st)) {
        if (c->from_contract || c->args.size() != 1) return false;
        if (auto id = Is<Ident>(c->callee)) {
            if (id->name != "abort" && id->name != "exit") return false;
            if (user_abort_exit_keys.count(cat(sf->ns, "::", id->name)) ||
                user_abort_exit_keys.count(cat("::", id->name)))
                return false;
            return true;
        }
    }
    return false;
}

inline bool IsExemptDeadNode(Node *dead) {
    if (!dead || dead->line.line <= 0 || !dead->expansiontrace.empty()) return true;
    if (Is<FnDecl>(dead) || Is<StructDecl>(dead) || Is<EnumDecl>(dead) || Is<AliasDecl>(dead)) return true;
    if (auto r = Is<Return>(dead); r && r->implicit) return true;
    if (auto vd = Is<VarDecl>(dead); vd && (vd->synthetic_header || vd->coroparam >= 0 || vd->results)) return true;
    if (auto df = Is<Defer>(dead); df && df->linearguard) return true;
    return false;
}

inline bool IsU5Exempt(const Ast &ast, const SFunction *sf) {
    if (!sf || !sf->body || sf->isextern || sf->isexport || sf->is_top ||
        sf->isnested || sf->iscoro || sf->coro != nullptr || sf->isthread ||
        (!sf->params.empty() && sf->params[0].name == "frame#") ||
        sf->broken || sf->brokensig) return true;
    if (!sf->requires_.empty() || !sf->ensures_.empty() || !sf->const_requires.empty()) return true;
    if (sf->issimd || sf->trusted || sf->shadow_tested || Ast::IsGpuKernel(sf)) return true;
    if (sf->line.fileidx < 0 || sf->line.fileidx >= (int)ast.sources.size() ||
        IsTestPath(ast.sources[sf->line.fileidx].first)) return true;
    for (auto &nt : sf->notes) {
        if (nt.name == "cold" || nt.name == "constant_time" || nt.name == "expect" || nt.name == "boundary")
            return true;
        for (string_view p : { "z3", "spec", "law", "vopr", "verify" }) {
            if (nt.ns == p || (nt.name.size() > p.size() + 2 &&
                nt.name.compare(0, p.size(), p) == 0 && nt.name[p.size()] == ':' && nt.name[p.size() + 1] == ':'))
                return true;
        }
    }
    return CountNodes(sf->body) < 12;
}

struct FileRefCollector {
    unordered_set<int> &uf;
    unordered_set<string> &un, &ul;
    unordered_set<const TypeExpr *> &seen_ty;

    void ScanStr(string_view s) {
        for (size_t pos = 0; pos < s.size(); ) {
            size_t cc = s.find("::", pos);
            if (cc == string_view::npos) break;
            size_t st = cc;
            while (st > 0 && (isalnum((unsigned char)s[st - 1]) || s[st - 1] == '_')) st--;
            if (st < cc) un.insert(string(s.substr(st, cc - st)));
            pos = cc + 2;
        }
        for (size_t i = 0; i < s.size(); ) {
            if (isalpha((unsigned char)s[i]) || s[i] == '_') {
                size_t j = i + 1;
                while (j < s.size() && (isalnum((unsigned char)s[j]) || s[j] == '_')) j++;
                ul.insert(string(s.substr(i, j - i)));
                i = j;
            } else i++;
        }
    }
    void NoteRef(const Note &nt) {
        if (!nt.ns.empty()) un.insert(string(nt.ns));
        ScanStr(nt.name); ScanStr(nt.args); ScanStr(nt.expr_src);
    }
    void PatRef(const RPat *p) {
        if (!p) return;
        auto add_q = [&](string_view s) {
            if (s.empty()) return;
            auto sp = SplitName(s, {});
            if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
            if (!sp.leaf.empty()) ul.insert(string(sp.leaf));
        };
        add_q(p->type_name);
        add_q(p->name);
        for (auto sub : p->subs) PatRef(sub);
        for (auto &fp : p->fields) PatRef(fp.pat);
        for (auto &bf : p->bitfields) { ExprRef(bf.len_expr, true); PatRef(bf.sub); }
        for (auto &sh : p->strholes) { PatRef(sh.sub); ExprRef(sh.ext, true); PatRef(sh.range_pat); }
        TypeRef(p->variantowner);
        ExprRef(p->lo, true);
        ExprRef(p->hi, true);
    }
    void TypeRef(const TypeExpr *t) {
        if (!t || !seen_ty.insert(t).second) return;
        if (t->aliasuse) uf.insert(t->aliasuse->line.fileidx);
        if (t->kind == TY_STRUCT && t->struc) {
            if (t->struc->st) uf.insert(t->struc->st->line.fileidx);
            for (auto ga : t->struc->args) TypeRef(ga);
        } else if (t->kind == TY_ENUM && t->enu) {
            if (t->enu->en) uf.insert(t->enu->en->line.fileidx);
            for (auto ga : t->enu->args) TypeRef(ga);
        } else if (t->kind == TY_VARIANT && t->var && t->var->adt) {
            TypeRef(t->var->adt);
        } else if (t->kind == TY_INT && t->ix) {
            if (t->ix->arr) uf.insert(t->ix->arr->line.fileidx);
            else if (!t->ix->name.empty()) {
                auto sp = SplitName(t->ix->name, t->ix->ns);
                if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
                if (!sp.leaf.empty()) ul.insert(string(sp.leaf));
            }
        } else if (t->kind == TY_REF && t->ref) {
            if (t->ref->pool) uf.insert(t->ref->pool->line.fileidx);
            else if (!t->ref->poolname.empty()) {
                auto sp = SplitName(t->ref->poolname, t->ref->poolns);
                if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
                if (!sp.leaf.empty()) ul.insert(string(sp.leaf));
            }
            TypeRef(t->ref->sub);
        } else if (t->kind == TY_SLICE && t->sub) {
            TypeRef(t->sub);
        } else if (t->kind == TY_ARRAY && t->arr) {
            TypeRef(t->arr->sub);
            if (t->arr->sizeexpr) ExprRef(t->arr->sizeexpr, true);
        } else if (t->kind == TY_CONSTVAL && t->cval) {
            if (t->cval->val) ExprRef(t->cval->val, true);
            if (t->cval->valtype) TypeRef(t->cval->valtype);
        } else if (t->kind == TY_FN && t->fn) {
            for (auto p : t->fn->args) TypeRef(p);
            for (auto r : t->fn->rets) TypeRef(r);
        } else if (t->kind == TY_UNRESOLVED && t->named) {
            if (!t->named->ns.empty()) un.insert(string(t->named->ns));
            if (!t->named->name.empty()) {
                auto sp = SplitName(t->named->name, t->named->ns);
                if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
                ul.insert(string(sp.leaf));
            }
            for (auto ga : t->named->args) TypeRef(ga);
        }
    }
    void ExprRef(Node *n, bool collect_leaves) {
        if (!n) return;
        if (n->exprtype) TypeRef(n->exprtype);
        if (auto id = Is<Ident>(n)) {
            if (id->fnref) uf.insert(id->fnref->line.fileidx);
            if (id->vdef && id->vdef->isglobal) uf.insert(id->vdef->line.fileidx);
            auto sp = SplitName(id->name, id->ns);
            if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
            else if (!id->ns.empty()) un.insert(string(id->ns));
            if (collect_leaves && !sp.leaf.empty()) ul.insert(string(sp.leaf));
        } else if (auto c = Is<Call>(n)) {
            if (c->spec && c->spec->sf) uf.insert(c->spec->sf->line.fileidx);
            for (auto dsp : c->dispatch) if (dsp && dsp->sf) uf.insert(dsp->sf->line.fileidx);
            for (auto &fs : c->fmtspecs) if (fs.second && fs.second->sf) uf.insert(fs.second->sf->line.fileidx);
            for (auto ta : c->tyargs) TypeRef(ta);
            if (!c->fvbody && c->trailing) ExprRef(c->trailing, collect_leaves);
        } else if (auto d = Is<Dot>(n)) {
            if (d->einst && d->einst->en) uf.insert(d->einst->en->line.fileidx);
            if (d->enumtype) TypeRef(d->enumtype);
            if (collect_leaves && !d->name.empty()) ul.insert(string(d->name));
        } else if (auto sl = Is<StructLit>(n)) {
            if (sl->sinst && sl->sinst->st) uf.insert(sl->sinst->st->line.fileidx);
            if (sl->einst && sl->einst->en) uf.insert(sl->einst->en->line.fileidx);
            TypeRef(sl->type);
        } else if (auto su = Is<StructUpdate>(n)) {
            TypeRef(su->type);
        } else if (auto ac = Is<AsCast>(n)) {
            TypeRef(ac->type); TypeRef(ac->totype);
        } else if (auto cq = Is<ConstQuery>(n)) {
            if (cq->resolved_sf) uf.insert(cq->resolved_sf->line.fileidx);
            else {
                if (!cq->fn_ns.empty()) un.insert(string(cq->fn_ns));
                if (!cq->name.empty()) {
                    auto sp = SplitName(cq->name, cq->fn_ns);
                    if (sp.qualified && !sp.ns.empty()) un.insert(string(sp.ns));
                    if (!sp.leaf.empty()) ul.insert(string(sp.leaf));
                }
            }
            if (cq->resolved_spec && cq->resolved_spec->sf) uf.insert(cq->resolved_spec->sf->line.fileidx);
            for (auto t : cq->types) TypeRef(t);
        } else if (auto vd = Is<VarDecl>(n)) {
            TypeRef(vd->type);
            PatRef(vd->pat);
            for (auto &nt : vd->notes) NoteRef(nt);
        } else if (auto fl = Is<ForLoop>(n)) {
            TypeRef(fl->vartype); TypeRef(fl->idxtype); PatRef(fl->pat);
        } else if (auto fv = Is<FunVal>(n)) {
            for (auto &pm : fv->params) { TypeRef(pm.type); PatRef(pm.pat); }
        } else if (auto isx = Is<IsExpr>(n)) {
            PatRef(isx->pat.rpat);
            for (auto &it : isx->pat.items) {
                TypeRef(it.variantowner); ExprRef(it.lo, true); ExprRef(it.hi, true);
            }
        } else if (auto me = Is<MatchExpr>(n)) {
            if (!me->expansion_name.empty()) ScanStr(me->expansion_name);
            for (auto ea : me->expansion_args) ExprRef(ea, true);
            for (auto &arm : me->arms) {
                PatRef(arm.pat.rpat);
                for (auto &it : arm.pat.items) {
                    TypeRef(it.variantowner);
                    ExprRef(it.lo, true);
                    ExprRef(it.hi, true);
                }
            }
        }
        auto step = [&](Node *ch) { ExprRef(ch, collect_leaves); };
        if (collect_leaves) n->Children(step); else RunChildren(n, step);
    }
};

inline bool IsSafeGitRef(const string &ref) {
    if (ref.empty() || ref[0] == '-') return false;
    for (unsigned char c : ref) if (c <= 0x20 || c == 0x7f) return false;
    return true;
}

struct UnslopDiffBatchState {
    bool active = false;
    struct Entry {
        bool ok = false;
        bool has_toplevel = false;
        bool warned = false;
        unordered_map<string, vector<pair<int, int>>> ranges;
    };
    mutex mu;
    unordered_map<string, string> dir_to_top;
    unordered_map<string, Entry> by_key;
};

inline UnslopDiffBatchState &GetUnslopDiffBatch() {
    static UnslopDiffBatchState s;
    return s;
}

// Parse `git diff --unified=0 <diff_base>` changed line intervals keyed by canonical lowercased path.
// Scoped-memoized ONLY during multi-file `goose query unslop` batches (keyed by git toplevel -> 1 git diff spawn!).
inline bool LoadGitDiffRanges(const string &diff_base, const string &root_file,
                              unordered_map<string, vector<pair<int, int>>> &ranges,
                              bool &has_toplevel, bool *already_warned = nullptr) {
    has_toplevel = false;
    if (already_warned) *already_warned = false;
    auto &batch = GetUnslopDiffBatch();
    if (!IsSafeGitRef(diff_base)) {
        if (batch.active) {
            lock_guard<mutex> lk(batch.mu);
            string ck = cat(diff_base, '\0', "<unsafe>");
            auto &ent = batch.by_key[ck];
            if (already_warned) *already_warned = ent.warned;
            ent.warned = true;
        }
        return false;
    }
    string rdir = DirOf(root_file);
    string abs_rdir_lo;
    string toplevel;
    bool resolved_top = false;
    if (batch.active) {
        std::error_code dec;
        auto ap = filesystem::weakly_canonical(rdir.empty() ? filesystem::current_path(dec) : filesystem::path(rdir), dec);
        abs_rdir_lo = LowerPath(dec ? rdir : ap.string());
        lock_guard<mutex> lk(batch.mu);
        if (auto dit = batch.dir_to_top.find(abs_rdir_lo); dit != batch.dir_to_top.end()) {
            toplevel = dit->second;
            has_toplevel = !toplevel.empty();
            resolved_top = true;
            string ck = cat(diff_base, '\0', toplevel.empty() ? abs_rdir_lo : toplevel);
            if (auto it = batch.by_key.find(ck); it != batch.by_key.end()) {
                has_toplevel = it->second.has_toplevel;
                ranges = it->second.ranges;
                if (already_warned) { *already_warned = it->second.warned; it->second.warned = true; }
                return it->second.ok;
            }
        }
    }
    if (!resolved_top) {
        vector<string> top_argv = { "git" };
        if (!rdir.empty()) { top_argv.push_back("-C"); top_argv.push_back(rdir); }
        top_argv.push_back("rev-parse");
        top_argv.push_back("--show-toplevel");
        if (auto tr = RunProcess(top_argv); tr.started && tr.code == 0) {
            toplevel = tr.output;
            while (!toplevel.empty() && (toplevel.back() == '\n' || toplevel.back() == '\r')) toplevel.pop_back();
            toplevel = LowerPath(toplevel);
            while (!toplevel.empty() && toplevel.back() == '/') toplevel.pop_back();
            has_toplevel = !toplevel.empty();
        }
        if (batch.active) {
            lock_guard<mutex> lk(batch.mu);
            batch.dir_to_top[abs_rdir_lo] = toplevel;
            string ck = cat(diff_base, '\0', toplevel.empty() ? abs_rdir_lo : toplevel);
            if (auto it = batch.by_key.find(ck); it != batch.by_key.end()) {
                has_toplevel = it->second.has_toplevel;
                ranges = it->second.ranges;
                if (already_warned) { *already_warned = it->second.warned; it->second.warned = true; }
                return it->second.ok;
            }
        }
    }

    vector<string> argv = { "git" };
    if (!rdir.empty()) { argv.push_back("-C"); argv.push_back(rdir); }
    argv.insert(argv.end(), { "-c", "core.quotepath=false", "-c", "diff.noprefix=false",
                              "-c", "diff.mnemonicPrefix=false",
                              "diff", "--no-ext-diff", "--unified=0", "--no-color", diff_base, "--" });
    auto res = RunProcess(argv);
    if (!res.started || res.code != 0) {
        if (batch.active) {
            lock_guard<mutex> lk(batch.mu);
            string ck = cat(diff_base, '\0', toplevel.empty() ? abs_rdir_lo : toplevel);
            batch.by_key[ck] = UnslopDiffBatchState::Entry { false, has_toplevel, true, {} };
        }
        return false;
    }
    string cur_file;
    for (size_t pos = 0; pos < res.output.size(); ) {
        size_t nl = res.output.find('\n', pos);
        if (nl == string::npos) nl = res.output.size();
        string_view ln(res.output.data() + pos, nl - pos);
        if (!ln.empty() && ln.back() == '\r') ln.remove_suffix(1);
        pos = nl + 1;
        if (ln.rfind("diff --git ", 0) == 0 || ln == "+++ /dev/null") {
            cur_file.clear();
        } else if (ln.rfind("+++ b/", 0) == 0) {
            string rel = LowerPath(ln.substr(6));
            cur_file = toplevel.empty() ? rel : cat(toplevel, "/", rel);
        } else if (ln.rfind("@@ ", 0) == 0 && !cur_file.empty()) {
            size_t plus = ln.find('+');
            if (plus != string_view::npos) {
                int start = 0, count = 1;
                size_t p = plus + 1;
                while (p < ln.size() && isdigit((unsigned char)ln[p])) start = start * 10 + (ln[p++] - '0');
                if (p < ln.size() && ln[p] == ',') {
                    count = 0; p++;
                    while (p < ln.size() && isdigit((unsigned char)ln[p])) count = count * 10 + (ln[p++] - '0');
                }
                if (count > 0 && start > 0) ranges[cur_file].push_back({ start, start + count - 1 });
            }
        }
    }
    if (batch.active) {
        lock_guard<mutex> lk(batch.mu);
        string ck = cat(diff_base, '\0', toplevel.empty() ? abs_rdir_lo : toplevel);
        batch.by_key[ck] = UnslopDiffBatchState::Entry { true, has_toplevel, false, ranges };
    }
    return true;
}

inline bool InDiffRanges(const unordered_map<string, vector<pair<int, int>>> &ranges,
                         const string &abs_lo, const string &rel_lo, int line, bool has_toplevel) {
    auto hits = [&](const vector<pair<int, int>> &vec) {
        for (auto &[a, b] : vec) if (line >= a && line <= b) return true;
        return false;
    };
    if (auto it = ranges.find(abs_lo); it != ranges.end() && hits(it->second)) return true;
    if (auto it = ranges.find(rel_lo); it != ranges.end() && hits(it->second)) return true;
    if (!has_toplevel) {
        auto suffix_match = [](const string &a, const string &b) {
            return a.size() > b.size() && a[a.size() - b.size() - 1] == '/' &&
                   a.compare(a.size() - b.size(), b.size(), b) == 0;
        };
        for (auto &[k, vec] : ranges)
            if ((suffix_match(abs_lo, k) || suffix_match(k, rel_lo)) && hits(vec)) return true;
    }
    return false;
}

// Line-independent `fix_id` (`53A-ZEDC-HARDEN` #4): immune to line-number shifts above the finding!
inline string MakeFixId(const string &rule, const string &file, const string &fn, const string &sym, const string &salt) {
    return cat("us_", Blake3::HashHex(cat(rule, "|", file, "|", fn, "|", sym, "|", salt)).substr(0, 8));
}

inline const char *RepairSafetyName(RepairSafety s) {
    switch (s) {
        case RepairSafety::Lossless: return "lossless";
        case RepairSafety::BehaviorPreserving: return "behavior_preserving";
        default: return "advisory";
    }
}

inline bool IsSentinelReturn(const Call *c, const Purity &purity) {
    if (!c || c->rettypes.size() != 1 || !c->spec || !c->spec->sf) return false;
    if (purity.IsPure(c->spec)) return false;
    auto rt = c->rettypes[0];
    if (!rt || rt->kind != TY_INT || IsUnsigned(rt->intstorage)) return false;
    string_view nm = c->spec->sf->name;
    auto has_pfx = [&](string_view p) { return nm.size() >= p.size() && nm.substr(0, p.size()) == p; };
    return has_pfx("write_") || has_pfx("read_") || has_pfx("send_") || has_pfx("recv_") ||
           has_pfx("open_") || has_pfx("close_") || has_pfx("delete_") || has_pfx("rename_") ||
           has_pfx("mkdir_") || has_pfx("exec_") || has_pfx("stat_") ||
           (nm.size() >= 4 && nm.substr(nm.size() - 4) == "_raw");
}

inline bool IsFallibleEnumType(const TypeExpr *t) {
    if (!t || t->kind != TY_ENUM || !t->enu || !t->enu->en) return false;
    for (auto &v : t->enu->en->variants)
        if (v.name == "Ok") return true;
    return false;
}

inline bool IsFallibleReturn(const Call *c) {
    if (!c || c->rettypes.empty()) return false;
    if (c->rettypes.size() >= 2) {
        auto last = c->rettypes.back();
        if (last && (last->kind == TY_BOOL || IsFallibleEnumType(last))) return true;
    }
    if (c->rettypes.size() == 1 && IsFallibleEnumType(c->rettypes[0])) return true;
    return false;
}

inline bool IsTrapFreePureCallee(FnSpec *sp, const Purity &purity,
                                 unordered_map<FnSpec *, int> &memo) {
    if (!sp || !IsValidSpec(sp)) return false;
    if (auto it = memo.find(sp); it != memo.end()) return it->second == 2;
    memo[sp] = 1; // visiting (cycle -> false)
    if (sp->sf->isrec || sp->incycle || !purity.IsPure(sp) || purity.EffectsOf(sp) != EF_NONE) {
        memo[sp] = 3;
        return false;
    }
    for (auto p : sp->params) if (p && HasLimitedArray(p->type)) { memo[sp] = 3; return false; }
    for (auto rt : sp->rets) if (HasLimitedArray(rt)) { memo[sp] = 3; return false; }
    bool ok = true;
    ScanBodyTraps(sp->body,
                  [&](int, const char *, const Line &) { ok = false; },
                  [](const Line &) {});
    if (ok) {
        function<void(Node *)> walk = [&](Node *n) {
            if (!n || !ok) return;
            if (Is<LoopExpr>(n) || Is<While>(n)) { ok = false; return; }
            if (auto al = Is<ArrayLit>(n); al && (al->capexpr || HasLimitedArray(al->exprtype))) { ok = false; return; }
            if (auto sl = Is<StructLit>(n); sl && HasLimitedArray(sl->exprtype)) { ok = false; return; }
            if (auto vd = Is<VarDecl>(n)) {
                for (auto d : vd->defs) if (d && HasLimitedArray(d->type)) { ok = false; return; }
            }
            if (auto asg = Is<Assign>(n); asg && asg->lval && HasLimitedArray(asg->lval->exprtype)) {
                ok = false; return;
            }
            if (auto ret = Is<Return>(n)) {
                for (auto rv : ret->vals) if (rv && HasLimitedArray(rv->exprtype)) { ok = false; return; }
            }
            if (auto c = Is<Call>(n)) {
                if (c->fvbody || !c->dispatch.empty()) { ok = false; return; }
                if (c->builtin >= 0) {
                    if (!Purity::BuiltinOk(c->builtin)) {
                        ok = false; return;
                    }
                } else if (!IsTrapFreePureCallee(c->spec, purity, memo)) {
                    ok = false;
                    return;
                }
            }
            RunChildren(n, walk);
        };
        walk(sp->body);
    }
    memo[sp] = ok ? 2 : 3;
    return ok;
}

inline bool IsBareDiscardAt(const Ast &ast, int fi, int line, int col) {
    if (fi < 0 || fi >= (int)ast.sources.size() || !ast.sources[fi].second) return false;
    string_view src = *ast.sources[fi].second;
    size_t off = DiagLineColToOffset(src, line, col);
    return off < src.size() && src[off] == '_';
}

inline size_t LineStartOffset(string_view src, int line) {
    return DiagLineColToOffset(src, line, 1);
}

inline size_t NextLineStartOffset(string_view src, int line) {
    size_t pos = DiagLineColToOffset(src, line, 1);
    while (pos < src.size() && src[pos] != '\n') pos++;
    if (pos < src.size() && src[pos] == '\n') pos++;
    return pos;
}

inline bool IsIdentChar(char ch) {
    return isalnum((unsigned char)ch) || ch == '_';
}

}  // namespace unslop_detail

inline void RunUnslopStructural(Ast &ast, const Purity &purity, const UnslopConfig &cfg,
                                const unordered_map<const VarDef *, unslop_detail::VarUsage> &usage,
                                vector<UnslopFinding> &all,
                                const unordered_map<int, vector<pair<int, int>>> *diff_fi_ranges = nullptr);

// Step 42-0: Length-prefixed binary serialization for `unslop1` pre-diff/pre-budget CAS.
inline string SerializeUnslopFindings(const vector<UnslopFinding> &all) {
    string out;
    auto pu32 = [&](uint32_t v) {
        out.push_back((char)(v & 0xFF)); out.push_back((char)((v >> 8) & 0xFF));
        out.push_back((char)((v >> 16) & 0xFF)); out.push_back((char)((v >> 24) & 0xFF));
    };
    auto pstr = [&](const string &s) { pu32((uint32_t)s.size()); out.append(s); };
    out.append("US1\0", 4);
    pu32((uint32_t)all.size());
    for (auto &f : all) {
        pstr(f.rule); pstr(f.taxon); pstr(f.tier); pstr(f.proof_kind);
        pstr(f.file); pstr(f.fn); pstr(f.sym); pstr(f.msg);
        pstr(f.suggestion); pstr(f.edit_kind); pstr(f.fix_id);
        pu32((uint32_t)f.fileidx); pu32((uint32_t)f.line); pu32((uint32_t)f.col);
        pu32((uint32_t)f.end_line); pu32((uint32_t)f.impact);
        out.push_back(f.safe_edit ? 1 : 0);
        out.push_back((char)f.safety);
    }
    return out;
}

inline bool DeserializeUnslopFindings(const string &buf, vector<UnslopFinding> &all) {
    if (buf.size() < 8 || memcmp(buf.data(), "US1\0", 4) != 0) return false;
    size_t pos = 4;
    auto gu32 = [&](uint32_t &v) -> bool {
        if (pos + 4 > buf.size()) return false;
        v = (uint32_t)(uint8_t)buf[pos] | ((uint32_t)(uint8_t)buf[pos + 1] << 8) |
            ((uint32_t)(uint8_t)buf[pos + 2] << 16) | ((uint32_t)(uint8_t)buf[pos + 3] << 24);
        pos += 4;
        return true;
    };
    auto gstr = [&](string &s) -> bool {
        uint32_t n = 0;
        if (!gu32(n) || pos + n > buf.size()) return false;
        s.assign(buf.data() + pos, n);
        pos += n;
        return true;
    };
    uint32_t cnt = 0;
    if (!gu32(cnt) || cnt > 200000u) return false;
    all.clear();
    all.reserve(cnt);
    for (uint32_t i = 0; i < cnt; i++) {
        UnslopFinding f;
        uint32_t u0 = 0, u1 = 0, u2 = 0, u3 = 0, u4 = 0;
        if (!gstr(f.rule) || !gstr(f.taxon) || !gstr(f.tier) || !gstr(f.proof_kind) ||
            !gstr(f.file) || !gstr(f.fn) || !gstr(f.sym) || !gstr(f.msg) ||
            !gstr(f.suggestion) || !gstr(f.edit_kind) || !gstr(f.fix_id) ||
            !gu32(u0) || !gu32(u1) || !gu32(u2) || !gu32(u3) || !gu32(u4) ||
            pos >= buf.size()) return false;
        f.fileidx = (int)u0; f.line = (int)u1; f.col = (int)u2;
        f.end_line = (int)u3; f.impact = (int)u4;
        f.safe_edit = (buf[pos++] != 0);
        if (pos >= buf.size()) return false;
        uint8_t sb = (uint8_t)buf[pos++];
        f.safety = sb <= 2 ? (RepairSafety)sb : RepairSafety::Advisory;
        all.push_back(std::move(f));
    }
    return pos == buf.size();
}

inline void HashCommentStrippedSource(Blake3 &kh, const string &src) {
    string norm;
    norm.reserve(src.size());
    size_t i = 0, n = src.size();
    while (i < n) {
        char ch = src[i];
        // Raw triple-quoted string `"""..."""`
        if (ch == '"' && i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"') {
            norm.append("\"\"\"");
            i += 3;
            while (i < n) {
                if (src[i] == '"' && i + 2 < n && src[i + 1] == '"' && src[i + 2] == '"') {
                    norm.append("\"\"\"");
                    i += 3;
                    break;
                }
                norm.push_back(src[i++]);
            }
            continue;
        }
        // Quoted string `"..."` or char literal `'...'`
        if (ch == '"' || ch == '\'') {
            char q = ch;
            norm.push_back(src[i++]);
            while (i < n) {
                char c2 = src[i++];
                norm.push_back(c2);
                if (c2 == '\\' && i < n) norm.push_back(src[i++]);
                else if (c2 == q || c2 == '\n') break;
            }
            continue;
        }
        // Line comment `//...`: trim trailing horizontal whitespace before `//`, keep `\n`.
        if (ch == '/' && i + 1 < n && src[i + 1] == '/') {
            while (!norm.empty() && (norm.back() == ' ' || norm.back() == '\t' || norm.back() == '\r'))
                norm.pop_back();
            while (i < n && src[i] != '\n') i++;
            continue;
        }
        // Nested block comment `/* ... */`: preserve `\n`, replace other bytes with `' '` so columns stay exact.
        if (ch == '/' && i + 1 < n && src[i + 1] == '*') {
            int depth = 1;
            norm.append("  ");
            i += 2;
            while (i < n && depth > 0) {
                if (src[i] == '/' && i + 1 < n && src[i + 1] == '*') {
                    depth++; norm.append("  "); i += 2;
                } else if (src[i] == '*' && i + 1 < n && src[i + 1] == '/') {
                    depth--; norm.append("  "); i += 2;
                } else if (src[i] == '\n') {
                    norm.push_back('\n'); i++;
                } else {
                    norm.push_back(' '); i++;
                }
            }
            continue;
        }
        if (ch == '\n') {
            while (!norm.empty() && (norm.back() == ' ' || norm.back() == '\t' || norm.back() == '\r'))
                norm.pop_back();
            norm.push_back('\n');
            i++;
            continue;
        }
        norm.push_back(src[i++]);
    }
    kh.Update(cat(norm.size(), ":"));
    kh.Update(norm);
}

inline string ComputeUnslopCasKey(const Ast &ast, const UnslopConfig &cfg, const string &cwd_lo, bool library) {
    Blake3 kh;
    kh.Update("unslop1\nv7\n");
    kh.Update(CompilerSemHash()); kh.UpdateByte(0);
    kh.Update(cfg.level); kh.UpdateByte(0);
    kh.Update(cfg.fn_pat); kh.UpdateByte(0);
#ifdef GOOSE_Z3
    kh.UpdateByte('1');
#else
    kh.UpdateByte('0');
#endif
    kh.Update(cat("|", library ? 1 : 0, "|", ast.target.os, "|", ast.target.arch, "|", ast.target.ptr_bits, "|",
                  ast.target.host_os, "|", ast.target.host_arch, "|",
                  ast.target.debug ? 1 : 0, "|", ast.target.release ? 1 : 0, "|", ast.target.mode, "\n"));
    for (size_t fi = 0; fi < ast.sources.size(); fi++) {
        bool is_std = ast.StdlibFile((int)fi);
        string norm_path = is_std
            ? cat("stdlib/", filesystem::path(ast.sources[fi].first).filename().generic_string())
            : unslop_detail::RelFilePath(cwd_lo, ast.sources[fi].first);
        kh.Update(cat(fi, ":", norm_path, ":", is_std ? 1 : 0, ":",
                      ast.runsites.count((int)fi) > 0 ? 1 : 0, ":"));
        if (ast.sources[fi].second) HashCommentStrippedSource(kh, *ast.sources[fi].second);
        kh.UpdateByte('\n');
    }
    return cas::KeyHex("unslop1", kh.Hex());
}

inline void FinalizeUnslopReport(const UnslopConfig &cfg, vector<UnslopFinding> &all, UnslopReport &rep,
                                 const unordered_map<string, vector<pair<int, int>>> *preloaded_ranges = nullptr,
                                 bool preloaded_ok = false, bool preloaded_has_toplevel = false,
                                 bool preloaded_already_warned = false) {
    using namespace unslop_detail;
    auto abs_file_lo = [](const string &rf) -> string {
        std::error_code ec;
        auto ap = filesystem::weakly_canonical(filesystem::path(rf), ec);
        return LowerPath(ec ? rf : ap.string());
    };
    // 5. Optional `--diff-base=<git_ref>` hunk filter (reuses preloaded ranges when already fetched).
    if (!cfg.diff_base.empty()) {
        unordered_map<string, vector<pair<int, int>>> local_ranges;
        bool has_toplevel = preloaded_has_toplevel;
        bool already_warned = preloaded_already_warned;
        bool ok = preloaded_ranges ? preloaded_ok
                                   : LoadGitDiffRanges(cfg.diff_base, rep.root_file, local_ranges, has_toplevel, &already_warned);
        const auto &ranges = preloaded_ranges ? *preloaded_ranges : local_ranges;
        if (ok) {
            vector<UnslopFinding> filtered;
            for (auto &f : all)
                if (InDiffRanges(ranges, abs_file_lo(f.file), LowerPath(f.file), f.line, has_toplevel))
                    filtered.push_back(std::move(f));
            all = std::move(filtered);
        } else {
            if (!already_warned) {
                fprintf(stderr, "warning: --diff-base=%s: invalid git ref or git diff failed; 0 findings emitted\n",
                        cfg.diff_base.c_str());
            }
            all.clear();
        }
    }

    // 6. Deterministic sort + budget/per-file capping (0 = unlimited).
    sort(all.begin(), all.end(), [](const UnslopFinding &a, const UnslopFinding &b) {
        if (a.impact != b.impact) return a.impact > b.impact;
        return tie(a.file, a.line, a.col, a.rule, a.fix_id) < tie(b.file, b.line, b.col, b.rule, b.fix_id);
    });
    rep.total = (int)all.size();
    rep.proven = 0;
    for (auto &f : all)
        if (f.tier == "proven_lossless") rep.proven++;
    int budget = cfg.budget >= 0 ? cfg.budget : (cfg.is_query ? 15 : 0);
    int per_file = cfg.per_file_cap >= 0 ? cfg.per_file_cap : (cfg.budget == 0 ? 0 : (cfg.is_query ? 10 : 0));
    unordered_map<string, int> file_cnt;
    for (auto &f : all) {
        if (per_file > 0 && file_cnt[f.file] >= per_file) { rep.truncated = true; continue; }
        if (budget > 0 && (int)rep.findings.size() >= budget) { rep.truncated = true; break; }
        file_cnt[f.file]++;
        rep.findings.push_back(std::move(f));
    }
}

void FinalizeUnslopFindings(const UnslopConfig &cfg, vector<UnslopFinding> &all, UnslopReport &rep) {
    FinalizeUnslopReport(cfg, all, rep);
}

void BeginUnslopDiffBatch() {
    auto &b = unslop_detail::GetUnslopDiffBatch();
    lock_guard<mutex> lk(b.mu);
    b.dir_to_top.clear();
    b.by_key.clear();
    b.active = true;
}

void EndUnslopDiffBatch() {
    auto &b = unslop_detail::GetUnslopDiffBatch();
    lock_guard<mutex> lk(b.mu);
    b.active = false;
    b.dir_to_top.clear();
    b.by_key.clear();
}

bool TryUnslopCasPreTc(const Ast &ast, const UnslopConfig &cfg, UnslopReport &rep, bool library) {
    using namespace unslop_detail;
    if (!cas::Z3CacheEnabled() || ast.sources.empty()) return false;
    string cwd_lo = CurrentCwdLo();
    string key = ComputeUnslopCasKey(ast, cfg, cwd_lo, library);
    string cached_blob;
    vector<UnslopFinding> all;
    if (!cas::Get(key, cached_blob, "dat") || !DeserializeUnslopFindings(cached_blob, all)) return false;
    rep = UnslopReport {};
    rep.root_file = RelFilePath(cwd_lo, ast.sources[0].first);
    FinalizeUnslopReport(cfg, all, rep);
    return true;
}

UnslopReport RunUnslopPreOpt(Ast &ast, const Purity &purity, const UnslopConfig &cfg, bool library) {
    using namespace unslop_detail;
    UnslopReport rep;
    bool want_advisory = (!cfg.level.empty() && cfg.level != "proven");
    unordered_map<FnSpec *, int> trap_free_memo;
    string cwd_lo = CurrentCwdLo();
    auto rel_file = [&](int fi) -> string { return RelFilePath(cwd_lo, ast.sources[fi].first); };
    if (!ast.sources.empty()) rep.root_file = rel_file(0);

    // Step 42-0 / 43-0: Pre-diff / pre-budget `unslop1` v3 semantic CAS + `--diff-base` pre-filter!
    vector<UnslopFinding> all;
    string unslop_cas_key;
    bool unslop_cas_hit = false;
    if (cas::Z3CacheEnabled()) {
        unslop_cas_key = ComputeUnslopCasKey(ast, cfg, cwd_lo, library);
        string cached_blob;
        if (cas::Get(unslop_cas_key, cached_blob, "dat") && DeserializeUnslopFindings(cached_blob, all)) {
            unslop_cas_hit = true;
        }
    }

    unordered_map<string, vector<pair<int, int>>> diff_ranges_map;
    bool diff_attempted = false, diff_preloaded = false, diff_ok = false, diff_has_toplevel = false, diff_already_warned = false;
    unordered_map<int, vector<pair<int, int>>> diff_fi_ranges;
    bool diff_empty_skip = false;
    auto span_in_diff = [&](int fi, int lo, int hi) -> bool {
        if (!diff_preloaded) return true;
        auto it = diff_fi_ranges.find(fi);
        if (it == diff_fi_ranges.end() || it->second.empty()) return false;
        if (hi < lo) return true;  // conservative if end.line missing
        for (auto &[a, b] : it->second)
            if (a <= hi && lo <= b) return true;
        return false;
    };
    if (!unslop_cas_hit && !cfg.diff_base.empty()) {
        diff_attempted = true;
        diff_ok = LoadGitDiffRanges(cfg.diff_base, rep.root_file, diff_ranges_map, diff_has_toplevel, &diff_already_warned);
        if (diff_ok) {
            diff_preloaded = true;
            if (diff_ranges_map.empty()) {
                diff_empty_skip = true;
            } else {
                auto abs_file_lo = [](const string &rf) -> string {
                    std::error_code ec;
                    auto ap = filesystem::weakly_canonical(filesystem::path(rf), ec);
                    return LowerPath(ec ? rf : ap.string());
                };
                bool any_file_changed = false;
                for (int fi = 0; fi < (int)ast.sources.size(); fi++) {
                    string rf = rel_file(fi), af = abs_file_lo(rf), lf = LowerPath(rf);
                    auto add_r = [&](const vector<pair<int, int>> &rv) {
                        auto &dst = diff_fi_ranges[fi];
                        dst.insert(dst.end(), rv.begin(), rv.end());
                        any_file_changed = true;
                    };
                    if (auto it = diff_ranges_map.find(af); it != diff_ranges_map.end()) add_r(it->second);
                    else if (auto it2 = diff_ranges_map.find(lf); it2 != diff_ranges_map.end()) add_r(it2->second);
                    else if (!diff_has_toplevel) {
                        for (auto &[k, v] : diff_ranges_map) {
                            if (af.size() > k.size() && af[af.size() - k.size() - 1] == '/' &&
                                af.compare(af.size() - k.size(), k.size(), k) == 0) {
                                add_r(v); break;
                            }
                        }
                    }
                }
                if (!any_file_changed) diff_empty_skip = true;
            }
        } else {
            // Invalid git ref / outside git repo: skip analysis & let FinalizeUnslopReport emit warning + 0 findings.
            diff_empty_skip = true;
        }
    }

    if (!unslop_cas_hit && !diff_empty_skip) {
    // 1. Walk variable usage across ALL valid specializations (including stdlib generics
    // that inline user closures like `json::each_member_decoded`) so captured-var writes
    // are never missed by U1/U2, while pre-filtering `specs_by_sf` for the findings loop.
    unordered_map<const SFunction *, vector<FnSpec *>> specs_by_sf;
    unordered_map<const VarDef *, VarUsage> usage;
    set<TypeExpr *> seen_types;
    for (auto sp : ast.fnspecs) {
        if (!IsValidSpec(sp)) continue;
        WalkUsage(sp->body, usage, seen_types);
        if (sp->body->tail && sp->rets.size() == 1 && IsMutRefOrSlice(sp->rets[0]))
            MarkVarFlow(sp->body->tail, false, usage);
        bool explicit_ns = FnPatTargetsNs(cfg.fn_pat, sp->sf->ns);
        if (!explicit_ns && SkipFile(ast, sp->sf->line.fileidx)) continue;
        if (explicit_ns && ast.runsites.count(sp->sf->line.fileidx) > 0) continue;
        specs_by_sf[sp->sf].push_back(sp);
    }
    for (auto g : ast.globals) if (g) for (auto in : g->inits) WalkUsage(in, usage, seen_types);

    // Record any user-defined `abort`/`exit` fns so U3 never mistakes them for builtin terminators.
    unordered_set<string> user_abort_exit;
    for (auto sf : ast.functions)
        if (sf && (sf->name == "abort" || sf->name == "exit"))
            user_abort_exit.insert(cat(sf->ns, "::", sf->name));

    ast_hash::AstSemanticHasher on_demand_hasher(ast);
    auto fn_hash_of = [&](const SFunction *sf) -> string {
        if (auto hi = ast.pre_opt_fn_hashes.find(sf); hi != ast.pre_opt_fn_hashes.end() && !hi->second.empty())
            return hi->second;
        return on_demand_hasher.HashFunction(sf);
    };
    auto add_finding_t = [&](const char *rule, const char *taxon, const char *tier, const char *proof_kind,
                             int fi, int line, int col, int end_line, const string &fn, const string &sym,
                             string msg, string suggestion, const char *edit_kind,
                             int impact, const string &salt, bool safe_edit = true) {
        UnslopFinding f;
        f.rule = rule; f.taxon = taxon; f.tier = tier; f.proof_kind = proof_kind;
        f.file = rel_file(fi); f.fileidx = fi; f.line = line; f.col = col; f.end_line = end_line;
        f.fn = fn; f.sym = sym; f.msg = std::move(msg); f.suggestion = std::move(suggestion);
        f.edit_kind = edit_kind; f.impact = impact; f.safe_edit = safe_edit;
        f.safety = (string_view(tier) == "proven_lossless")
            ? RepairSafety::Lossless
            : ((string_view(rule) == "U11" && safe_edit) ? RepairSafety::BehaviorPreserving : RepairSafety::Advisory);
        f.fix_id = MakeFixId(f.rule, f.file, f.fn, f.sym, salt);
        all.push_back(std::move(f));
    };
    auto add_finding = [&](const char *rule, const char *taxon, const char *proof_kind,
                           int fi, int line, int col, int end_line, const string &fn,
                           string msg, string suggestion, const char *edit_kind,
                           int impact, const string &salt, const string &sym = "", bool safe_edit = true) {
        add_finding_t(rule, taxon, "proven_lossless", proof_kind, fi, line, col, end_line,
                      fn, sym, std::move(msg), std::move(suggestion), edit_kind, impact, salt, safe_edit);
    };

    for (auto &[sf, specs] : specs_by_sf) {
        if (specs.empty() || !FnPatMatches(cfg.fn_pat, string(sf->name), string(sf->qname))) continue;
        if (diff_preloaded && !span_in_diff(sf->line.fileidx, sf->line.line, sf->end.line)) continue;
        unordered_set<string> exempt_names;
        set<tuple<int, int, int>> plain_vds;
        ScanParsedFn(sf, exempt_names, plain_vds);
        string fn_hash_cached;
        auto get_fn_hash = [&]() -> const string & {
            if (fn_hash_cached.empty()) fn_hash_cached = fn_hash_of(sf);
            return fn_hash_cached;
        };
        bool sf_explicit_ns = FnPatTargetsNs(cfg.fn_pat, sf->ns);
        auto skip_node_file = [&](int fi) -> bool {
            if (fi < 0 || fi >= (int)ast.sources.size() || ast.runsites.count(fi) > 0) return true;
            return !sf_explicit_ns && SkipFile(ast, fi);
        };

        struct U1Agg { int seen = 0, fi = -1, ln = 0, col = 0; bool ok = true, any_r = false; string name; };
        struct U2Agg { int seen = 0, fi = -1, ln = 0, col = 0, end_ln = 0; bool unused = true, pure = true, multi = false; string name; };
        struct U2DiscAgg { int seen = 0, fi = -1, ln = 0, col = 0, end_ln = 0; bool pure_call = true, fallible = false, sentinel = false; string callee; };
        struct U3Agg { int cnt = 0, fi = -1, ln = 0, col = 0, end_ln = 0; bool safe_edit = true; };
        map<tuple<int, int, int>, U1Agg> u1_map;
        map<tuple<int, int, int, int>, U2Agg> u2_map;
        map<tuple<int, int, int>, U2DiscAgg> u2d_map;
        map<tuple<int, int, int>, U3Agg> u3_map;

        for (auto sp : specs) {
            function<void(Node *)> walk_spec = [&](Node *n) {
                if (!n) return;
                if (auto vd = Is<VarDecl>(n)) {
                    int fi = vd->line.fileidx;
                    if (!vd->isglobal && !vd->results && !vd->synthetic_header && !vd->inline_arg &&
                        vd->coroparam < 0 && !skip_node_file(fi) && vd->line.line > 0 && !vd->defs.empty() &&
                        plain_vds.count({ fi, vd->line.line, vd->line.col })) {
                        bool pure_in = true;
                        for (auto in : vd->inits) if (!IsPureInitExpr(in)) pure_in = false;
                        for (auto d : vd->defs) if (d && HasLimitedArray(d->type)) pure_in = false;
                        bool is_multi = vd->defs.size() > 1;
                        for (int di = 0; di < (int)vd->defs.size(); di++) {
                            auto d = vd->defs[di];
                            unordered_set<const TypeExpr *> lseen;
                            if (!d || d->isparam || d->isglobal || d->resulttemp || d->istemp ||
                                d->componentowner || d->linear || TypeHoldsLinear(d->type, lseen) ||
                                (!d->name.empty() && d->name[0] == '_') || exempt_names.count(string(d->name)))
                                continue;
                            auto &u = usage[d];
                            bool un = (u.reads == 0 && u.writes == 0 && u.addrof == 0 && !d->refwrite);
                            auto &ag = u2_map[{ fi, vd->line.line, vd->line.col, di }];
                            ag.seen++; ag.fi = fi; ag.ln = vd->line.line; ag.col = vd->line.col;
                            if (vd->end.line > ag.end_ln) ag.end_ln = vd->end.line;
                            ag.name = string(d->name); ag.multi = ag.multi || is_multi;
                            if (!un) ag.unused = false;
                            if (!pure_in) ag.pure = false;
                        }
                        // `53A-ZEDC-HARDEN` #4: cover BOTH single-binding `let _ = f()` AND multi-return
                        // `let/var v, _ = f()` (111 live repo sites where trailing error/bool status is discarded!).
                        if (!vd->defs.empty() && vd->defs.back() && vd->defs.back()->name == "_" &&
                            vd->inits.size() == 1) {
                            unordered_set<const TypeExpr *> lseen;
                            auto d_last = vd->defs.back();
                            bool single_blank = !vd->isvar && (vd->defs.size() == 1);
                            if (!d_last->linear && !TypeHoldsLinear(d_last->type, lseen)) {
                                if (auto cl = Is<Call>(vd->inits[0]); cl && cl->builtin < 0 && cl->spec &&
                                    !cl->fvbody && cl->dispatch.empty()) {
                                    bool args_pure = single_blank && !cl->lowered && !cl->trailing &&
                                                     (!cl->defaultinit || IsPureInitExpr(cl->defaultinit));
                                    if (args_pure) {
                                        for (auto a : cl->ArgNodes()) if (!IsPureInitExpr(a)) { args_pure = false; break; }
                                    }
                                    bool bare = single_blank && IsBareDiscardAt(ast, fi, vd->line.line, vd->line.col);
                                    bool ok_pure = bare && args_pure &&
                                                   IsTrapFreePureCallee(cl->spec, purity, trap_free_memo);
                                    bool non_test = want_advisory && !IsTestPath(ast.sources[fi].first, true);
                                    bool ok_fallible = non_test && IsFallibleReturn(cl);
                                    bool ok_sentinel = non_test && single_blank && !ok_fallible && IsSentinelReturn(cl, purity);
                                    auto &dg = u2d_map[{ fi, vd->line.line, vd->line.col }];
                                    dg.seen++; dg.fi = fi; dg.ln = vd->line.line; dg.col = vd->line.col;
                                    if (vd->end.line > dg.end_ln) dg.end_ln = vd->end.line;
                                    if (dg.callee.empty() && cl->spec->sf) dg.callee = string(cl->spec->sf->qname);
                                    if (!ok_pure) dg.pure_call = false;
                                    if (ok_fallible) dg.fallible = true;
                                    if (ok_sentinel) dg.sentinel = true;
                                }
                            }
                        }
                        if (vd->isvar && !vd->byref && !vd->reusable && !vd->inits.empty() &&
                            !IsEmptyArrayLitInit(vd)) {
                            bool ok = true, any_r = false;
                            for (auto d : vd->defs) {
                                if (!d || d->isparam || d->isglobal || d->resulttemp || d->istemp ||
                                    d->componentowner || d->coroslot >= 0 || d->coroparam >= 0 ||
                                    (!d->name.empty() && d->name[0] == '_') || exempt_names.count(string(d->name))) {
                                    ok = false; break;
                                }
                                auto &u = usage[d];
                                if (u.writes > 0 || u.addrof > 0 || d->refwrite != nullptr) { ok = false; break; }
                                if (u.reads > 0) any_r = true;
                            }
                            auto &ag = u1_map[{ fi, vd->line.line, vd->line.col }];
                            ag.seen++; ag.fi = fi; ag.ln = vd->line.line; ag.col = vd->line.col;
                            ag.name = string(vd->defs[0]->name);
                            if (!ok) ag.ok = false;
                            if (any_r) ag.any_r = true;
                        }
                    }
                }
                RunChildren(n, walk_spec);
            };
            walk_spec(sp->body);
        }

        // U3 scans preserved parsed `sf->body` (TypeCheck truncates dead suffixes from `sp->body`).
        if (sf->body && !sf->broken && !sf->brokensig) {
            function<void(Node *)> walk_u3 = [&](Node *n) {
                if (!n) return;
                if (auto ie = Is<IfExpr>(n); ie && ie->contract != 0) return;
                if (Is<ConstIf>(n) || Is<ConstFor>(n)) return;
                if (auto b = Is<Block>(n); b && b->line.line > 0 && b->brokenat < 0 &&
                    !b->expansionboundary && !skip_node_file(b->line.fileidx)) {
                    for (size_t i = 0; i < b->stmts.size(); i++) {
                        if (!IsParsedUserTerminator(b->stmts[i], sf, user_abort_exit)) continue;
                        Node *first_dead = nullptr;
                        int dead_cnt = 0, end_ln = 0;
                        bool saw_exempt_after = false, interleaved_exempt = false, all_have_end = true;
                        auto note_dead = [&](Node *dn) {
                            if (IsExemptDeadNode(dn)) {
                                if (first_dead) {
                                    saw_exempt_after = true;
                                    if (dn->line.line > 0 && dn->line.line <= end_ln) interleaved_exempt = true;
                                }
                                return;
                            }
                            if (saw_exempt_after) interleaved_exempt = true;
                            if (!first_dead) first_dead = dn;
                            dead_cnt++;
                            if (dn->end.line > 0) end_ln = max(end_ln, dn->end.line);
                            else { end_ln = max(end_ln, dn->line.line); all_have_end = false; }
                        };
                        for (size_t j = i + 1; j < b->stmts.size(); j++) note_dead(b->stmts[j]);
                        if (b->tail) note_dead(b->tail);
                        if (first_dead && !skip_node_file(first_dead->line.fileidx)) {
                            auto &ag = u3_map[{ first_dead->line.fileidx, first_dead->line.line, first_dead->line.col }];
                            ag.cnt = max(ag.cnt, dead_cnt);
                            ag.fi = first_dead->line.fileidx; ag.ln = first_dead->line.line;
                            ag.col = first_dead->line.col; ag.end_ln = max(ag.end_ln, end_ln);
                            if (interleaved_exempt || !all_have_end) ag.safe_edit = false;
                        }
                        break;
                    }
                }
                n->Children(walk_u3);
            };
            walk_u3(sf->body);
        }

        int nspecs = (int)specs.size();
        string qn(sf->qname);
        for (auto &[k, ag] : u1_map) {
            if (ag.seen == nspecs && ag.ok && ag.any_r)
                add_finding("U1", "S4", "ast_def_use", ag.fi, ag.ln, ag.col, ag.ln, qn,
                            cat("var '", ag.name, "' is never written or mutably borrowed"),
                            cat("change 'var ", ag.name, "' to 'let ", ag.name, "'"),
                            "replace_kw", 1, get_fn_hash(), ag.name);
        }
        for (auto &[k, ag] : u2_map) {
            if (ag.seen == nspecs && ag.unused) {
                bool can_del = ag.pure && !ag.multi;
                string sug = ag.multi
                    ? cat("replace unused binding '", ag.name, "' with '_'")
                    : (ag.pure ? cat("delete unused local '", ag.name, "'")
                               : "discard side-effecting init with 'let _ = ...'");
                int eln = ag.end_ln >= ag.ln ? ag.end_ln : ag.ln;
                add_finding("U2", "S4", "ast_def_use", ag.fi, ag.ln, ag.col, eln, qn,
                            cat("local '", ag.name, "' is never read or written"),
                            std::move(sug), can_del ? "delete_stmt" : "replace_kw", 2,
                            cat(get_fn_hash(), "|", ag.name), ag.name, ag.end_ln >= ag.ln);
            }
        }
        for (auto &[k, dg] : u2d_map) {
            if (dg.seen == nspecs && dg.pure_call) {
                int eln = dg.end_ln >= dg.ln ? dg.end_ln : dg.ln;
                add_finding("U2-Discard", "S4", "purity_trap_free", dg.fi, dg.ln, dg.col, eln, qn,
                            cat("discarded pure trap-free call '", dg.callee, "(...)' has zero observable effect"),
                            cat("delete redundant '_ = ", dg.callee, "(...)' statement"),
                            "delete_stmt", 2, cat(get_fn_hash(), "|disc|", dg.callee), dg.callee, dg.end_ln >= dg.ln);
            } else if (want_advisory && dg.fallible) {
                int eln = dg.end_ln >= dg.ln ? dg.end_ln : dg.ln;
                add_finding_t("U2-Fallible", "S4", "advisory", "fallible_discard", dg.fi, dg.ln, dg.col, eln,
                              qn, dg.callee,
                              cat("fallible result of '", dg.callee, "(...)' is silently discarded"),
                              "check and handle the returned error/bool status",
                              "handle_err", 2, cat(get_fn_hash(), "|fall|", dg.callee), false);
            } else if (want_advisory && dg.sentinel) {
                int eln = dg.end_ln >= dg.ln ? dg.end_ln : dg.ln;
                add_finding_t("U2-Sentinel", "S4", "advisory", "sentinel_discard", dg.fi, dg.ln, dg.col, eln,
                              qn, dg.callee,
                              cat("sentinel error-code return of '", dg.callee, "(...)' is silently discarded"),
                              "check the returned integer status (< 0) before continuing",
                              "handle_err", 2, cat(get_fn_hash(), "|sent|", dg.callee), false);
            }
        }
        for (auto &[k, ag] : u3_map) {
            if (ag.cnt > 0)
                add_finding("U3", "S4", "cfg_terminator", ag.fi, ag.ln, ag.col, ag.end_ln, qn,
                            cat(ag.cnt, " unreachable statement(s) after terminator"),
                            "delete unreachable trailing statement(s)", "delete_stmt", ag.cnt * 3, get_fn_hash(),
                            "", ag.safe_edit);
        }
    }

    // 3. Rule U4: Unused `import` modules (emitted when fn_pat matches "*").
    bool run_u4 = (cfg.fn_pat.empty() || cfg.fn_pat == "*");
    if (run_u4 && diff_preloaded) {
        run_u4 = false;
        for (auto &imp : ast.imports)
            if (span_in_diff(imp.line.fileidx, imp.line.line, imp.line.line)) { run_u4 = true; break; }
    }
    if (run_u4) {
        unordered_map<string, int> path_to_fi;
        for (int fi = 0; fi < (int)ast.sources.size(); fi++) path_to_fi[LowerPath(ast.sources[fi].first)] = fi;

        unordered_map<int, vector<int>> file_imports;
        for (auto &imp : ast.imports)
            if (auto it = path_to_fi.find(LowerPath(imp.path)); it != path_to_fi.end())
                file_imports[imp.line.fileidx].push_back(it->second);

        unordered_map<int, unordered_set<string>> file_ns, file_leaves;
        unordered_map<int, int> file_decl_count;
        unordered_set<int> file_has_uninst_gen, file_has_export;
        auto rec_decl = [&](int fi, string_view ns, string_view nm, bool count_decl) {
            if (!ns.empty()) file_ns[fi].insert(string(ns));
            if (!nm.empty()) file_leaves[fi].insert(string(nm));
            if (count_decl) file_decl_count[fi]++;
        };
        for (auto sf : ast.functions) if (sf) {
            rec_decl(sf->line.fileidx, sf->ns, sf->name, !sf->isnested && !sf->is_top && sf->body != nullptr);
            if (sf->IsGeneric() && sf->specs.empty()) file_has_uninst_gen.insert(sf->line.fileidx);
            if (sf->isexport) file_has_export.insert(sf->line.fileidx);
        }
        for (auto st : ast.structs) if (st) rec_decl(st->line.fileidx, st->ns, st->name, true);
        for (auto en : ast.enums) if (en) rec_decl(en->line.fileidx, en->ns, en->name, true);
        for (auto al : ast.aliases) if (al) rec_decl(al->line.fileidx, al->ns, al->name, true);
        for (auto g : ast.globals) if (g) {
            for (auto d : g->defs) if (d) rec_decl(g->line.fileidx, g->ns, d->name, false);
            if (g->isvar) file_decl_count[g->line.fileidx]++;
        }

        unordered_map<int, unordered_set<int>> uf_map;
        unordered_map<int, unordered_set<string>> un_map, ul_map;
        unordered_map<int, unordered_set<const TypeExpr *>> ty_seen_map;
        unordered_set<int> has_comptime_src;
        for (auto &rq : ast.check_requests) has_comptime_src.insert(rq.line.fileidx);
        for (auto &rq : ast.whole_program_inserts) has_comptime_src.insert(rq.rq.line.fileidx);
        for (auto &[fi, _] : ast.runsites) has_comptime_src.insert(fi);
        for (auto &ct : ast.comptime_tcb)
            if (auto it = path_to_fi.find(LowerPath(ct.file)); it != path_to_fi.end())
                has_comptime_src.insert(it->second);

        auto mk_col = [&](int fi) { return FileRefCollector { uf_map[fi], un_map[fi], ul_map[fi], ty_seen_map[fi] }; };
        for (auto sp : ast.fnspecs) {
            if (!IsValidSpec(sp) || SkipFile(ast, sp->sf->line.fileidx)) continue;
            auto col = mk_col(sp->sf->line.fileidx);
            col.ExprRef(sp->body, false);
            for (auto p : sp->params) if (p) col.TypeRef(p->type);
        }
        for (auto sf : ast.functions) {
            if (!sf || SkipFile(ast, sf->line.fileidx)) continue;
            auto col = mk_col(sf->line.fileidx);
            bool uninst = sf->specs.empty();
            for (auto &nt : sf->notes) col.NoteRef(nt);
            for (auto &gp : sf->generics) col.TypeRef(gp.bound);
            col.TypeRef(sf->yieldtype); col.TypeRef(sf->resumetype);
            for (auto &p : sf->params) {
                col.TypeRef(p.type); col.PatRef(p.pat); col.ExprRef(p.defaultval, uninst);
                for (auto &nt : p.notes) col.NoteRef(nt);
            }
            for (auto r : sf->rets) col.TypeRef(r);
            for (auto r : sf->requires_) col.ExprRef(r, true);
            for (auto e : sf->ensures_) col.ExprRef(e, true);
            for (auto cr : sf->const_requires) col.ExprRef(cr, true);
            if (uninst) {
                col.ExprRef(sf->body, true);
            } else if (sf->body) {
                // Scan dead ConstIf/ConstFor arms inside parsed sf->body even when instantiated.
                function<void(Node *)> scan_ci = [&](Node *n) {
                    if (!n) return;
                    if (Is<ConstIf>(n) || Is<ConstFor>(n)) { col.ExprRef(n, true); return; }
                    n->Children(scan_ci);
                };
                scan_ci(sf->body);
            }
        }
        for (auto st : ast.structs) {
            if (!st || SkipFile(ast, st->line.fileidx)) continue;
            auto col = mk_col(st->line.fileidx);
            for (auto &nt : st->notes) col.NoteRef(nt);
            for (auto &gp : st->generics) col.TypeRef(gp.bound);
            for (auto cr : st->const_requires) col.ExprRef(cr, true);
            for (auto &fld : st->fields) {
                col.TypeRef(fld.type); col.ExprRef(fld.defaultval, true);
                for (auto &nt : fld.notes) col.NoteRef(nt);
            }
            for (auto inv : st->invariants) col.ExprRef(inv, true);
        }
        for (auto en : ast.enums) {
            if (!en || SkipFile(ast, en->line.fileidx)) continue;
            auto col = mk_col(en->line.fileidx);
            for (auto &nt : en->notes) col.NoteRef(nt);
            for (auto &gp : en->generics) col.TypeRef(gp.bound);
            for (auto cr : en->const_requires) col.ExprRef(cr, true);
            for (auto &v : en->variants) {
                for (auto &nt : v.notes) col.NoteRef(nt);
                for (auto &fld : v.fields) {
                    col.TypeRef(fld.type); col.ExprRef(fld.defaultval, true);
                    for (auto &nt : fld.notes) col.NoteRef(nt);
                }
            }
        }
        for (auto al : ast.aliases) if (al && !SkipFile(ast, al->line.fileidx)) {
            auto col = mk_col(al->line.fileidx);
            col.TypeRef(al->type);
            for (auto &nt : al->notes) col.NoteRef(nt);
        }
        for (auto g : ast.globals) {
            if (!g || SkipFile(ast, g->line.fileidx)) continue;
            auto col = mk_col(g->line.fileidx);
            col.TypeRef(g->type);
            for (auto in : g->inits) col.ExprRef(in, true);
            for (auto &nt : g->notes) col.NoteRef(nt);
        }
        for (auto ca : ast.top_const_asserts) if (ca && !SkipFile(ast, ca->line.fileidx)) mk_col(ca->line.fileidx).ExprRef(ca, true);
        for (auto &sn : ast.standalone_notes) if (!SkipFile(ast, sn.line.fileidx)) mk_col(sn.line.fileidx).NoteRef(sn);
        for (auto &na : ast.nsaliases) if (!SkipFile(ast, na.fileidx)) un_map[na.fileidx].insert(string(na.target));

        // File/struct `#if` and `const if` drop inactive arms at parse time: lexically scan non-import lines once per file.
        unordered_set<int> static_if_scanned;
        auto scan_static_if_src = [&](int sfi) {
            if (!static_if_scanned.insert(sfi).second || !ast.sources[sfi].second) return;
            string_view src = *ast.sources[sfi].second;
            if (src.find("#if") == string_view::npos && src.find("const if") == string_view::npos) return;
            auto col = mk_col(sfi);
            for (size_t pos = 0; pos < src.size(); ) {
                size_t nl = src.find('\n', pos);
                if (nl == string_view::npos) nl = src.size();
                string_view ln = src.substr(pos, nl - pos);
                pos = nl + 1;
                size_t sp = 0;
                while (sp < ln.size() && (ln[sp] == ' ' || ln[sp] == '\t')) sp++;
                if (ln.substr(sp, 6) == "import" &&
                    (sp + 6 == ln.size() || (!isalnum((unsigned char)ln[sp + 6]) && ln[sp + 6] != '_')))
                    continue;
                col.ScanStr(ln);
            }
        };

        set<tuple<int, int, int>> u4_seen;
        for (auto &imp : ast.imports) {
            int sfi = imp.line.fileidx;
            if (SkipFile(ast, sfi) || file_decl_count[sfi] == 0 || has_comptime_src.count(sfi)) continue;
            if (ast.platform.active && sfi == ast.platform.line.fileidx && imp.line.line == ast.platform.line.line) continue;
            auto tit = path_to_fi.find(LowerPath(imp.path));
            if (tit == path_to_fi.end()) continue;
            scan_static_if_src(sfi);
            // Transitive reachable import closure.
            unordered_set<int> reach = { tit->second };
            vector<int> q = { tit->second };
            for (size_t qi = 0; qi < q.size(); qi++)
                if (auto it = file_imports.find(q[qi]); it != file_imports.end())
                    for (int nxt : it->second) if (reach.insert(nxt).second) q.push_back(nxt);

            auto &uf = uf_map[sfi]; auto &un = un_map[sfi]; auto &ul = ul_map[sfi];
            bool used = false;
            for (int rf : reach) {
                if (uf.count(rf) || file_has_export.count(rf)) { used = true; break; }
                for (auto &ns : file_ns[rf]) if (un.count(ns)) { used = true; break; }
                if (used) break;
                if (file_has_uninst_gen.count(sfi) || !ul.empty())
                    for (auto &lf : file_leaves[rf]) if (ul.count(lf)) { used = true; break; }
                if (used) break;
            }
            if (!used && u4_seen.insert({ sfi, imp.line.line, imp.line.col }).second) {
                string tpath = NormPath(imp.path);
                size_t sl = tpath.find_last_of('/');
                string mod = (sl == string::npos) ? tpath : tpath.substr(sl + 1);
                if (mod.size() > 6 && mod.compare(mod.size() - 6, 6, ".goose") == 0) mod.resize(mod.size() - 6);
                add_finding("U4", "S4", "symbol_resolution", sfi, imp.line.line, imp.line.col, imp.line.line, "<file>",
                            cat("imported module '", mod, "' is never referenced"),
                            cat("remove unused import '", mod, "'"), "delete_import", 2, mod);
            }
        }
    }

    // 4. Rule U5: Exact intra-file semantic duplicate functions (>= 12 AST nodes, same file only).
    map<pair<int, string>, vector<SFunction *>> u5_buckets;
    for (auto sf : ast.functions) {
        if (!sf) continue;
        if (diff_preloaded && diff_fi_ranges.find(sf->line.fileidx) == diff_fi_ranges.end()) continue;
        bool explicit_ns = FnPatTargetsNs(cfg.fn_pat, sf->ns);
        if (!explicit_ns && SkipFile(ast, sf->line.fileidx)) continue;
        if (explicit_ns && ast.runsites.count(sf->line.fileidx) > 0) continue;
        if (IsU5Exempt(ast, sf)) continue;
        string fh = fn_hash_of(sf);
        if (!fh.empty()) u5_buckets[{ sf->line.fileidx, fh }].push_back(sf);
    }
    for (auto &[key, bucket] : u5_buckets) {
        if (bucket.size() < 2) continue;
        sort(bucket.begin(), bucket.end(), [](const SFunction *a, const SFunction *b) {
            return tie(a->line.line, a->line.col) < tie(b->line.line, b->line.col);
        });
        auto *canon = bucket[0];
        int nodes = CountNodes(canon->body);
        for (size_t i = 1; i < bucket.size(); i++) {
            auto *dup = bucket[i];
            if (!FnPatMatches(cfg.fn_pat, string(dup->name), string(dup->qname))) continue;
            add_finding("U5", "S2", "blake3_ast_hash", dup->line.fileidx, dup->line.line, dup->line.col,
                        dup->end.line > 0 ? dup->end.line : dup->line.line, string(dup->qname),
                        cat("exact semantic duplicate of '", canon->qname, "' (line ", canon->line.line, ", ", nodes, " AST nodes)"),
                        cat("deduplicate '", dup->qname, "' by delegating to '", canon->qname, "'"),
                        "dedup_fn", max(3, nodes), key.second);
        }
    }

    // 4b. Track 40B-Structural: Tier-2 Advisory (`U6`), Structural (`U7-U10`), & Dir-3 Deep Z3 Mutants.
    if (cfg.level != "proven") {
        if (cfg.level != "fix")
            RunUnslopStructural(ast, purity, cfg, usage, all, diff_preloaded ? &diff_fi_ranges : nullptr);
        // 4c. CP-150 Rule U11 (advisory, auto-migrated by `goose fix`):
        //   (a) legacy `const if` / `const for` -> `#if` / `#for`
        //   (b) lossless `let v, ok = f(); if !ok { return <defaults>, false; }` -> `let v = f()?;`
        if (want_advisory || cfg.level == "fix") {
            set<tuple<int, int, int>> u11_seen;
            for (int fi = 0; fi < (int)ast.sources.size(); fi++) {
                if (SkipFile(ast, fi) || ast.runsites.count(fi) > 0 || !ast.sources[fi].second) continue;
                if (diff_preloaded && diff_fi_ranges.find(fi) == diff_fi_ranges.end()) continue;
                string_view src = *ast.sources[fi].second;
                if (src.find("const ") == string_view::npos) continue;
                int ln_no = 1;
                size_t line_start = 0;
                bool in_blk = false;
                for (size_t p = 0; p < src.size(); ) {
                    char c = src[p];
                    if (c == '\n') { ln_no++; p++; line_start = p; continue; }
                    if (in_blk) {
                        if (c == '*' && p + 1 < src.size() && src[p + 1] == '/') { in_blk = false; p += 2; }
                        else p++;
                        continue;
                    }
                    if (c == '/' && p + 1 < src.size() && src[p + 1] == '/') {
                        while (p < src.size() && src[p] != '\n') p++;
                        continue;
                    }
                    if (c == '/' && p + 1 < src.size() && src[p + 1] == '*') { in_blk = true; p += 2; continue; }
                    if (c == '"' && p + 2 < src.size() && src[p + 1] == '"' && src[p + 2] == '"') {
                        size_t eq = src.find("\"\"\"", p + 3);
                        if (eq == string_view::npos) break;
                        for (size_t k = p; k < eq + 3; k++) if (src[k] == '\n') { ln_no++; line_start = k + 1; }
                        p = eq + 3;
                        continue;
                    }
                    if (c == '"' || c == '\'') {
                        char q = c; p++;
                        while (p < src.size() && src[p] != q) {
                            if (src[p] == '\n') { ln_no++; line_start = p + 1; }
                            if (src[p] == '\\' && p + 1 < src.size()) p++;
                            p++;
                        }
                        if (p < src.size()) p++;
                        continue;
                    }
                    bool prev_ok = (p == 0 || !IsIdentChar(src[p - 1]));
                    if (prev_ok && p + 6 <= src.size() && src.compare(p, 5, "const") == 0 &&
                        (src[p + 5] == ' ' || src[p + 5] == '\t')) {
                        size_t q = p + 5;
                        while (q < src.size() && (src[q] == ' ' || src[q] == '\t')) q++;
                        const char *kw = nullptr;
                        if (q + 2 <= src.size() && src.compare(q, 2, "if") == 0 &&
                            (q + 2 == src.size() || !IsIdentChar(src[q + 2]))) kw = "if";
                        else if (q + 3 <= src.size() && src.compare(q, 3, "for") == 0 &&
                                 (q + 3 == src.size() || !IsIdentChar(src[q + 3]))) kw = "for";
                        if (kw && span_in_diff(fi, ln_no, ln_no)) {
                            // Never rewrite `else const if` in partial `--diff-base` mode without its opening `const if`.
                            bool skip_else_chain = false;
                            if (diff_preloaded && strcmp(kw, "if") == 0) {
                                size_t b = p;
                                while (b > 0 && (src[b - 1] == ' ' || src[b - 1] == '\t' || src[b - 1] == '\r' || src[b - 1] == '\n')) b--;
                                if (b >= 4 && src.compare(b - 4, 4, "else") == 0 && (b == 4 || !IsIdentChar(src[b - 5])))
                                    skip_else_chain = true;
                            }
                            if (!skip_else_chain) {
                                int col = (int)(p - line_start) + 1;
                                if (u11_seen.insert({ fi, ln_no, col }).second) {
                                    string repl = string("#") + kw;
                                    add_finding_t("U11", "S1", "advisory", "syntax_migration", fi, ln_no, col, ln_no,
                                                  "<file>", kw,
                                                  cat("legacy `const ", kw, "` can be migrated to `", repl, "`"),
                                                  cat("replace `const ", kw, "` with `", repl, "`"),
                                                  "rewrite_hash_const", 1, cat("u11c:", kw), true);
                                }
                            }
                            p = q + strlen(kw);
                            continue;
                        }
                    }
                    p++;
                }
            }
            for (auto &[sf, specs] : specs_by_sf) {
                if (specs.empty() || !sf || !sf->body || !FnPatMatches(cfg.fn_pat, string(sf->name), string(sf->qname))) continue;
                int fi = sf->line.fileidx;
                if (SkipFile(ast, fi) || ast.runsites.count(fi) > 0) continue;
                if (diff_preloaded && !span_in_diff(fi, sf->line.line, sf->end.line)) continue;
                // Only rewrite `if !ok { return <defaults>, false; }` when ALL specs return trailing `bool`
                // and every preceding return type is non-linear and defaultable.
                auto is_default_lit = [](Node *e) -> bool {
                    if (!e) return false;
                    if (auto il = Is<IntLit>(e)) return il->val == 0;
                    if (auto fl = Is<FltLit>(e)) return fl->val == 0.0;
                    if (auto bl = Is<BoolLit>(e)) return !bl->val;
                    if (auto sl = Is<StrLit>(e)) return sl->val.empty();
                    if (Is<NullLit>(e)) return true;
                    if (auto al = Is<ArrayLit>(e)) return al->elems.empty() && !al->fillval && !al->capexpr;
                    return false;
                };
                bool fn_ret_ok = true;
                size_t expected_rets = specs[0]->rets.size();
                for (auto sp : specs) {
                    if (sp->rets.size() != expected_rets || sp->rets.empty() || !sp->rets.back() ||
                        sp->rets.back()->kind != TY_BOOL) {
                        fn_ret_ok = false; break;
                    }
                    for (size_t ri = 0; ri + 1 < sp->rets.size(); ri++) {
                        auto rt = sp->rets[ri];
                        unordered_set<const TypeExpr *> lseen;
                        if (!rt || rt->kind == TY_REF || TypeHoldsLinear(rt, lseen)) {
                            fn_ret_ok = false; break;
                        }
                    }
                    if (!fn_ret_ok) break;
                }
                if (!fn_ret_ok) continue;
                function<void(Block *)> scan_blk = [&](Block *blk) {
                    if (!blk) return;
                    for (size_t si = 0; si < blk->stmts.size(); si++) {
                        Node *st = blk->stmts[si];
                        function<void(Node *)> visit_sub = [&](Node *sub) {
                            if (!sub || Is<FunVal>(sub)) return;
                            if (auto bl = Is<Block>(sub)) scan_blk(bl);
                            else RunChildren(sub, visit_sub);
                        };
                        visit_sub(st);
                        if (si + 1 >= blk->stmts.size()) continue;
                        auto vd = Is<VarDecl>(st);
                        auto ife = Is<IfExpr>(blk->stmts[si + 1]);
                        if (!vd || !ife || vd->isvar || vd->byref || vd->pat || vd->results ||
                            vd->inits.size() != 1 || vd->names.size() < 2 || !Is<Call>(vd->inits[0]))
                            continue;
                        if (ife->elseb) continue;
                        auto un = Is<Unary>(ife->cond);
                        if (!un || un->op != T_NOT) continue;
                        auto cid = Is<Ident>(un->child);
                        string_view ok_nm = vd->names.back();
                        if (!cid || cid->name != ok_nm) continue;
                        auto tb = Is<Block>(ife->thenb);
                        if (!tb || tb->stmts.size() != 1 || tb->tail) continue;
                        auto ret = Is<Return>(tb->stmts[0]);
                        if (!ret || ret->vals.size() != expected_rets || ret->vals.empty()) continue;
                        auto bl = Is<BoolLit>(ret->vals.back());
                        if (!bl || bl->val) continue;
                        bool all_def_vals = true;
                        for (size_t ri = 0; ri + 1 < ret->vals.size(); ri++) {
                            if (!is_default_lit(ret->vals[ri])) { all_def_vals = false; break; }
                        }
                        if (!all_def_vals) continue;
                        // Verify `ok_nm` is ONLY read once (in this `if !ok`) and non-ok bindings stay lossless!
                        bool ok_single_read = true;
                        bool found_def = false;
                        for (auto sp : specs) {
                            function<void(Node *)> check_u = [&](Node *nn) {
                                if (!nn || !ok_single_read) return;
                                if (auto svd = Is<VarDecl>(nn); svd && svd->line.fileidx == vd->line.fileidx &&
                                    svd->line.line == vd->line.line && svd->line.col == vd->line.col &&
                                    svd->defs.size() == vd->names.size()) {
                                    auto od = svd->defs.back();
                                    if (!od || !od->type || od->type->kind != TY_BOOL) { ok_single_read = false; return; }
                                    if (svd->defs.size() == 2 && svd->defs[0] && svd->defs[0]->type &&
                                        IsArrayKind(svd->defs[0]->type, A_GROW)) {
                                        ok_single_read = false; return;
                                    }
                                    found_def = true;
                                    auto &u = usage[od];
                                    if (u.reads != 1 || u.writes != 0 || u.addrof != 0) ok_single_read = false;
                                }
                                RunChildren(nn, check_u);
                            };
                            check_u(sp->body);
                        }
                        if (!found_def || !ok_single_read) continue;
                        int eln = ife->end.line >= vd->line.line ? ife->end.line : ife->line.line;
                        if (!span_in_diff(fi, vd->line.line, eln)) continue;
                        if (u11_seen.insert({ fi, vd->line.line, vd->line.col }).second) {
                            add_finding_t("U11", "S1", "advisory", "try_propagation", fi, vd->line.line, vd->line.col, eln,
                                          string(sf->qname), string(ok_nm),
                                          cat("manual `if !", ok_nm, " { return ..., false; }` can be simplified with `?`"),
                                          "replace with trailing `?` propagation",
                                          "rewrite_try", 2, cat("u11t:", ok_nm), true);
                        }
                    }
                };
                scan_blk(sf->body);
            }
        }
    }

    // Disambiguate duplicate line-independent `fix_id`s in deterministic source order (occurrence `#k`, still line-shift immune!).
    sort(all.begin(), all.end(), [](const UnslopFinding &a, const UnslopFinding &b) {
        return tie(a.file, a.line, a.col, a.rule, a.sym) < tie(b.file, b.line, b.col, b.rule, b.sym);
    });
    {
        unordered_map<string, int> occ;
        for (auto &f : all) {
            int k = occ[f.fix_id]++;
            if (k > 0) f.fix_id = cat("us_", Blake3::HashHex(cat(f.fix_id, "#", k)).substr(0, 8));
        }
    }

    // NEVER write partial `--diff-base`-filtered findings into the whole-program `unslop1` CAS!
    if (!unslop_cas_key.empty() && !diff_attempted) cas::Put(unslop_cas_key, SerializeUnslopFindings(all), "dat");
    }  // end if (!unslop_cas_hit && !diff_empty_skip)

    FinalizeUnslopReport(cfg, all, rep, diff_attempted ? &diff_ranges_map : nullptr, diff_ok, diff_has_toplevel, diff_already_warned);
    return rep;
}

int EmitUnslopReport(const UnslopReport &rep, const UnslopConfig &cfg, FILE *out) {
    using namespace unslop_detail;
    if (cfg.format == "json") {
        fprintf(out, "{\"schema\":\"gfork.unslop.v1\",\"mode\":%s,\"file\":%s,"
                     "\"total\":%d,\"proven\":%d,\"emitted\":%d,\"truncated\":%s,\"findings\":[",
                JsonQ(cfg.is_query ? "query" : "check").c_str(), JsonQ(rep.root_file).c_str(),
                rep.total, rep.proven, (int)rep.findings.size(), rep.truncated ? "true" : "false");
        for (size_t i = 0; i < rep.findings.size(); i++) {
            auto &f = rep.findings[i];
            fprintf(out, "%s{\"fix_id\":%s,\"rule\":%s,\"taxon\":%s,\"tier\":%s,\"safety\":%s,\"proof_kind\":%s,"
                         "\"file\":%s,\"line\":%d,\"col\":%d,\"fn\":%s,\"msg\":%s,\"suggestion\":%s,"
                         "\"edit_hint\":{\"kind\":%s,\"line\":%d,\"end_line\":%d}}",
                    i ? "," : "", JsonQ(f.fix_id).c_str(), JsonQ(f.rule).c_str(), JsonQ(f.taxon).c_str(),
                    JsonQ(f.tier).c_str(), JsonQ(RepairSafetyName(f.safety)).c_str(),
                    JsonQ(f.proof_kind).c_str(), JsonQ(f.file).c_str(), f.line, f.col,
                    JsonQ(f.fn).c_str(), JsonQ(f.msg).c_str(), JsonQ(f.suggestion).c_str(),
                    JsonQ(f.edit_kind).c_str(), f.line, f.end_line);
        }
        fprintf(out, "]}\n");
    } else if (cfg.format == "sarif") {
        fprintf(out, "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\","
                     "\"runs\":[{\"tool\":{\"driver\":{\"name\":\"goose\","
                     "\"informationUri\":\"https://github.com/mvolkau-red/goose\"}},\"results\":[");
        for (size_t i = 0; i < rep.findings.size(); i++) {
            auto &f = rep.findings[i];
            fprintf(out, "%s{\"ruleId\":%s,\"level\":\"warning\",\"message\":{\"text\":%s},"
                         "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":%s},"
                         "\"region\":{\"startLine\":%d,\"startColumn\":%d",
                    i ? "," : "", JsonQ(cat("goose/unslop/", f.rule)).c_str(),
                    JsonQ(cat(f.msg, " (", f.suggestion, ")")).c_str(),
                    JsonQ(f.file).c_str(), max(1, f.line), max(1, f.col));
            if (f.end_line > f.line) fprintf(out, ",\"endLine\":%d", f.end_line);
            fprintf(out, "}}}],\"properties\":{\"fix_id\":%s,\"taxon\":%s,\"tier\":%s,\"safety\":%s,\"proof_kind\":%s,\"fn\":%s}}",
                    JsonQ(f.fix_id).c_str(), JsonQ(f.taxon).c_str(), JsonQ(f.tier).c_str(),
                    JsonQ(RepairSafetyName(f.safety)).c_str(), JsonQ(f.proof_kind).c_str(), JsonQ(f.fn).c_str());
        }
        fprintf(out, "]}]}\n");
    } else {
        fprintf(out, "unslop: %d finding(s) (%d proven_lossless, emitted %d%s)\n",
                rep.total, rep.proven, (int)rep.findings.size(), rep.truncated ? ", truncated" : "");
        for (auto &f : rep.findings)
            fprintf(out, "  [%s] %s (%s) %s:%d in %s: %s; %s\n",
                    f.fix_id.c_str(), f.rule.c_str(), f.tier.c_str(),
                    f.file.c_str(), f.line, f.fn.c_str(), f.msg.c_str(), f.suggestion.c_str());
    }
    return (cfg.fail_on_proven && rep.proven > 0) ? 1 : 0;
}

vector<TodoDbgHit> ScanTodoAborts(const Ast &ast) {
    using namespace unslop_detail;
    string cwd_lo = CurrentCwdLo();
    vector<TodoDbgHit> hits;
    set<tuple<int, int, int, string>> seen;
    auto check_spec_note = [](const FnSpec *callee, string &kind, string &detail) -> bool {
        if (!callee || !callee->sf) return false;
        for (auto &nt : callee->sf->notes) {
            if (nt.name == "todo") { kind = "todo"; detail = "reachable todo() call"; return true; }
            if (nt.name == "debug_trace") { kind = "dbg"; detail = "reachable dbg() debug trace"; return true; }
        }
        return false;
    };
    auto scan_root = [&](Node *root, int default_fi, const string &owner_fn) {
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) { walk(ie->lowered); return; }
                if (auto bl = Is<BoolLit>(ie->cond)) {
                    if (bl->val) walk(ie->thenb);
                    else if (ie->elseb) walk(ie->elseb);
                    return;
                }
            }
            if (auto c = Is<Call>(n)) {
                string kind, detail;
                if (c->builtin < 0) {
                    if (!check_spec_note(c->spec, kind, detail)) {
                        for (auto d : c->dispatch)
                            if (check_spec_note(d, kind, detail)) break;
                    }
                } else if (c->builtin == B_ABORT && !c->args.empty()) {
                    if (auto sl = Is<StrLit>(c->args[0]); sl && sl->val.rfind("TODO", 0) == 0) {
                        kind = "todo";
                        detail = cat("reachable abort(\"", sl->val, "\") placeholder");
                    }
                }
                if (!kind.empty()) {
                    int fi = c->line.fileidx >= 0 ? c->line.fileidx : default_fi;
                    if (fi >= 0 && fi < (int)ast.sources.size() && !SkipFile(ast, fi)) {
                        int ln = max(1, c->line.line), col = max(1, c->line.col);
                        if (seen.insert({ fi, ln, col, kind }).second) {
                            hits.push_back({ kind, fi, RelFilePath(cwd_lo, ast.sources[fi].first),
                                             ln, col, owner_fn, detail });
                        }
                    }
                }
            }
            RunChildren(n, walk);
        };
        walk(root);
    };
    for (auto sp : ast.fnspecs) {
        if (!sp || !sp->live || !sp->body || !sp->sf) continue;
        scan_root(sp->body, sp->sf->line.fileidx, string(sp->sf->qname));
    }
    for (auto g : ast.globals) {
        if (!g) continue;
        for (auto in : g->inits) scan_root(in, g->line.fileidx, "<global>");
    }
    sort(hits.begin(), hits.end(), [](const TodoDbgHit &a, const TodoDbgHit &b) {
        return tie(a.file, a.line, a.col, a.kind) < tie(b.file, b.line, b.col, b.kind);
    });
    return hits;
}

vector<UnslopSpanEdit> CollectUnslopSpanEdits(const Ast &ast, const UnslopReport &rep) {
    using namespace unslop_detail;
    auto only_ws_or_line_comment = [](string_view s) -> bool {
        for (size_t p = 0; p < s.size(); p++) {
            char c = s[p];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            if (c == '/' && p + 1 < s.size() && s[p + 1] == '/') return true;
            return false;
        }
        return true;
    };
    // Advances past a string literal (`"""..."""`, `"..."`, `'...'`) or `//` comment;
    // sets `unsafe = true` on unterminated literal or `/*` block comment.
    auto skip_str_or_comment = [](string_view chunk, size_t &p, bool &unsafe) -> bool {
        char c = chunk[p];
        if (c == '"' && p + 2 < chunk.size() && chunk[p + 1] == '"' && chunk[p + 2] == '"') {
            size_t endq = chunk.find("\"\"\"", p + 3);
            if (endq == string_view::npos) { unsafe = true; return true; }
            p = endq + 2;
            return true;
        }
        if (c == '"' || c == '\'') {
            char q = c;
            p++;
            while (p < chunk.size() && chunk[p] != q) {
                if (chunk[p] == '\\' && p + 1 < chunk.size()) p++;
                p++;
            }
            if (p >= chunk.size()) unsafe = true;
            return true;
        }
        if (c == '/' && p + 1 < chunk.size() && chunk[p + 1] == '/') {
            while (p < chunk.size() && chunk[p] != '\n') p++;
            return true;
        }
        if (c == '/' && p + 1 < chunk.size() && chunk[p + 1] == '*') {
            unsafe = true;
            return true;
        }
        return false;
    };
    vector<UnslopSpanEdit> out;
    for (auto &f : rep.findings) {
        if ((uint8_t)f.safety > (uint8_t)RepairSafety::BehaviorPreserving || !f.safe_edit) continue;
        int fi = f.fileidx;
        if (fi < 0 || fi >= (int)ast.sources.size() || !ast.sources[fi].second) continue;
        if (SkipFile(ast, fi)) continue;
        string_view src = *ast.sources[fi].second;
        if (f.line <= 0) continue;

        if (f.rule == "U1" && f.edit_kind == "replace_kw") {
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            if (off + 4 <= src.size() && src.compare(off, 3, "var") == 0 &&
                (src[off + 3] == ' ' || src[off + 3] == '\t')) {
                out.push_back({ fi, off, off + 3, "let" });
            }
        } else if ((f.rule == "U2" || f.rule == "U2-Discard") && f.edit_kind == "delete_stmt") {
            size_t ls = LineStartOffset(src, f.line);
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            int eln = f.end_line >= f.line ? f.end_line : f.line;
            size_t nl = NextLineStartOffset(src, eln);
            bool lead_ws = true;
            for (size_t p = ls; p < off && p < src.size(); p++)
                if (src[p] != ' ' && src[p] != '\t') { lead_ws = false; break; }
            if (!lead_ws || nl <= ls || nl > src.size()) continue;
            string_view chunk = src.substr(ls, nl - ls);
            int semis = 0, braces = 0;
            size_t semi_pos = string_view::npos;
            bool unsafe = false;
            for (size_t p = 0; p < chunk.size() && !unsafe; p++) {
                if (skip_str_or_comment(chunk, p, unsafe)) continue;
                char c = chunk[p];
                if (c == '{') { braces++; continue; }
                if (c == '}') { braces--; if (braces < 0) { unsafe = true; break; } continue; }
                if (c == ';' && braces == 0) { semis++; semi_pos = p; }
            }
            if (!unsafe && braces == 0 && semis == 1 && semi_pos != string_view::npos &&
                only_ws_or_line_comment(chunk.substr(semi_pos + 1))) {
                out.push_back({ fi, ls, nl, "" });
            }
        } else if (f.rule == "U2" && f.edit_kind == "replace_kw" && !f.sym.empty()) {
            size_t nl = NextLineStartOffset(src, f.line);
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            size_t p = off;
            while (p < nl && IsIdentChar(src[p])) p++;
            string_view kw = src.substr(off, p - off);
            if (kw != "let" && kw != "var" && kw != "const") p = off;
            bool in_type = false;
            int angle_or_paren = 0;
            while (p < nl) {
                char c = src[p];
                if (c == '/' && p + 1 < nl && src[p + 1] == '/') break;
                if (c == '/' && p + 1 < nl && src[p + 1] == '*') {
                    size_t ce = src.find("*/", p + 2);
                    if (ce == string_view::npos || ce >= nl) break;
                    p = ce + 2;
                    continue;
                }
                if (c == '=' && angle_or_paren == 0) break;
                if (c == '(' || c == '[' || c == '<') { angle_or_paren++; p++; continue; }
                if (c == ')' || c == ']' || c == '>') { if (angle_or_paren > 0) angle_or_paren--; p++; continue; }
                if (c == ':' && angle_or_paren == 0) { in_type = true; p++; continue; }
                if (c == ',' && angle_or_paren == 0) { in_type = false; p++; continue; }
                if (!in_type && angle_or_paren == 0 && IsIdentChar(c)) {
                    size_t id_s = p;
                    while (p < nl && IsIdentChar(src[p])) p++;
                    if (src.substr(id_s, p - id_s) == f.sym) {
                        out.push_back({ fi, id_s, p, "_" });
                        break;
                    }
                    continue;
                }
                p++;
            }
        } else if (f.rule == "U3" && f.edit_kind == "delete_stmt") {
            size_t ls = LineStartOffset(src, f.line);
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            int eln = f.end_line >= f.line ? f.end_line : f.line;
            size_t nl = NextLineStartOffset(src, eln);
            bool lead_ws = true;
            for (size_t p = ls; p < off && p < src.size(); p++)
                if (src[p] != ' ' && src[p] != '\t') { lead_ws = false; break; }
            if (!lead_ws || nl <= ls || nl > src.size()) continue;
            string_view chunk = src.substr(ls, nl - ls);
            int braces = 0;
            bool unsafe = false;
            for (size_t p = 0; p < chunk.size() && !unsafe; p++) {
                if (skip_str_or_comment(chunk, p, unsafe)) continue;
                char c = chunk[p];
                if (c == '{') braces++;
                else if (c == '}') { braces--; if (braces < 0) { unsafe = true; break; } }
            }
            if (!unsafe && braces == 0) out.push_back({ fi, ls, nl, "" });
        } else if (f.rule == "U4" && f.edit_kind == "delete_import") {
            size_t ls = LineStartOffset(src, f.line);
            size_t nl = NextLineStartOffset(src, f.line);
            if (nl <= ls || nl > src.size()) continue;
            string_view ln = src.substr(ls, nl - ls);
            size_t p = 0;
            while (p < ln.size() && (ln[p] == ' ' || ln[p] == '\t')) p++;
            if (p + 7 > ln.size() || ln.compare(p, 6, "import") != 0 ||
                (ln[p + 6] != ' ' && ln[p + 6] != '\t')) continue;
            size_t semi = ln.find(';', p + 7);
            if (semi == string_view::npos) continue;
            size_t comma = ln.find(',', p + 7);
            if (comma != string_view::npos && comma < semi) continue;
            if (only_ws_or_line_comment(ln.substr(semi + 1)))
                out.push_back({ fi, ls, nl, "" });
        } else if (f.rule == "U11" && f.edit_kind == "rewrite_hash_const" && (f.sym == "if" || f.sym == "for")) {
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            if (off + 6 <= src.size() && src.compare(off, 5, "const") == 0 &&
                (src[off + 5] == ' ' || src[off + 5] == '\t')) {
                size_t q = off + 5;
                while (q < src.size() && (src[q] == ' ' || src[q] == '\t')) q++;
                size_t klen = f.sym.size();
                if (q + klen <= src.size() && src.compare(q, klen, f.sym) == 0 &&
                    (q + klen == src.size() || !IsIdentChar(src[q + klen]))) {
                    out.push_back({ fi, off, q + klen, string("#") + f.sym });
                }
            }
        } else if (f.rule == "U11" && f.edit_kind == "rewrite_try" && !f.sym.empty()) {
            size_t ls = LineStartOffset(src, f.line);
            size_t off = DiagLineColToOffset(src, f.line, f.col);
            int eln = f.end_line >= f.line ? f.end_line : f.line;
            size_t nl = NextLineStartOffset(src, eln);
            if (off < ls || nl <= off || nl > src.size()) continue;
            string_view chunk = src.substr(off, nl - off);
            // Find the semicolon ending the `let ..., ok = call(...);` declaration.
            size_t semi = string_view::npos;
            int parens = 0;
            bool unsafe = false;
            for (size_t p = 0; p < chunk.size() && !unsafe; p++) {
                if (skip_str_or_comment(chunk, p, unsafe)) continue;
                char c = chunk[p];
                if (c == '(' || c == '[' || c == '{') parens++;
                else if (c == ')' || c == ']' || c == '}') { if (parens > 0) parens--; else unsafe = true; }
                else if (c == ';' && parens == 0) { semi = p; break; }
            }
            if (unsafe || semi == string_view::npos) continue;
            string_view decl = chunk.substr(0, semi);
            size_t eq = decl.find('=');
            if (eq == string_view::npos) continue;
            string_view lhs = decl.substr(0, eq);
            string_view rhs = decl.substr(eq + 1);
            // Strip trailing `, <ok_name>` from LHS.
            size_t l_end = lhs.size();
            while (l_end > 0 && (lhs[l_end - 1] == ' ' || lhs[l_end - 1] == '\t')) l_end--;
            if (l_end < f.sym.size() || lhs.substr(l_end - f.sym.size(), f.sym.size()) != f.sym) continue;
            size_t before_ok = l_end - f.sym.size();
            while (before_ok > 0 && (lhs[before_ok - 1] == ' ' || lhs[before_ok - 1] == '\t')) before_ok--;
            if (before_ok == 0 || lhs[before_ok - 1] != ',') continue;
            size_t new_lhs_end = before_ok - 1;
            while (new_lhs_end > 0 && (lhs[new_lhs_end - 1] == ' ' || lhs[new_lhs_end - 1] == '\t')) new_lhs_end--;
            size_t r_end = rhs.size();
            while (r_end > 0 && (rhs[r_end - 1] == ' ' || rhs[r_end - 1] == '\t')) r_end--;
            if (r_end == 0 || rhs[r_end - 1] != ')') continue;
            // Verify remainder of chunk is ONLY the `if !<ok> { return ...; }` statement!
            string_view tail = chunk.substr(semi + 1);
            size_t tp = 0;
            while (tp < tail.size() && (tail[tp] == ' ' || tail[tp] == '\t' || tail[tp] == '\r' || tail[tp] == '\n')) tp++;
            if (tp + 2 > tail.size() || tail.compare(tp, 2, "if") != 0) continue;
            int br = 0;
            size_t close_br = string_view::npos;
            for (size_t p = tp; p < tail.size() && !unsafe; p++) {
                if (skip_str_or_comment(tail, p, unsafe)) continue;
                if (tail[p] == '{') br++;
                else if (tail[p] == '}') {
                    br--;
                    if (br == 0) { close_br = p; break; }
                    if (br < 0) unsafe = true;
                }
            }
            if (!unsafe && close_br != string_view::npos && only_ws_or_line_comment(tail.substr(close_br + 1))) {
                string repl;
                repl.append(lhs.substr(0, new_lhs_end));
                repl.append(" =");
                repl.append(rhs.substr(0, r_end));
                repl.append("?;");
                out.push_back({ fi, off, off + semi + 1 + close_br + 1, std::move(repl) });
            }
        }
    }
    return out;
}

vector<tuple<int, size_t, size_t, string>> RunLspUnslopEdits(Ast &ast, const Purity &purity) {
    vector<tuple<int, size_t, size_t, string>> res;
    ast.SnapshotPreOptFnHashes(true);
    UnslopConfig fcfg { "*", 0, 0, "", "text", false, false, "fix" };
    auto urep = RunUnslopPreOpt(ast, purity, fcfg, false);
    auto edits = CollectUnslopSpanEdits(ast, urep);
    res.reserve(edits.size());
    for (auto &e : edits) res.push_back({ e.fileidx, e.start, e.end, std::move(e.repl) });
    return res;
}
