// Phase 40 Track 40B-Structural: Unified Tier-2 Advisory (`U6`), Structural Re-Composition (`U7-U10`),
// and Dir-3 Bounded Z3 Surviving-Mutant Dichotomy (`--level=advisory|structural|deep`).
// 100% read-only over pre-opt AST + Purity (+ optional Z3 QF_BV), 0 hot-upstream logic edits.
#pragma once

namespace unslop_structural_detail {

using namespace unslop_detail;

inline bool IsFloatType(const TypeExpr *t) {
    return t && t->kind == TY_FLT;
}

inline bool ContainsRefOrSliceRec(const TypeExpr *t, unordered_set<const TypeExpr *> &seen) {
    if (!t || !seen.insert(t).second) return false;
    if (t->kind == TY_REF || t->kind == TY_SLICE || t->kind == TY_FN) return true;
    if (t->kind == TY_ARRAY && t->arr) return ContainsRefOrSliceRec(t->arr->sub, seen);
    if (t->kind == TY_STRUCT && t->struc && t->struc->inst) {
        for (auto ft : t->struc->inst->ftypes)
            if (ContainsRefOrSliceRec(ft, seen)) return true;
    } else if (t->kind == TY_ENUM && t->enu && t->enu->inst) {
        for (auto &vf : t->enu->inst->vftypes)
            for (auto ft : vf) if (ContainsRefOrSliceRec(ft, seen)) return true;
    } else if (t->kind == TY_VARIANT && t->var) {
        return ContainsRefOrSliceRec(t->var->adt, seen);
    }
    return false;
}

inline bool ContainsRefOrSlice(const TypeExpr *t) {
    unordered_set<const TypeExpr *> seen;
    return ContainsRefOrSliceRec(t, seen);
}

inline const SStruct *StructOfType(const TypeExpr *t) {
    while (t) {
        if (t->kind == TY_REF && t->ref) { t = t->ref->sub; continue; }
        if (t->kind == TY_SLICE) { t = t->sub; continue; }
        if (t->kind == TY_ARRAY && t->arr) { t = t->arr->sub; continue; }
        if (t->kind == TY_STRUCT && t->struc) return t->struc->st;
        return nullptr;
    }
    return nullptr;
}

inline bool IsShieldedFn(const Ast &ast, const SFunction *sf) {
    if (!sf || !sf->body || sf->isextern || sf->isexport || sf->is_top ||
        sf->isnested || sf->iscoro || sf->coro != nullptr || sf->isthread ||
        (!sf->params.empty() && sf->params[0].name == "frame#") ||
        sf->broken || sf->brokensig) return true;
    if (sf->issimd || sf->trusted || sf->shadow_tested || Ast::IsGpuKernel(sf)) return true;
    if (sf->line.fileidx < 0 || sf->line.fileidx >= (int)ast.sources.size() ||
        IsTestPath(ast.sources[sf->line.fileidx].first)) return true;
    for (auto &nt : sf->notes) {
        if (nt.name == "cold" || nt.name == "constant_time" || nt.name == "expect" ||
            nt.name == "boundary" || nt.name == "anti_slop_exempt") return true;
        for (string_view p : { "z3", "spec", "law", "vopr", "verify" }) {
            if (nt.ns == p || (nt.name.size() > p.size() + 2 &&
                nt.name.compare(0, p.size(), p) == 0 && nt.name[p.size()] == ':' && nt.name[p.size() + 1] == ':'))
                return true;
        }
    }
    return false;
}

inline bool IsShieldedStruct(const Ast &ast, const SStruct *st) {
    if (!st || st->broken || st->unknown || st->istuple || st->isanon || st->coro ||
        st->stateof || st->issealed || st->rawviewed || !st->invariants.empty()) return true;
    if (SkipFile(ast, st->line.fileidx)) return true;
    if (HasNote(st->notes, "boundary") || HasNote(st->notes, "align") || HasNote(st->notes, "c_abi") ||
        HasNote(st->notes, "secret") || HasNote(st->notes, "pii") ||
        HasNote(st->notes, "anti_slop_exempt") || HasNote(st->notes, "bits"))
        return true;
    for (auto &fd : st->fields)
        if (HasNote(fd.notes, "secret") || HasNote(fd.notes, "pii")) return true;
    return false;
}

inline int ParamIdxOf(const FnSpec *sp, const VarDef *vd) {
    if (!sp || !vd) return -1;
    for (size_t i = 0; i < sp->params.size(); i++)
        if (sp->params[i] == vd) return (int)i;
    return -1;
}

// Unified structural equality (when `callee == nullptr`, direct `ExprStructEq`;
// when `callee != nullptr`, substitutes callee parameters with `cargs`).
inline bool CondMatches(const Node *a, const Node *b, const FnSpec *callee = nullptr,
                        const vector<Node *> *cargs = nullptr, int depth = 0) {
    if (!callee && a == b) return true;
    if (!a || !b || depth > 12) return false;
    if (callee && cargs) {
        if (auto id = Is<Ident>(a); id && id->vdef) {
            int pi = ParamIdxOf(callee, id->vdef);
            return pi >= 0 && (size_t)pi < cargs->size() && CondMatches((*cargs)[pi], b, nullptr, nullptr, depth + 1);
        }
    }
    if (a->nkind != b->nkind) return false;
    if (auto ia = Is<Ident>(a)) {
        auto ib = Is<Ident>(b);
        return ia->vdef && ib->vdef ? ia->vdef == ib->vdef : ia->name == ib->name;
    }
    if (auto na = Is<IntLit>(a)) { auto nb = Is<IntLit>(b); return na->val == nb->val && na->uns == nb->uns; }
    if (auto ba = Is<BoolLit>(a)) return ba->val == Is<BoolLit>(b)->val;
    if (auto ua = Is<Unary>(a)) return ua->op == Is<Unary>(b)->op && CondMatches(ua->child, Is<Unary>(b)->child, callee, cargs, depth + 1);
    if (auto ba = Is<Binary>(a)) {
        auto bb = Is<Binary>(b);
        return ba->op == bb->op &&
               CondMatches(ba->left, bb->left, callee, cargs, depth + 1) &&
               CondMatches(ba->right, bb->right, callee, cargs, depth + 1);
    }
    if (auto da = Is<Dot>(a)) {
        auto db = Is<Dot>(b);
        return da->name == db->name && da->fieldidx == db->fieldidx &&
               CondMatches(da->obj, db->obj, callee, cargs, depth + 1);
    }
    if (auto xa = Is<Index>(a)) {
        auto xb = Is<Index>(b);
        return CondMatches(xa->obj, xb->obj, callee, cargs, depth + 1) &&
               CondMatches(xa->idx, xb->idx, callee, cargs, depth + 1);
    }
    return false;
}

inline int NegateCmpOp(int op) {
    switch (op) {
        case T_EQ: return T_NEQ; case T_NEQ: return T_EQ;
        case T_LT: return T_GTEQ; case T_GTEQ: return T_LT;
        case T_GT: return T_LTEQ; case T_LTEQ: return T_GT;
        default: return 0;
    }
}

// IEEE-754 NaN-safe logical negation matcher (`<` <-> `>=` and `>` <-> `<=` disabled on floats!).
inline bool CondIsNegation(const Node *a, const Node *b, const FnSpec *callee = nullptr,
                           const vector<Node *> *cargs = nullptr) {
    if (!a || !b) return false;
    if (auto ua = Is<Unary>(a); ua && ua->op == T_NOT && CondMatches(ua->child, b, callee, cargs)) return true;
    if (auto ub = Is<Unary>(b); ub && ub->op == T_NOT && CondMatches(a, ub->child, callee, cargs)) return true;
    if (auto ba = Is<Binary>(a), bb = Is<Binary>(b); ba && bb) {
        int nop = NegateCmpOp(ba->op);
        if (nop != 0 && bb->op == nop) {
            bool ordered = (ba->op == T_LT || ba->op == T_LTEQ || ba->op == T_GT || ba->op == T_GTEQ);
            if (ordered && (IsFloatType(ba->left->exprtype) || IsFloatType(ba->right->exprtype) ||
                            IsFloatType(bb->left->exprtype) || IsFloatType(bb->right->exprtype)))
                return false;
            if (CondMatches(ba->left, bb->left, callee, cargs) && CondMatches(ba->right, bb->right, callee, cargs))
                return true;
        }
    }
    return false;
}

inline const VarDef *RootVarOfRef(const Node *n) {
    while (n) {
        if (auto id = Is<Ident>(n)) return id->vdef;
        if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
        if (auto ac = Is<AsCast>(n)) { n = ac->child; continue; }
        if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
        if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
        if (auto sl = Is<SliceExpr>(n)) { n = sl->obj; continue; }
        return nullptr;
    }
    return nullptr;
}

inline void CollectReferencedVars(const Node *n, unordered_set<const VarDef *> &out) {
    if (!n) return;
    if (auto id = Is<Ident>(n); id && id->vdef) out.insert(id->vdef);
    RunChildren(const_cast<Node *>(n), [&](Node *ch) { CollectReferencedVars(ch, out); });
}

struct WriteSummary {
    unordered_set<const VarDef *> vars;
    bool may_alias = false;
};
using WriteCache = unordered_map<const Node *, WriteSummary>;

// Step 42-0: O(N) bottom-up memoized write-set collector (replaces O(N^2) subtree re-walks).
inline const WriteSummary &GetWrittenVars(const Node *n, const Purity &purity, WriteCache &cache) {
    static const WriteSummary kEmpty;
    if (!n) return kEmpty;
    if (auto it = cache.find(n); it != cache.end()) return it->second;
    WriteSummary ws;
    auto merge_child = [&](const Node *ch) {
        if (!ch) return;
        const auto &cw = GetWrittenVars(ch, purity, cache);
        if (cw.may_alias) ws.may_alias = true;
        if (!cw.vars.empty()) ws.vars.insert(cw.vars.begin(), cw.vars.end());
    };
    auto mark_write = [&](const Node *target) {
        auto rv = RootVarOfRef(target);
        if (!rv) { ws.may_alias = true; return; }
        ws.vars.insert(rv);
        if (rv->isglobal || rv->addrtaken || ContainsRefOrSlice(rv->type)) ws.may_alias = true;
    };
    if (auto ife = Is<IfExpr>(n); ife && ife->lowered) {
        merge_child(ife->lowered);
        return cache.emplace(n, std::move(ws)).first->second;
    }
    if (auto me = Is<MatchExpr>(n)) {
        if (me->lowered) {
            merge_child(me->lowered);
            return cache.emplace(n, std::move(ws)).first->second;
        }
        for (auto &arm : me->arms) {
            if (arm.pat.byref || (arm.binder && IsMutRefOrSlice(arm.binder->type))) {
                mark_write(me->scrutinee);
                ws.may_alias = true;
            }
        }
    }
    if (auto asg = Is<Assign>(n)) {
        mark_write(asg->lval);
    } else if (auto inc = Is<IncDec>(n)) {
        mark_write(inc->lval);
    } else if (auto fl = Is<ForLoop>(n); fl && fl->byref) {
        mark_write(fl->iter);
        ws.may_alias = true;
    } else if (auto vd = Is<VarDecl>(n)) {
        if (!vd->lowered_stmts.empty()) {
            for (auto ls : vd->lowered_stmts) merge_child(ls);
            return cache.emplace(n, std::move(ws)).first->second;
        }
        bool binds_mut = false;
        for (auto d : vd->defs) if (d && (vd->byref || IsMutRefOrSlice(d->type))) {
            binds_mut = true; break;
        }
        if (binds_mut) {
            for (auto in : vd->inits) mark_write(in);
            ws.may_alias = true;
        }
    } else if (auto call = Is<Call>(n)) {
        if (call->lowered) {
            merge_child(call->lowered);
            return cache.emplace(n, std::move(ws)).first->second;
        }
        if (call->builtin == B_TUPLE_CTOR && call->defaultinit) {
            merge_child(call->defaultinit);
            return cache.emplace(n, std::move(ws)).first->second;
        }
        auto args = call->ArgNodes();
        if (call->spec) {
            if (!purity.IsPure(call->spec)) ws.may_alias = true;
            for (size_t i = 0; i < args.size() && i < call->spec->params.size(); i++)
                if (call->spec->params[i] && IsMutRefOrSlice(call->spec->params[i]->type))
                    mark_write(args[i]);
        } else if (call->builtin >= 0) {
            uint32_t fl = BuiltinByKind(call->builtin).flags;
            if ((fl & BF_WRITE) && !args.empty()) mark_write(args[0]);
            if ((fl & BF_OUTARG) && args.size() >= 2) mark_write(args[1]);
            if (call->builtin == B_CT_CSWAP) {
                if (args.size() >= 2) mark_write(args[1]);
                if (args.size() >= 3) mark_write(args[2]);
            }
            if (call->builtin == B_MOVE_FROM && args.size() >= 2) mark_write(args[1]);
            if ((call->builtin == B_TAKE || call->builtin == B_REPLACE || call->builtin == B_RESUME) && !args.empty())
                mark_write(args[0]);
            if (!Purity::BuiltinOk(call->builtin)) ws.may_alias = true;
        } else {
            ws.may_alias = true;
            for (auto a : args) mark_write(a);
        }
    }
    RunChildren(const_cast<Node *>(n), [&](Node *ch) { merge_child(ch); });
    return cache.emplace(n, std::move(ws)).first->second;
}

inline bool MentionsTenantDefense(const Node *n) {
    bool hit = false;
    std::function<void(const Node *)> walk = [&](const Node *x) {
        if (!x || hit) return;
        if (auto id = Is<Ident>(x)) {
            if (id->name.find("tenant") != string_view::npos || id->name.find("auth") != string_view::npos ||
                id->name.find("secret") != string_view::npos || id->name.find("policy") != string_view::npos)
                hit = true;
        } else if (auto d = Is<Dot>(x)) {
            if (d->name.find("tenant") != string_view::npos || d->name.find("policy") != string_view::npos)
                hit = true;
        }
        RunChildren(const_cast<Node *>(x), [&](Node *ch) { walk(ch); });
    };
    walk(n);
    return hit;
}

inline bool BlockAlwaysReturns(const Block *b) {
    if (!b) return false;
    for (auto st : b->stmts) if (Is<Return>(st)) return true;
    return b->tail && Is<Return>(b->tail);
}

inline bool VarsUntouched(const unordered_set<const VarDef *> &need, const unordered_set<const VarDef *> &written) {
    for (auto v : need) if (written.count(v)) return false;
    return true;
}

// Dominating fact shared by BOTH `U6` (redundant branches) and `U9` (caller-dominated guards).
struct DomGuard {
    const Node *expr = nullptr;
    bool truth = true;
    unordered_set<const VarDef *> vars;
};

inline bool NodeAlwaysReturns(const Node *n) {
    if (!n) return false;
    if (auto b = Is<Block>(n)) return BlockAlwaysReturns(b);
    if (auto ife = Is<IfExpr>(n); ife && !ife->lowered && ife->contract == 0)
        return BlockAlwaysReturns(ife->thenb) && ife->elseb && NodeAlwaysReturns(ife->elseb);
    return false;
}

inline void PruneGuards(vector<DomGuard> &guards, const unordered_set<const VarDef *> &written,
                        bool may_alias, const unordered_map<const VarDef *, VarUsage> &usage) {
    if (guards.empty() || (written.empty() && !may_alias)) return;
    size_t w = 0;
    for (size_t i = 0; i < guards.size(); i++) {
        bool kill = false;
        for (auto v : guards[i].vars) {
            if (!v) continue;
            bool aliased = false;
            if (may_alias) {
                if (v->isglobal || v->addrtaken || ContainsRefOrSlice(v->type)) aliased = true;
                else if (auto uit = usage.find(v); uit != usage.end() && uit->second.addrof > 0) aliased = true;
            }
            if (written.count(v) || aliased) {
                kill = true;
                break;
            }
        }
        if (!kill) {
            if (w != i) guards[w] = std::move(guards[i]);
            w++;
        }
    }
    guards.resize(w);
}

inline void PruneGuardsNode(vector<DomGuard> &guards, const Node *n, const Purity &purity,
                            WriteCache &wcache, const unordered_map<const VarDef *, VarUsage> &usage) {
    if (guards.empty() || !n) return;
    const auto &ws = GetWrittenVars(n, purity, wcache);
    PruneGuards(guards, ws.vars, ws.may_alias, usage);
}

// ---- U6: Shielded Redundant Branches ----
template<typename RecordFn>
inline void ScanU6Branches(const Node *n, const Purity &purity, WriteCache &wcache,
                           const unordered_map<const VarDef *, VarUsage> &usage,
                           vector<DomGuard> &dom, RecordFn &record) {
    if (!n) return;
    if (auto df = Is<Defer>(n)) {
        vector<DomGuard> empty_dom;
        ScanU6Branches(df->body, purity, wcache, usage, empty_dom, record);
        return;
    }
    if (auto blk = Is<Block>(n)) {
        vector<DomGuard> cur = dom;
        for (auto st : blk->stmts) {
            ScanU6Branches(st, purity, wcache, usage, cur, record);
            if (auto ife = Is<IfExpr>(st); ife && !ife->lowered && !ife->contract && !ife->elseb && BlockAlwaysReturns(ife->thenb)) {
                const auto &cw = GetWrittenVars(ife->cond, purity, wcache);
                PruneGuards(cur, cw.vars, cw.may_alias, usage);
                DomGuard dc { ife->cond, false, {} };
                CollectReferencedVars(ife->cond, dc.vars);
                if (!dc.vars.empty() && !MentionsTenantDefense(ife->cond) && VarsUntouched(dc.vars, cw.vars))
                    cur.push_back(std::move(dc));
                continue;
            }
            PruneGuardsNode(cur, st, purity, wcache, usage);
        }
        if (blk->tail) ScanU6Branches(blk->tail, purity, wcache, usage, cur, record);
        return;
    }
    if (auto ife = Is<IfExpr>(n); ife && !ife->contract) {
        if (ife->lowered) {
            ScanU6Branches(ife->lowered, purity, wcache, usage, dom, record);
            return;
        }
        if (!MentionsTenantDefense(ife->cond)) {
            const char *why = nullptr;
            if (auto bl = Is<BoolLit>(ife->cond)) {
                why = bl->val ? "condition is always true" : "condition is always false";
            } else {
                for (auto &dc : dom) {
                    if (CondMatches(dc.expr, ife->cond)) {
                        why = dc.truth ? "branch condition already proved true by dominating guard"
                                       : "branch condition already proved false by dominating guard";
                        break;
                    }
                    if (CondIsNegation(dc.expr, ife->cond)) {
                        why = dc.truth ? "branch condition contradicts dominating guard (always false)"
                                       : "branch condition implied true by dominating guard";
                        break;
                    }
                }
            }
            if (why) record(ife, why);
        }
        const auto &cw = GetWrittenVars(ife->cond, purity, wcache);
        vector<DomGuard> base = dom;
        PruneGuards(base, cw.vars, cw.may_alias, usage);
        DomGuard tdc { ife->cond, true, {} };
        CollectReferencedVars(ife->cond, tdc.vars);
        bool push_ok = !tdc.vars.empty() && VarsUntouched(tdc.vars, cw.vars);
        vector<DomGuard> tdom = base;
        if (push_ok) tdom.push_back(tdc);
        ScanU6Branches(ife->thenb, purity, wcache, usage, tdom, record);
        if (ife->elseb) {
            vector<DomGuard> edom = base;
            if (push_ok) edom.push_back(DomGuard { ife->cond, false, tdc.vars });
            ScanU6Branches(ife->elseb, purity, wcache, usage, edom, record);
        }
        return;
    }
    if (auto lp = Is<ForLoop>(n)) {
        ScanU6Branches(lp->iter, purity, wcache, usage, dom, record);
        vector<DomGuard> ldom = dom;
        PruneGuardsNode(ldom, lp, purity, wcache, usage);
        ScanU6Branches(lp->body, purity, wcache, usage, ldom, record);
        return;
    }
    if (auto wh = Is<While>(n)) {
        vector<DomGuard> ldom = dom;
        if (!ldom.empty()) {
            PruneGuardsNode(ldom, wh->cond, purity, wcache, usage);
            PruneGuardsNode(ldom, wh->body, purity, wcache, usage);
        }
        ScanU6Branches(wh->cond, purity, wcache, usage, ldom, record);
        ScanU6Branches(wh->body, purity, wcache, usage, ldom, record);
        return;
    }
    if (auto le = Is<LoopExpr>(n)) {
        vector<DomGuard> ldom = dom;
        PruneGuardsNode(ldom, le->body, purity, wcache, usage);
        ScanU6Branches(le->body, purity, wcache, usage, ldom, record);
        return;
    }
    if (auto me = Is<MatchExpr>(n)) {
        if (me->lowered) { ScanU6Branches(me->lowered, purity, wcache, usage, dom, record); return; }
        vector<DomGuard> mbase = dom;
        auto scan_prune = [&](const Node *e) {
            if (!e) return;
            ScanU6Branches(e, purity, wcache, usage, mbase, record);
            PruneGuardsNode(mbase, e, purity, wcache, usage);
        };
        scan_prune(me->scrutinee);
        for (auto es : me->extra_scrutinees) scan_prune(es);
        for (auto &arm : me->arms) {
            vector<DomGuard> ag = mbase;
            if (!ag.empty() && (arm.pat.byref || (arm.binder && IsMutRefOrSlice(arm.binder->type)))) {
                unordered_set<const VarDef *> w;
                if (auto rv = RootVarOfRef(me->scrutinee)) w.insert(rv);
                PruneGuards(ag, w, true, usage);
            }
            if (arm.guard) {
                ScanU6Branches(arm.guard, purity, wcache, usage, ag, record);
                if (!ag.empty() || !mbase.empty()) {
                    const auto &gw = GetWrittenVars(arm.guard, purity, wcache);
                    PruneGuards(ag, gw.vars, gw.may_alias, usage);
                    PruneGuards(mbase, gw.vars, gw.may_alias, usage);
                }
            }
            ScanU6Branches(arm.body, purity, wcache, usage, ag, record);
        }
        return;
    }
    if (auto bi = Is<Binary>(n)) {
        vector<DomGuard> cur = dom;
        ScanU6Branches(bi->left, purity, wcache, usage, cur, record);
        PruneGuardsNode(cur, bi->left, purity, wcache, usage);
        ScanU6Branches(bi->right, purity, wcache, usage, cur, record);
        return;
    }
    if (auto call = Is<Call>(n)) {
        if (call->lowered) { ScanU6Branches(call->lowered, purity, wcache, usage, dom, record); return; }
        if (call->builtin == B_TUPLE_CTOR && call->defaultinit) {
            ScanU6Branches(call->defaultinit, purity, wcache, usage, dom, record);
            return;
        }
        vector<DomGuard> cur = dom;
        for (auto a : call->ArgNodes()) {
            ScanU6Branches(a, purity, wcache, usage, cur, record);
            PruneGuardsNode(cur, a, purity, wcache, usage);
        }
        if (call->defaultinit) {
            vector<DomGuard> empty_dom;
            ScanU6Branches(call->defaultinit, purity, wcache, usage, empty_dom, record);
        }
        if (call->fvbody) {
            vector<DomGuard> empty_dom;
            ScanU6Branches(call->fvbody, purity, wcache, usage, empty_dom, record);
        }
        return;
    }
    vector<DomGuard> cur = dom;
    RunChildren(const_cast<Node *>(n), [&](Node *ch) {
        ScanU6Branches(ch, purity, wcache, usage, cur, record);
        PruneGuardsNode(cur, ch, purity, wcache, usage);
    });
}

// ---- U8: Classroot-Proved Pointwise-Independent Fusible Sibling Loops ----
inline bool LoopHasSideEffectsOrControl(const Node *n, const Purity &purity) {
    if (!n) return false;
    if (Is<ForLoop>(n) || Is<While>(n) || Is<LoopExpr>(n) || Is<Break>(n) || Is<Continue>(n) ||
        Is<Return>(n) || Is<Yield>(n) || Is<Defer>(n)) return true;
    if (auto call = Is<Call>(n)) {
        if (call->spec) {
            if (!purity.IsPure(call->spec)) return true;
            uint32_t eff = purity.EffectsOf(call->spec);
            if (eff & (EF_IMPURE | EF_TRUSTED | EF_ABORT | EF_BLOCKING | EF_FS | EF_NET |
                       EF_THREAD | EF_EXTERN | EF_ALLOC | EF_SUSPEND | EF_DEBUG | EF_OS_TIME))
                return true;
        } else if (call->builtin >= 0) {
            uint32_t fl = BuiltinByKind(call->builtin).flags;
            if ((fl & (BF_WRITE | BF_OUTARG)) || !Purity::BuiltinOk(call->builtin) ||
                call->builtin == B_ABORT || call->builtin == B_ASSERT || call->builtin == B_TAKE ||
                call->builtin == B_REPLACE || call->builtin == B_RESUME || call->builtin == B_CT_CSWAP ||
                call->builtin == B_MOVE_FROM || call->builtin == B_PRINT || call->builtin == B_EPRINT)
                return true;
        } else {
            return true; // Indirect/dispatch/closure call
        }
    }
    bool bad = false;
    RunChildren(const_cast<Node *>(n), [&](Node *ch) { if (!bad && LoopHasSideEffectsOrControl(ch, purity)) bad = true; });
    return bad;
}

struct LoopAccess {
    unordered_set<const VarDef *> scalar_reads, scalar_writes;
    unordered_set<const VarDef *> idx_reads_i, idx_writes_i;
    bool has_non_pointwise = false;
};

// Base array of a pointwise index: `a[i]`, SoA column `a.col[i]`, or owned fixed-array field `s.arr[i]`
// (rejects slice/ref fields like `pair.a[i]` where `pair.a` and `pair.b` could overlap, and nested `Index`).
inline const VarDef *PointwiseBaseVar(const Node *obj) {
    if (auto id = Is<Ident>(obj)) return id->vdef;
    if (auto d = Is<Dot>(obj)) {
        if (d->colidx >= 0) return PointwiseBaseVar(d->obj);
        if (d->IsField() && d->obj && !ContainsRefOrSlice(d->exprtype) && !ContainsRefOrSlice(d->obj->exprtype))
            return PointwiseBaseVar(d->obj);
    }
    return nullptr;
}

inline void AnalyzeLoopAccess(const Node *n, const VarDef *iv, LoopAccess &acc, bool in_lval = false) {
    if (!n || acc.has_non_pointwise) return;
    if (auto asg = Is<Assign>(n)) {
        AnalyzeLoopAccess(asg->lval, iv, acc, true);
        if (asg->op != T_ASSIGN) AnalyzeLoopAccess(asg->lval, iv, acc, false);
        AnalyzeLoopAccess(asg->rhs, iv, acc, false);
        return;
    }
    if (auto inc = Is<IncDec>(n)) {
        AnalyzeLoopAccess(inc->lval, iv, acc, true);
        AnalyzeLoopAccess(inc->lval, iv, acc, false);
        return;
    }
    if (auto d = Is<Dot>(n)) {
        AnalyzeLoopAccess(d->obj, iv, acc, in_lval);
        return;
    }
    if (auto idx = Is<Index>(n)) {
        auto arr = PointwiseBaseVar(idx->obj);
        auto iv_id = Is<Ident>(idx->idx);
        if (!arr || !iv_id || iv_id->vdef != iv) {
            acc.has_non_pointwise = true;
            return;
        }
        if (in_lval) acc.idx_writes_i.insert(arr);
        else acc.idx_reads_i.insert(arr);
        return;
    }
    if (auto id = Is<Ident>(n); id && id->vdef && id->vdef != iv) {
        if (in_lval) acc.scalar_writes.insert(id->vdef);
        else acc.scalar_reads.insert(id->vdef);
        return;
    }
    RunChildren(const_cast<Node *>(n), [&](Node *ch) { AnalyzeLoopAccess(ch, iv, acc, false); });
}

inline bool VarsDisjointByClassroot(const FnSpec *sp, const VarDef *a, const VarDef *b,
                                    const unordered_map<const VarDef *, VarUsage> &usage) {
    if (!a || !b || a == b) return false;
    auto is_isolated_val = [&](const VarDef *v) {
        if (!v || v->isglobal || v->addrtaken || !v->type || ContainsRefOrSlice(v->type)) return false;
        auto uit = usage.find(v);
        return uit == usage.end() || uit->second.addrof == 0;
    };
    // A distinct non-global, non-address-taken value holding no ref/slice (e.g. `n: i64` param or local owned array)
    // cannot alias any other variable.
    if (is_isolated_val(a) || is_isolated_val(b)) return true;
    int ia = ParamIdxOf(sp, a), ib = ParamIdxOf(sp, b);
    if (ia < 0 || ib < 0) return false;
    // Two slice/ref params: distinct exact classroots (or distinct non-byteview SoA cols) prove non-aliasing.
    if (sp->sf->isextern || sp->sf->isexport || ia >= (int)sp->roots.size() || ib >= (int)sp->roots.size()) return false;
    const auto &ra = sp->roots[ia], &rb = sp->roots[ib];
    if (!ra.exact || !rb.exact || ra.unknown || rb.unknown ||
        ra.cls <= 0 || rb.cls <= 0 ||
        ra.ownerparam >= 0 || rb.ownerparam >= 0) return false;
    if (ib < (int)sp->views.size() && sp->views[ib].cls == ra.cls) return false;
    if (ia < (int)sp->views.size() && sp->views[ia].cls == rb.cls) return false;
    if (ra.cls != rb.cls) return true;
    return ra.colidx >= 0 && rb.colidx >= 0 && ra.colidx != rb.colidx && !ra.byteview && !rb.byteview;
}

inline bool LoopsPointwiseFusible(const FnSpec *sp, const ForLoop *la, const ForLoop *lb, const Purity &purity,
                                  const unordered_map<const VarDef *, VarUsage> &usage) {
    if (!la || !lb || !la->vdef || !lb->vdef || la->iterkind != IK_RANGE || lb->iterkind != IK_RANGE) return false;
    auto ra = Is<RangeExpr>(la->iter), rb = Is<RangeExpr>(lb->iter);
    if (!ra || !rb || !CondMatches(ra->lo, rb->lo) || !CondMatches(ra->hi, rb->hi)) return false;
    if (LoopHasSideEffectsOrControl(la->body, purity) || LoopHasSideEffectsOrControl(lb->body, purity)) return false;
    LoopAccess aa, ab;
    AnalyzeLoopAccess(la->body, la->vdef, aa);
    AnalyzeLoopAccess(lb->body, lb->vdef, ab);
    if (aa.has_non_pointwise || ab.has_non_pointwise) return false;
    if (aa.idx_writes_i.empty() && ab.idx_writes_i.empty() && aa.idx_reads_i.empty() && ab.idx_reads_i.empty())
        return false;
    auto may_alias = [&](const VarDef *u, const VarDef *v) -> bool {
        return u == v || !VarsDisjointByClassroot(sp, u, v, usage);
    };
    auto sets_alias = [&](const unordered_set<const VarDef *> &s1, const unordered_set<const VarDef *> &s2) -> bool {
        for (auto u : s1) for (auto v : s2) if (may_alias(u, v)) return true;
        return false;
    };
    unordered_set<const VarDef *> bvars;
    CollectReferencedVars(ra->lo, bvars);
    CollectReferencedVars(ra->hi, bvars);
    if (sets_alias(bvars, aa.scalar_writes) || sets_alias(bvars, ab.scalar_writes) ||
        sets_alias(bvars, aa.idx_writes_i) || sets_alias(bvars, ab.idx_writes_i)) return false;
    if (sets_alias(aa.scalar_writes, ab.scalar_reads) || sets_alias(aa.scalar_writes, ab.scalar_writes) ||
        sets_alias(aa.scalar_writes, ab.idx_reads_i) || sets_alias(aa.scalar_writes, ab.idx_writes_i)) return false;
    if (sets_alias(ab.scalar_writes, aa.scalar_reads) || sets_alias(ab.scalar_writes, aa.idx_reads_i)) return false;
    if (sets_alias(aa.idx_writes_i, ab.scalar_reads) || sets_alias(aa.idx_writes_i, ab.scalar_writes)) return false;
    if (sets_alias(ab.idx_writes_i, aa.scalar_reads) || sets_alias(ab.idx_writes_i, aa.scalar_writes)) return false;
    for (auto wa : aa.idx_writes_i) {
        for (auto rbv : ab.idx_reads_i)
            if (wa != rbv && !VarsDisjointByClassroot(sp, wa, rbv, usage)) return false;
        for (auto wbv : ab.idx_writes_i)
            if (wa != wbv && !VarsDisjointByClassroot(sp, wa, wbv, usage)) return false;
    }
    for (auto wb : ab.idx_writes_i)
        for (auto rav : aa.idx_reads_i)
            if (wb != rav && !VarsDisjointByClassroot(sp, wb, rav, usage)) return false;
    return true;
}

template<typename RecordFn>
inline void CollectU8Pairs(const Block *blk, const FnSpec *sp, const Purity &purity,
                           const unordered_map<const VarDef *, VarUsage> &usage, RecordFn &record) {
    if (!blk) return;
    vector<const Node *> seq;
    seq.reserve(blk->stmts.size() + (blk->tail ? 1 : 0));
    for (auto st : blk->stmts) seq.push_back(st);
    if (blk->tail) seq.push_back(blk->tail);
    for (size_t i = 0; i + 1 < seq.size(); i++) {
        auto la = Is<ForLoop>(seq[i]);
        auto lb = Is<ForLoop>(seq[i + 1]);
        if (la && lb && LoopsPointwiseFusible(sp, la, lb, purity, usage)) record(la, lb);
    }
    for (auto st : seq) {
        if (auto ife = Is<IfExpr>(st); ife && !ife->lowered) {
            CollectU8Pairs(ife->thenb, sp, purity, usage, record);
            if (auto eb = Is<Block>(ife->elseb)) CollectU8Pairs(eb, sp, purity, usage, record);
        } else if (auto fl = Is<ForLoop>(st)) CollectU8Pairs(fl->body, sp, purity, usage, record);
        else if (auto wh = Is<While>(st)) CollectU8Pairs(wh->body, sp, purity, usage, record);
        else if (auto le = Is<LoopExpr>(st)) CollectU8Pairs(le->body, sp, purity, usage, record);
    }
}

// ---- Dir 3 (`--level=deep`): Bounded Z3 QF_BV Surviving-Mutant Dichotomy ----
#ifdef GOOSE_Z3
struct Z3DeepState {
    Z3_context ctx = nullptr;
    unordered_map<const VarDef *, Z3_ast> env;
    vector<Z3_ast> req_asts;
    const Node *mut_target = nullptr;
    int mut_op = 0;

    Z3_ast EncodeExpr(const Node *n) {
        if (!n) return nullptr;
        if (auto id = Is<Ident>(n); id && id->vdef) {
            auto it = env.find(id->vdef);
            return it != env.end() ? it->second : nullptr;
        }
        if (auto il = Is<IntLit>(n)) {
            int bits = (n->exprtype && n->exprtype->kind == TY_INT) ? IntBits(n->exprtype->intstorage) : 64;
            if (bits <= 0 || bits > 64) bits = 64;
            Z3_sort srt = Z3_mk_bv_sort(ctx, (unsigned)bits);
            return il->uns ? Z3_mk_unsigned_int64(ctx, (uint64_t)il->val, srt) : Z3_mk_int64(ctx, il->val, srt);
        }
        if (auto bl = Is<BoolLit>(n)) return bl->val ? Z3_mk_true(ctx) : Z3_mk_false(ctx);
        if (auto un = Is<Unary>(n)) {
            Z3_ast c = EncodeExpr(un->child);
            if (!c) return nullptr;
            Z3_sort_kind sk = Z3_get_sort_kind(ctx, Z3_get_sort(ctx, c));
            if (un->op == T_NOT && sk == Z3_BOOL_SORT) return Z3_mk_not(ctx, c);
            if (un->op == T_MINUS && sk == Z3_BV_SORT) return Z3_mk_bvneg(ctx, c);
            return nullptr;
        }
        if (auto bi = Is<Binary>(n)) {
            Z3_ast l = EncodeExpr(bi->left), r = EncodeExpr(bi->right);
            if (!l || !r || Z3_get_sort(ctx, l) != Z3_get_sort(ctx, r)) return nullptr;
            Z3_sort_kind sk = Z3_get_sort_kind(ctx, Z3_get_sort(ctx, l));
            int op = (n == mut_target && mut_op != 0) ? mut_op : bi->op;
            if (op == T_ANDAND || op == T_OROR) {
                if (sk != Z3_BOOL_SORT) return nullptr;
                Z3_ast pair[2] = { l, r };
                return op == T_ANDAND ? Z3_mk_and(ctx, 2, pair) : Z3_mk_or(ctx, 2, pair);
            }
            if (op == T_EQ) return Z3_mk_eq(ctx, l, r);
            if (op == T_NEQ) return Z3_mk_not(ctx, Z3_mk_eq(ctx, l, r));
            if (sk != Z3_BV_SORT) return nullptr;
            if (op == T_PLUS) return Z3_mk_bvadd(ctx, l, r);
            if (op == T_MINUS) return Z3_mk_bvsub(ctx, l, r);
            if (!bi->left->exprtype || !bi->right->exprtype ||
                bi->left->exprtype->kind != TY_INT || bi->right->exprtype->kind != TY_INT)
                return nullptr;
            bool lu = IsUnsigned(bi->left->exprtype->intstorage);
            bool ru = IsUnsigned(bi->right->exprtype->intstorage);
            if (lu != ru) return nullptr;
            switch (op) {
                case T_LT:   return lu ? Z3_mk_bvult(ctx, l, r) : Z3_mk_bvslt(ctx, l, r);
                case T_LTEQ: return lu ? Z3_mk_bvule(ctx, l, r) : Z3_mk_bvsle(ctx, l, r);
                case T_GT:   return lu ? Z3_mk_bvugt(ctx, l, r) : Z3_mk_bvsgt(ctx, l, r);
                case T_GTEQ: return lu ? Z3_mk_bvuge(ctx, l, r) : Z3_mk_bvsge(ctx, l, r);
                default: return nullptr;
            }
        }
        if (auto ife = Is<IfExpr>(n); ife && !ife->lowered && !ife->contract && ife->thenb && ife->elseb) {
            Z3_ast c = EncodeExpr(ife->cond);
            Z3_ast tv = EncodeBlockVal(ife->thenb, false, false);
            Z3_ast ev = EncodeElseVal(ife->elseb, false, false);
            if (!c || !tv || !ev) return nullptr;
            if (Z3_get_sort_kind(ctx, Z3_get_sort(ctx, c)) != Z3_BOOL_SORT) return nullptr;
            if (Z3_get_sort(ctx, tv) != Z3_get_sort(ctx, ev)) return nullptr;
            return Z3_mk_ite(ctx, c, tv, ev);
        }
        return nullptr;
    }

    Z3_ast EncodeElseVal(const Node *e, bool allow_req, bool allow_ret = true) {
        if (auto eb = Is<Block>(e)) return EncodeBlockVal(eb, allow_req, allow_ret);
        return EncodeExpr(e);
    }

    Z3_ast EncodeBlockVal(const Block *b, bool collect_req, bool allow_ret = true) {
        if (!b) return nullptr;
        auto saved = env;
        Z3_ast res = nullptr;
        for (size_t i = 0; i < b->stmts.size(); i++) {
            auto st = b->stmts[i];
            if (auto ife = Is<IfExpr>(st); ife && ife->contract != 0) {
                if (ife->contract == 1) {
                    // Lowered `requires` clause: MUST encode cleanly (never drop a precondition!).
                    Z3_ast rc = EncodeExpr(ife->cond);
                    if (!rc || Z3_get_sort_kind(ctx, Z3_get_sort(ctx, rc)) != Z3_BOOL_SORT) {
                        env = std::move(saved);
                        return nullptr;
                    }
                    if (collect_req) req_asts.push_back(rc);
                    continue;
                }
                env = std::move(saved);
                return nullptr; // Bail on `ensures` / unknown contract forms.
            }
            if (auto vd = Is<VarDecl>(st); vd && !vd->pat && vd->defs.size() == 1 && vd->inits.size() == 1) {
                Z3_ast iv = EncodeExpr(vd->inits[0]);
                if (!iv) { env = std::move(saved); return nullptr; }
                env[vd->defs[0]] = iv;
            } else if (auto ret = Is<Return>(st); allow_ret && ret && ret->vals.size() == 1) {
                res = EncodeExpr(ret->vals[0]);
                env = std::move(saved);
                return res;
            } else if (auto ife = Is<IfExpr>(st); allow_ret && ife && !ife->lowered && !ife->contract && BlockAlwaysReturns(ife->thenb)) {
                Z3_ast c = EncodeExpr(ife->cond);
                Z3_ast tv = EncodeBlockVal(ife->thenb, false, true);
                if (!c || !tv || Z3_get_sort_kind(ctx, Z3_get_sort(ctx, c)) != Z3_BOOL_SORT) {
                    env = std::move(saved);
                    return nullptr;
                }
                Z3_ast ev = nullptr;
                if (ife->elseb) {
                    if (!NodeAlwaysReturns(ife->elseb)) {
                        env = std::move(saved);
                        return nullptr;
                    }
                    ev = EncodeElseVal(ife->elseb, false, true);
                } else {
                    Block rest(b->line);
                    for (size_t j = i + 1; j < b->stmts.size(); j++) rest.stmts.push_back(b->stmts[j]);
                    rest.tail = b->tail;
                    ev = EncodeBlockVal(&rest, false, true);
                }
                if (!ev || Z3_get_sort(ctx, tv) != Z3_get_sort(ctx, ev)) {
                    env = std::move(saved);
                    return nullptr;
                }
                res = Z3_mk_ite(ctx, c, tv, ev);
                break;
            } else {
                env = std::move(saved);
                return nullptr;
            }
        }
        if (!res && b->tail) res = EncodeExpr(b->tail);
        env = std::move(saved);
        return res;
    }
};

inline int DeepFlipOp(int op) {
    switch (op) {
        case T_LT: return T_LTEQ; case T_LTEQ: return T_LT;
        case T_GT: return T_GTEQ; case T_GTEQ: return T_GT;
        case T_EQ: return T_NEQ;  case T_NEQ: return T_EQ;
        case T_PLUS: return T_MINUS; case T_MINUS: return T_PLUS;
        case T_ANDAND: return T_OROR; case T_OROR: return T_ANDAND;
        default: return 0;
    }
}

inline void CollectDeepMutSites(const Node *n, vector<const Binary *> &out) {
    if (!n || out.size() >= 6) return;
    if (auto ife = Is<IfExpr>(n); ife && ife->contract != 0) return; // Never mutate contracts!
    if (auto bi = Is<Binary>(n); bi && DeepFlipOp(bi->op) != 0) out.push_back(bi);
    RunChildren(const_cast<Node *>(n), [&](Node *ch) { CollectDeepMutSites(ch, out); });
}
#endif

}  // namespace unslop_structural_detail

// Entrypoint invoked from `RunUnslopPreOpt` when `cfg.level != "proven"` (`advisory|structural|deep`).
inline void RunUnslopStructural(Ast &ast, const Purity &purity, const UnslopConfig &cfg,
                                const unordered_map<const VarDef *, unslop_detail::VarUsage> &usage,
                                vector<UnslopFinding> &all,
                                const unordered_map<int, vector<pair<int, int>>> *diff_fi_ranges) {
    using namespace unslop_detail;
    using namespace unslop_structural_detail;

    const bool want_adv = (cfg.level == "advisory" || cfg.level == "structural" || cfg.level == "deep");
    const bool want_str = (cfg.level == "structural" || cfg.level == "deep");
    const bool want_deep = (cfg.level == "deep");
    if (!want_adv) return;
    auto span_in_diff = [&](int fi, int lo, int hi) -> bool {
        if (!diff_fi_ranges) return true;
        auto it = diff_fi_ranges->find(fi);
        if (it == diff_fi_ranges->end() || it->second.empty()) return false;
        if (hi < lo) return true;
        for (auto &[a, b] : it->second)
            if (a <= hi && lo <= b) return true;
        return false;
    };

    string cwd_lo = CurrentCwdLo();
    auto rel_file = [&](int fi) -> string { return RelFilePath(cwd_lo, ast.sources[fi].first); };
    set<tuple<string, int, int, int, string>> emitted_keys;
    auto emit = [&](const char *rule, const char *taxon, const char *tier, const char *proof_kind,
                    int fi, int line, int col, int end_line, const string &fn, const string &sym,
                    string msg, string suggestion, const char *edit_kind, int impact, const string &salt) {
        if (fi < 0 || fi >= (int)ast.sources.size()) return;
        if (!emitted_keys.insert({ string(rule), fi, line, col, sym }).second) return;
        UnslopFinding f;
        f.rule = rule; f.taxon = taxon; f.tier = tier; f.proof_kind = proof_kind;
        f.file = rel_file(fi); f.fileidx = fi; f.line = line; f.col = col; f.end_line = end_line;
        f.fn = fn; f.sym = sym; f.msg = std::move(msg); f.suggestion = std::move(suggestion);
        f.edit_kind = edit_kind; f.impact = impact; f.safe_edit = false;
        f.safety = (string_view(tier) == "proven_lossless") ? RepairSafety::Lossless : RepairSafety::Advisory;
        f.fix_id = MakeFixId(f.rule, f.file, f.fn, f.sym, salt);
        all.push_back(std::move(f));
    };

    // Pre-pass: gather address-taken functions, struct field reads (incl. SoA/destructuring/whole-struct ops),
    // and closed-world call sites keyed by `SFunction *` across ALL monomorphizations + global initializers.
    unordered_set<const SFunction *> addr_taken;
    unordered_map<const SStruct *, unordered_set<int>> struct_field_reads;
    std::function<void(const TypeExpr *, unordered_set<const TypeExpr *> &)> mark_type_fields_rec =
        [&](const TypeExpr *t, unordered_set<const TypeExpr *> &seen) {
            if (!t || !seen.insert(t).second) return;
            if (t->kind == TY_REF && t->ref) { mark_type_fields_rec(t->ref->sub, seen); return; }
            if (t->kind == TY_SLICE) { mark_type_fields_rec(t->sub, seen); return; }
            if (t->kind == TY_ARRAY && t->arr) { mark_type_fields_rec(t->arr->sub, seen); return; }
            if (t->kind == TY_STRUCT && t->struc) {
                if (auto *st = t->struc->st) {
                    auto &s = struct_field_reads[st];
                    for (int k = 0; k < (int)st->fields.size(); k++) {
                        s.insert(k);
                        mark_type_fields_rec(st->fields[k].type, seen);
                    }
                }
                if (t->struc->inst) {
                    for (auto ft : t->struc->inst->ftypes) mark_type_fields_rec(ft, seen);
                }
                for (auto a : t->struc->args) mark_type_fields_rec(a, seen);
            } else if (t->kind == TY_ENUM && t->enu) {
                if (t->enu->inst) {
                    for (auto &vf : t->enu->inst->vftypes)
                        for (auto ft : vf) mark_type_fields_rec(ft, seen);
                }
                if (t->enu->en) {
                    for (auto &v : t->enu->en->variants)
                        for (auto &fld : v.fields) mark_type_fields_rec(fld.type, seen);
                }
                for (auto a : t->enu->args) mark_type_fields_rec(a, seen);
            } else if (t->kind == TY_VARIANT && t->var) {
                mark_type_fields_rec(t->var->adt, seen);
            }
        };
    auto mark_type_fields_read = [&](const TypeExpr *t) {
        if (!t) return;
        unordered_set<const TypeExpr *> seen;
        mark_type_fields_rec(t, seen);
    };
    for (auto sf : ast.functions) {
        if (!sf || (!sf->isextern && !sf->isexport)) continue;
        for (auto &p : sf->params) mark_type_fields_read(p.type);
        for (auto r : sf->rets) mark_type_fields_read(r);
    }

    struct CallSiteInfo {
        const FnSpec *callee_spec = nullptr;
        const Call *call = nullptr;
        uint64_t used_ret_mask = 0; // bit k = 1 if return slot k is NOT discarded
        vector<DomGuard> dom_guards;
    };
    unordered_map<const SFunction *, vector<CallSiteInfo>> call_sites;
    WriteCache wcache;

    std::function<void(const Node *, vector<DomGuard> &, const VarDecl *)> scan_sites =
        [&](const Node *n, vector<DomGuard> &guards, const VarDecl *enclosing_vd) {
            if (!n) return;
            if (auto df = Is<Defer>(n)) {
                vector<DomGuard> empty_g;
                scan_sites(df->body, empty_g, nullptr);
                return;
            }
            if (auto id = Is<Ident>(n); id && id->fnref) addr_taken.insert(id->fnref);
            if (auto d = Is<Dot>(n); d && d->obj && d->obj->exprtype) {
                if (d->IsField()) {
                    if (auto st = StructOfType(d->obj->exprtype)) struct_field_reads[st].insert(d->fieldidx);
                } else if (d->colidx >= 0) {
                    if (auto st = StructOfType(d->obj->exprtype)) struct_field_reads[st].insert(d->colidx);
                }
            }
            if (auto bi = Is<Binary>(n); bi && (bi->op == T_EQ || bi->op == T_NEQ)) {
                mark_type_fields_read(bi->left ? bi->left->exprtype : nullptr);
                mark_type_fields_read(bi->right ? bi->right->exprtype : nullptr);
            }
            if (auto blk = Is<Block>(n)) {
                vector<DomGuard> cur = want_str ? guards : vector<DomGuard>{};
                for (auto st : blk->stmts) {
                    if (auto vd = Is<VarDecl>(st)) {
                        if (!vd->lowered_stmts.empty()) {
                            for (auto ls : vd->lowered_stmts) {
                                scan_sites(ls, cur, nullptr);
                                if (want_str) PruneGuardsNode(cur, ls, purity, wcache, usage);
                            }
                        } else {
                            bool plain_multi = !vd->pat && vd->inits.size() == 1;
                            for (auto in : vd->inits) {
                                scan_sites(in, cur, plain_multi ? vd : nullptr);
                                if (want_str) PruneGuardsNode(cur, in, purity, wcache, usage);
                            }
                        }
                    } else {
                        scan_sites(st, cur, nullptr);
                    }
                    if (!want_str) continue;
                    if (auto ife = Is<IfExpr>(st); ife && !ife->lowered && !ife->contract && !ife->elseb && BlockAlwaysReturns(ife->thenb)) {
                        const auto &cw = GetWrittenVars(ife->cond, purity, wcache);
                        PruneGuards(cur, cw.vars, cw.may_alias, usage);
                        DomGuard dg { ife->cond, false, {} };
                        CollectReferencedVars(ife->cond, dg.vars);
                        if (!dg.vars.empty() && VarsUntouched(dg.vars, cw.vars)) cur.push_back(std::move(dg));
                        continue;
                    }
                    PruneGuardsNode(cur, st, purity, wcache, usage);
                }
                if (blk->tail) scan_sites(blk->tail, cur, nullptr);
                return;
            }
            if (auto ife = Is<IfExpr>(n); ife && !ife->contract) {
                if (ife->lowered) {
                    scan_sites(ife->lowered, guards, nullptr);
                    return;
                }
                scan_sites(ife->cond, guards, nullptr);
                if (!want_str) {
                    scan_sites(ife->thenb, guards, nullptr);
                    if (ife->elseb) scan_sites(ife->elseb, guards, nullptr);
                    return;
                }
                const auto &cw = GetWrittenVars(ife->cond, purity, wcache);
                vector<DomGuard> base = guards;
                PruneGuards(base, cw.vars, cw.may_alias, usage);
                DomGuard tdg { ife->cond, true, {} };
                CollectReferencedVars(ife->cond, tdg.vars);
                bool push_ok = !tdg.vars.empty() && VarsUntouched(tdg.vars, cw.vars);
                vector<DomGuard> tg = base;
                if (push_ok) tg.push_back(tdg);
                scan_sites(ife->thenb, tg, nullptr);
                if (ife->elseb) {
                    vector<DomGuard> eg = base;
                    if (push_ok) eg.push_back(DomGuard { ife->cond, false, tdg.vars });
                    scan_sites(ife->elseb, eg, nullptr);
                }
                return;
            }
            if (auto lp = Is<ForLoop>(n)) {
                scan_sites(lp->iter, guards, nullptr);
                vector<DomGuard> lg = want_str ? guards : vector<DomGuard>{};
                if (want_str) PruneGuardsNode(lg, lp, purity, wcache, usage);
                scan_sites(lp->body, lg, nullptr);
                return;
            }
            if (auto wh = Is<While>(n)) {
                vector<DomGuard> lg = want_str ? guards : vector<DomGuard>{};
                if (want_str && !lg.empty()) {
                    PruneGuardsNode(lg, wh->cond, purity, wcache, usage);
                    PruneGuardsNode(lg, wh->body, purity, wcache, usage);
                }
                scan_sites(wh->cond, lg, nullptr);
                scan_sites(wh->body, lg, nullptr);
                return;
            }
            if (auto le = Is<LoopExpr>(n)) {
                vector<DomGuard> lg = want_str ? guards : vector<DomGuard>{};
                if (want_str) PruneGuardsNode(lg, le->body, purity, wcache, usage);
                scan_sites(le->body, lg, nullptr);
                return;
            }
            if (auto me = Is<MatchExpr>(n)) {
                if (me->lowered) { scan_sites(me->lowered, guards, nullptr); return; }
                vector<DomGuard> mbase = want_str ? guards : vector<DomGuard>{};
                auto scan_prune = [&](const Node *e) {
                    if (!e) return;
                    scan_sites(e, mbase, nullptr);
                    if (want_str) PruneGuardsNode(mbase, e, purity, wcache, usage);
                };
                scan_prune(me->scrutinee);
                for (auto es : me->extra_scrutinees) scan_prune(es);
                for (auto &arm : me->arms) {
                    vector<DomGuard> ag = mbase;
                    if (want_str && !ag.empty() && (arm.pat.byref || (arm.binder && IsMutRefOrSlice(arm.binder->type)))) {
                        unordered_set<const VarDef *> w;
                        if (auto rv = RootVarOfRef(me->scrutinee)) w.insert(rv);
                        PruneGuards(ag, w, true, usage);
                    }
                    if (arm.guard) {
                        scan_sites(arm.guard, ag, nullptr);
                        if (want_str && (!ag.empty() || !mbase.empty())) {
                            const auto &gw = GetWrittenVars(arm.guard, purity, wcache);
                            PruneGuards(ag, gw.vars, gw.may_alias, usage);
                            PruneGuards(mbase, gw.vars, gw.may_alias, usage);
                        }
                    }
                    scan_sites(arm.body, ag, nullptr);
                }
                return;
            }
            if (auto bi = Is<Binary>(n)) {
                vector<DomGuard> cur = want_str ? guards : vector<DomGuard>{};
                scan_sites(bi->left, cur, nullptr);
                if (want_str) PruneGuardsNode(cur, bi->left, purity, wcache, usage);
                scan_sites(bi->right, cur, nullptr);
                return;
            }
            if (auto call = Is<Call>(n)) {
                if (call->lowered) { scan_sites(call->lowered, guards, nullptr); return; }
                if (call->builtin == B_TUPLE_CTOR && call->defaultinit) {
                    scan_sites(call->defaultinit, guards, nullptr);
                    return;
                }
                for (auto ds : call->dispatch) if (ds && ds->sf) addr_taken.insert(ds->sf);
                for (auto &fs : call->fmtspecs) if (fs.second && fs.second->sf) addr_taken.insert(fs.second->sf);
                if (call->builtin == B_TO_BYTES || call->builtin == B_FROM_BYTES || call->builtin == B_BYTES_OF ||
                    call->builtin == B_PRINT || call->builtin == B_EPRINT ||
                    call->builtin == B_STR || call->builtin == B_FORMAT) {
                    for (auto a : call->ArgNodes()) mark_type_fields_read(a ? a->exprtype : nullptr);
                    mark_type_fields_read(call->exprtype);
                }
                vector<DomGuard> cur = want_str ? guards : vector<DomGuard>{};
                for (auto a : call->ArgNodes()) {
                    scan_sites(a, cur, nullptr);
                    if (want_str) PruneGuardsNode(cur, a, purity, wcache, usage);
                }
                if (call->defaultinit) {
                    vector<DomGuard> empty_g;
                    scan_sites(call->defaultinit, empty_g, nullptr);
                }
                if (call->spec && call->spec->sf) {
                    CallSiteInfo csi;
                    csi.callee_spec = call->spec;
                    csi.call = call;
                    size_t nret = call->spec->rets.size();
                    if (enclosing_vd && !enclosing_vd->pat && enclosing_vd->lowered_stmts.empty() &&
                        enclosing_vd->inits.size() == 1 && enclosing_vd->inits[0] == call) {
                        for (size_t k = 0; k < enclosing_vd->defs.size() && k < 64; k++) {
                            auto *vd = enclosing_vd->defs[k];
                            if (vd && vd->name != "_") csi.used_ret_mask |= (uint64_t(1) << k);
                        }
                    } else if (nret > 0) {
                        csi.used_ret_mask = (nret >= 64) ? ~uint64_t(0) : ((uint64_t(1) << nret) - 1);
                    }
                    if (want_str) csi.dom_guards = cur;
                    call_sites[call->spec->sf].push_back(std::move(csi));
                }
                if (call->fvbody) {
                    vector<DomGuard> empty_g;
                    scan_sites(call->fvbody, empty_g, nullptr);
                }
                return;
            }
            if (auto vd = Is<VarDecl>(n)) {
                vector<DomGuard> cur = want_str ? guards : vector<DomGuard>{};
                if (!vd->lowered_stmts.empty()) {
                    for (auto ls : vd->lowered_stmts) {
                        scan_sites(ls, cur, nullptr);
                        if (want_str) PruneGuardsNode(cur, ls, purity, wcache, usage);
                    }
                } else {
                    bool plain_multi = !vd->pat && vd->inits.size() == 1;
                    for (auto in : vd->inits) {
                        scan_sites(in, cur, plain_multi ? vd : nullptr);
                        if (want_str) PruneGuardsNode(cur, in, purity, wcache, usage);
                    }
                }
                return;
            }
            vector<DomGuard> cur = want_str ? guards : vector<DomGuard>{};
            RunChildren(const_cast<Node *>(n), [&](Node *ch) {
                scan_sites(ch, cur, nullptr);
                if (want_str) PruneGuardsNode(cur, ch, purity, wcache, usage);
            });
        };

    // Group valid non-skipped FnSpecs by `SFunction *` for sound cross-monomorphization intersection.
    unordered_map<const SFunction *, vector<FnSpec *>> specs_by_sf;
    for (auto sp : ast.fnspecs) {
        if (!sp || !sp->sf || !sp->body || sp->failed || sp->stale || sp->layoutcheck || sp->exemplar) continue;
        vector<DomGuard> g;
        scan_sites(sp->body, g, nullptr);
        if (IsValidSpec(sp)) {
            bool explicit_ns = FnPatTargetsNs(cfg.fn_pat, sp->sf->ns);
            if ((explicit_ns || !SkipFile(ast, sp->sf->line.fileidx)) &&
                (!explicit_ns || ast.runsites.count(sp->sf->line.fileidx) == 0)) {
                specs_by_sf[sp->sf].push_back(sp);
            }
        }
    }
    for (auto g : ast.globals) if (g) {
        vector<DomGuard> dg;
        if (!g->lowered_stmts.empty()) {
            for (auto ls : g->lowered_stmts) scan_sites(ls, dg, nullptr);
        } else {
            for (auto in : g->inits) scan_sites(in, dg, nullptr);
        }
    }

    // ---- U6-BoolBag & U6-Field (Struct-level Tier-2 Advisory) ----
    if (want_adv) {
        for (auto st : ast.structs) {
            if (IsShieldedStruct(ast, st)) continue;
            if (!FnPatMatches(cfg.fn_pat, string(st->name), string(st->name))) continue;
            if (!span_in_diff(st->line.fileidx, st->line.line, st->line.line)) continue;
            int bool_cnt = 0;
            for (auto &fd : st->fields)
                if (fd.type && fd.type->kind == TY_BOOL) bool_cnt++;
            if (bool_cnt >= 3) {
                emit("U6-BoolBag", "S2", "advisory", "struct_bool_bag", st->line.fileidx, st->line.line, st->line.col,
                     st->line.line, string(st->name), "",
                     cat("struct '", st->name, "' has ", bool_cnt, " boolean flag fields (possible illegal-state bag)"),
                     cat("consider collapsing boolean flags in '", st->name, "' into a typed enum state ADT"),
                     "adt_state_refactor", 2, cat("boolbag:", st->name));
            }
            auto rit = struct_field_reads.find(st);
            for (int fi = 0; fi < (int)st->fields.size(); fi++) {
                auto &fd = st->fields[fi];
                if (fd.name.empty() || fd.name[0] == '_' || HasLimitedArray(fd.type)) continue;
                bool read_any = (rit != struct_field_reads.end() && rit->second.count(fi) > 0);
                if (!read_any) {
                    emit("U6-Field", "S1", "advisory", "closed_world_unread_field", st->line.fileidx, st->line.line,
                         st->line.col, st->line.line, string(st->name), string(fd.name),
                         cat("field '", st->name, ".", fd.name, "' is never read across the closed-world program"),
                         cat("remove unused field '", fd.name, "' or prefix with '_' if intentional"),
                         "remove_field", 1, cat("field:", st->name, ":", fd.name));
                }
            }
        }
    }

    // ---- Per-SFunction Tier-2 (`U6*`), Structural (`U7-U10`), and Deep (`Dir 3`) ----
    int deep_fns = 0, deep_total = 0, deep_unknown = 0;
#ifdef GOOSE_Z3
    // CP-186b: Reuse ONE Z3_context + QF_BV Z3_solver with push/pop across U-Deep functions (2-4x faster).
    Z3_context shared_deep_ctx = nullptr;
    Z3_solver shared_deep_sol = nullptr;
    int deep_sym_id = 0;
    auto reset_shared_deep = [&]() {
        if (shared_deep_sol && shared_deep_ctx) {
            Z3_solver_dec_ref(shared_deep_ctx, shared_deep_sol);
            shared_deep_sol = nullptr;
        }
        if (shared_deep_ctx) {
            Z3_del_context(shared_deep_ctx);
            shared_deep_ctx = nullptr;
        }
    };
    struct SharedDeepGuard {
        decltype(reset_shared_deep) &fn;
        ~SharedDeepGuard() { fn(); }
    } shared_deep_guard { reset_shared_deep };
    auto ensure_shared_deep = [&]() -> bool {
        if (!Z3EnsureDllLoaded()) return false;
        if (shared_deep_ctx && Z3_get_error_code(shared_deep_ctx) != Z3_OK) reset_shared_deep();
        if (!shared_deep_ctx) {
            Z3_config zc = Z3_mk_config();
            if (!zc) return false;
            shared_deep_ctx = Z3_mk_context(zc);
            Z3_del_config(zc);
            if (!shared_deep_ctx) return false;
            Z3_set_error_handler(shared_deep_ctx, [](Z3_context, Z3_error_code) {});
            shared_deep_sol = Z3_mk_solver_for_logic(shared_deep_ctx, Z3_mk_string_symbol(shared_deep_ctx, "QF_BV"));
            if (!shared_deep_sol) { reset_shared_deep(); return false; }
            Z3_solver_inc_ref(shared_deep_ctx, shared_deep_sol);
            Z3_params zp = Z3_mk_params(shared_deep_ctx);
            if (zp) {
                Z3_params_inc_ref(shared_deep_ctx, zp);
                Z3_params_set_uint(shared_deep_ctx, zp, Z3_mk_string_symbol(shared_deep_ctx, "rlimit"), 50000u);
                Z3_solver_set_params(shared_deep_ctx, shared_deep_sol, zp);
                Z3_params_dec_ref(shared_deep_ctx, zp);
            }
        }
        return shared_deep_ctx && shared_deep_sol;
    };
#endif
    ast_hash::AstSemanticHasher deep_hasher(ast);
    for (auto &[sf, specs] : specs_by_sf) {
        if (specs.empty() || !FnPatMatches(cfg.fn_pat, string(sf->name), string(sf->qname))) continue;
        if (!span_in_diff(sf->line.fileidx, sf->line.line, sf->end.line)) continue;
        bool shielded = IsShieldedFn(ast, sf);
        bool any_incycle = false;
        for (auto sp : specs) if (sp->incycle) { any_incycle = true; break; }
        auto cs_it = call_sites.find(sf);
        bool has_calls = (cs_it != call_sites.end() && !cs_it->second.empty());

        if (want_adv && !shielded) {
            // U6: Shielded Redundant / Constant Branches (intersected across all specs of `sf`!)
            map<tuple<int, int, int>, pair<int, string>> u6_agg;
            for (auto sp : specs) {
                set<tuple<int, int, int>> seen_sp;
                auto rec = [&](const IfExpr *ife, const char *why) {
                    tuple<int, int, int> k { ife->line.fileidx, ife->line.line, ife->line.col };
                    if (seen_sp.insert(k).second) {
                        u6_agg[k].first++;
                        u6_agg[k].second = why;
                    }
                };
                vector<DomGuard> dom;
                ScanU6Branches(sp->body, purity, wcache, usage, dom, rec);
            }
            for (auto &[k, v] : u6_agg) {
                if (v.first == (int)specs.size()) {
                    auto [fi, ln, cl] = k;
                    emit("U6", "S1", "advisory", "dom_branch_fact", fi, ln, cl, ln, string(sf->qname), "",
                         cat("redundant branch: ", v.second), "simplify or collapse the dominated branch",
                         "simplify_branch", 2, cat("u6:", sf->qname, ":", ln, ":", cl));
                }
            }

            // U6-Wrap: Single-Caller Pass-Through Carmack Wrapper
            if (sf->name != "main" && !sf->isrec && !any_incycle && addr_taken.count(sf) == 0 &&
                has_calls && cs_it->second.size() == 1 && specs.size() == 1) {
                auto *sp = specs[0];
                const Call *inner_call = nullptr;
                if (sp->body->stmts.size() == 1 && !sp->body->tail) {
                    if (auto ret = Is<Return>(sp->body->stmts[0]); ret && ret->vals.size() == 1)
                        inner_call = Is<Call>(ret->vals[0]);
                    else
                        inner_call = Is<Call>(sp->body->stmts[0]);
                } else if (sp->body->stmts.empty() && sp->body->tail) {
                    inner_call = Is<Call>(sp->body->tail);
                }
                if (inner_call && inner_call->spec && inner_call->spec->sf != sf) {
                    bool passthrough = true;
                    for (auto a : inner_call->ArgNodes()) {
                        auto id = Is<Ident>(a);
                        if (!id || !id->vdef || ParamIdxOf(sp, id->vdef) < 0) { passthrough = false; break; }
                    }
                    if (passthrough) {
                        emit("U6-Wrap", "S2", "advisory", "single_caller_wrapper", sf->line.fileidx,
                             sf->line.line, sf->line.col, sf->line.line, string(sf->qname),
                             string(inner_call->spec->sf->qname),
                             cat("1-caller pass-through wrapper '", sf->qname, "' directly forwards to '",
                                 inner_call->spec->sf->qname, "'"),
                             cat("inline call directly to '", inner_call->spec->sf->qname, "' and remove wrapper"),
                             "inline_wrapper", 2, cat("wrap:", sf->qname));
                    }
                }
            }

            // U6-Param: Unused non-`_` parameter across ALL specs of non-generic `sf`
            if (!sf->IsGeneric() && addr_taken.count(sf) == 0 && sf->name != "main") {
                size_t np = specs[0]->params.size();
                for (size_t pi = 0; pi < np; pi++) {
                    auto *p0 = specs[0]->params[pi];
                    if (!p0 || p0->name.empty() || p0->name[0] == '_' || p0->name == "frame#") continue;
                    bool unused_all = true;
                    for (auto sp : specs) {
                        if (pi >= sp->params.size() || !sp->params[pi]) { unused_all = false; break; }
                        auto uit = usage.find(sp->params[pi]);
                        if (uit != usage.end() && (uit->second.reads > 0 || uit->second.writes > 0 || uit->second.addrof > 0)) {
                            unused_all = false;
                            break;
                        }
                    }
                    if (unused_all) {
                        emit("U6-Param", "S1", "advisory", "unused_param", p0->line.fileidx, p0->line.line, p0->line.col,
                             p0->line.line, string(sf->qname), string(p0->name),
                             cat("parameter '", p0->name, "' of '", sf->qname, "' is never used"),
                             cat("remove unused parameter '", p0->name, "' or prefix with '_'"),
                             "remove_param", 1, cat("param:", sf->qname, ":", p0->name));
                    }
                }
            }
        }

        if (want_str && !shielded) {
            // U7: Closed-World Dead-Return-Slot Audit (aggregated across ALL specs & call sites of `sf`!)
            bool any_relnamed = false;
            size_t nret = specs[0]->rets.size();
            bool same_nret = (nret > 1 && nret <= 64);
            for (auto sp : specs) {
                if (sp->relnamedresult) any_relnamed = true;
                if (sp->rets.size() != nret) same_nret = false;
            }
            if (!sf->isrec && !any_incycle && !any_relnamed && same_nret && addr_taken.count(sf) == 0 && has_calls) {
                uint64_t any_used = 0;
                for (auto &csi : cs_it->second) any_used |= csi.used_ret_mask;
                int live_slots = 0;
                string dead_list;
                for (size_t k = 0; k < nret; k++) {
                    if (any_used & (uint64_t(1) << k)) live_slots++;
                    else {
                        if (!dead_list.empty()) dead_list += ",";
                        dead_list += to_string(k);
                    }
                }
                if (!dead_list.empty()) {
                    bool unlocks_inline = (live_slots <= 1);
                    emit("U7", "S3", "advisory_structural", "closed_world_ret_slots", sf->line.fileidx,
                         sf->line.line, sf->line.col, sf->line.line, string(sf->qname), dead_list,
                         cat("return slot(s) [", dead_list, "] of '", sf->qname, "' discarded at all ",
                             cs_it->second.size(), " closed-world call site(s)",
                             unlocks_inline ? " (eliminating unlocks Optimizer::noinline!)" : ""),
                         cat("drop dead return slot(s) [", dead_list, "] from '", sf->qname, "'"),
                         "trim_return_slots", unlocks_inline ? 5 : 3, cat("u7:", sf->qname, ":", dead_list));
                }
            }

            // U8: Classroot-Proved Pointwise-Independent Fusible Sibling Loops (intersected across ALL specs!)
            map<tuple<int, int, int, int>, int> u8_agg;
            for (auto sp : specs) {
                set<tuple<int, int, int, int>> seen_sp;
                auto rec = [&](const ForLoop *la, const ForLoop *lb) {
                    tuple<int, int, int, int> k { la->line.fileidx, la->line.line, la->line.col, lb->line.line };
                    if (seen_sp.insert(k).second) u8_agg[k]++;
                };
                CollectU8Pairs(sp->body, sp, purity, usage, rec);
            }
            for (auto &[k, cnt] : u8_agg) {
                if (cnt == (int)specs.size()) {
                    auto [fi, la_ln, la_col, lb_ln] = k;
                    emit("U8", "S3", "advisory_structural", "classroot_pointwise_fusion", fi, la_ln, la_col, lb_ln,
                         string(sf->qname), "",
                         cat("adjacent pointwise-independent loops (lines ", la_ln, " & ", lb_ln,
                             ") are classroot-safe to fuse (verify with PMU+SAVI in gfork_evolve)"),
                         "consider fusing sibling loops to halve memory traffic (guard register pressure via PMU+SAVI)",
                         "fuse_loops_seed", 4, cat("u8:", sf->qname, ":", la_ln, ":", lb_ln));
                }
            }

            // U9: Cross-Boundary Redundant Check Lifting (100% closed-world caller domination across ALL specs!)
            if (!sf->isrec && !any_incycle && sf->name != "main" && addr_taken.count(sf) == 0 && has_calls) {
                auto *sp0 = specs[0];
                for (size_t si = 0; si < sp0->body->stmts.size() && si < 5; si++) {
                    auto ife0 = Is<IfExpr>(sp0->body->stmts[si]);
                    if (!ife0) break;
                    if (ife0->contract == 1) continue; // Skip lowered `requires` clauses cleanly!
                    if (ife0->lowered || ife0->contract != 0 || ife0->elseb || !BlockAlwaysReturns(ife0->thenb)) break;
                    if (MentionsTenantDefense(ife0->cond)) continue;
                    // Locate matching entry guard in every spec (by source line) and require 100% call-site domination!
                    unordered_map<const FnSpec *, const IfExpr *> spec_guard;
                    bool all_specs_have = true;
                    for (auto sp : specs) {
                        const IfExpr *found = nullptr;
                        for (size_t sj = 0; sj < sp->body->stmts.size() && sj < 5; sj++) {
                            if (auto ig = Is<IfExpr>(sp->body->stmts[sj]);
                                ig && !ig->lowered && ig->contract == 0 && !ig->elseb && BlockAlwaysReturns(ig->thenb) &&
                                ig->line.line == ife0->line.line && ig->line.col == ife0->line.col) {
                                found = ig;
                                break;
                            }
                        }
                        if (!found) { all_specs_have = false; break; }
                        spec_guard[sp] = found;
                    }
                    if (!all_specs_have) continue;
                    bool all_dom = true;
                    for (auto &csi : cs_it->second) {
                        auto git = spec_guard.find(csi.callee_spec);
                        if (git == spec_guard.end()) { all_dom = false; break; }
                        auto *g_ife = git->second;
                        auto cargs = csi.call->ArgNodes();
                        bool dom_here = false;
                        for (auto &dg : csi.dom_guards) {
                            if ((!dg.truth && CondMatches(g_ife->cond, dg.expr, csi.callee_spec, &cargs)) ||
                                (dg.truth && CondIsNegation(g_ife->cond, dg.expr, csi.callee_spec, &cargs))) {
                                dom_here = true;
                                break;
                            }
                        }
                        if (!dom_here) { all_dom = false; break; }
                    }
                    if (all_dom) {
                        emit("U9", "S3", "advisory_structural", "caller_dominated_guard", ife0->line.fileidx,
                             ife0->line.line, ife0->line.col, ife0->line.line, string(sf->qname), "",
                             cat("entry guard in '", sf->qname, "' is already dominated at 100% of (",
                                 cs_it->second.size(), ") closed-world callers"),
                             cat("lift guard into `requires` precondition on '", sf->qname, "'"),
                             "lift_requires", 4, cat("u9:", sf->qname, ":", ife0->line.line));
                        break;
                    }
                }
            }

            // U10 & U10-TempArr: Unified single-walker partial-use struct copy & temp-array deforestation
            // (works at any loop depth; intersected across all specs of `sf`!).
            map<tuple<int, int, int, string>, tuple<int, string, size_t, size_t>> u10s_agg;
            map<tuple<int, int, int, string>, int> u10a_agg;
            for (auto sp : specs) {
                struct LocalStructTrack { const VarDecl *vd; const VarDef *def; const SStruct *st; unordered_set<int> read_f; bool escaped = false; };
                struct LocalArrTrack {
                    const VarDecl *vd; const VarDef *def;
                    const ForLoop *push_lp = nullptr; const ForLoop *read_lp = nullptr;
                    int decl_depth = 0; int push_depth = -1; int read_depth = -1;
                    bool escaped = false;
                };
                unordered_map<const VarDef *, LocalStructTrack> s_tracks;
                unordered_map<const VarDef *, LocalArrTrack> a_tracks;

                std::function<void(const Node *, const ForLoop *, int, bool)> walk_u10 =
                    [&](const Node *x, const ForLoop *cur_lp, int depth, bool in_lval) {
                        if (!x) return;
                        if (auto vd = Is<VarDecl>(x)) {
                            if (!vd->lowered_stmts.empty()) {
                                for (auto ls : vd->lowered_stmts) walk_u10(ls, cur_lp, depth, false);
                                return;
                            }
                            bool init_lval = vd->byref;
                            for (auto in : vd->inits) walk_u10(in, cur_lp, depth, init_lval);
                            if (!vd->isglobal && !vd->pat && vd->defs.size() == 1 && vd->defs[0] && !vd->byref) {
                                auto *def = vd->defs[0];
                                if (def->type && def->type->kind == TY_STRUCT && def->type->struc && def->type->struc->st &&
                                    !IsShieldedStruct(ast, def->type->struc->st) && vd->inits.size() == 1) {
                                    auto *in0 = vd->inits[0];
                                    bool is_copy = (Is<Ident>(in0) || Is<Dot>(in0) || Is<Index>(in0));
                                    auto *st = def->type->struc->st;
                                    bool lin = def->type->struc->inst && def->type->struc->inst->holdslinear;
                                    if (is_copy && !lin && st->fields.size() >= 4)
                                        s_tracks[def] = { vd, def, st, {}, false };
                                } else if (def->type && IsArrayKind(def->type, A_GROW)) {
                                    a_tracks[def] = { vd, def, nullptr, nullptr, depth, -1, -1, false };
                                }
                            }
                            return;
                        }
                        if (auto sl = Is<SliceExpr>(x)) {
                            bool mut_sl = (!sl->cmpview && sl->exprtype && !sl->exprtype->cq);
                            walk_u10(sl->obj, cur_lp, depth, in_lval || mut_sl);
                            walk_u10(sl->lo, cur_lp, depth, false);
                            walk_u10(sl->hi, cur_lp, depth, false);
                            return;
                        }
                        if (auto asg = Is<Assign>(x)) {
                            walk_u10(asg->lval, cur_lp, depth, true);
                            walk_u10(asg->rhs, cur_lp, depth, false);
                            return;
                        }
                        if (auto inc = Is<IncDec>(x)) {
                            walk_u10(inc->lval, cur_lp, depth, true);
                            return;
                        }
                        if (auto u = Is<Unary>(x); u && u->op == T_BITAND && (!u->synth || u->writes)) {
                            walk_u10(u->child, cur_lp, depth, true);
                            return;
                        }
                        if (auto d = Is<Dot>(x)) {
                            if (d->IsField()) {
                                if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                                    auto it = s_tracks.find(id->vdef);
                                    if (it != s_tracks.end()) {
                                        if (in_lval) it->second.escaped = true;
                                        else it->second.read_f.insert(d->fieldidx);
                                        return;
                                    }
                                }
                            } else if (d->name == "len") {
                                if (auto id = Is<Ident>(d->obj); id && id->vdef && a_tracks.count(id->vdef)) return;
                            }
                            walk_u10(d->obj, cur_lp, depth, in_lval);
                            return;
                        }
                        if (auto call = Is<Call>(x)) {
                            if (call->lowered) { walk_u10(call->lowered, cur_lp, depth, false); return; }
                            if (call->builtin == B_TUPLE_CTOR && call->defaultinit) {
                                walk_u10(call->defaultinit, cur_lp, depth, false);
                                return;
                            }
                            if (call->builtin == B_PUSH) {
                                if (auto id = Is<Ident>(call->FirstArg()); id && id->vdef) {
                                    auto it = a_tracks.find(id->vdef);
                                    if (it != a_tracks.end()) {
                                        if (!cur_lp) {
                                            it->second.escaped = true;
                                        } else if (it->second.push_lp == nullptr) {
                                            it->second.push_lp = cur_lp;
                                            it->second.push_depth = depth;
                                        } else if (it->second.push_lp != cur_lp || it->second.push_depth != depth) {
                                            it->second.escaped = true;
                                        }
                                        auto args = call->ArgNodes();
                                        for (size_t ai = 1; ai < args.size(); ai++) walk_u10(args[ai], cur_lp, depth, false);
                                        return;
                                    }
                                }
                            }
                            auto args = call->ArgNodes();
                            uint32_t bfl = call->builtin >= 0 ? BuiltinByKind(call->builtin).flags : 0u;
                            for (size_t ai = 0; ai < args.size(); ai++) {
                                bool mut_a = false;
                                if (call->spec && ai < call->spec->params.size() && call->spec->params[ai])
                                    mut_a = IsMutRefOrSlice(call->spec->params[ai]->type);
                                else if (call->builtin >= 0) {
                                    if ((bfl & BF_WRITE) && ai == 0) mut_a = true;
                                    if ((bfl & BF_OUTARG) && ai == 1) mut_a = true;
                                    if (call->builtin == B_CT_CSWAP && (ai == 1 || ai == 2)) mut_a = true;
                                    if (call->builtin == B_MOVE_FROM && ai == 1) mut_a = true;
                                    if ((call->builtin == B_TAKE || call->builtin == B_REPLACE || call->builtin == B_RESUME) && ai == 0)
                                        mut_a = true;
                                } else {
                                    mut_a = true;
                                }
                                walk_u10(args[ai], cur_lp, depth, mut_a);
                            }
                            if (call->defaultinit) walk_u10(call->defaultinit, nullptr, depth + 1, false);
                            if (call->fvbody) walk_u10(call->fvbody, nullptr, depth + 1, false);
                            return;
                        }
                        if (auto idx = Is<Index>(x)) {
                            if (auto id = Is<Ident>(idx->obj); id && id->vdef) {
                                auto it = a_tracks.find(id->vdef);
                                if (it != a_tracks.end()) {
                                    auto iv_id = Is<Ident>(idx->idx);
                                    bool seq_read = (!in_lval && cur_lp && cur_lp->iterkind == IK_RANGE &&
                                                     cur_lp->vdef && iv_id && iv_id->vdef == cur_lp->vdef);
                                    if (!seq_read) {
                                        it->second.escaped = true;
                                    } else if (it->second.read_lp == nullptr) {
                                        it->second.read_lp = cur_lp;
                                        it->second.read_depth = depth;
                                    } else if (it->second.read_lp != cur_lp || it->second.read_depth != depth) {
                                        it->second.escaped = true;
                                    }
                                    walk_u10(idx->idx, cur_lp, depth, false);
                                    return;
                                }
                            }
                            walk_u10(idx->obj, cur_lp, depth, in_lval);
                            walk_u10(idx->idx, cur_lp, depth, false);
                            return;
                        }
                        if (auto fl = Is<ForLoop>(x)) {
                            if (auto id = Is<Ident>(fl->iter); id && id->vdef) {
                                auto it = a_tracks.find(id->vdef);
                                if (it != a_tracks.end()) {
                                    if (fl->byref || it->second.read_lp != nullptr) {
                                        it->second.escaped = true;
                                    } else {
                                        it->second.read_lp = fl;
                                        it->second.read_depth = depth + 1;
                                    }
                                } else {
                                    walk_u10(fl->iter, cur_lp, depth, fl->byref);
                                }
                            } else {
                                walk_u10(fl->iter, cur_lp, depth, fl->byref);
                            }
                            walk_u10(fl->body, fl, depth + 1, false);
                            return;
                        }
                        if (auto wh = Is<While>(x)) {
                            walk_u10(wh->cond, nullptr, depth + 1, false);
                            walk_u10(wh->body, nullptr, depth + 1, false);
                            return;
                        }
                        if (auto le = Is<LoopExpr>(x)) {
                            walk_u10(le->body, nullptr, depth + 1, false);
                            return;
                        }
                        if (auto id = Is<Ident>(x); id && id->vdef) {
                            if (auto it = s_tracks.find(id->vdef); it != s_tracks.end()) it->second.escaped = true;
                            if (auto it = a_tracks.find(id->vdef); it != a_tracks.end()) it->second.escaped = true;
                            return;
                        }
                        RunChildren(const_cast<Node *>(x), [&](Node *ch) { walk_u10(ch, cur_lp, depth, false); });
                    };
                walk_u10(sp->body, nullptr, 0, false);

                for (auto &[def, tr] : s_tracks) {
                    if (tr.escaped || tr.read_f.empty()) continue;
                    size_t nf = tr.st->fields.size();
                    if (tr.read_f.size() * 2 < nf) {
                        auto k = make_tuple(tr.vd->line.fileidx, tr.vd->line.line, tr.vd->line.col, string(def->name));
                        auto &e = u10s_agg[k];
                        get<0>(e)++;
                        get<1>(e) = string(tr.st->name);
                        get<2>(e) = nf;
                        get<3>(e) = tr.read_f.size();
                    }
                }
                for (auto &[def, tr] : a_tracks) {
                    if (!tr.escaped && tr.push_lp && tr.read_lp && tr.push_lp != tr.read_lp &&
                        tr.push_depth == tr.decl_depth + 1 && tr.read_depth == tr.decl_depth + 1) {
                        u10a_agg[{ tr.vd->line.fileidx, tr.vd->line.line, tr.vd->line.col, string(def->name) }]++;
                    }
                }
            }
            for (auto &[k, val] : u10s_agg) {
                if (get<0>(val) == (int)specs.size()) {
                    auto &[fi, ln, cl, nm] = k;
                    emit("U10", "S3", "advisory_structural", "partial_struct_use", fi, ln, cl, ln, string(sf->qname), nm,
                         cat("local '", nm, "' copies ", get<2>(val), "-field struct '", get<1>(val),
                             "' but only reads ", get<3>(val), " field(s)"),
                         cat("bind only the needed field(s) of '", get<1>(val), "' instead of copying the full struct"),
                         "project_struct_fields", 3, cat("u10s:", sf->qname, ":", nm, ":", ln));
                }
            }
            for (auto &[k, cnt] : u10a_agg) {
                if (cnt == (int)specs.size()) {
                    auto &[fi, ln, cl, nm] = k;
                    emit("U10-TempArr", "S3", "advisory_structural", "single_consumer_temp_array", fi, ln, cl, ln,
                         string(sf->qname), nm,
                         cat("temporary growable array '", nm, "' is populated in 1 loop and consumed in 1 streaming loop"),
                         cat("consider deforesting '", nm, "' into a single streaming pass"),
                         "deforest_temp_array", 4, cat("u10a:", sf->qname, ":", nm, ":", ln));
                }
            }
        }

        // ---- Dir 3 (`--level=deep`): Bounded Z3 QF_BV Surviving-Mutant Dichotomy ----
#ifdef GOOSE_Z3
        if (want_deep && !shielded && specs.size() == 1 && deep_fns < 16 && deep_total < 48 &&
            !(deep_total >= 4 && deep_unknown * 2 > deep_total)) {
            auto *sp = specs[0];
            auto is_fixed_bv_or_bool = [](const TypeExpr *t) {
                return t && (t->kind == TY_BOOL || (t->kind == TY_INT && t->intstorage != IS_VARINT));
            };
            if (purity.IsPure(sp) && sp->rets.size() == 1 && is_fixed_bv_or_bool(sp->rets[0]) &&
                !sp->params.empty() && sp->params.size() <= 6) {
                bool all_scalar = true;
                for (auto p : sp->params)
                    if (!p || !is_fixed_bv_or_bool(p->type)) { all_scalar = false; break; }
                vector<const Binary *> msites;
                if (all_scalar) CollectDeepMutSites(sp->body, msites);
                if (all_scalar && !msites.empty()) {
                    // Step 43-0 (CP-119): Per-FnSpec CAS for Dir-3 Deep Z3 (hashes concrete FnSpec
                    // including folded consts & instantiated types, literal param names, and Z3 version!).
                    string deep_cas_key;
                    bool deep_cas_hit = false;
                    if (cas::Z3CacheEnabled() && sf->line.line > 0 && Z3EnsureDllLoaded()) {
                        unsigned zmaj = 0, zmin = 0, zbld = 0, zrev = 0;
                        Z3_get_version(&zmaj, &zmin, &zbld, &zrev);
                        Blake3 dkh;
                        dkh.Update("unslop_deep1\nv2\n");
                        dkh.Update(CompilerSemHash()); dkh.UpdateByte(0);
                        dkh.Update(cat(zmaj, ".", zmin, ".", zbld, ".", zrev)); dkh.UpdateByte(0);
                        dkh.Update(sf->qname); dkh.UpdateByte(0);
                        for (auto p : sp->params) { dkh.Update(p->name); dkh.UpdateByte(0); }
                        dkh.Update(deep_hasher.HashFnSpec(sp)); dkh.UpdateByte(0);
                        dkh.Update(cat(msites.size(), ":"));
                        for (auto ms : msites)
                            dkh.Update(cat(ms->line.line - sf->line.line, ":", ms->line.col, ":", (int)ms->op, ";"));
                        deep_cas_key = cas::KeyHex("unslop_deep1", dkh.Hex());
                        string dblob;
                        if (cas::Get(deep_cas_key, dblob, "dat")) {
                            deep_cas_hit = true;
                            deep_fns++;
                            deep_total += (int)msites.size();
                            size_t pos = 0;
                            while (pos < dblob.size()) {
                                size_t nl = dblob.find('\n', pos);
                                string ln = dblob.substr(pos, nl == string::npos ? string::npos : nl - pos);
                                pos = nl == string::npos ? dblob.size() : nl + 1;
                                if (ln.size() < 2) continue;
                                auto t1 = ln.find('\t', 2);
                                auto t2 = t1 == string::npos ? string::npos : ln.find('\t', t1 + 1);
                                if (t1 == string::npos || t2 == string::npos) continue;
                                int rel = atoi(ln.substr(2, t1 - 2).c_str());
                                int col = atoi(ln.substr(t1 + 1, t2 - t1 - 1).c_str());
                                string wit = ln.substr(t2 + 1);
                                int abs_ln = sf->line.line + rel;
                                if (ln[0] == 'E') {
                                    emit("U-Deep-Equiv", "S1", "advisory", "z3_qfbv_unsat", sf->line.fileidx, abs_ln,
                                         col, abs_ln, string(sf->qname), "",
                                         cat("Z3 UNSAT equivalent mutant in '", sf->qname, "' (operator flip changes no output -> dead/redundant logic)"),
                                         "inspect and simplify redundant comparison/arithmetic boundary",
                                         "simplify_dead_op", 3, cat("deepu:", sf->qname, ":", abs_ln, ":", col));
                                } else if (ln[0] == 'W') {
                                    emit("U-Deep-Witness", "S4", "advisory", "z3_qfbv_sat_witness", sf->line.fileidx,
                                         abs_ln, col, abs_ln, string(sf->qname), wit,
                                         cat("Z3 SAT mutant-killing witness for '", sf->qname, "': (", wit, ")"),
                                         cat("add @expect/unit test covering witness (", wit, ")"),
                                         "add_witness_test", 1, cat("deepw:", sf->qname, ":", abs_ln, ":", col));
                                }
                            }
                        }
                    }
                    if (!deep_cas_hit && ensure_shared_deep()) {
                    Z3_context zctx = shared_deep_ctx;
                    Z3_solver sol = shared_deep_sol;
                    Z3DeepState ds;
                    ds.ctx = zctx;
                    vector<pair<string, Z3_ast>> p_syms;
                    int cur_sym_id = deep_sym_id++;
                    for (size_t pi = 0; pi < sp->params.size(); pi++) {
                        auto p = sp->params[pi];
                        Z3_sort psort = (p->type->kind == TY_BOOL)
                            ? Z3_mk_bool_sort(zctx)
                            : Z3_mk_bv_sort(zctx, (unsigned)max(1, min(64, IntBits(p->type->intstorage))));
                        string sym_nm = cat("__u", cur_sym_id, "_", pi, "_", p->name);
                        Z3_ast sym = Z3_mk_const(zctx, Z3_mk_string_symbol(zctx, sym_nm.c_str()), psort);
                        ds.env[p] = sym;
                        p_syms.push_back({ string(p->name), sym });
                    }
                    Z3_ast orig = ds.EncodeBlockVal(sp->body, true);
                    if (orig && Z3_get_error_code(zctx) == Z3_OK) {
                        deep_fns++;
                        string deep_ser;
                        bool deep_complete = true;
                        Z3_solver_push(zctx, sol);
                        for (auto ra : ds.req_asts) Z3_solver_assert(zctx, sol, ra);
                        for (auto ms : msites) {
                            if (deep_total >= 48 || (deep_total >= 4 && deep_unknown * 2 > deep_total)) { deep_complete = false; break; }
                            ds.mut_target = ms;
                            ds.mut_op = DeepFlipOp(ms->op);
                            Z3_ast mutv = ds.EncodeBlockVal(sp->body, false);
                            ds.mut_target = nullptr; ds.mut_op = 0;
                            if (!mutv || Z3_get_error_code(zctx) != Z3_OK ||
                                Z3_get_sort(zctx, orig) != Z3_get_sort(zctx, mutv)) {
                                if (Z3_get_error_code(zctx) != Z3_OK) { deep_complete = false; break; }
                                continue;
                            }
                            Z3_solver_push(zctx, sol);
                            Z3_solver_assert(zctx, sol, Z3_mk_not(zctx, Z3_mk_eq(zctx, orig, mutv)));
                            Z3_lbool chk = Z3_solver_check(zctx, sol);
                            deep_total++;
                            if (chk == Z3_L_FALSE) {
                                emit("U-Deep-Equiv", "S1", "advisory", "z3_qfbv_unsat", ms->line.fileidx, ms->line.line,
                                     ms->line.col, ms->line.line, string(sf->qname), "",
                                     cat("Z3 UNSAT equivalent mutant in '", sf->qname, "' (operator flip changes no output -> dead/redundant logic)"),
                                     "inspect and simplify redundant comparison/arithmetic boundary",
                                     "simplify_dead_op", 3, cat("deepu:", sf->qname, ":", ms->line.line, ":", ms->line.col));
                                if (ms->line.fileidx == sf->line.fileidx)
                                    Append(deep_ser, "E\t", ms->line.line - sf->line.line, "\t", ms->line.col, "\t\n");
                                else deep_complete = false;
                            } else if (chk == Z3_L_TRUE) {
                                Z3_model mdl = Z3_solver_get_model(zctx, sol);
                                string wit;
                                if (mdl) {
                                    Z3_model_inc_ref(zctx, mdl);
                                    for (auto &[pn, ps] : p_syms) {
                                        Z3_ast ev = nullptr;
                                        if (Z3_model_eval(zctx, mdl, ps, true, &ev) && ev) {
                                            if (!wit.empty()) wit += ", ";
                                            wit += pn + "=" + string(Z3_ast_to_string(zctx, ev));
                                        }
                                    }
                                    Z3_model_dec_ref(zctx, mdl);
                                }
                                emit("U-Deep-Witness", "S4", "advisory", "z3_qfbv_sat_witness", ms->line.fileidx,
                                     ms->line.line, ms->line.col, ms->line.line, string(sf->qname), wit,
                                     cat("Z3 SAT mutant-killing witness for '", sf->qname, "': (", wit, ")"),
                                     cat("add @expect/unit test covering witness (", wit, ")"),
                                     "add_witness_test", 1, cat("deepw:", sf->qname, ":", ms->line.line, ":", ms->line.col));
                                if (ms->line.fileidx == sf->line.fileidx && wit.find('\n') == string::npos && wit.find('\t') == string::npos)
                                    Append(deep_ser, "W\t", ms->line.line - sf->line.line, "\t", ms->line.col, "\t", wit, "\n");
                                else deep_complete = false;
                            } else {
                                deep_unknown++;
                                deep_complete = false;
                            }
                            Z3_solver_pop(zctx, sol, 1);
                        }
                        if (Z3_get_error_code(zctx) == Z3_OK) Z3_solver_pop(zctx, sol, 1);
                        else reset_shared_deep();
                        if (deep_complete && !deep_cas_key.empty()) cas::Put(deep_cas_key, deep_ser, "dat");
                    } else if (Z3_get_error_code(zctx) != Z3_OK) {
                        reset_shared_deep();
                    }
                    }
                }
            }
        }
#else
        (void)want_deep; (void)deep_fns; (void)deep_total; (void)deep_unknown;
#endif
    }
}
