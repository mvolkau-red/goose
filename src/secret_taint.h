// Goose compiler (Gfork-only) — Monomorphized `#secret` Taint & Constant-Time Pass (`CP-029`).
// Included from `src/purity.h` right after `Purity::Judge()`.
// Closes all 5 SPARK `Depends`-lens bypasses on concrete monomorphized `FnSpec`s (incl. generics,
// nested closures, locals, globals, and field projections):
//   1. Field-projection strip (`let w = s.word; print(w);`)
//   2. Cache-timing index / slice bounds (`sbox[secret]`, `buf[secret..]`)
//   3. Generic specialization escape (`fn leak<T>(x: T) { print(x); }`)
//   4. Nested functions (`isnested`), local `#secret`, and global `#secret`
//   5. Variable-time branches (`if`/`while`/`match`/`&&`/`||`) & `/` `%` + audited `secret::declassify`
#pragma once

namespace goose {

struct SecretTaintChecker {
    Ast &ast;
    Purity &purity;
    unordered_map<const TypeExpr *, bool> ty_memo;
    unordered_set<const TypeExpr *> ty_visiting;
    unordered_map<const TypeExpr *, bool> whole_memo;
    unordered_set<const TypeExpr *> whole_visiting;

    static bool HasSecretNote(const vector<Note> &notes) {
        for (auto &n : notes) if (n.name == "secret") return true;
        return false;
    }

    static bool IsExplicitDeclassify(const SFunction *sf) {
        if (!sf) return false;
        return sf->qname == "secret::expose" || sf->qname == "secret::u64_expose" ||
               sf->qname == "secret::declassify";
    }

    static bool IsStdlibSecretInternal(const Ast &ast, const SFunction *sf) {
        return sf && sf->ns == "secret" && ast.StdlibFile(sf->line.fileidx);
    }

    // True iff the type itself is wholly `#secret` (every field/element is secret, e.g. `#secret struct S`).
    bool TypeWholeSecret(const TypeExpr *t) {
        if (!t) return false;
        if (auto it = whole_memo.find(t); it != whole_memo.end()) return it->second;
        if (!whole_visiting.insert(t).second) return false;
        bool res = false;
        switch (t->kind) {
            case TY_STRUCT:
                if (t->struc && t->struc->st) res = HasSecretNote(t->struc->st->notes);
                break;
            case TY_ENUM:
                if (t->enu && t->enu->en) res = HasSecretNote(t->enu->en->notes);
                break;
            case TY_VARIANT:
                if (t->var && t->var->adt && t->var->adt->enu && t->var->adt->enu->en) {
                    auto en = t->var->adt->enu->en;
                    if (HasSecretNote(en->notes)) res = true;
                    else {
                        int vi = en->VariantIndex(t->var->variant);
                        if (vi >= 0 && (size_t)vi < en->variants.size())
                            res = HasSecretNote(en->variants[vi].notes);
                    }
                }
                break;
            case TY_REF:   res = t->ref && TypeWholeSecret(t->ref->sub); break;
            case TY_SLICE: res = TypeWholeSecret(t->sub); break;
            case TY_ARRAY: res = t->arr && TypeWholeSecret(t->arr->sub); break;
            default: break;
        }
        whole_visiting.erase(t);
        whole_memo[t] = res;
        return res;
    }

    bool TypeIsSecret(const TypeExpr *t) {
        if (!t) return false;
        if (auto it = ty_memo.find(t); it != ty_memo.end()) return it->second;
        if (!ty_visiting.insert(t).second) return false;
        bool res = false;
        switch (t->kind) {
            case TY_STRUCT:
                if (t->struc && t->struc->st) {
                    auto ts = t->struc;
                    auto si = ts->inst;
                    if (HasSecretNote(ts->st->notes)) res = true;
                    for (size_t i = 0; !res && i < ts->st->fields.size(); i++) {
                        if (HasSecretNote(ts->st->fields[i].notes)) res = true;
                        else if (si && i < si->ftypes.size() && TypeIsSecret(si->ftypes[i])) res = true;
                    }
                }
                break;
            case TY_ENUM:
                if (t->enu && t->enu->en) {
                    auto te = t->enu;
                    auto ei = te->inst;
                    if (HasSecretNote(te->en->notes)) res = true;
                    for (size_t vi = 0; !res && vi < te->en->variants.size(); vi++) {
                        auto &v = te->en->variants[vi];
                        if (HasSecretNote(v.notes)) res = true;
                        for (size_t fi = 0; !res && fi < v.fields.size(); fi++) {
                            if (HasSecretNote(v.notes) || HasSecretNote(v.fields[fi].notes)) res = true;
                            else if (ei && vi < ei->vftypes.size() && fi < ei->vftypes[vi].size() &&
                                     TypeIsSecret(ei->vftypes[vi][fi])) res = true;
                        }
                    }
                }
                break;
            case TY_VARIANT:
                if (t->var && t->var->adt && t->var->adt->enu && t->var->adt->enu->en) {
                    auto te = t->var->adt->enu;
                    auto ei = te->inst;
                    if (HasSecretNote(te->en->notes)) res = true;
                    int vi = te->en->VariantIndex(t->var->variant);
                    if (!res && vi >= 0 && (size_t)vi < te->en->variants.size()) {
                        auto &v = te->en->variants[vi];
                        if (HasSecretNote(v.notes)) res = true;
                        for (size_t fi = 0; !res && fi < v.fields.size(); fi++) {
                            if (HasSecretNote(v.fields[fi].notes)) res = true;
                            else if (ei && (size_t)vi < ei->vftypes.size() && fi < ei->vftypes[vi].size() &&
                                     TypeIsSecret(ei->vftypes[vi][fi])) res = true;
                        }
                    }
                }
                break;
            case TY_REF:
                res = t->ref && TypeIsSecret(t->ref->sub);
                break;
            case TY_SLICE:
                res = TypeIsSecret(t->sub);
                break;
            case TY_ARRAY:
                res = t->arr && TypeIsSecret(t->arr->sub);
                break;
            default:
                break;
        }
        ty_visiting.erase(t);
        ty_memo[t] = res;
        return res;
    }

    static bool FieldIsSecret(const Dot *d) {
        if (!d || !d->IsField() || d->fieldidx < 0 || !d->obj || !d->obj->exprtype) return false;
        auto ot = d->obj->exprtype;
        if (ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
        if (!ot) return false;
        if (ot->kind == TY_STRUCT && ot->struc && ot->struc->st) {
            auto &fs = ot->struc->st->fields;
            if ((size_t)d->fieldidx < fs.size() && HasSecretNote(fs[d->fieldidx].notes)) return true;
        } else if (ot->kind == TY_VARIANT && ot->var && ot->var->adt && ot->var->adt->enu && ot->var->adt->enu->en) {
            auto en = ot->var->adt->enu->en;
            int vi = en->VariantIndex(ot->var->variant);
            if (vi >= 0 && (size_t)vi < en->variants.size()) {
                auto &fs = en->variants[vi].fields;
                if ((size_t)d->fieldidx < fs.size() && HasSecretNote(fs[d->fieldidx].notes)) return true;
            }
        }
        return false;
    }

    static VarDef *RootVarOf(Node *n) {
        while (n) {
            if (auto id = Is<Ident>(n)) return id->vdef;
            if (auto d = Is<Dot>(n)) { n = d->obj; continue; }
            if (auto ix = Is<Index>(n)) { n = ix->obj; continue; }
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            return nullptr;
        }
        return nullptr;
    }

    void Run() {
        unordered_set<const VarDef *> tainted_vars;
        set<pair<const VarDef *, int>> tainted_fields;
        unordered_map<FnSpec *, uint64_t> ret_taint_mask;
        unordered_map<const Node *, uint64_t> fv_ret_taint_mask;
        bool any_secret = false;

        // Seed globals & all VarDefs with `#secret` note or wholly-`#secret` type.
        // Mixed structs with per-field `#secret` (e.g. `Ed25519Signer { #secret priv, pub }`)
        // taint their `#secret` fields directly via `FieldIsSecret` without falsely tainting public fields.
        for (auto g : ast.globals) {
            if (!g) continue;
            bool gsec = HasSecretNote(g->notes);
            for (auto d : g->defs) {
                if (!d) continue;
                if (TypeIsSecret(d->type)) any_secret = true;
                if (gsec || HasSecretNote(d->notes) || TypeWholeSecret(d->type)) {
                    tainted_vars.insert(d);
                    any_secret = true;
                }
            }
        }
        for (auto vd : ast.vardefs) {
            if (!vd) continue;
            if (TypeIsSecret(vd->type)) any_secret = true;
            if (HasSecretNote(vd->notes) || TypeWholeSecret(vd->type)) {
                tainted_vars.insert(vd);
                any_secret = true;
            }
        }
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->sf) continue;
            uint64_t m = 0;
            for (size_t ri = 0; ri < sp->rets.size() && ri < 64; ri++) {
                if (TypeIsSecret(sp->rets[ri])) any_secret = true;
                if (TypeWholeSecret(sp->rets[ri])) m |= (1ULL << ri);
            }
            if (m) ret_taint_mask[sp] = m;
        }
        // Quick exit when program has zero `#secret` types/vars/notes (0 ns fast path).
        if (!any_secret) return;

        auto mark_var = [&](const VarDef *v, bool &changed) {
            if (v && tainted_vars.insert(v).second) changed = true;
        };
        auto mark_field = [&](const VarDef *v, int fi, bool &changed) {
            if (v && fi >= 0 && tainted_fields.insert({ v, fi }).second) changed = true;
        };
        auto mark_ret = [&](FnSpec *sp, size_t ri, bool &changed) {
            if (!sp || ri >= 64) return;
            uint64_t bit = 1ULL << ri;
            if ((ret_taint_mask[sp] & bit) == 0) { ret_taint_mask[sp] |= bit; changed = true; }
        };
        function<bool(Node *, bool &)> expr_tainted;
        auto copy_var_taint = [&](const VarDef *src_v, const VarDef *dst_v, bool &changed) {
            if (!src_v || !dst_v || src_v == dst_v) return;
            if (tainted_vars.count(src_v)) mark_var(dst_v, changed);
            for (auto it = tainted_fields.lower_bound({ src_v, 0 });
                 it != tainted_fields.end() && it->first == src_v; ++it)
                mark_field(dst_v, it->second, changed);
        };
        auto call_ret_mask = [&](Call *c, bool &changed, bool propagate_args) -> uint64_t {
            if (!c) return 0;
            auto an = c->ArgNodes();
            if (c->builtin >= 0) {
                if (c->builtin == B_LEN || c->builtin == B_CAP) return 0;
                if (c->builtin == B_CT_MASK) return (!an.empty() && expr_tainted(an[0], changed)) ? 1ULL : 0ULL;
                if (c->builtin == B_CT_SELECT && an.size() >= 3) {
                    bool t0 = expr_tainted(an[0], changed);
                    bool t1 = expr_tainted(an[1], changed);
                    bool t2 = expr_tainted(an[2], changed);
                    return (t0 || t1 || t2) ? 1ULL : 0ULL;
                }
                bool any = false;
                for (auto a : an) if (expr_tainted(a, changed)) any = true;
                if (propagate_args && !an.empty()) {
                    bool is_mut_dst0 = (c->builtin == B_PUSH || c->builtin == B_APPEND ||
                                        c->builtin == B_MOVE_FROM || c->builtin == B_REPLACE);
                    if (is_mut_dst0) {
                        bool src_t = false;
                        for (size_t i = 1; i < an.size(); i++)
                            if (expr_tainted(an[i], changed)) src_t = true;
                        if (src_t) mark_var(RootVarOf(an[0]), changed);
                    }
                }
                return any ? 1ULL : 0ULL;
            }
            if (c->spec && c->spec->sf) {
                if (IsExplicitDeclassify(c->spec->sf)) return 0;
                if (IsStdlibSecretInternal(ast, c->spec->sf)) {
                    auto it = ret_taint_mask.find(c->spec);
                    return it != ret_taint_mask.end() ? it->second : 0ULL;
                }
                if (propagate_args) {
                    for (size_t i = 0; i < an.size() && i < c->spec->params.size(); i++) {
                        auto pm = c->spec->params[i];
                        if (auto id = Is<Ident>(an[i]); id && id->vdef)
                            copy_var_taint(id->vdef, pm, changed);
                        if (expr_tainted(an[i], changed)) {
                            auto at = an[i]->exprtype;
                            if (!TypeIsSecret(at) || TypeWholeSecret(at))
                                mark_var(pm, changed);
                        }
                        // Out-ref propagation: if callee tainted a mutable ref param, propagate back to caller arg!
                        if (pm && pm->type && pm->type->kind == TY_REF && !pm->type->cq) {
                            if (auto rv = RootVarOf(an[i])) copy_var_taint(pm, rv, changed);
                        }
                    }
                }
                auto it = ret_taint_mask.find(c->spec);
                return it != ret_taint_mask.end() ? it->second : 0ULL;
            }
            if (c->fvbody) {
                if (propagate_args) {
                    for (size_t i = 0; i < an.size() && i < c->fvparams.size(); i++) {
                        if (auto id = Is<Ident>(an[i]); id && id->vdef)
                            copy_var_taint(id->vdef, c->fvparams[i], changed);
                        if (expr_tainted(an[i], changed)) mark_var(c->fvparams[i], changed);
                    }
                }
                auto it = fv_ret_taint_mask.find(c->fvbody->Origin());
                return it != fv_ret_taint_mask.end() ? it->second : 0ULL;
            }
            uint64_t dm = 0;
            for (auto sp : c->dispatch) {
                if (!sp) continue;
                if (propagate_args) {
                    for (size_t i = 0; i < an.size() && i < sp->params.size(); i++) {
                        auto pm = sp->params[i];
                        if (auto id = Is<Ident>(an[i]); id && id->vdef)
                            copy_var_taint(id->vdef, pm, changed);
                        if (expr_tainted(an[i], changed)) mark_var(pm, changed);
                        if (pm && pm->type && pm->type->kind == TY_REF && !pm->type->cq) {
                            if (auto rv = RootVarOf(an[i])) copy_var_taint(pm, rv, changed);
                        }
                    }
                }
                if (auto it = ret_taint_mask.find(sp); it != ret_taint_mask.end()) dm |= it->second;
            }
            return dm;
        };

        // Evaluate expression taint (also propagates to callees when called during fixpoint).
        expr_tainted = [&](Node *n, bool &changed) -> bool {
            if (!n) return false;
            if (auto id = Is<Ident>(n)) {
                return (id->vdef && tainted_vars.count(id->vdef) > 0) || TypeWholeSecret(id->exprtype);
            }
            if (auto d = Is<Dot>(n)) {
                if (FieldIsSecret(d) || TypeWholeSecret(d->exprtype)) return true;
                auto ot = d->obj ? d->obj->exprtype : nullptr;
                if (ot && ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                if (d->IsField() && ot && ot->kind == TY_STRUCT && !TypeWholeSecret(ot)) {
                    if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                        if (tainted_vars.count(id->vdef) > 0 || tainted_fields.count({ id->vdef, d->fieldidx }) > 0)
                            return true;
                        return false;
                    }
                }
                return expr_tainted(d->obj, changed);
            }
            if (auto ix = Is<Index>(n)) {
                bool ot = expr_tainted(ix->obj, changed);
                (void)expr_tainted(ix->idx, changed);
                return ot || TypeWholeSecret(ix->exprtype);
            }
            if (auto se = Is<SliceExpr>(n)) {
                bool ot = expr_tainted(se->obj, changed);
                (void)expr_tainted(se->lo, changed);
                (void)expr_tainted(se->hi, changed);
                return ot || TypeWholeSecret(se->exprtype);
            }
            if (auto u = Is<Unary>(n)) return expr_tainted(u->child, changed);
            if (auto b = Is<Binary>(n)) {
                bool lt = expr_tainted(b->left, changed);
                bool rt = expr_tainted(b->right, changed);
                return lt || rt;
            }
            if (auto ac = Is<AsCast>(n)) return expr_tainted(ac->child, changed) || TypeWholeSecret(ac->exprtype);
            if (auto sl = Is<StructLit>(n)) {
                if (TypeWholeSecret(sl->exprtype)) return true;
                auto ot = sl->exprtype;
                if (ot && ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                auto field_is_static_secret = [&](int fi) -> bool {
                    if (!ot || ot->kind != TY_STRUCT || !ot->struc || !ot->struc->st || fi < 0) return false;
                    auto &fs = ot->struc->st->fields;
                    if ((size_t)fi < fs.size() && HasSecretNote(fs[fi].notes)) return true;
                    auto si = ot->struc->inst;
                    if (si && (size_t)fi < si->ftypes.size() && TypeWholeSecret(si->ftypes[fi])) return true;
                    return false;
                };
                bool any_nonsecret_tainted = false;
                for (size_t k = 0; k < sl->inits.size(); k++) {
                    if (expr_tainted(sl->inits[k].val, changed)) {
                        int fi = k < sl->fieldindices.size() ? sl->fieldindices[k] : (int)k;
                        if (!field_is_static_secret(fi)) any_nonsecret_tainted = true;
                    }
                }
                return any_nonsecret_tainted;
            }
            if (auto al = Is<ArrayLit>(n)) {
                bool any = TypeWholeSecret(al->exprtype);
                for (auto e : al->elems) if (expr_tainted(e, changed)) any = true;
                if (al->fillval && expr_tainted(al->fillval, changed)) any = true;
                if (al->fillcount && expr_tainted(al->fillcount, changed)) any = true;
                return any;
            }
            if (auto eb = Is<EarlyBlock>(n)) {
                bool any = eb->body && eb->body->tail && expr_tainted(eb->body->tail, changed);
                function<void(Node *)> scan_brk = [&](Node *x) {
                    if (!x || any) return;
                    if (auto br = Is<Break>(x); br && br->val && expr_tainted(br->val, changed)) any = true;
                    RunChildren(x, scan_brk);
                };
                if (eb->body) scan_brk(eb->body);
                return any;
            }
            if (auto ife = Is<IfExpr>(n)) {
                (void)expr_tainted(ife->cond, changed);
                bool tt = ife->thenb && ife->thenb->tail && expr_tainted(ife->thenb->tail, changed);
                bool et = ife->elseb && expr_tainted(ife->elseb, changed);
                return tt || et;
            }
            if (auto me = Is<MatchExpr>(n)) {
                (void)expr_tainted(me->scrutinee, changed);
                bool any = false;
                for (auto &arm : me->arms)
                    if (arm.body && expr_tainted(arm.body, changed)) any = true;
                return any;
            }
            if (auto bl = Is<Block>(n)) {
                return bl->tail ? expr_tainted(bl->tail, changed) : false;
            }
            if (auto c = Is<Call>(n)) {
                return (call_ret_mask(c, changed, true) & 1ULL) != 0;
            }
            return TypeWholeSecret(n->exprtype);
        };

        // Step 1: Forward interprocedural fixpoint over all concrete `FnSpec`s (incl. `isnested`!).
        for (int iter = 0; iter < 16; iter++) {
            bool changed = false;
            auto prop_body = [&](FnSpec *cur_sp, Node *root) {
                function<void(Node *)> walk = [&](Node *n) {
                    if (!n) return;
                    if (auto vd = Is<VarDecl>(n)) {
                        bool dsec = HasSecretNote(vd->notes);
                        if (vd->inits.size() == 1 && vd->defs.size() > 1) {
                            uint64_t mask = 0;
                            if (auto cl = Is<Call>(vd->inits[0])) mask = call_ret_mask(cl, changed, true);
                            else if (expr_tainted(vd->inits[0], changed)) mask = ~0ULL;
                            for (size_t i = 0; i < vd->defs.size(); i++) {
                                if (dsec || (i < 64 && (mask & (1ULL << i)))) mark_var(vd->defs[i], changed);
                            }
                        } else {
                            for (size_t i = 0; i < vd->defs.size(); i++) {
                                if (dsec) mark_var(vd->defs[i], changed);
                                if (i < vd->inits.size()) {
                                    if (auto id = Is<Ident>(vd->inits[i]); id && id->vdef && vd->defs[i])
                                        copy_var_taint(id->vdef, vd->defs[i], changed);
                                    if (auto sl = Is<StructLit>(vd->inits[i]); sl && vd->defs[i] &&
                                        TypeIsSecret(sl->exprtype) && !TypeWholeSecret(sl->exprtype)) {
                                        if (expr_tainted(sl, changed)) {
                                            mark_var(vd->defs[i], changed);
                                        } else {
                                            for (size_t k = 0; k < sl->inits.size(); k++) {
                                                int fi = k < sl->fieldindices.size() ? sl->fieldindices[k] : (int)k;
                                                if (expr_tainted(sl->inits[k].val, changed))
                                                    mark_field(vd->defs[i], fi, changed);
                                            }
                                        }
                                    } else if (expr_tainted(vd->inits[i], changed)) {
                                        mark_var(vd->defs[i], changed);
                                    }
                                }
                            }
                        }
                    } else if (auto a = Is<Assign>(n)) {
                        if (auto id = Is<Ident>(a->rhs); id && id->vdef) {
                            if (auto lid = Is<Ident>(a->lval); lid && lid->vdef)
                                copy_var_taint(id->vdef, lid->vdef, changed);
                        }
                        if (expr_tainted(a->rhs, changed)) {
                            // Only preserve field granularity when assigning into a statically `#secret` field;
                            // any tainted write into a plain/public field whole-taints the struct so escapes cannot strip it.
                            Node *lv = a->lval;
                            while (auto ix = Is<Index>(lv)) lv = ix->obj;
                            if (auto dt = Is<Dot>(lv); dt && dt->IsField() && dt->obj &&
                                dt->obj->exprtype && !TypeWholeSecret(dt->obj->exprtype) &&
                                (FieldIsSecret(dt) || TypeWholeSecret(dt->exprtype))) {
                                if (auto rv = RootVarOf(dt->obj)) mark_field(rv, dt->fieldidx, changed);
                            } else {
                                mark_var(RootVarOf(a->lval), changed);
                            }
                        }
                    } else if (auto c = Is<Call>(n)) {
                        (void)call_ret_mask(c, changed, true);
                        if (c->builtin == B_CT_CSWAP) {
                            auto an = c->ArgNodes();
                            if (an.size() >= 3 && (expr_tainted(an[0], changed) ||
                                                   expr_tainted(an[1], changed) ||
                                                   expr_tainted(an[2], changed))) {
                                mark_var(RootVarOf(an[1]), changed);
                                mark_var(RootVarOf(an[2]), changed);
                            }
                        }
                        if (c->fvbody) {
                            RunChildren(n, walk);
                            if (auto bl = Is<Block>(c->fvbody); bl && bl->tail && expr_tainted(bl->tail, changed)) {
                                auto orig = c->fvbody->Origin();
                                if ((fv_ret_taint_mask[orig] & 1ULL) == 0) {
                                    fv_ret_taint_mask[orig] |= 1ULL;
                                    changed = true;
                                }
                            }
                            return;
                        }
                    } else if (auto r = Is<Return>(n)) {
                        if (cur_sp && !IsExplicitDeclassify(cur_sp->sf) && !IsStdlibSecretInternal(ast, cur_sp->sf)) {
                            for (size_t ri = 0; ri < r->vals.size() && ri < 64; ri++)
                                if (expr_tainted(r->vals[ri], changed)) mark_ret(cur_sp, ri, changed);
                        }
                    } else if (auto me = Is<MatchExpr>(n)) {
                        bool st = expr_tainted(me->scrutinee, changed);
                        for (auto &arm : me->arms) {
                            if (st) {
                                if (arm.binder) mark_var(arm.binder, changed);
                                for (auto cap : arm.captures) mark_var(cap, changed);
                            }
                        }
                    } else if (auto fl = Is<ForLoop>(n)) {
                        if (fl->iter && expr_tainted(fl->iter, changed) && fl->vdef) mark_var(fl->vdef, changed);
                    }
                    RunChildren(n, walk);
                };
                walk(root);
                if (cur_sp && !IsExplicitDeclassify(cur_sp->sf) && !IsStdlibSecretInternal(ast, cur_sp->sf)) {
                    if (auto bl = Is<Block>(root); bl && bl->tail && expr_tainted(bl->tail, changed))
                        mark_ret(cur_sp, 0, changed);
                }
            };
            for (auto g : ast.globals) prop_body(nullptr, g);
            for (auto sp : ast.fnspecs) {
                if (!sp || !sp->body) continue;
                if (sp->sf && IsStdlibSecretInternal(ast, sp->sf)) continue;
                prop_body(sp, sp->body);
            }
            if (!changed) break;
        }

        // Step 2: Enforce sinks & record explicit `secret::expose`/`u64_expose`/`declassify` sites.
        bool dummy = false;
        set<tuple<int, int, string>> reported;
        auto err_once = [&](Line ln, const string &msg) {
            if (reported.insert({ ln.fileidx, ln.line, msg }).second) purity.Error(ln, msg);
        };
        auto check_sinks = [&](FnSpec *cur_sp, Node *root) {
            function<void(Node *)> walk = [&](Node *n) {
                if (!n) return;
                if (auto ife = Is<IfExpr>(n)) {
                    if (ife->contract == 0 && expr_tainted(ife->cond, dummy))
                        err_once(ife->cond->line, "#secret taint violation: secret-dependent branch condition (use ct_select/u64_select or secret::declassify)");
                } else if (auto wh = Is<While>(n)) {
                    if (expr_tainted(wh->cond, dummy))
                        err_once(wh->cond->line, "#secret taint violation: secret-dependent loop condition");
                } else if (auto me = Is<MatchExpr>(n)) {
                    if (expr_tainted(me->scrutinee, dummy))
                        err_once(me->scrutinee->line, "#secret taint violation: secret-dependent match scrutinee");
                    for (auto es : me->extra_scrutinees)
                        if (expr_tainted(es, dummy))
                            err_once(es->line, "#secret taint violation: secret-dependent match scrutinee");
                } else if (auto fl = Is<ForLoop>(n)) {
                    if (auto re = Is<RangeExpr>(fl->iter)) {
                        if ((re->lo && expr_tainted(re->lo, dummy)) || (re->hi && expr_tainted(re->hi, dummy)))
                            err_once(re->line, "#secret taint violation: secret-dependent loop bound");
                    }
                } else if (auto al = Is<ArrayLit>(n)) {
                    if (al->fillcount && expr_tainted(al->fillcount, dummy))
                        err_once(al->fillcount->line, "#secret taint violation: secret-dependent array fill count");
                } else if (auto b = Is<Binary>(n)) {
                    if ((b->op == T_ANDAND || b->op == T_OROR) &&
                        (expr_tainted(b->left, dummy) || expr_tainted(b->right, dummy))) {
                        err_once(b->line, "#secret taint violation: secret-dependent short-circuit branch (`&&`/`||`)");
                    } else if ((b->op == T_DIV || b->op == T_MOD) &&
                               (expr_tainted(b->left, dummy) || expr_tainted(b->right, dummy))) {
                        err_once(b->line, "#secret taint violation: secret-dependent division/modulo (variable-time)");
                    }
                } else if (auto a = Is<Assign>(n)) {
                    if ((a->op == T_DIVEQ || a->op == T_MODEQ) &&
                        (expr_tainted(a->lval, dummy) || expr_tainted(a->rhs, dummy))) {
                        err_once(a->line, "#secret taint violation: secret-dependent division/modulo assignment (variable-time)");
                    }
                } else if (auto ix = Is<Index>(n)) {
                    if (expr_tainted(ix->idx, dummy))
                        err_once(ix->idx->line, "#secret taint violation: secret-dependent array index (cache-timing side channel)");
                } else if (auto se = Is<SliceExpr>(n)) {
                    if ((se->lo && expr_tainted(se->lo, dummy)) || (se->hi && expr_tainted(se->hi, dummy)))
                        err_once(se->line, "#secret taint violation: secret-dependent slice bound (cache-timing side channel)");
                } else if (auto c = Is<Call>(n)) {
                    auto an = c->ArgNodes();
                    if (c->spec && c->spec->sf && IsExplicitDeclassify(c->spec->sf)) {
                        purity.declassify_sites.push_back({ cur_sp, c->spec->sf, c->line });
                    }
                    if (c->builtin == B_PRINT || c->builtin == B_EPRINT || c->builtin == B_FORMAT ||
                        c->builtin == B_STR || c->builtin == B_TO_BYTES) {
                        size_t start = (c->builtin == B_FORMAT) ? 1 : 0;
                        for (size_t i = start; i < an.size(); i++) {
                            if (expr_tainted(an[i], dummy) || TypeIsSecret(an[i]->exprtype)) {
                                err_once(an[i]->line,
                                         cat("#secret taint violation: cannot pass secret-tainted value to `",
                                             BuiltinByKind(c->builtin).name, "` (call secret::declassify explicitly to audit)"));
                            }
                        }
                    }
                }
                RunChildren(n, walk);
            };
            walk(root);
        };
        for (auto g : ast.globals) check_sinks(nullptr, g);
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->body) continue;
            if (sp->sf && IsStdlibSecretInternal(ast, sp->sf)) continue;
            check_sinks(sp, sp->body);
        }
    }
};

}  // namespace goose
