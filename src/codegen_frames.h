// Goose compiler — codegen's frames (definitions of CodeGen members,
// codegen.h): each specialization's C interface (C.3), data-stack top
// caching, scopes with their watermark restores, and the naming of globals
// and locals.
#pragma once

namespace goose {

// ------------------------------------------------------------------
// Per-specialization call interface. Signature shape (C.3 order):
//   [declared params (resizable by-value ones add a gs_stack*)]
//   [free-variable references, §7.5]
//   [out-pointers for large fixed returns and additional small returns]
//   [destination stacks for nonfixed returns]
//   [int64_t gs_sp].
// The C return value is the first small fixed return, else void; a `return ...
// from` discriminant travels in the thread-local gs_rf, not the signature.

GOOSE_IMPL bool CodeGen::IsPoolParam(FnSpec *sp, size_t i) {
    return sp->roots[i].reusable && CarriesPool(sp->argtypes[i]);
}

// A pool or fat-reference argument carries its stack inside the value, so
// the argument text does not name it; its expression may: a reference taken
// of a variable or of a frame object's tail in one, or the one a parameter,
// an alias or a captured reference holds, none of them rebindable. The
// stacks it carries, or "" where the expression does not say.
GOOSE_IMPL string CodeGen::HandedStacks(Node *n) {
    auto c = n;
    Dot *component = nullptr;
    if (auto un = Is<Unary>(n); un && un->op == T_BITAND) c = un->child;
    while (auto d = Is<Dot>(c)) {
        if (!d->IsField()) return "";
        component = d;
        c = d->obj;
        // A reference field on the way leads to another stack.
        if (!Is<Ident>(c) && c->exprtype && c->exprtype->kind == TY_REF) return "";
    }
    auto id = Is<Ident>(c);
    auto v = id ? id->vdef : nullptr;
    if (v && component && IsRoot(v->type)) v = v->components[component->fieldidx];
    while (v && refalias.count(v)) v = const_cast<VarDef *>(refalias[v]);
    if (!v || !v->type || (!IsResz(v->type) && (!IsFatRef(v->type) || v->isvar)))
        return "";
    if (!v->isglobal && !vnames.count(v)) return "";
    auto lv = VarLoc(v);
    if (lv.t->kind == TY_REF) DerefLoc(lv);
    if (lv.stk.empty()) return "";
    return cat(lv.stk, "\x01", lv.flstk, "\x01");
}

// What a call to `callee` with these arguments can reach: the argument text
// (a stack handed over appears in it verbatim), the stacks the reference
// arguments carry, and the callee's globals.
GOOSE_IMPL string CodeGen::SyncReach(FnSpec *callee, const vector<string> &args,
                                 const vector<Node *> &an) {
    if (!cachetops || SInfo(callee).readsalltops) return "*";
    for (auto fv : SInfo(callee).freevars)
        if (fv->reusable || (fv->type && HoldsFatRef(fv->type))) return "*";
    string handed;
    for (size_t i = 0; i < callee->argtypes.size(); i++) {
        auto pt = callee->argtypes[i];
        if (!IsPoolParam(callee, i) && !HoldsFatRef(pt)) continue;
        // A value holding a reference -- in a field, a payload, an element,
        // the array a reference refers to -- says nothing of which stack
        // that is.
        if (i >= an.size() || pt->kind != TY_REF || HoldsFatRef(pt->ref->sub)) return "*";
        auto st = HandedStacks(an[i]);
        if (st.empty()) return "*";
        handed += st;
    }
    // A cached reference parameter's stack, or a return destination, may be
    // a global's, which the callee reaches under a name of its own. Either,
    // or a captured variable's stack (a named result built at its function's
    // destination), may also be the destination of a `return ... from`
    // target up the chain, whose channel a propagating callee builds its
    // value in (§7.9). A callee with no other way to a stack than its
    // arguments (a pool or a captured reference it holds counts as passing
    // one, above) reaches none of them.
    auto &ki = SInfo(callee);
    if ((reftops || topdst || topcap) && ki.hasrf) return "*";
    if ((reftops || topdst) && !ki.globals.empty()) return "*";
    auto s = handed;
    for (auto &a : args) { s += a; s += '\x01'; }
    for (auto d : ki.globals) {
        // A fat reference held in a global reaches whichever stack it was
        // bound to, which no name in the callee says.
        if (HoldsFatRef(d->type)) return "*";
        auto it = gstks.find(d);
        if (it != gstks.end()) { s += it->second; s += '\x01'; }
        // A reusable pool's freelist is a second stack the same name
        // reaches: an alloc or a free in the callee moves it too.
        auto pit = gpools.find(d);
        if (pit != gpools.end()) { s += pit->second.second; s += '\x01'; }
    }
    return s;
}

// Meet all incoming root arguments after optimization. The three states are
// unseen, one global owner, and unknown/multiple owners. Starting recursive
// edges unseen lets an entry call supply an identity; a different back edge
// weakens the whole cycle before any body is emitted.
GOOSE_IMPL void CodeGen::FindKnownRootParams() {
    struct Root {
        VarDef *owner = nullptr;
        bool unknown = false;
    };
    unordered_map<const VarDef *, Root> roots;
    vector<pair<VarDef *, Node *>> bindings;
    vector<pair<FnSpec *, FnSpec *>> edges;
    auto rootref = [&](const VarDef *v) {
        return v && v->type && v->type->kind == TY_REF &&
               !v->type->ref->optional && IsRoot(v->type->ref->sub);
    };
    auto admit = [&](VarDef *v) {
        if (!rootref(v)) return false;
        auto &r = roots[v];
        r.unknown |= v->isvar || v->isglobal || v->captured || capturedvars.count(v);
        return true;
    };
    auto bind = [&](VarDef *v, Node *arg) {
        if (admit(v)) bindings.push_back({ v, arg });
    };
    auto opaque = [&](FnSpec *sp) {
        if (sp) for (auto p : sp->params) if (admit(p)) roots[p].unknown = true;
    };
    for (auto sp : livespecs) {
        for (auto p : sp->params) admit(p);
        if (sp->sf->isexport || sp->sf->isthread) opaque(sp);
    }
    if (roots.empty()) return;
    auto scan = [&](Node *body, FnSpec *caller) {
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto vd = Is<VarDecl>(n))
                for (size_t i = 0; i < vd->defs.size(); i++)
                    bind(vd->defs[i], vd->defs.size() == vd->inits.size() ? vd->inits[i] : nullptr);
            if (auto c = Is<Call>(n)) {
                auto edge = [&](FnSpec *k) {
                    if (caller && k && k != caller && sinfo.count(k)) edges.push_back({ caller, k });
                };
                if (c->spec) {
                    edge(c->spec);
                    if (c->builtin < 0 && c->dispatch.empty()) {
                        auto an = CallArgNodes(c, c->spec->params.size());
                        for (size_t i = 0; i < c->spec->params.size(); i++)
                            bind(c->spec->params[i], i < an.size() ? an[i] : nullptr);
                    } else opaque(c->spec);
                }
                for (auto k : c->dispatch) { edge(k); opaque(k); }
                for (auto [t, k] : c->fmtspecs) { edge(k); opaque(k); }
                for (size_t i = 0; i < c->fvparams.size(); i++)
                    bind(c->fvparams[i], i < c->args.size() ? c->args[i] : nullptr);
            }
            RunChildren(n, walk);
        };
        walk(body);
    };
    for (auto sp : livespecs) scan(sp->body, sp);
    for (auto g : ast.globals) scan(g, nullptr);
    auto value = [&](Node *arg) -> Root {
        if (auto u = Is<Unary>(arg); u && u->op == T_BITAND) arg = u->child;
        auto id = Is<Ident>(arg);
        auto v = id ? id->vdef : nullptr;
        if (v && v->isglobal && v->type && IsRoot(v->type)) return { v, false };
        auto it = roots.find(v);
        return it != roots.end() ? it->second : Root { nullptr, true };
    };
    for (auto changed = true; changed;) {
        changed = false;
        for (auto [v, arg] : bindings) {
            auto &to = roots[v];
            if (to.unknown) continue;
            auto from = value(arg);
            if (from.unknown || (from.owner && to.owner && from.owner != to.owner)) {
                to.unknown = true;
                changed = true;
            } else if (from.owner && !to.owner) {
                to.owner = from.owner;
                changed = true;
            }
        }
    }
    for (auto sp : livespecs)
        for (auto p : sp->params) {
            auto it = roots.find(p);
            if (it == roots.end() || it->second.unknown || !it->second.owner) continue;
            knownrootparams[p] = it->second.owner;
            // Direct accesses also count as global effects for the caller's
            // cache synchronization, including calls that only forward p.
            sinfo[sp].globals.insert(it->second.owner);
        }
    for (auto changed = true; changed;) {
        changed = false;
        for (auto [caller, callee] : edges)
            for (auto g : sinfo[callee].globals)
                changed |= sinfo[caller].globals.insert(g).second;
    }
}

// A root owner's descriptor holds its components' references and addresses,
// none of which change once the owner is made, so a callee can take those
// members instead of the descriptor's address and rebuild it in a local of
// its own. That copy lasts as long as the call: every use of the parameter,
// or of an alias standing for it, must project a field or hand the reference
// to another parameter passed the same way. One that is stored, returned,
// captured, or given to a builtin or to a callee whose signature is fixed (an
// export, a worker, a dispatched or formatting overload) keeps the
// descriptor's address, as does every parameter it is forwarded to from such
// a one. A parameter FindKnownRootParams resolved to a global is not read at
// all, and keeps the one pointer. So does one of a root with more members than
// maxsplitmembers: past the registers, each is stored and loaded at every call,
// which costs a small function more than the descriptor's loads do.
GOOSE_IMPL void CodeGen::FindSplitRootParams() {
    auto rootref = [&](const VarDef *v) {
        return v && v->type && v->type->kind == TY_REF && !v->type->ref->optional &&
               IsRoot(v->type->ref->sub) && !v->isvar && !v->isglobal && !v->captured &&
               !capturedvars.count(v);
    };
    unordered_map<const VarDef *, const VarDef *> standsfor;
    set<const VarDef *> fixed;
    unordered_map<const VarDef *, vector<const VarDef *>> forwards;
    auto split_count = [&](const VarDef *v) -> int {
        auto ri = SI(v->type->ref->sub);
        int cnt = 0;
        for (size_t f = 0; f < ri->ftypes.size(); f++) {
            if (!ri->ftypes[f]) continue;
            cnt += IsResz(ri->ftypes[f]) ? 2 : 1;
        }
        return cnt;
    };
    for (auto sp : livespecs) {
        int fn_split = 0;
        for (auto p : sp->params) {
            if (!rootref(p) || knownrootparams.count(p)) continue;
            int sc = split_count(p);
            if (sc > 8 || fn_split + sc > 8) continue;   // `CP-026a`: prevent Win64 ABI stack-push explosions.
            fn_split += sc;
            standsfor[p] = p;
        }
    }
    if (standsfor.empty()) return;
    auto opaque = [&](FnSpec *k) {
        if (k) for (auto p : k->params) fixed.insert(p);
    };
    for (auto sp : livespecs)
        if (sp->sf->isexport || sp->sf->isthread) opaque(sp);
    auto scan = [&](Node *body) {
        set<const Node *> handled;
        auto group = [&](Node *x) -> const VarDef * {
            auto id = Is<Ident>(x);
            auto it = id ? standsfor.find(id->vdef) : standsfor.end();
            return it != standsfor.end() ? it->second : nullptr;
        };
        auto bind = [&](VarDef *d, Node *init) {
            auto p = group(init);
            if (!p || !rootref(d) || !TEq(d->type, init->exprtype)) return;
            standsfor[d] = p;
            handled.insert(init);
        };
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto vd = Is<VarDecl>(n); vd && vd->defs.size() == vd->inits.size())
                for (size_t i = 0; i < vd->defs.size(); i++) bind(vd->defs[i], vd->inits[i]);
            if (auto c = Is<Call>(n)) {
                if (c->fvbody)
                    for (size_t i = 0; i < c->fvparams.size() && i < c->args.size(); i++)
                        bind(c->fvparams[i], c->args[i]);
                if (c->spec && c->builtin < 0 && c->dispatch.empty()) {
                    auto an = CallArgNodes(c, c->spec->params.size());
                    for (size_t i = 0; i < an.size(); i++)
                        if (auto p = group(an[i]); p && handled.insert(an[i]).second)
                            forwards[p].push_back(c->spec->params[i]);
                } else opaque(c->spec);
                for (auto k : c->dispatch) opaque(k);
                for (auto [t, k] : c->fmtspecs) opaque(k);
                for (auto [fv, v] : c->fvremap)
                    if (auto it = standsfor.find(v); it != standsfor.end()) fixed.insert(it->second);
            }
            if (auto d = Is<Dot>(n); d && d->IsField() && d->fieldidx >= 0 && group(d->obj))
                handled.insert(d->obj);
            if (auto p = group(n); p && !handled.count(n)) fixed.insert(p);
            RunChildren(n, walk);
        };
        walk(body);
    };
    for (auto sp : livespecs) scan(sp->body);
    for (auto g : ast.globals) scan(g);
    for (auto changed = true; changed;) {
        changed = false;
        for (auto &[p, ks] : forwards) {
            if (fixed.count(p)) continue;
            for (auto k : ks)
                if (!standsfor.count(k) || standsfor[k] != k || fixed.count(k)) {
                    fixed.insert(p);
                    changed = true;
                    break;
                }
        }
    }
    // As many as PushRootMembers passes. The type decides, so a parameter and
    // those it is forwarded to agree.
    auto members = [&](TypeExpr *root) {
        size_t n = 0;
        for (auto ft : SI(root)->ftypes)
            if (ft) n += std::max<size_t>(1, ParamFields(ast.RefTo(ft, root->line), false).size());
        return n;
    };
    for (auto [v, p] : standsfor)
        if (v == p && !fixed.count(p) && members(p->type->ref->sub) <= maxsplitmembers)
            splitroots.insert(p);
}

// The descriptor that v, a root reference, points at, where v is the address
// of a variable's own (`&x`, `(&x)`, `&GS_GL->x`); otherwise "".
GOOSE_IMPL string CodeGen::NamedRootDesc(const string &v) {
    string inner;
    if (v.size() > 3 && v.compare(0, 2, "(&") == 0 && v.back() == ')')
        inner = v.substr(2, v.size() - 3);
    else if (v.size() > 1 && v[0] == '&')
        inner = v.substr(1);
    auto global = inner.compare(0, 7, "GS_GL->") == 0;
    return IsCName(global ? inner.substr(7) : inner) ? inner : string();
}

// The members of the root descriptor that v, a reference to it, points at,
// in the order SigParams takes a split root parameter's (FindSplitRootParams).
GOOSE_IMPL void CodeGen::PushRootMembers(vector<string> &args, TypeExpr *t, string v) {
    auto desc = NamedRootDesc(v);
    if (desc.empty()) {
        if (!IsCName(v)) {
            auto x = T();
            L(CT(t), " ", x, " = ", v, ";");
            v = x;
        }
        desc = cat("(*", v, ")");
    }
    auto si = SI(t->ref->sub);
    for (size_t f = 0; f < si->ftypes.size(); f++) {
        if (!si->ftypes[f]) continue;
        auto m = cat(desc, ".", Sanitize(si->st->fields[f].name));
        BailIfWorker();
        auto fs = ParamFields(ast.RefTo(si->ftypes[f], t->line), false);
        if (fs.empty()) args.push_back(m);
        for (auto &fm : fs) args.push_back(cat(m, ".", fm.second));
    }
}

GOOSE_IMPL void CodeGen::CollectSpecs() {
    auto is_verify_only = [](const SFunction *sf) {
        if (!sf) return false;
        for (auto &n : sf->notes) if (n.name == "verify_only") return true;
        return false;
    };
    unordered_set<FnSpec *> live_seen;
    bool any_vo = false;
    for (auto sp : ast.fnspecs) {
        if (!sp->live || !sp->body) continue;
        if (is_verify_only(sp->sf)) { any_vo = true; continue; }
        if (live_seen.insert(sp).second) livespecs.push_back(sp);
    }
    // Keep any `@verify_only` spec transitively called from runtime code (including global
    // initializers & `format` hooks), while stripping uncalled proof-only harnesses (0 B emitted!).
    if (any_vo) {
        auto add_sp = [&](FnSpec *cal) {
            if (cal && cal->live && cal->body && live_seen.insert(cal).second)
                livespecs.push_back(cal);
        };
        auto scan_vo = [&](auto &&self, Node *n) -> void {
            if (!n) return;
            if (auto c = Is<Call>(n)) {
                add_sp(c->spec);
                for (auto d : c->dispatch) add_sp(d);
                for (auto &fs : c->fmtspecs) add_sp(fs.second);
            }
            RunChildren(n, [&](Node *ch) { self(self, ch); });
        };
        ast.ForEachRootTree([&](Node *n) { scan_vo(scan_vo, n); });
        for (size_t li = 0; li < livespecs.size(); li++)
            scan_vo(scan_vo, livespecs[li]->body);
    }
    // A by-value sequence binder copies the element even if the body never
    // names it. For an outlined loop the binder belongs to the chunk.
    auto copieslarge = [&](ForLoop *fl) {
        return fl->vdef->copybind && IsLargeFixed(fl->vdef->type);
    };
    for (auto &pl : parloops) {
        if (live_seen.insert(pl.spec).second) livespecs.push_back(pl.spec);
        sinfo[pl.spec].needssp = copieslarge(pl.loop);
    }
    // Names: suffix whenever the goose name maps to more than one live
    // spec (overloads or multiple specializations).
    map<string_view, int> namecount;
    for (auto sp : livespecs) namecount[sp->sf->qname]++;
    for (auto sp : livespecs) {
        auto &si = sinfo[sp];
        auto base = Sanitize(sp->sf->ns, sp->sf->name);
        if (namecount[sp->sf->qname] > 1) Append(base, "_", sp->id);
        si.cname = Unique(base);
        si.hasrf = !sp->needs.empty();
        // Transitive `si.located` (`54A-CG-SURGICAL-PERF`): initialized from direct
        // trap/loc sites in `scan_one` and converged to a fixed point below so pure/
        // abortfree stdlib helpers drop `gs_at` and unblock 4x ILP `@monoid`.
        si.located = false;
        for (size_t i = 0; i < sp->rets.size(); i++)
            if (si.cret < 0 && IsFix(sp->rets[i]) && !PtrAbi(sp->rets[i]) &&
                !NeedsResultLocation(sp->rets[i]) &&
                !(EraseZeroSpec(sp) && ZeroField(sp->rets[i])))
                si.cret = (int)i;
        for (auto t : sp->needs)
            if (!fromids.count(t)) fromids[t] = (int)fromids.size() + 1;
    }
    // Pre-resolve cached TypeExpr->inst pointers and fixed struct/variant layouts
    // serially so SI/EIOf/NeedsStack/FixedSize are 100% read-only during parallel scans.
    for (auto t : ast.alltypes) {
        if (t->kind == TY_STRUCT && t->struc && t->struc->st && !t->struc->inst &&
            !t->struc->st->insts.empty()) {
            bool concrete = true;
            for (auto a : t->struc->args)
                if (!a || a->kind == TY_GENERIC || a->kind == TY_UNRESOLVED) { concrete = false; break; }
            if (concrete) {
                for (auto inst : t->struc->st->insts) {
                    if (inst->args.size() != t->struc->args.size()) continue;
                    bool ok = true;
                    for (size_t k = 0; k < inst->args.size(); k++)
                        ok &= SameMangle(inst->args[k], t->struc->args[k]);
                    if (ok) { t->struc->inst = inst; break; }
                }
            }
        } else if (t->kind == TY_ENUM && t->enu && t->enu->en && !t->enu->inst &&
                   !t->enu->en->insts.empty()) {
            bool concrete = true;
            for (auto a : t->enu->args)
                if (!a || a->kind == TY_GENERIC || a->kind == TY_UNRESOLVED) { concrete = false; break; }
            if (concrete) {
                for (auto inst : t->enu->en->insts) {
                    if (inst->args.size() != t->enu->args.size()) continue;
                    bool ok = true;
                    for (size_t k = 0; k < inst->args.size(); k++)
                        ok &= SameMangle(inst->args[k], t->enu->args[k]);
                    if (ok) { t->enu->inst = inst; break; }
                }
            }
        }
    }
    for (auto si : ast.structinsts)
        if (si->sclass == SC_FIXED && !si->failed) StructLayout(si);
    for (auto ei : ast.enuminsts) {
        if (ei->failed) continue;
        for (size_t vi = 0; vi < ei->en->variants.size(); vi++) {
            bool vfix = ei->allfixed;
            if (!vfix) {
                vfix = true;
                for (auto ft : ei->vftypes[vi])
                    if (ft && !IsFix(ft)) { vfix = false; break; }
            }
            if (vfix) VariantLayout(ei, (int)vi);
        }
    }

    // Scan each finished body once (parallelized across cores when >= 64 live specs).
    // Also records types/files/strings/tags/caller-locs for PreWarmSpecs so we avoid
    // a second full-AST pass over every specialization.
    auto loc_eligible = [&](FnSpec *sp) -> bool {
        return ast.StdlibFile(sp->sf->line.fileidx) && !sp->sf->isexport &&
               !IsParBody(sp) && sp->sf != ast.MainFunction();
    };
    auto has_rel_or_lim = [&](TypeExpr *t, bool want_rel) -> bool {
        unordered_set<const void *> seen;
        auto walk = [&](auto &&self, TypeExpr *cur) -> bool {
            if (!cur) return false;
            if (cur->kind == TY_REF) return want_rel ? IsRelRef(cur) : self(self, cur->ref->sub);
            if (cur->kind == TY_ARRAY) {
                if (!want_rel && cur->arr->akind == A_LIMITED) return true;
                return self(self, cur->arr->sub);
            }
            if (cur->kind == TY_STRUCT && cur->struc && cur->struc->inst) {
                if (!seen.insert(cur->struc->inst).second) return false;
                for (auto ft : cur->struc->inst->ftypes)
                    if (self(self, ft)) return true;
            } else if (cur->kind == TY_ENUM && cur->enu && cur->enu->inst) {
                if (!seen.insert(cur->enu->inst).second) return false;
                for (auto &vf : cur->enu->inst->vftypes)
                    for (auto ft : vf)
                        if (self(self, ft)) return true;
            } else if (cur->kind == TY_VARIANT && cur->var && cur->var->adt &&
                       cur->var->adt->kind == TY_ENUM && cur->var->adt->enu->inst && cur->var->variant) {
                auto ei = cur->var->adt->enu->inst;
                auto vi = (size_t)ei->en->VariantIndex(cur->var->variant);
                if (vi < ei->vftypes.size() && seen.insert(&ei->vftypes[vi]).second)
                    for (auto ft : ei->vftypes[vi])
                        if (self(self, ft)) return true;
            }
            return false;
        };
        return walk(walk, t);
    };
    auto is_ct_or_vol_builtin = [&](int b) -> bool {
        switch (b) {
            case B_CT_MASK: case B_CT_SELECT: case B_CT_CSWAP: case B_SECURE_ZERO:
            case B_CPU_PAUSE: case B_PREFETCH_READ: case B_PREFETCH_WRITE:
                return true;
            default:
                return false;
        }
    };
    auto safe_non_loc_builtin = [&](Call *c) -> bool {
        switch (c->builtin) {
            case B_DEFAULT: case B_TUPLE_CTOR: case B_PREFETCH_READ: case B_PREFETCH_WRITE:
            case B_LIKELY: case B_UNLIKELY: case B_SELECT: case B_CT_MASK: case B_CT_SELECT:
            case B_CPU_PAUSE: case B_RAW_SLICE: case B_RAW_SLICE_MUT: case B_REQUIRE_STATIC:
            case B_EMBED_SHADER: case B_EMBED_FILE: case B_GPU_PTX: case B_GPU_GLSL:
            case B_GPU_SPIRV: case B_GPU_WGSL: case B_GPU_REDUCE_PTX: case B_GPU_BUNDLE:
            case B_CT_BAKE: case B_BAKED: case B_FILE: case B_LINE: case B_FUNC:
            case B_LEN: case B_CAP: case B_CLEAR: case B_TAKE:
            case B_SECURE_ZERO: case B_CT_CSWAP:
                return true;
            case B_COPY: {
                auto rt0 = !c->rettypes.empty() ? c->rettypes[0] : nullptr;
                return !has_rel_or_lim(c->exprtype, false) &&
                       !has_rel_or_lim(c->exprtype, true) &&
                       !has_rel_or_lim(rt0, false) &&
                       !has_rel_or_lim(rt0, true);
            }
            case B_REPLACE: {
                auto an = c->ArgNodes();
                auto rt = !an.empty() && an[0] ? an[0]->exprtype : nullptr;
                return !has_rel_or_lim(rt, true) &&
                       !has_rel_or_lim(rt, false);
            }
            case B_ASSERT:
                return c->nobc;
            case B_ABORT:
                return c->nobc && !ast.propmode;
            default:
                return false;
        }
    };
    auto has_int_leaf = [&](TypeExpr *t) -> bool {
        unordered_set<const void *> seen;
        auto walk = [&](auto &&self, TypeExpr *cur) -> bool {
            if (!cur) return false;
            if (cur->kind == TY_REF) cur = cur->ref->sub;
            if (!cur) return false;
            if (cur->kind == TY_INT) return true;
            if (cur->kind == TY_ARRAY) return self(self, cur->arr->sub);
            if (cur->kind == TY_STRUCT && cur->struc && cur->struc->inst) {
                if (!seen.insert(cur->struc->inst).second) return false;
                for (auto ft : cur->struc->inst->ftypes)
                    if (self(self, ft)) return true;
            }
            return false;
        };
        return walk(walk, t);
    };
    auto div_is_safe_lit = [&](TypeExpr *t, Node *rhs) -> bool {
        if (!t) return false;
        if (t->kind == TY_REF) t = t->ref->sub;
        if (!t || t->kind != TY_INT) return false;
        if (auto ri = Is<IntLit>(rhs))
            return ri->val != 0 && (IsUnsigned(t->intstorage) || ri->val != -1);
        return false;
    };
    auto div_can_abort = [&](TypeExpr *t, Node *rhs, bool nonneg, bool nochk) -> bool {
        if (!t) return true;
        if (t->kind == TY_REF) t = t->ref->sub;
        if (!t) return true;
        if (t->kind != TY_INT) return has_int_leaf(t);
        if (nonneg || nochk) return false;
        return !div_is_safe_lit(t, rhs);
    };
    auto has_note_vec = [](const auto &notes, string_view name) -> bool {
        for (auto &nt : notes) if (nt.name == name) return true;
        return false;
    };
    auto type_has_secret = [&](TypeExpr *t) -> bool {
        unordered_set<const void *> seen;
        auto walk = [&](auto &&self, TypeExpr *cur) -> bool {
            if (!cur) return false;
            if (cur->kind == TY_REF) return self(self, cur->ref->sub);
            if (cur->kind == TY_SLICE) return self(self, cur->sub);
            if (cur->kind == TY_ARRAY) return self(self, cur->arr->sub);
            if (cur->kind == TY_STRUCT && cur->struc && cur->struc->st) {
                if (has_note_vec(cur->struc->st->notes, "secret")) return true;
                for (auto &f : cur->struc->st->fields)
                    if (has_note_vec(f.notes, "secret")) return true;
                if (cur->struc->inst && seen.insert(cur->struc->inst).second)
                    for (auto ft : cur->struc->inst->ftypes)
                        if (self(self, ft)) return true;
            } else if (cur->kind == TY_ENUM && cur->enu && cur->enu->en) {
                if (has_note_vec(cur->enu->en->notes, "secret")) return true;
                if (cur->enu->inst && seen.insert(cur->enu->inst).second)
                    for (auto &vf : cur->enu->inst->vftypes)
                        for (auto ft : vf)
                            if (self(self, ft)) return true;
            } else if (cur->kind == TY_VARIANT && cur->var && cur->var->adt &&
                       cur->var->adt->kind == TY_ENUM && cur->var->adt->enu->inst && cur->var->variant) {
                auto ei = cur->var->adt->enu->inst;
                if (has_note_vec(ei->en->notes, "secret")) return true;
                auto vi = (size_t)ei->en->VariantIndex(cur->var->variant);
                if (vi < ei->vftypes.size() && seen.insert(&ei->vftypes[vi]).second)
                    for (auto ft : ei->vftypes[vi])
                        if (self(self, ft)) return true;
            }
            return false;
        };
        return walk(walk, t);
    };
    struct SpecScan {
        vector<VarDef *> freevars;
        set<const VarDef *> globals;
        bool needssp = false;
        bool readsalltops = false;
        bool direct_located = false;
        bool direct_may_abort = false;
        bool has_while = false;
        bool has_par = false;
        bool has_precond = false;
        bool has_site_dep = false;
        bool no_pure_attr = false;
        bool reads_mem = false;
        vector<pair<FnSpec *, const Call *>> calls;
        vector<Line> files;
        vector<TypeExpr *> types;
        vector<StrLit *> strs;
        vector<Line> idx_locs;
        vector<pair<FnSpec *, Line>> call_locs;
        vector<EnumInst *> enums;
    };
    vector<SpecScan> scans(livespecs.size());
    bool has_globals = !ast.globals.empty();
    auto scan_one = [&](size_t idx) {
        auto sp = livespecs[idx];
        auto &sc = scans[idx];
        unordered_set<const VarDef *> seen;
        unordered_set<TypeExpr *> seentypes;
        set<TypeExpr *> namedtypes;
        set<Node *> partread;       // Named to read a part of it, or for its address.
        set<pair<FnSpec *, const Call *>> seencalls;
        unordered_map<const VarDef *, const VarDef *> loop_arr_var;
        int dead_contract = 0;
        if (sp->sf->coro) { sc.direct_located = true; sc.direct_may_abort = true; }
        if (!sp->sf->requires_.empty() || sp->sf->clause != nullptr) sc.has_precond = true;
        for (auto pt : sp->argtypes) if (pt && pt->ix) sc.has_precond = true;
        if (sp->sf->issimd || has_note_vec(sp->sf->notes, "constant_time") ||
            has_note_vec(sp->sf->notes, "secret"))
            sc.no_pure_attr = true;
        for (auto &p : sp->sf->params)
            if (has_note_vec(p.notes, "secret")) sc.no_pure_attr = true;
        for (auto p : sp->params)
            if (p && (has_note_vec(p->notes, "secret") || type_has_secret(p->type)))
                sc.no_pure_attr = true;
        for (auto pt : sp->argtypes)
            if (type_has_secret(pt)) sc.no_pure_attr = true;
        int last_fidx = -1;
        auto note_file = [&](Line l) {
            if (l.fileidx < 0) return;
            if (l.fileidx == last_fidx && (ast.linemaps.empty() || !ast.linemaps.count(l.fileidx)))
                return;
            sc.files.push_back(l);
            last_fidx = l.fileidx;
        };
        auto note_type = [&](TypeExpr *t) {
            if (t && seentypes.insert(t).second) sc.types.push_back(t);
        };
        auto index_uncond_safe = [&](Index *ix) -> bool {
            if (!ix->nobc) return false;
            if (auto oid = Is<Ident>(ix->obj); oid && oid->vdef) {
                if (auto iid = Is<Ident>(ix->idx); iid && iid->vdef) {
                    auto it = loop_arr_var.find(iid->vdef);
                    if (it != loop_arr_var.end() && it->second == oid->vdef) return true;
                }
            }
            auto ot = ix->obj ? ix->obj->exprtype : nullptr;
            if (ot && ot->kind == TY_REF) ot = ot->ref->sub;
            if (ot && ot->kind == TY_ARRAY && ot->arr->akind == A_FIXED) {
                int64_t n = ArrSize(ot->arr);
                if (n > 0) {
                    uint64_t max_ok = (uint64_t)(n - 1);
                    Node *k = ix->idx;
                    while (auto ac = Is<AsCast>(k)) {
                        if (!ac->totype || ac->totype->kind != TY_INT ||
                            ac->totype->intstorage == IS_VARINT)
                            return false;
                        if (!IsUnsigned(ac->totype->intstorage)) {
                            uint64_t hi = (uint64_t)IntRange(ac->totype->intstorage).second;
                            if (hi < max_ok) max_ok = hi;
                        }
                        k = ac->child;
                    }
                    auto in_range_lit = [&](Node *x) -> bool {
                        auto il = Is<IntLit>(x);
                        if (!il) return false;
                        return il->uns ? (uint64_t)il->val <= max_ok
                                       : (il->val >= 0 && (uint64_t)il->val <= max_ok);
                    };
                    if (in_range_lit(k)) return true;
                    if (auto b = Is<Binary>(k); b && b->op == T_BITAND &&
                        b->exprtype && b->exprtype->kind == TY_INT) {
                        if (in_range_lit(b->right) || in_range_lit(b->left)) return true;
                    }
                }
            }
            return false;
        };
        note_file(sp->sf->line);
        for (auto p : sp->params) if (p) note_type(p->type);
        for (auto pt : sp->argtypes) sc.needssp |= NeedsStack(pt);
        for (auto rt : sp->rets) sc.needssp |= NeedsStack(rt);
        auto walk = [&](auto &&self, Node *n) -> void {
            if (!n) return;
            note_file(n->line);
            if (n->exprtype) note_type(n->exprtype);
            bool dead_ie = false;
            if (auto ie = Is<IfExpr>(n); ie && ie->contract == 1) {
                sc.has_precond = true;
                if (ie->nobc && !ast.propmode) {
                    dead_ie = true;
                    dead_contract++;
                } else if (!dead_contract) {
                    sc.direct_located = true;
                    sc.direct_may_abort = true;
                }
            }
            // A par for body is a specialization of its own (EmitParBody),
            // reached by an edge: what it captures, this body passes it.
            // Its range is this body's.
            const VarDef *bound_loop_iv = nullptr;
            if (auto fl = Is<ForLoop>(n)) {
                if (fl->par) sc.has_par = true;
                if (fl->parspec) {
                    pair<FnSpec *, const Call *> e { fl->parspec, nullptr };
                    if (fl->parspec != sp && sinfo.count(fl->parspec) && seencalls.insert(e).second)
                        sc.calls.push_back(e);
                    self(self, fl->iter);
                    return;
                }
                sc.needssp |= copieslarge(fl);
                if (!fl->backwards && fl->vdef && !fl->vdef->refwrite &&
                    fl->vdef->type && fl->vdef->type->kind == TY_INT &&
                    fl->vdef->type->intstorage == IS_I64) {
                    if (auto r = Is<RangeExpr>(fl->iter)) {
                        auto lo = Is<IntLit>(r->lo);
                        Node *len_obj = nullptr;
                        if (auto hd = Is<Dot>(r->hi); hd && hd->member == B_LEN) len_obj = hd->obj;
                        else if (auto hc = Is<Call>(r->hi); hc && hc->builtin == B_LEN) {
                            auto an = hc->ArgNodes();
                            if (!an.empty()) len_obj = an[0];
                        }
                        if (lo && !lo->uns && lo->val == 0 && len_obj) {
                            if (auto aid = Is<Ident>(len_obj); aid && aid->vdef &&
                                !aid->vdef->isvar && !aid->vdef->refwrite &&
                                !aid->vdef->slotref && !aid->vdef->addrtaken &&
                                (aid->vdef->isparam || !aid->vdef->type ||
                                 aid->vdef->type->kind != TY_REF)) {
                                loop_arr_var[fl->vdef] = aid->vdef;
                                bound_loop_iv = fl->vdef;
                            }
                        }
                    }
                }
            }
            if ((Is<While>(n) || Is<LoopExpr>(n)) && !dead_contract) sc.has_while = true;
            if (has_globals) {
                NodeNamedArrays(n, namedtypes, [&](VarDef *a, bool length) {
                    if (length) sc.globals.insert(a);
                });
            }
            if (auto id = Is<Ident>(n)) {
                auto v = id->vdef;
                if (v && (has_note_vec(v->notes, "secret") || type_has_secret(v->type)))
                    sc.no_pure_attr = true;
                if (v && v->ownerspec != sp && !v->isglobal && seen.insert(v).second)
                    sc.freevars.push_back(v);
                if (v && v->isglobal) {
                    if (!dead_contract) sc.reads_mem = true;
                    if (v->type && (IsBytesT(v->type) || HoldsFatRef(v->type)))
                        sc.globals.insert(v);
                }
            }
            // Naming a variable-size value, or a field of one, only addresses
            // it, through the pointer and stack it is held in, where a part
            // of it is read or it is passed on by reference: a function that
            // does no more can be called in a par for body, which has no data
            // stack (§11.3). The body itself may not grow, copy or construct a
            // variable-size value of the enclosing function's, so there naming
            // one always does.
            if (auto ix = Is<Index>(n)) partread.insert(ix->obj);
            else if (auto sl = Is<SliceExpr>(n)) partread.insert(sl->obj);
            else if (auto dt = Is<Dot>(n)) partread.insert(dt->obj);
            else if (auto fl = Is<ForLoop>(n)) partread.insert(fl->iter);
            else if (auto u = Is<Unary>(n); u && u->op == T_BITAND) partread.insert(u->child);
            if (n->exprtype && n->exprtype->kind != TY_VOID && n->exprtype->kind != TY_FN &&
                n->exprtype->kind != TY_GENERIC && NeedsStack(n->exprtype) &&
                !((IsParBody(sp) || partread.count(n)) && (Is<Ident>(n) || Is<Dot>(n))))
                sc.needssp = true;
            if (!dead_contract) {
                if (auto ix = Is<Index>(n)) {
                    if (!ix->nobc) {
                        sc.direct_located = true;
                        sc.direct_may_abort = true;
                        sc.idx_locs.push_back(ix->line);
                    } else if (!index_uncond_safe(ix)) {
                        sc.has_site_dep = true;
                    }
                } else if (auto se = Is<SliceExpr>(n)) {
                    if (!se->nobc) {
                        sc.direct_located = true;
                        sc.direct_may_abort = true;
                    } else {
                        sc.has_site_dep = true;
                    }
                } else if (auto ac = Is<AsCast>(n)) {
                    if (ac->totype && ac->totype->ix) {
                        if (!ac->nobc) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                            sc.idx_locs.push_back(ac->line);
                        } else {
                            sc.has_site_dep = true;
                        }
                    }
                } else if (auto b = Is<Binary>(n)) {
                    if (b->op == T_DIV || b->op == T_MOD) {
                        if (div_can_abort(b->exprtype, b->right, b->nonneg, b->nochk)) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        } else if (has_int_leaf(b->exprtype) &&
                                   !div_is_safe_lit(b->exprtype, b->right)) {
                            sc.has_site_dep = true;
                        }
                    }
                } else if (auto a = Is<Assign>(n)) {
                    if ((a->op == T_DIVEQ || a->op == T_MODEQ) && a->lval) {
                        if (div_can_abort(a->lval->exprtype, a->rhs, false, a->nochk)) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        } else if (has_int_leaf(a->lval->exprtype) &&
                                   !div_is_safe_lit(a->lval->exprtype, a->rhs)) {
                            sc.has_site_dep = true;
                        }
                    }
                    if (a->lval && a->lval->exprtype &&
                        (has_rel_or_lim(a->lval->exprtype, true) ||
                         has_rel_or_lim(a->lval->exprtype, false))) {
                        sc.direct_located = true;
                        sc.direct_may_abort = true;
                    }
                } else if (auto vd = Is<VarDecl>(n)) {
                    for (auto d : vd->defs) {
                        if (d && d->type &&
                            (has_rel_or_lim(d->type, true) ||
                             has_rel_or_lim(d->type, false))) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        }
                    }
                } else if (Is<ArrayLit>(n) || Is<StructLit>(n)) {
                    if (n->exprtype &&
                        (has_rel_or_lim(n->exprtype, true) ||
                         has_rel_or_lim(n->exprtype, false))) {
                        sc.direct_located = true;
                        sc.direct_may_abort = true;
                    }
                } else if (Is<Return>(n)) {
                    for (auto rt : sp->rets) {
                        if (has_rel_or_lim(rt, true) ||
                            has_rel_or_lim(rt, false)) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        }
                    }
                }
            }
            // A declared variable is held on a data stack (BindLocal) even
            // when no expression names it.
            if (auto vd = Is<VarDecl>(n)) {
                if (has_note_vec(vd->notes, "secret")) sc.no_pure_attr = true;
                for (auto d : vd->defs) {
                    if (d) {
                        note_type(d->type);
                        if (has_note_vec(d->notes, "secret") || type_has_secret(d->type))
                            sc.no_pure_attr = true;
                    }
                    if (d && d->type && d->type->kind != TY_VOID && d->type->kind != TY_FN &&
                        d->type->kind != TY_GENERIC)
                        sc.needssp |= NeedsStack(d->type);
                }
            } else if (auto fl = Is<ForLoop>(n)) {
                if (fl->vdef) note_type(fl->vdef->type);
                if (fl->idxdef) note_type(fl->idxdef->type);
            } else if (auto al = Is<ArrayLit>(n); al && al->exprtype->kind == TY_SLICE &&
                       IsFix(al->exprtype->sub)) {
                auto count = LitCount(al);
                sc.needssp |= count > NativeValueLimit() /
                    std::max<int64_t>(FixedSize(al->exprtype->sub), 1);
            } else if (auto m = Is<MatchExpr>(n); m && !m->lowered) {
                if (m->scrutinee && m->scrutinee->exprtype &&
                    m->scrutinee->exprtype->kind == TY_ENUM && EIOf(m->scrutinee->exprtype))
                    sc.enums.push_back(EIOf(m->scrutinee->exprtype));
                for (auto &arm : m->arms) {
                    if (arm.binder) {
                        note_type(arm.binder->type);
                        sc.needssp |= NeedsStack(arm.binder->type);
                    }
                    for (auto cap : arm.captures) if (cap) note_type(cap->type);
                }
            } else if (auto s = Is<StrLit>(n)) {
                if (s->exprtype && s->exprtype->kind == TY_SLICE) sc.strs.push_back(s);
            } else if (auto sl = Is<StructLit>(n)) {
                if (sl->einst) sc.enums.push_back(sl->einst);
            } else if (auto d = Is<Dot>(n)) {
                if (d->obj && d->obj->exprtype && d->obj->exprtype->kind == TY_ENUM &&
                    EIOf(d->obj->exprtype))
                    sc.enums.push_back(EIOf(d->obj->exprtype));
            }
            if (auto from = AdtFrom(n)) sc.needssp |= NeedsStack(from);
            if (auto c = Is<Call>(n)) {
                for (auto p : c->fvparams) if (p) note_type(p->type);
                if (c->spec && c->spec->sf->isextern && c->spec->sf->readsalltops)
                    sc.readsalltops = true;
                if (c->req) sc.has_precond = true;
                if (!dead_contract) {
                    if (c->builtin < 0) {
                        if (c->spec) {
                            if (c->spec->sf->isextern) {
                                if (c->spec->sf->takesloc) {
                                    sc.direct_located = true;
                                    sc.direct_may_abort = true;
                                    sc.idx_locs.push_back(c->line);
                                }
                                if (!c->spec->sf->ispure) sc.direct_may_abort = true;
                                const auto &cn = c->spec->sf->cname;
                                if (cn.rfind("gs_ct_", 0) == 0 || cn.rfind("gs_black_box", 0) == 0 ||
                                    cn.rfind("gs_secure_", 0) == 0 || cn.rfind("gs_shadow_", 0) == 0)
                                    sc.no_pure_attr = true;
                                sc.reads_mem = true;
                            } else if (Ast::IsGpuAtomic(c->spec->sf) && !c->nobc) {
                                sc.direct_located = true;
                                sc.direct_may_abort = true;
                            }
                            if (sinfo.count(c->spec)) {
                                sc.call_locs.push_back({ c->spec, c->line });
                                for (auto pt : c->spec->argtypes)
                                    if (has_rel_or_lim(pt, true) ||
                                        has_rel_or_lim(pt, false)) {
                                        sc.direct_located = true;
                                        sc.direct_may_abort = true;
                                    }
                            }
                        } else if (c->dispatch.empty() && !c->fvbody) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        }
                        for (auto d : c->dispatch)
                            if (d && sinfo.count(d)) {
                                sc.call_locs.push_back({ d, c->line });
                                for (auto pt : d->argtypes)
                                    if (has_rel_or_lim(pt, true) ||
                                        has_rel_or_lim(pt, false)) {
                                        sc.direct_located = true;
                                        sc.direct_may_abort = true;
                                    }
                            }
                    } else if (c->builtin == B_EXIT) {
                        sc.direct_may_abort = true;
                    } else {
                        if (is_ct_or_vol_builtin(c->builtin)) sc.no_pure_attr = true;
                        if (c->builtin == B_RAW_SLICE || c->builtin == B_RAW_SLICE_MUT)
                            sc.reads_mem = true;
                        if (c->builtin == B_ABORT && c->nobc) sc.has_site_dep = true;
                        if (c->builtin == B_FREE && !c->nobc) sc.idx_locs.push_back(c->line);
                        if (!safe_non_loc_builtin(c)) {
                            sc.direct_located = true;
                            sc.direct_may_abort = true;
                        }
                    }
                    for (auto &fs : c->fmtspecs)
                        if (fs.second && sinfo.count(fs.second))
                            sc.call_locs.push_back({ fs.second, c->line });
                }
                auto add = [&](FnSpec *k) {
                    pair<FnSpec *, const Call *> e { k, c->fvremap.empty() ? nullptr : c };
                    if (k && k != sp && sinfo.count(k) && seencalls.insert(e).second)
                        sc.calls.push_back(e);
                };
                if (c->builtin < 0) add(c->spec);
                for (auto d : c->dispatch) add(d);
                for (auto &fs : c->fmtspecs) add(fs.second);
                if (c->builtin == B_PRINT || c->builtin == B_EPRINT ||
                    c->builtin == B_THREAD_SPAWN || c->builtin == B_THREAD_SPAWN_CONTAINED)
                    sc.needssp = true;
                for (auto rt : c->rettypes) sc.needssp |= NeedsStack(rt);
                if (c->builtin == B_FORMAT) {
                    auto an = c->ArgNodes();
                    auto recv = an[0]->exprtype;
                    if (recv->kind == TY_REF) recv = recv->ref->sub;
                    if (recv->kind == TY_ARRAY && recv->arr->akind != A_GROW)
                        for (size_t i = 1; i < an.size(); i++)
                            sc.needssp |= !SimpleText(FmtContext(c, an[i]), an[i]->exprtype);
                }
                if (!c->dispatch.empty()) {
                    auto an_c = CallArgNodes(c, c->dispatch[0]->params.size());
                    auto mark_dpos = [&](int pos) {
                        auto st = an_c[pos]->exprtype;
                        if (st && st->kind == TY_REF) st = st->ref->sub;
                        if (st && st->kind == TY_ENUM && st->enu->varmode)
                            for (auto d : c->dispatch) sc.needssp |= d->argtypes[pos]->kind != TY_REF;
                    };
                    if (!c->dispatchargs.empty()) { for (int pos : c->dispatchargs) mark_dpos(pos); }
                    else mark_dpos(c->dispatcharg);
                }
            }
            RunChildren(n, [&](Node *ch) { self(self, ch); });
            if (bound_loop_iv) loop_arr_var.erase(bound_loop_iv);
            if (dead_ie) dead_contract--;
        };
        walk(walk, sp->body);
    };
    if (livespecs.size() >= 64) {
        unsigned nt = EffectiveCompilerJobs(livespecs.size(), 8u);
        atomic<size_t> next { 0 };
        vector<std::thread> spool;
        spool.reserve(nt);
        for (unsigned t = 0; t < nt; t++) {
            spool.emplace_back([&] {
                for (;;) {
                    size_t st = next.fetch_add(32, std::memory_order_relaxed);
                    if (st >= livespecs.size()) break;
                    size_t en = std::min(livespecs.size(), st + 32);
                    for (size_t i = st; i < en; i++) scan_one(i);
                }
            });
        }
        for (auto &th : spool) th.join();
    } else {
        for (size_t i = 0; i < livespecs.size(); i++) scan_one(i);
    }

    unordered_map<FnSpec *, vector<pair<FnSpec *, const Call *>>> callees;
    callees.reserve(livespecs.size());
    prewarm_items.resize(livespecs.size());
    for (size_t i = 0; i < livespecs.size(); i++) {
        auto sp = livespecs[i];
        auto &si = sinfo[sp];
        auto &sc = scans[i];
        si.freevars = std::move(sc.freevars);
        si.globals = std::move(sc.globals);
        si.needssp = si.needssp || sc.needssp;
        si.readsalltops = sc.readsalltops;
        si.located = loc_eligible(sp) && sc.direct_located;
        si.may_abort = sc.direct_may_abort;
        si.has_while = sc.has_while || sp->sf->isrec || sp->incycle;
        si.has_par = sc.has_par;
        si.has_precond = sc.has_precond;
        si.has_site_dep = sc.has_site_dep;
        si.touches_rf = si.hasrf || fromids.count(sp) > 0;
        si.no_pure_attr = sc.no_pure_attr;
        si.reads_mem = sc.reads_mem;
        callees[sp] = std::move(sc.calls);
        prewarm_items[i] = { std::move(sc.files), std::move(sc.types), std::move(sc.strs),
                             {}, std::move(sc.enums) };
    }
    // These summaries follow the same call edges. Iterate together to
    // handle recursion without repeatedly traversing the AST or retaining a
    // separate global-touch table that must track the specialization table.
    for (auto changed = true; changed;) {
        changed = false;
        for (auto sp : livespecs) {
            auto &si = sinfo[sp];
            bool elig = loc_eligible(sp);
            set<const VarDef *> seen(si.freevars.begin(), si.freevars.end());
            for (auto [callee, via] : callees[sp]) {
                auto &ki = sinfo[callee];
                // Self edges were omitted, so growing our list cannot
                // invalidate the callee's list as we read it.
                for (auto fv : ki.freevars) {
                    auto v = via ? via->FreeVarArg(fv) : fv;
                    if (v->ownerspec != sp && seen.insert(v).second) {
                        si.freevars.push_back(v);
                        changed = true;
                    }
                }
                for (auto v : ki.globals)
                    if (si.globals.insert(v).second) changed = true;
                if (ki.needssp && !si.needssp) {
                    si.needssp = true;
                    changed = true;
                }
                if (ki.readsalltops && !si.readsalltops) {
                    si.readsalltops = true;
                    changed = true;
                }
                if (elig && ki.located && !si.located) {
                    si.located = true;
                    changed = true;
                }
                if (ki.may_abort && !si.may_abort) {
                    si.may_abort = true;
                    changed = true;
                }
                if (ki.has_while && !si.has_while) {
                    si.has_while = true;
                    changed = true;
                }
                if (ki.has_par && !si.has_par) {
                    si.has_par = true;
                    changed = true;
                }
                if (ki.has_precond && !si.has_precond) {
                    si.has_precond = true;
                    changed = true;
                }
                if (ki.has_site_dep && !si.has_site_dep) {
                    si.has_site_dep = true;
                    changed = true;
                }
                if (ki.touches_rf && !si.touches_rf) {
                    si.touches_rf = true;
                    changed = true;
                }
                if (ki.no_pure_attr && !si.no_pure_attr) {
                    si.no_pure_attr = true;
                    changed = true;
                }
                if (ki.reads_mem && !si.reads_mem) {
                    si.reads_mem = true;
                    changed = true;
                }
            }
        }
    }
    // Populate `prewarm_items[i].callerlocs` AFTER transitive `si.located` has
    // fully converged so parallel `scan_one` and `PreWarmSpecs` never desync.
    for (size_t i = 0; i < livespecs.size(); i++) {
        auto sp = livespecs[i];
        auto &si = sinfo[sp];
        if (si.located) continue;
        auto &dst = prewarm_items[i].callerlocs;
        for (auto l : scans[i].idx_locs) dst.push_back(l);
        for (auto &[callee, l] : scans[i].call_locs) {
            auto it = sinfo.find(callee);
            if (it != sinfo.end() && it->second.located) dst.push_back(l);
        }
    }
    // Fail-closed `GS_PURE` / `GS_CONST` classification (`54A-CG-SURGICAL-PERF`).
    auto is_const_param = [&](TypeExpr *pt) -> bool {
        if (!pt || PtrAbi(pt) || !ParamFields(pt, false).empty()) return false;
        return IsIntT(pt) || pt->kind == TY_FLT || pt->kind == TY_BOOL;
    };
    for (auto sp : livespecs) {
        auto &si = sinfo[sp];
        if (ast.cttick || !sp->sf || !sp->sf->ispure || !sp->sf->abortfree) continue;
        if (sp->sf->isrec || sp->incycle || sp->sf->coro || sp->sf->isthread ||
            sp->sf->isextern || IsParBody(sp)) continue;
        if (si.touches_rf || si.needssp || si.located || si.may_abort ||
            si.has_while || si.has_par || si.has_precond || si.has_site_dep ||
            si.no_pure_attr || si.readsalltops) continue;
        if (sp->rets.size() != 1 || si.cret != 0) continue;
        bool all_scalar = si.freevars.empty() && si.globals.empty() && !si.reads_mem;
        if (all_scalar) {
            for (auto pt : sp->argtypes) {
                if (!is_const_param(pt)) { all_scalar = false; break; }
            }
        }
        si.pure_attr = all_scalar ? 2 : 1;
    }
}

// A struct passed by value that is not 1, 2, 4 or 8 bytes travels by
// reference to a caller's copy in the Windows x64 convention (and above 16
// bytes in AArch64's). Reading a parameter through that pointer, clang
// reloads a fat reference's header address or a slice's data and length
// after every byte store, which may alias the copy; and where a caller
// writes the copy field by field and the callee reads it as one vector
// (passing it on to a callee of its own), the load stalls until the stores
// retire. A slice, a fat reference and a pool reference are therefore
// passed as their scalar members, each a parameter of its own, which no
// convention puts in memory the body can alias, and reassembled at entry.
// The members' C types are the struct's, but for a slice's elements, which
// take `void *` whatever they are.
GOOSE_IMPL vector<pair<string, string>> CodeGen::ParamFields(TypeExpr *t, bool pool) {
    if (pool)
        return { { "gs_rhdr *", "hdr" }, { "gs_stack *", "stk" }, { "gs_rhdr *", "fl" },
                 { "gs_stack *", "flstk" } };
    if (IsFatRef(t)) return { { "gs_rhdr *", "hdr" }, { "gs_stack *", "stk" } };
    if (t->kind == TY_SLICE) return { { "void *", "data" }, { "int64_t ", "len" } };
    return {};
}

// Whether the elements of slice parameter i of sp are reached through it
// alone while the call runs, so its data pointer may be `restrict` (C's
// restrict is only honored on a parameter, which is why an array reference's
// elements, loaded from its header, never get it). Its class is one root's
// storage at every call (RootArg::exact), shared with no other parameter, and
// not a global, which the body could name; the body names no variable of an
// enclosing function; and no C caller can have aliased two arguments.
GOOSE_IMPL bool CodeGen::SliceRestrict(FnSpec *sp, size_t i) {
    // Per-spec `restrict`: MergeSpecs compares full emitted C text (including
    // parameter qualifiers), so non-aliasing specializations get `__restrict`
    // without blocking identically-qualified specializations from merging.
    auto &ra = sp->roots[i];
    if (!ra.exact || ra.cls <= 0 || ra.depthkey == 0 || ra.unknown) return false;
    if (sp->sf->isextern || sp->sf->isexport) return false;
    for (auto fv : SInfo(sp).freevars) if (!FvByValue(fv)) return false;
    for (size_t j = 0; j < sp->roots.size(); j++) {
        if (j == i) continue;
        if (j < sp->views.size() && sp->views[j].cls == ra.cls) return false;
        if (sp->roots[j].cls == ra.cls) {
            bool distinct_soa_cols = ra.colidx >= 0 && sp->roots[j].colidx >= 0 &&
                                     ra.colidx != sp->roots[j].colidx &&
                                     !ra.byteview && !sp->roots[j].byteview;
            if (!distinct_soa_cols) return false;
        }
    }
    return true;
}

// An argument for a parameter of type t: its members where ParamFields
// passes it so, read from a temporary unless it is a variable already.
GOOSE_IMPL void CodeGen::PushArg(vector<string> &args, TypeExpr *t, bool pool, const string &v) {
    auto fs = ParamFields(t, pool);
    if (fs.empty()) {
        args.push_back(v);
        return;
    }
    auto x = v;
    if (!IsCName(x)) {
        x = T();
        L(pool ? string("gs_pref") : CT(t), " ", x, " = ", v, ";");
    }
    for (auto &f : fs) args.push_back(cat(x, ".", f.second));
}

// The C parameter list of a spec, as (type, name) decl strings; also
// registers the parameter VarDefs' names and stack expressions, and, in the
// declaring form, collects in paramcopies the entry code reassembling the
// parameters ParamFields passes as members.
GOOSE_IMPL string CodeGen::SigParams(FnSpec *sp, bool decls, bool er) {
    auto &si = SInfo(sp);
    string s;
    auto add = [&](const string &d) {
        if (!s.empty()) s += ", ";
        s += d;
    };
    if (decls) paramcopies.clear();
    // A by-value parameter of C type ct named pn, or its members.
    auto addval = [&](TypeExpr *t, bool pool, const string &ct, const string &pn,
                      bool restr = false) {
        auto fs = ParamFields(t, pool);
        if (fs.empty()) {
            add(cat(ct, " ", pn));
            return;
        }
        // The members are assigned one by one: TinyCC compiles a brace
        // initializer into a memset call that zeroes the struct first.
        string sets;
        for (auto &f : fs) {
            auto m = decls ? Unique2(cat(pn, "_", f.second)) : cat(pn, "_", f.second);
            add(cat(f.first, restr && f.second == "data" ? "__restrict " : "", m));
            Append(sets, " ", pn, ".", f.second, " = ", m, ";");
        }
        if (decls) Append(paramcopies, "    ", ct, " ", pn, ";", sets, "\n");
    };
    for (size_t i = 0; i < sp->params.size(); i++) {
        auto vd = sp->params[i];
        auto pt = sp->argtypes[i];
        if (EraseZeroParam(sp, i)) {
            if (decls) erasedvars.insert(vd);
            continue;
        }
        auto pn = decls ? LocalName(vd) : cat("p", i);
        if (IsPoolParam(sp, i)) {
            EmitCoreTypes();
            addval(pt, true, "gs_pref", pn);
        } else if (splitroots.count(vd)) {
            // The descriptor's members, each as ParamFields passes its type
            // (PushRootMembers), assigned to a local descriptor at entry.
            auto ri = SI(pt->ref->sub);
            string sets;
            for (size_t f = 0; f < ri->ftypes.size(); f++) {
                if (!ri->ftypes[f]) continue;
                BailIfWorker();
                auto rt = ast.RefTo(ri->ftypes[f], pt->line);
                auto fn = Sanitize(ri->st->fields[f].name);
                auto fs = ParamFields(rt, false);
                if (fs.empty()) fs = { { cat(CT(rt), " "), "" } };
                for (auto &[ct, member] : fs) {
                    auto path = member.empty() ? fn : cat(fn, ".", member);
                    auto base = member.empty() ? cat(pn, "_", fn) : cat(pn, "_", fn, "_", member);
                    auto m = decls ? Unique2(base) : base;
                    add(cat(ct, m));
                    Append(sets, " ", pn, ".", path, " = ", m, ";");
                }
            }
            if (decls) Append(paramcopies, "    ", CT(pt->ref->sub), " ", pn, ";", sets, "\n");
        } else if (IsResz(pt)) {
            // By-value resizable: the header (or frame object) by value
            // plus its stack (C.3).
            EmitCoreTypes();
            add(cat(RzCT(pt), " ", pn));
            add(cat("gs_stack *", pn, "_stk"));
            if (decls) vstk[vd] = cat(pn, "_stk");
        } else if (IsBytesT(pt)) {
            add(cat("uint8_t *", pn));
        } else if (PtrAbi(pt)) {
            // The caller makes an independent value copy (on a data stack
            // when it is large), or hands over a temporary of its own that
            // dies at the call or a variable it never reads again
            // (MovableArg), or lends a variable the callee only reads
            // (StableArg). Passing its address avoids the C ABI's copy. The
            // pointer is restrict: see PtrAbi.
            add(cat(CT(pt), " *__restrict ", pn));
            if (decls) fvptr.insert(vd);
        } else {
            addval(pt, false, CT(pt), pn, pt->kind == TY_SLICE && SliceRestrict(sp, i));
        }
    }
    auto fvn = 0;
    for (auto fv : si.freevars) {
        auto ft = fv->type;
        if (ZeroField(ft) && CanEraseZeroVar(fv)) {
            if (decls) erasedvars.insert(fv);
            continue;
        }
        auto fn = decls ? LocalName(const_cast<VarDef *>(fv)) : cat("fv", fvn++);
        if (fv->reusable) {
            EmitCoreTypes();
            addval(ft, true, "gs_pref", fn);
        } else if (IsResz(ft)) {
            EmitCoreTypes();
            add(cat(RzCT(ft), " *", fn));
            add(cat("gs_stack *", fn, "_stk"));
            if (decls) {
                vstk[fv] = cat(fn, "_stk");
                fvptr.insert(fv);
            }
        } else if (IsBytesT(ft)) {
            add(cat("uint8_t *", fn));
        } else if (FvByValue(fv)) {
            add(cat(VarCT(fv), " ", fn));
        } else if (ParRestrictSliceFv(sp, fv)) {
            addval(ft, false, VarCT(fv), fn, true);
        } else if (ParRestrictFv(sp, fv) && ft->kind == TY_ARRAY && ft->arr && ft->arr->akind == A_FIXED) {
            add(cat(VarCT(fv), " *__restrict ", fn));
            if (decls) fvptr.insert(fv);
        } else {
            add(cat(VarCT(fv), " *", fn));
            if (decls) fvptr.insert(fv);
        }
    }
    for (size_t i = 0; i < sp->rets.size(); i++) {
        if (EraseZeroSpec(sp) && ZeroField(sp->rets[i])) continue;
        if (IsResz(sp->rets[i]) || (er && i == 0)) {
            // Elements go to the destination stack; the count comes back
            // through the length out-parameter (C.3's element-run form —
            // always for resizables, on demand for variable arrays), or
            // the whole frame object through its out-parameter.
            add(cat("gs_stack *gs_dst", i));
            if (IsResz(sp->rets[i]) && IsFrameObj(sp->rets[i]))
                add(cat(CT(sp->rets[i]), " *gs_rl", i));
            else
                add(cat("gs_i64 *gs_rl", i));
        } else if (IsBytesT(sp->rets[i])) {
            add(cat("gs_stack *gs_dst", i));
        } else if ((int)i != si.cret) {
            // A PtrAbi result's destination is fresh (Dst::fresh), so this
            // pointer is restrict (see PtrAbi); one built at its location
            // (NeedsResultLocation) may be any variable, and is not.
            auto fresh = PtrAbi(sp->rets[i]) && !NeedsResultLocation(sp->rets[i]);
            add(cat(CT(sp->rets[i]), fresh ? " *__restrict gs_r" : " *gs_r", i));
        }
    }
    if (si.needssp) add("int64_t gs_sp");
    if (si.located) add("const gs_loc *gs_at");
    if (s.empty()) s = "void";
    return s;
}

GOOSE_IMPL string CodeGen::SigRet(FnSpec *sp) {
    auto &si = SInfo(sp);
    return si.cret >= 0 ? CT(sp->rets[si.cret]) : "void";
}

// The stacks of the classes PlanTopClasses admitted: each has a single
// spelling then (see the note above toporder in codegen.h). A caller's stack
// arriving as a plain `gs_stack *` parameter otherwise never does, and keeps
// the memory form.
GOOSE_IMPL bool CodeGen::CacheableStk(const string &stk) {
    if (!cachetops) return false;
    if (stk.compare(0, 3, "GS(") == 0) return topown;
    if (gstkexprs.count(stk)) return topglob;
    if (reftops && refstkexprs.count(stk)) return true;
    if (topcap && capstkexprs.count(stk)) return true;
    if (topdst && stk.compare(0, 6, "gs_dst") == 0 && stk.size() > 6) {
        for (size_t i = 6; i < stk.size(); i++)
            if (!isdigit((unsigned char)stk[i])) return false;
        return true;
    }
    return false;
}

// A function owns a handful of stacks at most, so these stay linear scans.
GOOSE_IMPL int CodeGen::TopIdx(const string &stk) {
    for (size_t i = 0; i < toporder.size(); i++) if (toporder[i] == stk) return (int)i;
    toporder.push_back(stk);
    return (int)toporder.size() - 1;
}

// Whether a construction region of stk is open here (MarkConsBegin).
GOOSE_IMPL bool CodeGen::InConsOf(const string &stk) {
    for (auto id : loopstack) if (loopcons[id] == stk) return true;
    return false;
}

GOOSE_IMPL void CodeGen::ShareConsTop(const string &stk) {
    for (auto id : loopstack) if (loopcons[id] == stk) uncachedcons.insert(id);
}

// The lvalue for a stack's top, emitted as a placeholder: which form it
// takes here depends on the regions, and those are only known once the
// whole body is. A stack no class caches has one only inside a
// construction at its top.
GOOSE_IMPL string CodeGen::Top(const string &stk) {
    if (!markers || (!CacheableStk(stk) && !InConsOf(stk))) return cat(stk, "->top");
    return cat(TOPMARK, TopIdx(stk), "\037");
}

// The same, at a point that grows or shrinks the stack -- which is what
// decides where the cached form is worth having. A watermark restore is
// not growth: it runs once on the way out of a scope and takes whichever
// form is already in effect there. A cached stack's growth counts against
// the innermost loop around it, or, outside every loop, against the
// innermost block (a growth in one branch of a long function then keeps
// no local live, and synced at every call, through the rest of it); a
// construction's counts against that construction where the stack is not
// otherwise cached.
GOOSE_IMPL string CodeGen::TopW(const string &stk) {
    if (CacheableStk(stk)) {
        auto loop = -1, block = -1;
        for (auto it = loopstack.rbegin(); it != loopstack.rend() && loop < 0; ++it) {
            if (loopcons[*it].empty()) loop = *it;
            else if (block < 0 && loopcons[*it] == BLOCKREGION) block = *it;
        }
        growth.push_back({ TopIdx(stk), loop >= 0 ? loop : block });
    } else if (markers) {
        for (auto it = loopstack.rbegin(); it != loopstack.rend(); ++it)
            if (loopcons[*it] == stk) {
                growth.push_back({ TopIdx(stk), *it });
                break;
            }
    }
    return Top(stk);
}

// Opens a region of the kind `cons` names (loopcons) inside the innermost
// open one.
GOOSE_IMPL int CodeGen::OpenRegion(const string &cons) {
    auto id = (int)loopparent.size();
    loopparent.push_back(loopstack.empty() ? -1 : loopstack.back());
    loopcons.push_back(cons);
    loopstack.push_back(id);
    L(LOOPMARK, "b", id);
    return id;
}

// A loop's edges, where the tops it grows are loaded and stored back.
GOOSE_IMPL int CodeGen::MarkLoopBegin() { return markers ? OpenRegion("") : -1; }

// A block's edges, likewise (GenBlockInner).
GOOSE_IMPL int CodeGen::MarkBlockBegin() { return markers ? OpenRegion(BLOCKREGION) : -1; }

GOOSE_IMPL void CodeGen::MarkLoopEnd(int id) {
    if (id < 0) return;
    assert(loopstack.back() == id);
    loopstack.pop_back();
    L(LOOPMARK, "e", id);
}

// A value built in place at a stack's top that no class caches -- a pushed
// literal of several fields, say -- has its fields written through a local
// of its own all the same, and the top stored once after them: nothing may
// grow or shrink that stack while the value is under construction (§3.10,
// growth during construction), so no other spelling of it moves its top
// meanwhile, and a call among the fields' initializers syncs it whatever
// the call reaches. Where an exit can name the same stack through a
// reference or a `return from` channel, its top stays in memory (uncachedcons).
GOOSE_IMPL int CodeGen::MarkConsBegin(const string &stk) {
    if (!markers || CacheableStk(stk) || InConsOf(stk)) return -1;
    return OpenRegion(stk);
}

// Where each stack is cached: the region TopW counted every growth of it
// against -- the innermost loop around it, or block outside every loop, or
// construction -- less any of those nested inside another. A growth at the
// body's top level takes the whole body instead.
GOOSE_IMPL CodeGen::TopCachePlan CodeGen::PlanTopCaches() {
    TopCachePlan plan;
    plan.fnlocals.resize(toporder.size());
    vector<int> fnwide(toporder.size(), 0);
    for (auto g : growth) {
        if (uncachedcons.count(g.loop)) continue;
        if (g.loop < 0) fnwide[g.stk] = 1;
        else if (!plan.IsRegion(g.stk, g.loop)) plan.regions.push_back(g);
    }
    for (size_t i = 0; i < plan.regions.size();) {
        auto r = plan.regions[i];
        auto drop = fnwide[r.stk] != 0;
        for (auto p = loopparent[r.loop]; !drop && p >= 0; p = loopparent[p])
            drop = plan.IsRegion(r.stk, p);
        if (!drop) { i++; continue; }
        plan.regions.erase(plan.regions.begin() + i);
    }
    for (size_t i = 0; i < toporder.size(); i++) if (fnwide[i]) plan.fnlocals[i] = T();
    return plan;
}

GOOSE_IMPL bool CodeGen::LineIs(string_view s, const char *pfx) {
    return s.compare(0, strlen(pfx), pfx) == 0;
}

// The label a jump on this line targets, or "" -- the conditional form
// `if (!(c)) goto L;` counts, since a flush placed before it is harmless
// on the path that does not take it.
GOOSE_IMPL string_view CodeGen::GotoTarget(string_view line) {
    auto g = line.find("goto ");
    if (g == string_view::npos) return {};
    auto b = g + 5;
    auto e = line.find(';', b);
    return e == string_view::npos ? string_view() : line.substr(b, e - b);
}

// The label this line defines, or "".
GOOSE_IMPL string_view CodeGen::LabelHere(string_view line) {
    if (line.size() < 3 || line.compare(line.size() - 2, 2, ":;") != 0) return {};
    auto name = line.substr(0, line.size() - 2);
    for (auto c : name)
        if (!isalnum((unsigned char)c) && c != '_') return {};
    return name;
}

// Line `i` of `b` without its indentation, whose width lands in `ind0`;
// `i` moves on to the next line.
GOOSE_IMPL string_view CodeGen::NextLine(const string &b, size_t &i, size_t &ind0) {
    auto eol = b.find('\n', i);
    if (eol == string::npos) eol = b.size();
    auto line = string_view(b).substr(i, eol - i);
    i = eol + 1;
    auto n = line.find_first_not_of(' ');
    ind0 = n == string_view::npos ? line.size() : n;
    return n == string_view::npos ? string_view() : line.substr(n);
}

// The count a growth site writes, for caching with the stack's top when its
// header qualifies (LenSlot).
GOOSE_IMPL void CodeGen::NoteLen(const string &stk, const string &lenlv, const string &component) {
    // Under -g a count is written where it changes: a debugger reads the
    // header, in this frame and in every caller's, and a cached count would
    // show the array empty until the extent ends.
    if (linedirs) return;
    string root = component;
    if (!CacheableStk(stk) || (root.empty() && !LenRoot(lenlv, root))) return;
    auto k = TopIdx(stk);
    for (auto &s : lenslots) if (s.stk == k && s.lenlv == lenlv) return;
    lenslots.push_back({ k, lenlv, root });
}

// Whether `lenlv` is the count of a plain resizable header spelled one way
// -- a reference parameter's `p.hdr->len`, a global's `GS_GL->g.len`, a
// captured one's `(*v).len` -- and the header's spelling, which any other
// mention of it shares. A frame object's tail has others (the whole object
// copied), and a local's header is the C compiler's to keep in registers.
GOOSE_IMPL bool CodeGen::LenRoot(const string &lenlv, string &root) {
    auto ident = [&](size_t b, size_t e) {
        if (b >= e || isdigit((unsigned char)lenlv[b])) return false;
        for (auto i = b; i < e; i++)
            if (!isalnum((unsigned char)lenlv[i]) && lenlv[i] != '_') return false;
        return true;
    };
    auto ends = [&](const char *suf) {
        auto n = strlen(suf);
        return lenlv.size() > n && lenlv.compare(lenlv.size() - n, n, suf) == 0;
    };
    auto n = lenlv.size();
    if (ends(".hdr->len") && ident(0, n - 9)) {
        root = lenlv.substr(0, n - 5);
        return true;
    }
    if (lenlv.compare(0, 7, "GS_GL->") == 0 && ends(".len") && ident(7, n - 4)) {
        root = lenlv.substr(0, n - 4);
        return true;
    }
    if (lenlv.compare(0, 2, "(*") == 0 && ends(").len") && ident(2, n - 5)) {
        root = lenlv.substr(0, n - 4);
        return true;
    }
    return false;
}

// Replaces the markers: a region's edges load and store its local, a
// call's mark syncs the stacks it can reach that are cached where it
// stands, a jump out of a region flushes it on the way, and every top
// placeholder becomes the local in force there or the memory form. The
// counts of LenSlot ride along. A slot is kept only where its header is
// mentioned nowhere in its extent but as that count, its base, or between a
// call's flush and reload of the stack; each pass drops the slots it finds
// mentioned otherwise, until one finds none. A body that cached nothing
// still has its markers to remove.
GOOSE_IMPL string CodeGen::ExpandTopMarkers(const string &b, TopCachePlan &plan) {
    if (!markers) return b;
    vector<bool> lenok(lenslots.size(), true);
    for (;;) {
        auto clean = true;
        auto out = ExpandTopMarkers1(b, plan, lenok, clean);
        if (clean) return out;
    }
}

GOOSE_IMPL string CodeGen::ExpandTopMarkers1(const string &b, TopCachePlan &plan,
                                         vector<bool> &lenok, bool &clean) {
    // A region is the text between its loop's two markers, so a jump stays
    // inside it exactly when the line its label sits on does.
    vector<int> loopbeg(loopparent.size(), 0), loopend(loopparent.size(), 0);
    vector<string> lbname;
    vector<int> lbline;
    for (size_t i = 0, ind0 = 0, ln = 0; i < b.size(); ln++) {
        auto rest = NextLine(b, i, ind0);
        if (LineIs(rest, LOOPMARK)) {
            auto t = rest.substr(strlen(LOOPMARK));
            auto id = atoi(string(t.substr(1)).c_str());
            (t[0] == 'b' ? loopbeg : loopend)[id] = (int)ln;
        } else if (auto lb = LabelHere(rest); !lb.empty()) {
            lbname.push_back(string(lb));
            lbline.push_back((int)ln);
        }
    }
    vector<string> active = plan.fnlocals;   // Empty: the memory form here.
    vector<int> open;
    // Each slot's local while its stack's is in force, and whether the last
    // mark for that stack was a call's flush, which a reload ends.
    vector<string> lenlocal(lenslots.size());
    vector<bool> synced(toporder.size(), false);
    plan.fnlens.clear();
    for (size_t j = 0; j < lenslots.size(); j++) {
        if (!lenok[j] || plan.fnlocals[lenslots[j].stk].empty()) continue;
        lenlocal[j] = T();
        Append(plan.fnlens, "    int64_t ", lenlocal[j], " = ", lenslots[j].lenlv, ";\n");
    }
    auto store = [&](string &out, size_t ind0, int k) {
        out.append(ind0, ' ');
        Append(out, toporder[k], "->top = ", active[k], ";\n");
        for (size_t j = 0; j < lenslots.size(); j++) {
            if (lenslots[j].stk != k || lenlocal[j].empty()) continue;
            out.append(ind0, ' ');
            Append(out, lenslots[j].lenlv, " = ", lenlocal[j], ";\n");
        }
    };
    auto load = [&](string &out, size_t ind0, int k) {
        out.append(ind0, ' ');
        Append(out, active[k], " = ", toporder[k], "->top;\n");
        for (size_t j = 0; j < lenslots.size(); j++) {
            if (lenslots[j].stk != k || lenlocal[j].empty()) continue;
            out.append(ind0, ' ');
            Append(out, lenlocal[j], " = ", lenslots[j].lenlv, ";\n");
        }
    };
    auto isid = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
    // Where `w` occurs in `s` as a whole spelling, not as part of a longer
    // identifier or member path.
    auto occurs = [&](const string &s, size_t at, const string &w) {
        if (s.compare(at, w.size(), w) != 0) return false;
        if (at > 0 && isid(w[0])) {
            auto c = s[at - 1];
            if (isid(c) || c == '.' || c == '>') return false;
        }
        auto e = at + w.size();
        return e >= s.size() || !isid(s[e]) || !isid(w.back());
    };
    string out;
    for (size_t i = 0, ind0 = 0; i < b.size();) {
        auto rest = NextLine(b, i, ind0);
        if (LineIs(rest, LOOPMARK)) {
            auto t = rest.substr(strlen(LOOPMARK));
            auto beg = t[0] == 'b';
            auto id = atoi(string(t.substr(1)).c_str());
            if (beg) open.push_back(id); else open.pop_back();
            for (size_t k = 0; k < toporder.size(); k++) {
                if (!plan.IsRegion((int)k, id)) continue;
                if (beg) {
                    active[k] = T();
                    out.append(ind0, ' ');
                    Append(out, "uint8_t *", active[k], " = ", toporder[k], "->top;\n");
                    for (size_t j = 0; j < lenslots.size(); j++) {
                        if (lenslots[j].stk != (int)k || !lenok[j]) continue;
                        lenlocal[j] = T();
                        out.append(ind0, ' ');
                        Append(out, "int64_t ", lenlocal[j], " = ", lenslots[j].lenlv, ";\n");
                    }
                    synced[k] = false;
                } else {
                    store(out, ind0, (int)k);
                    active[k].clear();
                    for (size_t j = 0; j < lenslots.size(); j++)
                        if (lenslots[j].stk == (int)k) lenlocal[j].clear();
                }
            }
            continue;
        }
        auto isstore = LineIs(rest, STOREMARK);
        auto isflush = LineIs(rest, FLUSHMARK);
        if (isstore || isflush || LineIs(rest, RELOADMARK)) {
            auto reach = rest.substr(strlen(isstore ? STOREMARK : isflush ? FLUSHMARK : RELOADMARK));
            for (size_t k = 0; k < toporder.size(); k++) {
                if (active[k].empty()) continue;
                // A stack cached only for a construction syncs at every call:
                // the call may reach it under a name of its own.
                if (reach != "*" && CacheableStk(toporder[k]) &&
                    reach.find(toporder[k]) == string_view::npos)
                    continue;
                if (isstore || isflush) store(out, ind0, (int)k);
                else load(out, ind0, (int)k);
                // A store leaves the locals in force (MarkStore).
                if (!isstore) synced[k] = isflush;
            }
            continue;
        }
        if (auto tgt = GotoTarget(rest); !tgt.empty()) {
            auto at = -1;
            for (size_t j = 0; j < lbname.size(); j++) if (lbname[j] == tgt) at = lbline[j];
            for (size_t k = 0; k < toporder.size(); k++) {
                if (active[k].empty() || !plan.fnlocals[k].empty()) continue;
                auto reg = -1;
                for (auto id : open) if (plan.IsRegion((int)k, id)) reg = id;
                if (reg >= 0 && at > loopbeg[reg] && at < loopend[reg]) continue;
                store(out, ind0, (int)k);
            }
        }
        string line;
        for (size_t p = 0; p < rest.size();) {
            auto m = rest.find(TOPMARK, p);
            if (m == string_view::npos) { line.append(rest.substr(p)); break; }
            line.append(rest.substr(p, m - p));
            auto ds = m + strlen(TOPMARK);
            auto e = rest.find('\037', ds);
            assert(e != string_view::npos);
            auto k = atoi(string(rest.substr(ds, e - ds)).c_str());
            if (active[k].empty()) Append(line, toporder[k], "->top");
            else line.append(active[k]);
            p = e + 1;
        }
        for (size_t j = 0; j < lenslots.size(); j++) {
            if (lenlocal[j].empty()) continue;
            auto &sl = lenslots[j];
            if (line.find(sl.root) == string::npos) continue;
            auto member = sl.lenlv.substr(sl.root.size(), sl.lenlv.size() - sl.root.size() - 3);
            string nl;
            for (size_t p = 0; p < line.size();) {
                if (!occurs(line, p, sl.root)) { nl += line[p++]; continue; }
                auto after = p + sl.root.size();
                if (!synced[sl.stk] && !(p > 0 && line[p - 1] == '&') && occurs(line, p, sl.lenlv)) {
                    nl += lenlocal[j];
                    p += sl.lenlv.size();
                    continue;
                }
                // The header's address, even handed on, may be read through
                // a temporary before the call that syncs the stack.
                auto base = member + "base";
                auto isbase = line.compare(after, base.size(), base) == 0 &&
                              (after + base.size() >= line.size() || !isid(line[after + base.size()]));
                if (!isbase && !synced[sl.stk]) {
                    lenok[j] = false;
                    clean = false;
                }
                nl.append(sl.root);
                p = after;
            }
            line = nl;
        }
        out.append(ind0, ' ');
        out += line;
        out += '\n';
    }
    // A flush left open would have the rest of the body write counts to
    // memory that the next store overwrites with the stale locals.
    assert(std::find(synced.begin(), synced.end(), true) == synced.end());
    return out;
}

GOOSE_IMPL void CodeGen::PushSc(int kind) {
    CScope s;
    s.kind = kind;
    s.stkbase = stknext;
    cscopes.push_back(s);
}

GOOSE_IMPL void CodeGen::EmitRestores(const CScope &s) {
    if (s.defers.empty()) {
        for (auto i = (int)s.saves.size() - 1; i >= 0; i--)
            L(Top(s.saves[i].first), " = ", s.saves[i].second, ";");
        return;
    }
    // A deferred body registered after k saves runs after those made later
    // are restored and before the k are. Emitting a body opens scopes of its
    // own, which may move the scope vector, so the lists are copied first.
    auto saves = s.saves;
    auto defers = s.defers;
    auto di = (int)defers.size() - 1;
    for (auto k = (int)saves.size(); k >= 0; k--) {
        for (; di >= 0 && (int)defers[di].first == k; di--) EmitDeferBody(defers[di].second);
        if (k > 0) L(Top(saves[k - 1].first), " = ", saves[k - 1].second, ";");
    }
    assert(di < 0);
}

// A `defer` statement (§6.6): its body joins the exits of the block it is
// in, which is the innermost scope that is not a statement's (as SaveBase
// places a local's restore).
GOOSE_IMPL void CodeGen::RegisterDefer(Defer *d) {
    for (auto i = (int)cscopes.size() - 1; i >= 0; i--) {
        if (cscopes[i].kind == SC_STMT) continue;
        cscopes[i].defers.push_back({ cscopes[i].saves.size(), d });
        return;
    }
    assert(false);
}

// One run of a deferred body at an exit of its block: its statements as
// written, in a C block of their own. The body cannot leave (§6.6), so the
// exit goes on after it however the body's last statement ends; its
// temporaries take stack indices above everything the exit still holds.
// Every exit emits the body again, so what it declares is named afresh each
// time, as a blocked loop's body copies are (NameScope): the declarations
// of aggregates are hoisted to one scope (HoistAggregateDecls), where one
// name declared twice would not do.
GOOSE_IMPL void CodeGen::EmitDeferBody(Defer *d) {
    auto tj = termjump;
    NameScope ns(*this);
    PushSc(SC_PLAIN);
    L("{");
    ind++;
    for (auto st : d->body->stmts) GenStmt(st);
    if (d->body->tail) GenStmt(d->body->tail);
    PopSc();
    ind--;
    L("}");
    termjump = tj;
}

GOOSE_IMPL void CodeGen::PopSc() {
    EmitRestores(cscopes.back());
    stknext = cscopes.back().stkbase;
    cscopes.pop_back();
}

// Restores for exiting down to (and including) scope index `to`, with the
// exit's own value, if it has one, landed on valstk (GenExitValue).
GOOSE_IMPL void CodeGen::EmitExitRestores(int to, const string &valstk) {
    // A defer body run below may take exits of its own.
    auto prop = propagating;
    for (auto i = (int)cscopes.size() - 1; i >= to; i--) {
        EmitAbandons(cscopes[i], to, valstk, prop);
        EmitRestores(cscopes[i]);
        cscopes[i].left = true;
    }
    for (auto i = to; i < (int)cscopes.size(); i++) cscopes[i].left = false;
}

// An exit taken inside a whole assignment's right-hand side leaves the array
// empty (§4.4): its top back at its base, its count 0. One taken inside an
// element being built for an array leaves the array as it was before. The top
// cannot go back where the exit's own value, or a long-distance return's in
// flight, was built after the array's partial contents on its stack: the array
// then lies in a destination the exit hands that value, which leaves it behind
// (§7.3), so it is left as it is. The stacks such a value may be on are the one
// the exit's value was landed on, and where the exit leaves the function, its
// destinations and those of the `return from` targets a propagation may be
// headed for. A reference's stack may be any of those, and is told apart at run
// time; two of the function's own stacks are distinct, and none is a
// destination.
GOOSE_IMPL void CodeGen::EmitAbandons(const CScope &s, int to, const string &valstk, bool prop) {
    if (s.abandons.empty()) return;
    vector<string> held;
    if (!valstk.empty()) held.push_back(valstk);
    if (to == 0 && curspec) {
        auto &rets = curspec->rets;
        for (size_t i = 0; i < rets.size(); i++)
            if (IsResz(rets[i]) || IsBytesT(rets[i]) || (emiter && i == 0))
                held.push_back(cat("gs_dst", i));
        if (prop) {
            for (auto t : curspec->needs) {
                EnsureFromChannels(t);
                for (size_t i = 0; i < t->rets.size(); i++)
                    if (!IsFix(t->rets[i])) held.push_back(cat("gs_fdst_", fromids[t], "_", i));
            }
        }
    }
    auto own = [](const string &stk) { return stk.compare(0, 3, "GS(") == 0; };
    for (auto i = (int)s.abandons.size() - 1; i >= 0; i--) {
        auto &a = s.abandons[i];
        if (find(held.begin(), held.end(), a.stk) != held.end()) continue;
        string cond;
        for (auto &h : held)
            if (!own(h) || !own(a.stk)) Append(cond, cond.empty() ? "" : " && ", a.stk, " != ", h);
        if (!cond.empty()) {
            // The exit may already have written this top through another
            // name. Flushing a construction's local would overwrite it.
            ShareConsTop(a.stk);
            L("if (", cond, ") {");
            ind++;
        }
        L(Top(a.stk), " = ", a.base, ";");
        if (!a.lenlv.empty()) L(a.lenlv, " = 0;");
        if (!cond.empty()) {
            ind--;
            L("}");
        }
    }
}

// A named result handed back, by an exit through scope `to`, from inside
// elements being built for it on its destination stk: they are no part of it.
GOOSE_IMPL void CodeGen::AbandonElems(const string &stk, int to) {
    // The push may be through a reference to the result. Restore the
    // outermost matching base last, before measuring the returned bytes.
    for (auto i = (int)cscopes.size() - 1; i >= to; i--) {
        auto &as = cscopes[i].abandons;
        for (auto it = as.rbegin(); it != as.rend(); ++it) {
            if (!it->lenlv.empty()) continue;
            if (it->stk == stk) L(TopW(stk), " = ", it->base, ";");
            else L("if (", it->stk, " == ", stk, ") ", TopW(stk), " = ", it->base, ";");
        }
    }
}

// Allocates a data stack index; `forlocal` skips the statement scopes
// inside the surrounding block so the value survives to that block's end,
// and no further: past it the index is free for what follows, calls
// included, which a recursive cycle's scratch locals rely on (§7.8).
// Returns the stack expression; the caller emits `uint8_t *base = X->top;`
// and registers it via SaveBase.
GOOSE_IMPL string CodeGen::AllocStk(bool forlocal) {
    auto k = stknext++;
    stkmax = std::max(stkmax, stknext);
    if (forlocal)
        for (auto i = (int)cscopes.size() - 1; i >= 0 && cscopes[i].kind == SC_STMT; i--)
            cscopes[i].stkbase = std::max(cscopes[i].stkbase, stknext);
    return SpIdx(k);
}

GOOSE_IMPL void CodeGen::SaveBase(bool forlocal, const string &stk, const string &basevar) {
    for (auto i = (int)cscopes.size() - 1; i >= 0; i--) {
        if (forlocal && cscopes[i].kind == SC_STMT) continue;
        cscopes[i].saves.push_back({ stk, basevar });
        return;
    }
    assert(false);
}

GOOSE_IMPL string CodeGen::PoolBase(const VarDef *pool) {
    // Global initializers run in declaration order, and a pool's base is
    // only set when its own initializer does: there is no point in the
    // function to hoist a load to, so read the header there.
    if (!curspec) return cat(gnames[pool], ".base");
    for (auto &p : poolbases) if (p.first == pool) return p.second;
    auto stem = pool->componentowner
        ? cat(Sanitize(pool->componentowner->name), "_", pool->componentfield)
        : Sanitize(pool->name);
    auto name = Unique2(cat("gs_pb_", stem));
    poolbases.push_back({ pool, name });
    return name;
}

// A pool's element region is the same address its `in pool` offsets
// measure from, so element access reads the local too rather than the
// header a relative store may have made the C compiler reload.
GOOSE_IMPL string CodeGen::PoolBaseOr(const VarDef *vd, const string &hdrbase) {
    return poolglobals.count(vd) ? PoolBase(vd) : hdrbase;
}

GOOSE_IMPL string CodeGen::LocalName(VarDef *vd) {
    assert(!vd->isglobal);
    auto it = vnames.find(vd);
    if (it != vnames.end()) return it->second;
    if (linedirs && !blockends.empty()) scopeends[vd] = blockends.back();
    if (vd->componentowner)
        return vnames[vd] = Unique2(cat("gs_component_", Sanitize(vd->componentowner->name),
                                       "_", vd->componentfield));
    return vnames[vd] = Unique2(Sanitize(vd->name));
}

GOOSE_IMPL string CodeGen::VName(const VarDef *vd) {
    auto it = vnames.find(vd);
    if (it != vnames.end()) return it->second;
    auto git = gnames.find(vd);
    if (git == gnames.end())
        Fail(vd->line, cat("internal: no C name for ", vd->name, " in ",
                           curspec ? string(curspec->sf->name) : string("the global initializers")));
    return git->second;
}

// Used names only accumulate within a function. A suffix rejected earlier
// remains occupied, including one reserved globally or by another base.
GOOSE_IMPL string CodeGen::Unique2(const string &base) {
    const auto &u = ro_used ? *ro_used : used;
    auto name = base;
    if (fnused.count(name) || u.count(name)) {
        auto &next = fnnextsuffix.try_emplace(base, 2).first->second;
        do name = cat(base, "_", next++);
        while (fnused.count(name) || u.count(name));
    }
    fnused.insert(name);
    allfnused.insert(name);
    return name;
}

}  // namespace goose
