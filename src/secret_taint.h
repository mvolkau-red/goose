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
        return sf->qname == "secret::expose" || sf->qname == "secret::buf_expose" ||
               sf->qname == "secret::u64_expose" || sf->qname == "secret::declassify";
    }

    // `53A-SEC-TAINT`: Audited externs whose output is ciphertext/MAC/hash/zeroing (NEVER decryption or identity!).
    static bool IsTaintSanitizingExtern(const SFunction *sf) {
        if (!sf || !sf->isextern) return false;
        string_view cn = sf->cname;
        auto pfx = [&](string_view p) { return cn.size() >= p.size() && cn.substr(0, p.size()) == p; };
        return pfx("gs_secure_zero") || pfx("gs_zero_nt") ||
               pfx("gs_blake3_") || pfx("gs_sha256_") ||
               cn == "goose_tls_aead_seal" || pfx("goose_tls_jws_") ||
               pfx("goose_tls_ed25519_") || pfx("goose_tls_kdf_");
    }

    // `53A-SEC-TAINT` + `53C-WEB-BATTERIES`: Direct OS/FS/Net/KV/Observability I/O sinks
    // that MUST reject raw `#secret` arguments.
    static bool IsDirectIoSink(const SFunction *sf) {
        if (!sf) return false;
        string_view q = sf->qname;
        auto pfx = [&](string_view p) { return q.size() >= p.size() && q.substr(0, p.size()) == p; };
        if (pfx("metrics::") || pfx("trace_ir::") || pfx("log::")) return true;
        return q == "write_file" || q == "write_file_atomic" || q == "write_stdout" ||
               q == "write_stderr" || q == "append_file" ||
               q == "file_write_raw" || q == "child_write_raw" ||
               q == "exec_raw" || q == "exec_stdin_raw" || q == "spawn_raw" || q == "spawn_ex_raw" ||
               q == "os::write_file" || q == "os::write_file_atomic" ||
               q == "os::write_stdout" || q == "os::write_stderr" ||
               q == "os::file_write_raw" || q == "os::child_write_raw" ||
               q == "os::exec_raw" || q == "os::exec_stdin_raw" ||
               q == "os::spawn_raw" || q == "os::spawn_ex_raw" ||
               q == "tcp::send" || q == "tcp::write" || q == "udp::send" ||
               q == "io_ring::submit_send" || q == "io_ring::submit_send_zero_copy" ||
               q == "gfork_kv::kv_put" || q == "gfork_kv::batch_put" ||
               q == "gfork_kv::kv_put_ttl" || q == "gfork_kv::kv_put_mem" || q == "gfork_kv::kv_put_large" ||
               q == "http_client::get" || q == "http_client::post" ||
               q == "http_client::put" || q == "http_client::request" ||
               q == "http_client::request_ctx" || q == "http_client::request_pooled" ||
               q == "http_client::request_ctx_pooled";
    }

    static bool IsStdlibSecretInternal(const Ast &ast, const SFunction *sf) {
        return sf && sf->ns == "secret" && ast.StdlibFile(sf->line.fileidx);
    }

    // True iff the type itself is wholly `#secret` (every field/element is secret, e.g. `#secret struct S`).
    bool TypeWholeSecret(const TypeExpr *t) {
        if (!t || t->kind == TY_INT || t->kind == TY_FLT || t->kind == TY_BOOL || t->kind == TY_VOID)
            return false;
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
        if (!t || t->kind == TY_INT || t->kind == TY_FLT || t->kind == TY_BOOL || t->kind == TY_VOID)
            return false;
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
            if (auto se = Is<SliceExpr>(n)) { n = se->obj; continue; }
            if (auto u = Is<Unary>(n); u && u->op == T_BITAND) { n = u->child; continue; }
            return nullptr;
        }
        return nullptr;
    }

    static bool TypeHasMutableRefOrSlice(const TypeExpr *t, unordered_set<const void *> &seen) {
        if (!t) return false;
        if (t->kind == TY_REF) return !t->cq || (t->ref && TypeHasMutableRefOrSlice(t->ref->sub, seen));
        if (t->kind == TY_SLICE) return !t->cq || TypeHasMutableRefOrSlice(t->sub, seen);
        if (t->kind == TY_ARRAY && t->arr) return TypeHasMutableRefOrSlice(t->arr->sub, seen);
        if (t->kind == TY_STRUCT && t->struc && t->struc->inst) {
            if (!seen.insert(t->struc->inst).second) return false;
            for (auto ft : t->struc->inst->ftypes)
                if (TypeHasMutableRefOrSlice(ft, seen)) return true;
        }
        if (t->kind == TY_ENUM && t->enu && t->enu->inst) {
            if (!seen.insert(t->enu->inst).second) return false;
            for (auto &vf : t->enu->inst->vftypes)
                for (auto ft : vf)
                    if (TypeHasMutableRefOrSlice(ft, seen)) return true;
        }
        if (t->kind == TY_VARIANT && t->var && t->var->adt && t->var->adt->enu && t->var->adt->enu->en) {
            auto te = t->var->adt->enu;
            int vi = te->en->VariantIndex(t->var->variant);
            if (te->inst && vi >= 0 && (size_t)vi < te->inst->vftypes.size()) {
                if (!seen.insert(&te->inst->vftypes[vi]).second) return false;
                for (auto ft : te->inst->vftypes[vi])
                    if (TypeHasMutableRefOrSlice(ft, seen)) return true;
            }
        }
        return false;
    }

    static bool TypeHasMutableRefOrSlice(const TypeExpr *t) {
        unordered_set<const void *> seen;
        return TypeHasMutableRefOrSlice(t, seen);
    }

    static bool IsMutableOutParam(const VarDef *pm) {
        return pm && pm->type && TypeHasMutableRefOrSlice(pm->type);
    }

    static bool IsSecretMaskHelper(const SFunction *sf) {
        if (!sf) return false;
        return sf->qname.size() >= 5 && sf->qname.compare(sf->qname.size() - 5, 5, "_mask") == 0;
    }

    static constexpr uint64_t DEP_SECRET = 1ULL << 63;
    static constexpr uint64_t PARAM_BITS = ~DEP_SECRET;

    void Run(bool post_z3_traps_only = false) {
        unordered_map<const VarDef *, uint64_t> var_deps;
        map<pair<const VarDef *, int>, uint64_t> field_deps;
        unordered_map<const VarDef *, FnSpec *> var_owner;
        unordered_map<FnSpec *, vector<uint64_t>> ret_deps;
        unordered_map<FnSpec *, vector<uint64_t>> out_deps;
        unordered_map<FnSpec *, uint64_t> caller_secret_params;
        unordered_map<const Node *, uint64_t> fv_ret_deps;
        unordered_map<const VarDef *, vector<const VarDef *>> alias_targets;
        unordered_map<const VarDef *, vector<FnSpec *>> cross_var_readers;
        unordered_map<FnSpec *, vector<FnSpec *>> spec_callers;
        unordered_map<FnSpec *, vector<FnSpec *>> dispatch_callers;
        unordered_map<FnSpec *, vector<FnSpec *>> owner_captured_readers;
        vector<pair<const VarDef *, FnSpec *>> captured_ident_refs;
        unordered_set<FnSpec *> global_callees;
        vector<FnSpec *> q_reader_specs;
        vector<FnSpec *> m_reader_specs;
        unordered_set<FnSpec *> seed_specs;
        unordered_set<FnSpec *> declassify_specs;
        unordered_set<FnSpec *> touched_specs;
        deque<FnSpec *> worklist;
        unordered_set<FnSpec *> in_worklist;
        unordered_map<FnSpec *, int> visit_count;
        unordered_set<FnSpec *> capped_specs;
        unordered_map<FnSpec *, pair<FnSpec *, Line>> taint_caller_hop;
        unordered_map<const Node *, uint64_t> *active_memo = nullptr;
        unordered_set<const Call *> *active_visited_calls = nullptr;
        FnSpec *analyzing_sp = nullptr;
        bool globals_dirty = false;
        bool q_tainted = false;
        bool m_tainted = false;
        bool any_secret = false;

        // Pass 0: Sound S1/S2 seeding across structs, enums, globals, VarDefs, and FnSpec bodies.
        for (auto st : ast.structs) {
            if (!st) continue;
            if (HasSecretNote(st->notes)) any_secret = true;
            for (auto &f : st->fields)
                if (HasSecretNote(f.notes)) any_secret = true;
        }
        for (auto en : ast.enums) {
            if (en && HasSecretNote(en->notes)) any_secret = true;
        }
        for (auto g : ast.globals) {
            if (!g) continue;
            bool gsec = HasSecretNote(g->notes);
            for (auto d : g->defs) {
                if (!d) continue;
                if (TypeIsSecret(d->type)) { any_secret = true; globals_dirty = true; }
                if (gsec || HasSecretNote(d->notes) || TypeWholeSecret(d->type)) {
                    var_deps[d] |= DEP_SECRET;
                    any_secret = true;
                    globals_dirty = true;
                }
            }
            function<void(Node *)> scan_g = [&](Node *n) {
                if (!n) return;
                if (TypeIsSecret(n->exprtype)) { any_secret = true; globals_dirty = true; }
                if (auto dt = Is<Dot>(n); dt && FieldIsSecret(dt)) { any_secret = true; globals_dirty = true; }
                if (auto cl = Is<Call>(n)) {
                    if (cl->spec) global_callees.insert(cl->spec);
                    for (auto dsp : cl->dispatch) if (dsp) global_callees.insert(dsp);
                }
                RunChildren(n, scan_g);
            };
            scan_g(g);
        }
        for (auto vd : ast.vardefs) {
            if (!vd) continue;
            if (TypeIsSecret(vd->type)) any_secret = true;
            if (HasSecretNote(vd->notes) || TypeWholeSecret(vd->type)) {
                var_deps[vd] |= DEP_SECRET;
                any_secret = true;
            }
        }
        unordered_set<FnSpec *> indexed_specs;
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->sf) continue;
            bool sp_seed = false;
            bool has_whole_ret = false;
            for (size_t ri = 0; ri < sp->rets.size(); ri++) {
                if (TypeIsSecret(sp->rets[ri])) { any_secret = true; sp_seed = true; }
                if (TypeWholeSecret(sp->rets[ri])) has_whole_ret = true;
            }
            if (has_whole_ret) {
                auto &rd = ret_deps[sp];
                rd.assign(sp->rets.size(), 0ULL);
                for (size_t ri = 0; ri < sp->rets.size(); ri++)
                    if (TypeWholeSecret(sp->rets[ri])) rd[ri] |= DEP_SECRET;
            }
            for (size_t pi = 0; pi < sp->params.size(); pi++) {
                auto pm = sp->params[pi];
                if (!pm) continue;
                if (pm->captured) var_owner[pm] = sp;
                if (TypeIsSecret(pm->type) || HasSecretNote(pm->notes)) { any_secret = true; sp_seed = true; }
            }
            // Single linear Pass 0 walk: seed local `#secret` VarDecl::notes (S1) and temporary
            // mixed-struct secret fields (S2), and index cross-fn readers/dispatch/queues.
            // Defer `var_owner`/`var_deps` param population lazily to specs that enter the worklist!
            if (sp->body) {
                bool is_secret_internal = IsStdlibSecretInternal(ast, sp->sf);
                bool has_q_read = false, has_m_read = false;
                function<void(Node *)> reg_locals = [&](Node *n) {
                    if (!n) return;
                    if (!is_secret_internal) {
                        if (TypeIsSecret(n->exprtype)) { any_secret = true; sp_seed = true; }
                        if (auto dt = Is<Dot>(n); dt && FieldIsSecret(dt)) { any_secret = true; sp_seed = true; }
                    }
                    if (auto vd = Is<VarDecl>(n)) {
                        bool dsec = HasSecretNote(vd->notes);
                        if (dsec) { any_secret = true; if (!is_secret_internal) sp_seed = true; }
                        for (auto d : vd->defs) {
                            if (!d) continue;
                            if (d->captured) var_owner[d] = sp;
                            if (dsec || HasSecretNote(d->notes) || TypeWholeSecret(d->type)) {
                                var_deps[d] |= DEP_SECRET;
                                var_owner[d] = sp;
                                any_secret = true;
                                if (!is_secret_internal) sp_seed = true;
                            }
                        }
                    } else if (auto fl = Is<ForLoop>(n)) {
                        if (fl->vdef && fl->vdef->captured) var_owner[fl->vdef] = sp;
                    } else if (auto me = Is<MatchExpr>(n)) {
                        for (auto &arm : me->arms) {
                            if (arm.binder && arm.binder->captured) var_owner[arm.binder] = sp;
                            for (auto cap : arm.captures) if (cap && cap->captured) var_owner[cap] = sp;
                        }
                    } else if (auto id = Is<Ident>(n); id && id->vdef && !is_secret_internal) {
                        if (id->vdef->isglobal || id->vdef->captured)
                            cross_var_readers[id->vdef].push_back(sp);
                        if (id->vdef->captured)
                            captured_ident_refs.push_back({ id->vdef, sp });
                        if (var_deps.find(id->vdef) != var_deps.end()) sp_seed = true;
                    } else if (auto cl = Is<Call>(n); cl && !is_secret_internal) {
                        if (cl->spec) {
                            spec_callers[cl->spec].push_back(sp);
                            if (cl->spec->sf && IsExplicitDeclassify(cl->spec->sf))
                                declassify_specs.insert(sp);
                        }
                        for (auto dsp : cl->dispatch)
                            if (dsp) dispatch_callers[dsp].push_back(sp);
                        if (cl->builtin == B_QGET || cl->builtin == B_QPOLL) has_q_read = true;
                        else if (cl->builtin == B_MGET || cl->builtin == B_MPOLL) has_m_read = true;
                    }
                    RunChildren(n, reg_locals);
                };
                reg_locals(sp->body);
                if (has_q_read) q_reader_specs.push_back(sp);
                if (has_m_read) m_reader_specs.push_back(sp);
                if (sp_seed && !is_secret_internal) seed_specs.insert(sp);
            }
        }
        // Quick exit when program has zero `#secret` types/vars/notes (0 ns fast path).
        if (!any_secret) return;
        for (auto &[v, reader] : captured_ident_refs) {
            if (auto oit = var_owner.find(v); oit != var_owner.end() && oit->second && oit->second != reader)
                owner_captured_readers[oit->second].push_back(reader);
        }

        auto ensure_spec_indexed = [&](FnSpec *sp) {
            if (!sp || !indexed_specs.insert(sp).second) return;
            for (size_t pi = 0; pi < sp->params.size(); pi++) {
                auto pm = sp->params[pi];
                if (!pm) continue;
                var_owner[pm] = sp;
                if (pi < 63) var_deps[pm] |= (1ULL << pi);
            }
            if (sp->body) {
                function<void(Node *)> reg_own = [&](Node *n) {
                    if (!n) return;
                    if (auto vd = Is<VarDecl>(n)) {
                        for (auto d : vd->defs) if (d) var_owner[d] = sp;
                    } else if (auto fl = Is<ForLoop>(n)) {
                        if (fl->vdef) var_owner[fl->vdef] = sp;
                    } else if (auto me = Is<MatchExpr>(n)) {
                        for (auto &arm : me->arms) {
                            if (arm.binder) var_owner[arm.binder] = sp;
                            for (auto cap : arm.captures) if (cap) var_owner[cap] = sp;
                        }
                    } else if (auto cl = Is<Call>(n); cl && cl->fvbody) {
                        for (auto fp : cl->fvparams) if (fp) var_owner[fp] = sp;
                    }
                    RunChildren(n, reg_own);
                };
                reg_own(sp->body);
            }
        };

        auto enqueue = [&](FnSpec *sp) {
            if (!sp || !sp->body) return;
            if (sp->sf && IsStdlibSecretInternal(ast, sp->sf)) return;
            ensure_spec_indexed(sp);
            touched_specs.insert(sp);
            if (visit_count[sp] >= 64) {
                // `53B-CSR-VERIFY-BLAME`: Fail-closed on worklist cap instead of silently dropping taint!
                if (capped_specs.insert(sp).second) {
                    auto &rv = ret_deps[sp];
                    if (rv.size() < sp->rets.size()) rv.resize(sp->rets.size(), 0ULL);
                    for (auto &d : rv) d |= DEP_SECRET;
                    auto &ov = out_deps[sp];
                    if (ov.size() < sp->params.size()) ov.resize(sp->params.size(), 0ULL);
                    for (size_t pi = 0; pi < sp->params.size(); pi++)
                        if (IsMutableOutParam(sp->params[pi])) ov[pi] |= DEP_SECRET;
                    if (auto cit = spec_callers.find(sp); cit != spec_callers.end()) {
                        for (auto caller : cit->second) {
                            if (caller && caller != sp && visit_count[caller] < 64 && in_worklist.insert(caller).second)
                                worklist.push_back(caller);
                        }
                    }
                }
                return;
            }
            if (in_worklist.insert(sp).second) worklist.push_back(sp);
        };
        auto enqueue_var_dependents = [&](const VarDef *v, FnSpec *cur_sp) {
            if (!v || (!v->isglobal && !v->captured)) return;
            if (v->isglobal && cur_sp != nullptr) globals_dirty = true;
            if (auto oit = var_owner.find(v); oit != var_owner.end() && oit->second && oit->second != cur_sp)
                enqueue(oit->second);
            if (auto rit = cross_var_readers.find(v); rit != cross_var_readers.end()) {
                for (auto r : rit->second) if (r != cur_sp) enqueue(r);
            }
        };
        auto enqueue_summary_callers = [&](FnSpec *sp, uint64_t new_bits) {
            if (!sp || new_bits == 0) return;
            bool intrinsic = (new_bits & DEP_SECRET) != 0;
            if (auto cit = spec_callers.find(sp); cit != spec_callers.end()) {
                for (auto caller : cit->second)
                    if (intrinsic || touched_specs.count(caller)) enqueue(caller);
            }
            if (auto dit = dispatch_callers.find(sp); dit != dispatch_callers.end()) {
                for (auto caller : dit->second)
                    if (intrinsic || touched_specs.count(caller)) enqueue(caller);
            }
            if (global_callees.count(sp)) globals_dirty = true;
        };

        auto active_mask = [&](FnSpec *sp) -> uint64_t {
            if (!sp) return DEP_SECRET;
            auto it = caller_secret_params.find(sp);
            return DEP_SECRET | (it != caller_secret_params.end() ? it->second : 0ULL);
        };
        auto project_for_owner = [&](const VarDef *v, FnSpec *cur_sp, uint64_t d) -> uint64_t {
            if (d == 0) return 0ULL;
            auto oit = var_owner.find(v);
            FnSpec *ow = (oit != var_owner.end()) ? oit->second : nullptr;
            if (ow != cur_sp) {
                return (d & active_mask(cur_sp)) ? DEP_SECRET : 0ULL;
            }
            return d;
        };
        auto add_var_dep = [&](const VarDef *v, FnSpec *cur_sp, uint64_t d, bool &changed) {
            if (!v || d == 0) return;
            uint64_t pd = project_for_owner(v, cur_sp, d);
            if (pd == 0) return;
            auto &cur = var_deps[v];
            if ((cur | pd) != cur) {
                cur |= pd;
                changed = true;
                if (active_memo) active_memo->clear();
                if (cur_sp != analyzing_sp) enqueue(cur_sp);
                enqueue_var_dependents(v, cur_sp);
            }
        };
        auto add_field_dep = [&](const VarDef *v, int fi, FnSpec *cur_sp, uint64_t d, bool &changed) {
            if (!v || fi < 0 || d == 0) return;
            uint64_t pd = project_for_owner(v, cur_sp, d);
            if (pd == 0) return;
            auto &cur = field_deps[{ v, fi }];
            if ((cur | pd) != cur) {
                cur |= pd;
                changed = true;
                if (active_memo) active_memo->clear();
                if (cur_sp != analyzing_sp) enqueue(cur_sp);
                enqueue_var_dependents(v, cur_sp);
            }
        };
        auto add_ret_dep = [&](FnSpec *sp, size_t ri, uint64_t d, bool &changed) {
            if (!sp || d == 0) return;
            auto &rv = ret_deps[sp];
            if (ri >= rv.size()) rv.resize(ri + 1, 0ULL);
            uint64_t added = d & ~rv[ri];
            if (added) {
                rv[ri] |= added;
                changed = true;
                if (active_memo) active_memo->clear();
                enqueue_summary_callers(sp, added);
            }
        };
        auto add_out_dep = [&](FnSpec *sp, size_t pi, uint64_t d, bool &changed) {
            if (!sp || d == 0) return;
            auto &ov = out_deps[sp];
            if (pi >= ov.size()) ov.resize(pi + 1, 0ULL);
            uint64_t added = d & ~ov[pi];
            if (added) {
                ov[pi] |= added;
                changed = true;
                if (active_memo) active_memo->clear();
                enqueue_summary_callers(sp, added);
            }
        };
        auto add_caller_sec = [&](FnSpec *sp, size_t pi, bool &changed, Line call_ln = {}) {
            if (!sp) return;
            if (analyzing_sp && analyzing_sp != sp && !taint_caller_hop.count(sp))
                taint_caller_hop[sp] = { analyzing_sp, call_ln };
            auto wake_captured_readers = [&]() {
                if (auto oit = owner_captured_readers.find(sp); oit != owner_captured_readers.end()) {
                    for (auto r : oit->second) enqueue(r);
                }
            };
            if (pi >= 63) {
                if (pi < sp->params.size() && sp->params[pi]) {
                    auto &cur = var_deps[sp->params[pi]];
                    if ((cur & DEP_SECRET) == 0) {
                        cur |= DEP_SECRET;
                        changed = true;
                        if (active_memo) active_memo->clear();
                        enqueue(sp);
                        wake_captured_readers();
                    }
                }
                return;
            }
            uint64_t bit = 1ULL << pi;
            auto &cur = caller_secret_params[sp];
            if ((cur & bit) == 0) {
                cur |= bit;
                changed = true;
                if (active_memo) active_memo->clear();
                enqueue(sp);
                wake_captured_readers();
            }
        };
        auto subst_summary = [&](uint64_t summary, const vector<uint64_t> &arg_d) -> uint64_t {
            uint64_t res = summary & DEP_SECRET;
            uint64_t pb = summary & PARAM_BITS;
            for (size_t k = 0; pb && k < arg_d.size(); k++, pb >>= 1) {
                if (pb & 1ULL) res |= arg_d[k];
            }
            return res;
        };
        auto read_var_dep = [&](const VarDef *v, FnSpec *cur_sp) -> uint64_t {
            if (!v) return 0ULL;
            auto it = var_deps.find(v);
            uint64_t d = (it != var_deps.end()) ? it->second : 0ULL;
            if (d == 0) return 0ULL;
            auto oit = var_owner.find(v);
            FnSpec *ow = (oit != var_owner.end()) ? oit->second : nullptr;
            if (ow != cur_sp) {
                // Captured variable from outer FnSpec or global: collapse outer param bits against outer active secrets.
                return (d & active_mask(ow)) ? DEP_SECRET : 0ULL;
            }
            return d;
        };
        auto read_field_dep = [&](const VarDef *v, int fi, FnSpec *cur_sp) -> uint64_t {
            if (!v || fi < 0) return 0ULL;
            auto it = field_deps.find({ v, fi });
            uint64_t d = (it != field_deps.end()) ? it->second : 0ULL;
            if (d == 0) return 0ULL;
            auto oit = var_owner.find(v);
            FnSpec *ow = (oit != var_owner.end()) ? oit->second : nullptr;
            if (ow != cur_sp) return (d & active_mask(ow)) ? DEP_SECRET : 0ULL;
            return d;
        };
        auto copy_var_deps = [&](const VarDef *src_v, const VarDef *dst_v, FnSpec *cur_sp, bool &changed) {
            if (!src_v || !dst_v || src_v == dst_v) return;
            add_var_dep(dst_v, cur_sp, read_var_dep(src_v, cur_sp), changed);
            for (auto it = field_deps.lower_bound({ src_v, 0 });
                 it != field_deps.end() && it->first.first == src_v; ++it) {
                uint64_t fd = read_field_dep(src_v, it->first.second, cur_sp);
                add_field_dep(dst_v, it->first.second, cur_sp, fd, changed);
            }
        };
        auto record_alias_sources = [&](const VarDef *dst_v, Node *init_n, bool &changed) {
            if (!dst_v || !init_n || !TypeHasMutableRefOrSlice(dst_v->type)) return;
            auto add_src = [&](const VarDef *src_v) {
                if (!src_v || src_v == dst_v) return;
                auto &vec = alias_targets[dst_v];
                if (std::find(vec.begin(), vec.end(), src_v) == vec.end()) {
                    vec.push_back(src_v);
                    changed = true;
                }
            };
            function<void(Node *)> collect_src = [&](Node *x) {
                if (!x) return;
                if (auto rv = RootVarOf(x)) { add_src(rv); return; }
                if (auto sl = Is<StructLit>(x)) {
                    for (auto &fi : sl->inits) collect_src(fi.val);
                    return;
                }
                if (auto su = Is<StructUpdate>(x)) {
                    collect_src(su->base);
                    for (auto &fi : su->inits) collect_src(fi.val);
                    return;
                }
                if (auto cl = Is<Call>(x); cl && cl->builtin == B_ALLOC_REF) {
                    auto an = cl->ArgNodes();
                    if (!an.empty()) collect_src(an[0]);
                    return;
                }
            };
            collect_src(init_n);
        };
        function<void(Node *, FnSpec *, uint64_t, bool &)> mark_lval_dep;
        mark_lval_dep = [&](Node *lv_root, FnSpec *cur_sp, uint64_t d, bool &changed) {
            if (!lv_root || d == 0) return;
            if (auto sl = Is<StructLit>(lv_root)) {
                for (auto &fi : sl->inits) mark_lval_dep(fi.val, cur_sp, d, changed);
                return;
            }
            if (auto su = Is<StructUpdate>(lv_root)) {
                mark_lval_dep(su->base, cur_sp, d, changed);
                for (auto &fi : su->inits) mark_lval_dep(fi.val, cur_sp, d, changed);
                return;
            }
            Node *lv = lv_root;
            while (lv) {
                if (auto ix = Is<Index>(lv)) { lv = ix->obj; continue; }
                if (auto se = Is<SliceExpr>(lv)) { lv = se->obj; continue; }
                if (auto u = Is<Unary>(lv); u && u->op == T_BITAND) { lv = u->child; continue; }
                break;
            }
            if (auto dt = Is<Dot>(lv); dt && dt->IsField() && dt->obj && Is<Ident>(dt->obj) &&
                dt->obj->exprtype && !TypeWholeSecret(dt->obj->exprtype) &&
                (FieldIsSecret(dt) || TypeWholeSecret(dt->exprtype))) {
                if (auto rv = RootVarOf(dt->obj)) add_field_dep(rv, dt->fieldidx, cur_sp, d, changed);
                return;
            }
            auto rv = RootVarOf(lv_root);
            if (!rv) return;
            // Propagate transitively back through local ref/slice/struct-ref aliases!
            vector<const VarDef *> work = { rv };
            unordered_set<const VarDef *> vis = { rv };
            while (!work.empty()) {
                auto cur_v = work.back();
                work.pop_back();
                add_var_dep(cur_v, cur_sp, d, changed);
                if (cur_sp) {
                    for (size_t pi = 0; pi < cur_sp->params.size(); pi++) {
                        auto pm = cur_sp->params[pi];
                        if (pm == cur_v && IsMutableOutParam(pm)) {
                            add_out_dep(cur_sp, pi, d, changed);
                            break;
                        }
                    }
                }
                if (auto ait = alias_targets.find(cur_v); ait != alias_targets.end()) {
                    for (auto tgt : ait->second)
                        if (vis.insert(tgt).second) work.push_back(tgt);
                }
            }
        };

        function<uint64_t(Node *, FnSpec *, bool &, bool)> expr_dep;
        auto call_ret_deps = [&](Call *c, FnSpec *cur_sp, bool &changed, bool propagate_args) -> vector<uint64_t> {
            vector<uint64_t> out;
            if (!c) return out;
            if (propagate_args && active_visited_calls) active_visited_calls->insert(c);
            auto an = c->ArgNodes();
            if (c->builtin >= 0) {
                if (c->builtin == B_LEN || c->builtin == B_CAP) { out.push_back(0ULL); return out; }
                if (c->builtin == B_CT_MASK) {
                    out.push_back(!an.empty() ? expr_dep(an[0], cur_sp, changed, propagate_args) : 0ULL);
                    return out;
                }
                if (c->builtin == B_CT_SELECT && an.size() >= 3) {
                    uint64_t d0 = expr_dep(an[0], cur_sp, changed, propagate_args);
                    uint64_t d1 = expr_dep(an[1], cur_sp, changed, propagate_args);
                    uint64_t d2 = expr_dep(an[2], cur_sp, changed, propagate_args);
                    out.push_back(d0 | d1 | d2);
                    return out;
                }
                uint64_t any = 0ULL;
                vector<uint64_t> ad(an.size(), 0ULL);
                for (size_t i = 0; i < an.size(); i++) {
                    ad[i] = expr_dep(an[i], cur_sp, changed, propagate_args);
                    any |= ad[i];
                }
                if (propagate_args && !an.empty()) {
                    bool is_mut_dst0 = (c->builtin == B_PUSH || c->builtin == B_APPEND ||
                                        c->builtin == B_MOVE_FROM || c->builtin == B_REPLACE ||
                                        c->builtin == B_ALLOC_INDEX || c->builtin == B_ALLOC_REF);
                    if (is_mut_dst0) {
                        uint64_t src_d = 0ULL;
                        for (size_t i = 1; i < an.size(); i++) src_d |= ad[i];
                        if (src_d) mark_lval_dep(an[0], cur_sp, src_d, changed);
                    } else if (c->builtin == B_RESIZE && an.size() >= 3 && ad[2]) {
                        mark_lval_dep(an[0], cur_sp, ad[2], changed);
                    }
                    uint64_t cur_act = active_mask(cur_sp);
                    if (c->builtin == B_QPUT && (ad[0] & cur_act) != 0) {
                        if (!q_tainted) {
                            q_tainted = true; changed = true; globals_dirty = true;
                            if (active_memo) active_memo->clear();
                            for (auto qr : q_reader_specs) enqueue(qr);
                        }
                    } else if ((c->builtin == B_MPUT && an.size() >= 2 && (ad[1] & cur_act) != 0) ||
                               (c->builtin == B_MPUT_ALL && (ad[0] & cur_act) != 0)) {
                        if (!m_tainted) {
                            m_tainted = true; changed = true; globals_dirty = true;
                            if (active_memo) active_memo->clear();
                            for (auto mr : m_reader_specs) enqueue(mr);
                        }
                    } else if ((c->builtin == B_THREAD_SPAWN || c->builtin == B_THREAD_SPAWN_CONTAINED) && c->spec) {
                        size_t a_off = (an.size() == c->spec->params.size() + 1) ? 1 : 0;
                        for (size_t pi = 0; pi < c->spec->params.size() && (pi + a_off) < an.size(); pi++) {
                            if ((ad[pi + a_off] & cur_act) != 0) add_caller_sec(c->spec, pi, changed, c->line);
                        }
                    }
                }
                if ((c->builtin == B_QGET || c->builtin == B_QPOLL) && q_tainted) any |= DEP_SECRET;
                if ((c->builtin == B_MGET || c->builtin == B_MPOLL) && m_tainted) any |= DEP_SECRET;
                out.push_back(any);
                return out;
            }
            if (c->spec && c->spec->sf) {
                if (IsExplicitDeclassify(c->spec->sf)) return out;
                if (IsStdlibSecretInternal(ast, c->spec->sf)) {
                    uint64_t arg_any = 0ULL;
                    for (auto a : an) arg_any |= expr_dep(a, cur_sp, changed, propagate_args);
                    if (IsSecretMaskHelper(c->spec->sf)) {
                        out.push_back(arg_any);
                        return out;
                    }
                    auto it = ret_deps.find(c->spec);
                    if (it != ret_deps.end()) {
                        for (auto d : it->second) out.push_back(d & DEP_SECRET);
                    }
                    return out;
                }
                vector<uint64_t> ad(an.size(), 0ULL);
                uint64_t cur_act = active_mask(cur_sp);
                for (size_t i = 0; i < an.size(); i++) {
                    ad[i] = expr_dep(an[i], cur_sp, changed, propagate_args);
                    if (propagate_args && i < c->spec->params.size()) {
                        auto pm = c->spec->params[i];
                        if ((ad[i] & cur_act) != 0) add_caller_sec(c->spec, i, changed, c->line);
                        if (auto id = Is<Ident>(an[i]); id && id->vdef) {
                            for (auto fit = field_deps.lower_bound({ id->vdef, 0 });
                                 fit != field_deps.end() && fit->first.first == id->vdef; ++fit) {
                                uint64_t fd = read_field_dep(id->vdef, fit->first.second, cur_sp);
                                if ((fd & cur_act) != 0) add_field_dep(pm, fit->first.second, c->spec, DEP_SECRET, changed);
                            }
                        }
                    }
                }
                // `53A-SEC-TAINT`: Bodyless `extern fn` conservatively propagates input taint to all return
                // slots & mutable out-params AND preserves seeded `ret_deps` (`TypeWholeSecret` returns)!
                if (!c->spec->body) {
                    auto rit = ret_deps.find(c->spec);
                    if (rit != ret_deps.end()) {
                        out.resize(rit->second.size(), 0ULL);
                        for (size_t ri = 0; ri < rit->second.size(); ri++)
                            out[ri] = subst_summary(rit->second[ri], ad);
                    }
                    if (!IsTaintSanitizingExtern(c->spec->sf)) {
                        uint64_t any_ad = 0ULL;
                        for (auto d : ad) any_ad |= d;
                        if (any_ad) {
                            if (propagate_args) {
                                for (size_t i = 0; i < an.size() && i < c->spec->params.size(); i++) {
                                    if (IsMutableOutParam(c->spec->params[i]))
                                        mark_lval_dep(an[i], cur_sp, any_ad, changed);
                                }
                            }
                            size_t nret = c->spec->rets.empty() ? 1 : c->spec->rets.size();
                            if (out.size() < nret) out.resize(nret, 0ULL);
                            for (size_t ri = 0; ri < nret; ri++) out[ri] |= any_ad;
                        }
                    }
                    return out;
                }
                if (propagate_args) {
                    auto oit = out_deps.find(c->spec);
                    if (oit != out_deps.end()) {
                        for (size_t i = 0; i < an.size() && i < oit->second.size() && i < c->spec->params.size(); i++) {
                            auto pm = c->spec->params[i];
                            if (IsMutableOutParam(pm)) {
                                uint64_t od = subst_summary(oit->second[i], ad);
                                if (od) mark_lval_dep(an[i], cur_sp, od, changed);
                            }
                        }
                    }
                }
                auto rit = ret_deps.find(c->spec);
                if (rit != ret_deps.end()) {
                    out.resize(rit->second.size(), 0ULL);
                    for (size_t ri = 0; ri < rit->second.size(); ri++)
                        out[ri] = subst_summary(rit->second[ri], ad);
                }
                return out;
            }
            if (c->fvbody) {
                for (size_t i = 0; i < an.size() && i < c->fvparams.size(); i++) {
                    uint64_t d = expr_dep(an[i], cur_sp, changed, propagate_args);
                    if (propagate_args) {
                        if (auto id = Is<Ident>(an[i]); id && id->vdef)
                            copy_var_deps(id->vdef, c->fvparams[i], cur_sp, changed);
                        add_var_dep(c->fvparams[i], cur_sp, d, changed);
                    }
                }
                auto it = fv_ret_deps.find(c->fvbody->Origin());
                if (it != fv_ret_deps.end()) out.push_back(it->second);
                return out;
            }
            vector<uint64_t> ad(an.size(), 0ULL);
            uint64_t cur_act = active_mask(cur_sp);
            for (size_t i = 0; i < an.size(); i++) ad[i] = expr_dep(an[i], cur_sp, changed, propagate_args);
            for (auto sp : c->dispatch) {
                if (!sp) continue;
                if (propagate_args) {
                    for (size_t i = 0; i < an.size() && i < sp->params.size(); i++) {
                        if ((ad[i] & cur_act) != 0) add_caller_sec(sp, i, changed, c->line);
                    }
                    auto oit = out_deps.find(sp);
                    if (oit != out_deps.end()) {
                        for (size_t i = 0; i < an.size() && i < oit->second.size() && i < sp->params.size(); i++) {
                            auto pm = sp->params[i];
                            if (IsMutableOutParam(pm)) {
                                uint64_t od = subst_summary(oit->second[i], ad);
                                if (od) mark_lval_dep(an[i], cur_sp, od, changed);
                            }
                        }
                    }
                }
                auto rit = ret_deps.find(sp);
                if (rit != ret_deps.end()) {
                    if (out.size() < rit->second.size()) out.resize(rit->second.size(), 0ULL);
                    for (size_t ri = 0; ri < rit->second.size(); ri++)
                        out[ri] |= subst_summary(rit->second[ri], ad);
                }
            }
            return out;
        };

        // Evaluate expression dependency mask (bits 0..62 = cur_sp params, bit 63 = DEP_SECRET).
        function<uint64_t(Node *, FnSpec *, bool &, bool)> expr_dep_impl;
        expr_dep = [&](Node *n, FnSpec *cur_sp, bool &changed, bool prop) -> uint64_t {
            if (!n) return 0ULL;
            if (active_memo) {
                auto mit = active_memo->find(n);
                if (mit != active_memo->end()) return mit->second;
            }
            uint64_t res = expr_dep_impl(n, cur_sp, changed, prop);
            if (active_memo) (*active_memo)[n] = res;
            return res;
        };
        expr_dep_impl = [&](Node *n, FnSpec *cur_sp, bool &changed, bool prop) -> uint64_t {
            if (!n) return 0ULL;
            if (auto id = Is<Ident>(n)) {
                uint64_t d = read_var_dep(id->vdef, cur_sp);
                if (TypeWholeSecret(id->exprtype)) d |= DEP_SECRET;
                return d;
            }
            if (auto d = Is<Dot>(n)) {
                if (d->member == B_LEN || d->member == B_CAP) return 0ULL;
                if (FieldIsSecret(d) || TypeWholeSecret(d->exprtype)) return DEP_SECRET;
                auto ot = d->obj ? d->obj->exprtype : nullptr;
                if (ot && ot->kind == TY_REF && ot->ref) ot = ot->ref->sub;
                if (d->IsField() && ot && ot->kind == TY_STRUCT && !TypeWholeSecret(ot)) {
                    if (auto id = Is<Ident>(d->obj); id && id->vdef) {
                        uint64_t vd = read_var_dep(id->vdef, cur_sp);
                        // For a mixed struct parameter (e.g. `AeadCfg { #secret key32, enabled }`),
                        // its own param bit does NOT taint non-secret fields unless caller actually passed
                        // a whole-tainted struct; only a tainted non-secret write sets `vd` / `field_deps`.
                        if (TypeIsSecret(ot) && cur_sp) {
                            // Clear ONLY the struct parameter's own formal bit when that formal wasn't passed whole-tainted.
                            uint64_t own_bit = 0ULL;
                            for (size_t pi = 0; pi < cur_sp->params.size() && pi < 63; pi++) {
                                if (cur_sp->params[pi] == id->vdef) { own_bit = 1ULL << pi; break; }
                            }
                            if (own_bit && (caller_secret_params[cur_sp] & own_bit) == 0) vd &= ~own_bit;
                        }
                        return vd | read_field_dep(id->vdef, d->fieldidx, cur_sp);
                    }
                }
                return expr_dep(d->obj, cur_sp, changed, prop);
            }
            if (auto ix = Is<Index>(n)) {
                uint64_t ot = expr_dep(ix->obj, cur_sp, changed, prop);
                (void)expr_dep(ix->idx, cur_sp, changed, prop);
                return ot | (TypeWholeSecret(ix->exprtype) ? DEP_SECRET : 0ULL);
            }
            if (auto se = Is<SliceExpr>(n)) {
                uint64_t ot = expr_dep(se->obj, cur_sp, changed, prop);
                (void)expr_dep(se->lo, cur_sp, changed, prop);
                (void)expr_dep(se->hi, cur_sp, changed, prop);
                return ot | (TypeWholeSecret(se->exprtype) ? DEP_SECRET : 0ULL);
            }
            if (auto u = Is<Unary>(n)) return expr_dep(u->child, cur_sp, changed, prop);
            if (auto b = Is<Binary>(n)) {
                return expr_dep(b->left, cur_sp, changed, prop) | expr_dep(b->right, cur_sp, changed, prop);
            }
            if (auto ac = Is<AsCast>(n)) {
                return expr_dep(ac->child, cur_sp, changed, prop) | (TypeWholeSecret(ac->exprtype) ? DEP_SECRET : 0ULL);
            }
            if (auto sl = Is<StructLit>(n)) {
                if (TypeWholeSecret(sl->exprtype)) return DEP_SECRET;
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
                uint64_t any_nonsecret = 0ULL;
                for (size_t k = 0; k < sl->inits.size(); k++) {
                    uint64_t idp = expr_dep(sl->inits[k].val, cur_sp, changed, prop);
                    int fi = k < sl->fieldindices.size() ? sl->fieldindices[k] : (int)k;
                    if (idp && !field_is_static_secret(fi)) any_nonsecret |= idp;
                }
                return any_nonsecret;
            }
            if (auto al = Is<ArrayLit>(n)) {
                uint64_t any = TypeWholeSecret(al->exprtype) ? DEP_SECRET : 0ULL;
                for (auto e : al->elems) any |= expr_dep(e, cur_sp, changed, prop);
                if (al->fillval) any |= expr_dep(al->fillval, cur_sp, changed, prop);
                if (al->fillcount) any |= expr_dep(al->fillcount, cur_sp, changed, prop);
                return any;
            }
            if (auto eb = Is<EarlyBlock>(n)) {
                uint64_t any = (eb->body && eb->body->tail) ? expr_dep(eb->body->tail, cur_sp, changed, prop) : 0ULL;
                function<void(Node *)> scan_brk = [&](Node *x) {
                    if (!x) return;
                    if (auto br = Is<Break>(x); br && br->val) any |= expr_dep(br->val, cur_sp, changed, prop);
                    RunChildren(x, scan_brk);
                };
                if (eb->body) scan_brk(eb->body);
                return any;
            }
            if (auto ife = Is<IfExpr>(n)) {
                (void)expr_dep(ife->cond, cur_sp, changed, prop);
                uint64_t tt = (ife->thenb && ife->thenb->tail) ? expr_dep(ife->thenb->tail, cur_sp, changed, prop) : 0ULL;
                uint64_t et = ife->elseb ? expr_dep(ife->elseb, cur_sp, changed, prop) : 0ULL;
                return tt | et;
            }
            if (auto me = Is<MatchExpr>(n)) {
                (void)expr_dep(me->scrutinee, cur_sp, changed, prop);
                uint64_t any = 0ULL;
                for (auto &arm : me->arms)
                    if (arm.body) any |= expr_dep(arm.body, cur_sp, changed, prop);
                return any;
            }
            if (auto te = Is<TryExpr>(n)) {
                uint64_t d = te->lowered ? expr_dep(te->lowered, cur_sp, changed, prop) : 0ULL;
                if (te->expr) d |= expr_dep(te->expr, cur_sp, changed, prop);
                if (te->dflt) d |= expr_dep(te->dflt, cur_sp, changed, prop);
                return d;
            }
            if (auto su = Is<StructUpdate>(n)) {
                if (TypeWholeSecret(su->exprtype)) return DEP_SECRET;
                uint64_t d = su->lowered ? expr_dep(su->lowered, cur_sp, changed, prop) : 0ULL;
                if (su->base) d |= expr_dep(su->base, cur_sp, changed, prop);
                for (auto &fi : su->inits) d |= expr_dep(fi.val, cur_sp, changed, prop);
                return d;
            }
            if (auto si = Is<StrInterp>(n)) {
                uint64_t d = si->lowered ? expr_dep(si->lowered, cur_sp, changed, prop) : 0ULL;
                for (auto h : si->holes) d |= expr_dep(h, cur_sp, changed, prop);
                return d;
            }
            if (auto ie = Is<IsExpr>(n)) {
                uint64_t d = ie->lowered ? expr_dep(ie->lowered, cur_sp, changed, prop) : 0ULL;
                if (ie->expr) d |= expr_dep(ie->expr, cur_sp, changed, prop);
                return d;
            }
            if (auto ib = Is<InlineBlock>(n)) {
                if (ib->spec && ib->spec->sf && IsExplicitDeclassify(ib->spec->sf)) return 0ULL;
                if (ib->spec && ib->spec->sf && IsStdlibSecretInternal(ast, ib->spec->sf)) {
                    auto it = ret_deps.find(ib->spec);
                    return (it != ret_deps.end() && !it->second.empty()) ? (it->second[0] & DEP_SECRET) : 0ULL;
                }
                return ib->body ? expr_dep(ib->body, cur_sp, changed, prop) : 0ULL;
            }
            if (auto bl = Is<Block>(n)) {
                return bl->tail ? expr_dep(bl->tail, cur_sp, changed, prop) : 0ULL;
            }
            if (auto ci = Is<ConstIf>(n)) {
                return ci->lowered ? expr_dep(ci->lowered, cur_sp, changed, prop) : 0ULL;
            }
            if (auto c = Is<Call>(n)) {
                auto rd = call_ret_deps(c, cur_sp, changed, prop);
                return rd.empty() ? 0ULL : rd[0];
            }
            return TypeWholeSecret(n->exprtype) ? DEP_SECRET : 0ULL;
        };

        // Step 1: Demand-driven reverse-callgraph 1-CFA worklist (capped at 64 visits/spec).
        for (auto sp : seed_specs) enqueue(sp);
        for (auto &[sp, rv] : ret_deps) {
            bool has_intrinsic = false;
            for (auto d : rv) if (d & DEP_SECRET) { has_intrinsic = true; break; }
            if (has_intrinsic) enqueue_summary_callers(sp, DEP_SECRET);
        }
        for (auto &[v, d] : var_deps) {
            if (d & DEP_SECRET) enqueue_var_dependents(v, nullptr);
        }
        auto prop_body = [&](FnSpec *cur_sp, Node *root) -> bool {
            bool changed = false;
            unordered_map<const Node *, uint64_t> local_memo;
            unordered_set<const Call *> visited_calls;
            analyzing_sp = cur_sp;
            active_memo = &local_memo;
            active_visited_calls = &visited_calls;
            function<void(Node *)> walk = [&](Node *n) {
                if (!n) return;
                if (auto vd = Is<VarDecl>(n)) {
                    bool dsec = HasSecretNote(vd->notes);
                    if (vd->inits.size() == 1 && vd->defs.size() > 1) {
                        vector<uint64_t> rds;
                        if (auto cl = Is<Call>(vd->inits[0])) rds = call_ret_deps(cl, cur_sp, changed, true);
                        else {
                            uint64_t d = expr_dep(vd->inits[0], cur_sp, changed, true);
                            rds.assign(vd->defs.size(), d);
                        }
                        for (size_t i = 0; i < vd->defs.size(); i++) {
                            uint64_t di = (dsec ? DEP_SECRET : 0ULL) | (i < rds.size() ? rds[i] : 0ULL);
                            add_var_dep(vd->defs[i], cur_sp, di, changed);
                        }
                    } else {
                        for (size_t i = 0; i < vd->defs.size(); i++) {
                            if (dsec) add_var_dep(vd->defs[i], cur_sp, DEP_SECRET, changed);
                            if (i < vd->inits.size()) {
                                record_alias_sources(vd->defs[i], vd->inits[i], changed);
                                if (auto id = Is<Ident>(vd->inits[i]); id && id->vdef && vd->defs[i])
                                    copy_var_deps(id->vdef, vd->defs[i], cur_sp, changed);
                                if (auto sl = Is<StructLit>(vd->inits[i]); sl && vd->defs[i] &&
                                    TypeIsSecret(sl->exprtype) && !TypeWholeSecret(sl->exprtype)) {
                                    uint64_t sld = expr_dep(sl, cur_sp, changed, true);
                                    if (sld) {
                                        add_var_dep(vd->defs[i], cur_sp, sld, changed);
                                    } else {
                                        for (size_t k = 0; k < sl->inits.size(); k++) {
                                            int fi = k < sl->fieldindices.size() ? sl->fieldindices[k] : (int)k;
                                            uint64_t idp = expr_dep(sl->inits[k].val, cur_sp, changed, true);
                                            if (idp) add_field_dep(vd->defs[i], fi, cur_sp, idp, changed);
                                        }
                                    }
                                } else {
                                    uint64_t idp = expr_dep(vd->inits[i], cur_sp, changed, true);
                                    if (idp) add_var_dep(vd->defs[i], cur_sp, idp, changed);
                                }
                            }
                        }
                    }
                } else if (auto a = Is<Assign>(n)) {
                    const TypeExpr *wt = a->lval ? a->lval->exprtype : nullptr;
                    if (a->pointee && wt && wt->kind == TY_REF && wt->ref) wt = wt->ref->sub;
                    if (wt && TypeHasMutableRefOrSlice(wt)) {
                        if (auto rv = RootVarOf(a->lval)) record_alias_sources(rv, a->rhs, changed);
                    }
                    if (auto id = Is<Ident>(a->rhs); id && id->vdef) {
                        if (auto lid = Is<Ident>(a->lval); lid && lid->vdef)
                            copy_var_deps(id->vdef, lid->vdef, cur_sp, changed);
                    }
                    uint64_t rdp = expr_dep(a->rhs, cur_sp, changed, true);
                    if (rdp) {
                        mark_lval_dep(a->lval, cur_sp, rdp, changed);
                    }
                } else if (auto c = Is<Call>(n)) {
                    if (!visited_calls.count(c))
                        (void)call_ret_deps(c, cur_sp, changed, true);
                    if (c->builtin == B_CT_CSWAP) {
                        auto an = c->ArgNodes();
                        if (an.size() >= 3) {
                            uint64_t cd = expr_dep(an[0], cur_sp, changed, true) |
                                          expr_dep(an[1], cur_sp, changed, true) |
                                          expr_dep(an[2], cur_sp, changed, true);
                            if (cd) {
                                mark_lval_dep(an[1], cur_sp, cd, changed);
                                mark_lval_dep(an[2], cur_sp, cd, changed);
                            }
                        }
                    }
                    if (c->fvbody) {
                        RunChildren(n, walk);
                        if (auto bl = Is<Block>(c->fvbody); bl && bl->tail) {
                            uint64_t bd = expr_dep(bl->tail, cur_sp, changed, true);
                            auto orig = c->fvbody->Origin();
                            auto &cur = fv_ret_deps[orig];
                            if ((cur | bd) != cur) {
                                cur |= bd; changed = true;
                                local_memo.clear();
                            }
                        }
                        return;
                    }
                } else if (auto ib = Is<InlineBlock>(n)) {
                    if (ib->spec && ib->spec->sf &&
                        (IsExplicitDeclassify(ib->spec->sf) || IsStdlibSecretInternal(ast, ib->spec->sf)))
                        return;
                } else if (auto r = Is<Return>(n)) {
                    if (cur_sp && (!r->target || r->target == cur_sp->sf) &&
                        !IsExplicitDeclassify(cur_sp->sf) && !IsStdlibSecretInternal(ast, cur_sp->sf)) {
                        for (size_t ri = 0; ri < r->vals.size(); ri++)
                            add_ret_dep(cur_sp, ri, expr_dep(r->vals[ri], cur_sp, changed, true), changed);
                    }
                } else if (auto me = Is<MatchExpr>(n)) {
                    uint64_t sd = expr_dep(me->scrutinee, cur_sp, changed, true);
                    if (sd) {
                        for (auto &arm : me->arms) {
                            if (arm.binder) add_var_dep(arm.binder, cur_sp, sd, changed);
                            for (auto cap : arm.captures) add_var_dep(cap, cur_sp, sd, changed);
                        }
                    }
                } else if (auto fl = Is<ForLoop>(n)) {
                    if (fl->iter && fl->vdef) {
                        uint64_t idp = expr_dep(fl->iter, cur_sp, changed, true);
                        if (idp) add_var_dep(fl->vdef, cur_sp, idp, changed);
                    }
                }
                RunChildren(n, walk);
            };
            walk(root);
            if (cur_sp && !IsExplicitDeclassify(cur_sp->sf) && !IsStdlibSecretInternal(ast, cur_sp->sf)) {
                if (auto bl = Is<Block>(root); bl && bl->tail)
                    add_ret_dep(cur_sp, 0, expr_dep(bl->tail, cur_sp, changed, true), changed);
            }
            active_memo = nullptr;
            active_visited_calls = nullptr;
            analyzing_sp = nullptr;
            return changed;
        };
        int global_passes = 0;
        while (globals_dirty || !worklist.empty()) {
            if (globals_dirty && global_passes < 64) {
                globals_dirty = false;
                global_passes++;
                bool gch = false;
                for (auto g : ast.globals) if (prop_body(nullptr, g)) gch = true;
                if (gch) globals_dirty = true;
            } else {
                globals_dirty = false;
            }
            while (!worklist.empty()) {
                auto sp = worklist.front();
                worklist.pop_front();
                in_worklist.erase(sp);
                if (visit_count[sp] >= 64) continue;
                visit_count[sp]++;
                if (prop_body(sp, sp->body)) enqueue(sp);
            }
        }

        // Step 2: Enforce sinks & record explicit `secret::expose`/`u64_expose`/`declassify` sites.
        if (any_secret) purity.has_any_secret = true;
        bool dummy = false;
        set<tuple<int, int, string>> reported;
        auto fmt_provenance = [&](FnSpec *sp) -> string {
            if (!sp || !taint_caller_hop.count(sp)) return "";
            vector<string> hops;
            unordered_set<FnSpec *> seen;
            FnSpec *cur = sp;
            while (cur && hops.size() < 4 && seen.insert(cur).second) {
                auto it = taint_caller_hop.find(cur);
                if (it == taint_caller_hop.end()) break;
                auto [caller, cln] = it->second;
                if (!caller || !caller->sf) break;
                hops.push_back(cat(caller->sf->qname, ":", cln.line));
                cur = caller;
            }
            if (hops.empty()) return "";
            string out = " [via ";
            for (size_t i = hops.size(); i-- > 0;) {
                if (i + 1 < hops.size()) out += " -> ";
                out += hops[i];
            }
            out += "]";
            return out;
        };
        auto err_once = [&](Line ln, const string &msg) {
            if (reported.insert({ ln.fileidx, ln.line, msg }).second) purity.Error(ln, msg);
        };
        for (auto csp : capped_specs) {
            if (csp && csp->sf)
                err_once(csp->sf->line,
                         cat("#secret taint violation: fixpoint iteration cap exceeded in `",
                             csp->sf->qname, "` (fail-closed)"));
        }
        auto check_sinks = [&](FnSpec *cur_sp, Node *root) {
            unordered_map<const Node *, uint64_t> sink_memo;
            active_memo = &sink_memo;
            active_visited_calls = nullptr;
            uint64_t act = active_mask(cur_sp);
            string prov = fmt_provenance(cur_sp);
            bool last_sec_from_param = false;
            auto err_sink = [&](Line ln, const string &msg) {
                err_once(ln, (!last_sec_from_param || prov.empty()) ? msg : cat(msg, prov));
            };
            auto is_sec = [&](Node *e) -> bool {
                uint64_t d = expr_dep(e, cur_sp, dummy, false) & act;
                last_sec_from_param = (d & ~DEP_SECRET) != 0;
                return d != 0;
            };
            function<void(Node *)> walk = [&](Node *n) {
                if (!n) return;
                if (auto ib = Is<InlineBlock>(n)) {
                    if (ib->spec && ib->spec->sf &&
                        (IsExplicitDeclassify(ib->spec->sf) || IsStdlibSecretInternal(ast, ib->spec->sf)))
                        return;
                }
                if (post_z3_traps_only) {
                    if (auto ife = Is<IfExpr>(n); ife && ife->contract != 0) {
                        auto bl = Is<BoolLit>(ife->cond);
                        bool proved = (bl && bl->val) || (ife->contract == 1 && ife->nobc);
                        if (proved) {
                            walk(ife->thenb);
                            return;
                        }
                        if (is_sec(ife->cond))
                            err_sink(ife->cond->line, "#secret taint violation: secret-dependent unproved runtime contract branch (prove statically with Z3 or use secret::declassify)");
                    } else if (auto c = Is<Call>(n); c && c->builtin == B_ASSERT && !c->nobc) {
                        auto an = c->ArgNodes();
                        if (!an.empty() && is_sec(an[0]))
                            err_sink(an[0]->line, "#secret taint violation: secret-dependent unproved runtime assert (prove statically with Z3 or use secret::declassify)");
                    }
                    RunChildren(n, walk);
                    return;
                }
                if (auto ife = Is<IfExpr>(n)) {
                    if (ife->contract == 0 && is_sec(ife->cond))
                        err_sink(ife->cond->line, "#secret taint violation: secret-dependent branch condition (use ct_select/u64_select or secret::declassify)");
                    else if (ife->contract != 0 && is_sec(ife->cond))
                        purity.secret_trap_specs.insert(cur_sp);
                } else if (auto wh = Is<While>(n)) {
                    if (is_sec(wh->cond))
                        err_sink(wh->cond->line, "#secret taint violation: secret-dependent loop condition");
                } else if (auto me = Is<MatchExpr>(n)) {
                    if (is_sec(me->scrutinee))
                        err_sink(me->scrutinee->line, "#secret taint violation: secret-dependent match scrutinee");
                    for (auto es : me->extra_scrutinees)
                        if (is_sec(es))
                            err_sink(es->line, "#secret taint violation: secret-dependent match scrutinee");
                    for (auto &arm : me->arms)
                        if (arm.guard && is_sec(arm.guard))
                            err_sink(arm.guard->line, "#secret taint violation: secret-dependent match guard");
                } else if (auto fl = Is<ForLoop>(n)) {
                    if (auto re = Is<RangeExpr>(fl->iter)) {
                        if ((re->lo && is_sec(re->lo)) || (re->hi && is_sec(re->hi)))
                            err_sink(re->line, "#secret taint violation: secret-dependent loop bound");
                    }
                } else if (auto al = Is<ArrayLit>(n)) {
                    if (al->fillcount && is_sec(al->fillcount))
                        err_sink(al->fillcount->line, "#secret taint violation: secret-dependent array fill count");
                } else if (auto b = Is<Binary>(n)) {
                    if ((b->op == T_ANDAND || b->op == T_OROR) && (is_sec(b->left) || is_sec(b->right))) {
                        err_sink(b->line, "#secret taint violation: secret-dependent short-circuit branch (`&&`/`||`)");
                    } else if ((b->op == T_DIV || b->op == T_MOD) && (is_sec(b->left) || is_sec(b->right))) {
                        err_sink(b->line, "#secret taint violation: secret-dependent division/modulo (variable-time)");
                    } else if ((b->op == T_SHL || b->op == T_SHR) && is_sec(b->right)) {
                        err_sink(b->right->line, "#secret taint violation: secret-dependent shift count (variable-time / UB shift amount)");
                    }
                } else if (auto a = Is<Assign>(n)) {
                    if ((a->op == T_DIVEQ || a->op == T_MODEQ) && (is_sec(a->lval) || is_sec(a->rhs))) {
                        err_sink(a->line, "#secret taint violation: secret-dependent division/modulo assignment (variable-time)");
                    } else if ((a->op == T_SHLEQ || a->op == T_SHREQ) && is_sec(a->rhs)) {
                        err_sink(a->rhs->line, "#secret taint violation: secret-dependent shift assignment count (variable-time / UB shift amount)");
                    }
                } else if (auto ix = Is<Index>(n)) {
                    if (is_sec(ix->idx))
                        err_sink(ix->idx->line, "#secret taint violation: secret-dependent array index (cache-timing side channel)");
                } else if (auto se = Is<SliceExpr>(n)) {
                    if ((se->lo && is_sec(se->lo)) || (se->hi && is_sec(se->hi)))
                        err_sink(se->line, "#secret taint violation: secret-dependent slice bound (cache-timing side channel)");
                } else if (auto ie = Is<IsExpr>(n)) {
                    if (ie->expr && is_sec(ie->expr))
                        err_sink(ie->expr->line, "#secret taint violation: secret-dependent `is` pattern test");
                } else if (auto c = Is<Call>(n)) {
                    auto an = c->ArgNodes();
                    if (c->spec && c->spec->sf && IsExplicitDeclassify(c->spec->sf)) {
                        purity.declassify_sites.push_back({ cur_sp, c->spec->sf, c->line });
                    }
                    if (c->builtin == B_ASSERT && !an.empty() && is_sec(an[0])) {
                        purity.secret_trap_specs.insert(cur_sp);
                    } else if (c->builtin == B_RESIZE && an.size() >= 2 && is_sec(an[1])) {
                        err_sink(an[1]->line, "#secret taint violation: secret-dependent array resize length (timing/length side channel)");
                    } else if (c->builtin == B_EXIT && !an.empty() && is_sec(an[0])) {
                        err_sink(an[0]->line, "#secret taint violation: secret-dependent process exit status");
                    } else if (c->builtin == B_MPUT && !an.empty() && is_sec(an[0])) {
                        err_sink(an[0]->line, "#secret taint violation: secret-dependent mailbox worker id");
                    } else if ((c->builtin == B_THREAD_SPAWN || c->builtin == B_THREAD_SPAWN_CONTAINED) && !c->spec) {
                        for (size_t i = 0; i < an.size(); i++) {
                            if (is_sec(an[i]) || TypeIsSecret(an[i]->exprtype))
                                err_sink(an[i]->line, "#secret taint violation: cannot pass secret-tainted value to indirect thread_spawn");
                        }
                    }
                    if (c->spec && c->spec->sf && c->spec->sf->isextern &&
                        (c->spec->sf->cname.rfind("gs_rotl", 0) == 0 ||
                         c->spec->sf->cname.rfind("gs_rotr", 0) == 0) &&
                        an.size() >= 2 && is_sec(an[1])) {
                        err_sink(an[1]->line, "#secret taint violation: secret-dependent rotate count (variable-time / UB shift amount)");
                    }
                    if (c->spec && c->spec->sf && IsDirectIoSink(c->spec->sf)) {
                        for (size_t i = 0; i < an.size(); i++) {
                            if (is_sec(an[i]) || TypeIsSecret(an[i]->exprtype)) {
                                err_sink(an[i]->line,
                                         cat("#secret taint violation: cannot pass secret-tainted value to direct I/O sink `",
                                             c->spec->sf->qname, "` (call secret::declassify explicitly to audit)"));
                            }
                        }
                    }
                    if (c->builtin == B_PRINT || c->builtin == B_EPRINT || c->builtin == B_FORMAT ||
                        c->builtin == B_STR || c->builtin == B_TO_BYTES) {
                        size_t start = (c->builtin == B_FORMAT) ? 1 : 0;
                        for (size_t i = start; i < an.size(); i++) {
                            if (is_sec(an[i]) || TypeIsSecret(an[i]->exprtype)) {
                                err_sink(an[i]->line,
                                         cat("#secret taint violation: cannot pass secret-tainted value to `",
                                             BuiltinByKind(c->builtin).name, "` (call secret::declassify explicitly to audit)"));
                            }
                        }
                    }
                }
                RunChildren(n, walk);
            };
            walk(root);
            active_memo = nullptr;
        };
        for (auto g : ast.globals) check_sinks(nullptr, g);
        for (auto sp : ast.fnspecs) {
            if (!sp || !sp->body) continue;
            if (post_z3_traps_only) {
                if (!sp->live || !touched_specs.count(sp)) continue;
            } else {
                if (!touched_specs.count(sp) && !declassify_specs.count(sp)) continue;
            }
            if (sp->sf && IsStdlibSecretInternal(ast, sp->sf)) continue;
            check_sinks(sp, sp->body);
        }
    }
};

}  // namespace goose
