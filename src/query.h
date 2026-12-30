// Phase 33C: Read-only compiler query driver (`goose query validity ...`, extensible in Phase 36B).
//
// `goose query validity <file.goose> <Fn|*> <sources> <invalidators> [--format=text|json]`
// Intra-procedural forward dataflow over typechecked FnSpec AST bodies detecting any path where a
// handle/slot-index/slice-offset obtained from `<sources>` is used AFTER a call to `<invalidators>`
// (e.g., slab compaction, `resize`, `clear`, `close`, ring wrap) without being re-acquired.
#pragma once

namespace query_detail {

inline vector<string> SplitCsv(string_view s) {
    vector<string> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ',' || s[i] == ' ' || s[i] == '\t')) i++;
        size_t j = i;
        while (j < s.size() && s[j] != ',') j++;
        size_t k = j;
        while (k > i && (s[k - 1] == ' ' || s[k - 1] == '\t')) k--;
        if (k > i) out.push_back(string(s.substr(i, k - i)));
        i = j + 1;
    }
    return out;
}

inline string CallNameOf(const Call *c) {
    if (!c) return "";
    if (c->spec && c->spec->sf) return string(c->spec->sf->name);
    if (auto id = Is<Ident>(c->callee)) return string(id->name);
    if (auto d = Is<Dot>(c->callee)) return string(d->name);
    return "";
}

inline string CallQNameOf(const Call *c) {
    if (!c) return "";
    if (c->spec && c->spec->sf) return string(c->spec->sf->qname);
    if (auto id = Is<Ident>(c->callee)) return string(id->name);
    if (auto d = Is<Dot>(c->callee)) return string(d->name);
    return "";
}

inline bool MatchesAny(const vector<string> &pats, const string &leaf, const string &qname) {
    for (auto &p : pats) {
        if (p == leaf || p == qname) return true;
        if (!qname.empty() && qname.size() > p.size() + 2 &&
            qname.compare(qname.size() - p.size(), p.size(), p) == 0 &&
            qname[qname.size() - p.size() - 1] == ':' &&
            qname[qname.size() - p.size() - 2] == ':')
            return true;
    }
    return false;
}

inline Node *StripCasts(Node *n) {
    while (auto ca = Is<AsCast>(n)) n = ca->child;
    return n;
}

enum ValState { VS_NONE = 0, VS_VALID = 1, VS_INVALID = 2 };

struct TrackInfo {
    ValState st = VS_NONE;
    string src_name;
    int src_line = 0;
    string inv_name;
    int inv_line = 0;
};

struct ValidityFinding {
    string fn_name;
    string file;
    string var_name;
    string src_name;
    int src_line = 0;
    string inv_name;
    int inv_line = 0;
    int use_line = 0;
};

using StateMap = map<VarDef *, TrackInfo>;

inline StateMap JoinStates(const StateMap &a, const StateMap &b) {
    StateMap out = a;
    for (auto &[v, bi] : b) {
        auto it = out.find(v);
        if (it == out.end() || bi.st > it->second.st) out[v] = bi;
    }
    return out;
}

inline bool StatesEqual(const StateMap &a, const StateMap &b) {
    if (a.size() != b.size()) return false;
    for (auto &[v, ai] : a) {
        auto it = b.find(v);
        if (it == b.end() || it->second.st != ai.st) return false;
    }
    return true;
}

}  // namespace query_detail

int RunQueryValidity(Ast &ast, const string &fn_pat, const string &sources_csv,
                            const string &invalidators_csv, const string &fmt, FILE *out) {
    using namespace query_detail;
    auto sources = SplitCsv(sources_csv);
    auto invalidators = SplitCsv(invalidators_csv);
    if (sources.empty() || invalidators.empty()) {
        fprintf(stderr, "goose query validity: both <sources> and <invalidators> must be non-empty\n");
        return 1;
    }

    auto fn_matches = [&](const SFunction *sf) -> bool {
        if (!sf) return false;
        if (fn_pat == "*") return !ast.StdlibFile(sf->line.fileidx) && !sf->isextern;
        return sf->name == fn_pat || sf->qname == fn_pat;
    };

    vector<ValidityFinding> findings;
    set<tuple<string, VarDef *, int, int>> seen_finding;
    int checked_fns = 0;

    for (auto sp : ast.fnspecs) {
        if (!sp || !sp->body || !fn_matches(sp->sf)) continue;
        checked_fns++;
        string fname = string(sp->sf->qname);
        string fpath = sp->sf->line.fileidx >= 0 && sp->sf->line.fileidx < (int)ast.sources.size()
                           ? ast.sources[sp->sf->line.fileidx].first : string("<unknown>");

        auto record_use = [&](VarDef *v, const TrackInfo &ti, Line at) {
            if (!v || ti.st != VS_INVALID) return;
            auto key = make_tuple(fname, v, ti.inv_line, at.line);
            if (!seen_finding.insert(key).second) return;
            findings.push_back({ fname, fpath, string(v->name), ti.src_name, ti.src_line,
                                 ti.inv_name, ti.inv_line, at.line });
        };

        auto is_source_call = [&](Node *n, string &sname) -> bool {
            if (auto c = Is<Call>(StripCasts(n))) {
                auto leaf = CallNameOf(c), qn = CallQNameOf(c);
                if (MatchesAny(sources, leaf, qn)) { sname = leaf; return true; }
            }
            return false;
        };

        // Walk an expression: report stale Ident reads & apply invalidator side effects in eval order.
        // Returns `false` if evaluation terminates unconditionally (`abort`, `return`, `break`, etc.).
        struct FlowScope {
            bool is_loop = false;
            bool pm_block = false;
            bool has_brk = false;
            bool has_cont = false;
            StateMap brk_st;
            StateMap cont_st;
        };
        vector<FlowScope> fscopes;
        function<bool(Node *, StateMap &, bool)> walk_stmt;
        function<bool(Node *, StateMap &, bool)> walk_expr = [&](Node *n, StateMap &st, bool emit) -> bool {
            if (!n) return true;
            if (auto id = Is<Ident>(n)) {
                if (emit && id->vdef) {
                    if (auto it = st.find(id->vdef); it != st.end())
                        record_use(id->vdef, it->second, id->line);
                }
                return true;
            }
            if (auto c = Is<Call>(n)) {
                if (!walk_expr(c->callee, st, emit)) return false;
                for (auto a : c->args) {
                    if (!walk_expr(a, st, emit)) return false;
                }
                if (c->defaultinit && !walk_expr(c->defaultinit, st, emit)) return false;
                if (c->fvbody) {
                    StateMap fb_st = st;
                    bool fb_ft = walk_stmt(c->fvbody, fb_st, emit);
                    if (fb_ft) st = JoinStates(st, fb_st);
                }
                auto leaf = CallNameOf(c), qn = CallQNameOf(c);
                if (MatchesAny(invalidators, leaf, qn)) {
                    for (auto &[v, ti] : st) {
                        if (ti.st == VS_VALID) {
                            ti.st = VS_INVALID;
                            ti.inv_name = leaf;
                            ti.inv_line = c->line.line;
                        }
                    }
                }
                if (c->builtin == B_ABORT || c->builtin == B_EXIT) return false;
                return true;
            }
            if (auto te = Is<TryExpr>(n)) {
                if (te->lowered) return walk_stmt(te->lowered, st, emit);
                return walk_expr(te->expr, st, emit);
            }
            if (auto ci = Is<ConstIf>(n)) {
                if (ci->lowered) return walk_stmt(ci->lowered, st, emit);
                return true;
            }
            if (auto ie = Is<IfExpr>(n)) {
                if (ie->lowered) return walk_expr(ie->lowered, st, emit);
                if (!walk_expr(ie->cond, st, emit)) return false;
                StateMap s_then = st, s_else = st;
                bool ft_then = walk_stmt(ie->thenb, s_then, emit);
                bool ft_else = ie->elseb ? walk_stmt(ie->elseb, s_else, emit) : true;
                if (ft_then && ft_else) { st = JoinStates(s_then, s_else); return true; }
                if (ft_then) { st = std::move(s_then); return true; }
                if (ft_else) { st = std::move(s_else); return true; }
                return false;
            }
            if (auto me = Is<MatchExpr>(n)) {
                if (me->lowered) return walk_expr(me->lowered, st, emit);
                if (!walk_expr(me->scrutinee, st, emit)) return false;
                for (auto es : me->extra_scrutinees)
                    if (!walk_expr(es, st, emit)) return false;
                StateMap guard_st = st;
                StateMap joined;
                bool any_ft = false;
                for (auto &arm : me->arms) {
                    StateMap sa = guard_st;
                    if (arm.guard) {
                        if (!walk_expr(arm.guard, sa, emit)) continue;
                        guard_st = JoinStates(guard_st, sa);
                    }
                    bool arm_ft = arm.body ? walk_stmt(arm.body, sa, emit) : true;
                    if (arm_ft) {
                        joined = any_ft ? JoinStates(joined, sa) : sa;
                        any_ft = true;
                    }
                }
                if (any_ft) st = std::move(joined);
                return any_ft;
            }
            if (auto eb = Is<EarlyBlock>(n)) {
                fscopes.push_back({ false, eb->pm_block, false, false, {}, {} });
                StateMap s_eb = st;
                bool ft = walk_stmt(eb->body, s_eb, emit);
                auto sc = std::move(fscopes.back());
                fscopes.pop_back();
                if (ft && sc.has_brk) { st = JoinStates(s_eb, sc.brk_st); return true; }
                if (ft) { st = std::move(s_eb); return true; }
                if (sc.has_brk) { st = std::move(sc.brk_st); return true; }
                return false;
            }
            if (auto ib = Is<InlineBlock>(n)) return walk_stmt(ib->body, st, emit);
            if (auto b = Is<Block>(n)) return walk_stmt(b, st, emit);
            bool ft = true;
            RunChildren(n, [&](Node *ch) { if (ft && !walk_expr(ch, st, emit)) ft = false; });
            return ft;
        };

        auto run_loop_fixpoint = [&](Node *cond, Node *body, StateMap &st, bool emit, bool is_uncond_loop) -> bool {
            StateMap loop_st = st;
            for (int iter = 0; iter < 16; iter++) {
                StateMap next_st = loop_st;
                if (cond && !walk_expr(cond, next_st, false)) break;
                fscopes.push_back({ true, false, false, false, {}, {} });
                bool body_ft = walk_stmt(body, next_st, false);
                auto sc = std::move(fscopes.back());
                fscopes.pop_back();
                StateMap back = st;
                if (body_ft) back = JoinStates(back, next_st);
                if (sc.has_cont) back = JoinStates(back, sc.cont_st);
                if (StatesEqual(back, loop_st)) break;
                loop_st = std::move(back);
            }
            StateMap cond_st = loop_st;
            bool cond_ft = !cond || walk_expr(cond, cond_st, emit);
            FlowScope sc;
            if (cond_ft) {
                StateMap body_st = cond_st;
                fscopes.push_back({ true, false, false, false, {}, {} });
                (void)walk_stmt(body, body_st, emit);
                sc = std::move(fscopes.back());
                fscopes.pop_back();
            }
            if (is_uncond_loop) {
                if (sc.has_brk) { st = std::move(sc.brk_st); return true; }
                return false;
            }
            if (!cond_ft) return false;
            StateMap exit_st = std::move(cond_st);
            if (sc.has_brk) exit_st = JoinStates(exit_st, sc.brk_st);
            st = std::move(exit_st);
            return true;
        };

        walk_stmt = [&](Node *n, StateMap &st, bool emit) -> bool {
            if (!n) return true;
            if (auto b = Is<Block>(n)) {
                for (auto s : b->stmts) {
                    if (!walk_stmt(s, st, emit)) return false;
                }
                if (b->tail) return walk_stmt(b->tail, st, emit);
                return true;
            }
            if (auto r = Is<Return>(n)) {
                for (auto rv : r->vals) (void)walk_expr(rv, st, emit);
                return false;
            }
            if (auto br = Is<Break>(n)) {
                if (br->val) (void)walk_expr(br->val, st, emit);
                for (int si = (int)fscopes.size() - 1; si >= 0; si--) {
                    if (br->pm_exit ? !fscopes[si].pm_block : fscopes[si].pm_block) continue;
                    fscopes[si].brk_st = fscopes[si].has_brk ? JoinStates(fscopes[si].brk_st, st) : st;
                    fscopes[si].has_brk = true;
                    break;
                }
                return false;
            }
            if (Is<Continue>(n)) {
                for (int si = (int)fscopes.size() - 1; si >= 0; si--) {
                    if (!fscopes[si].is_loop) continue;
                    fscopes[si].cont_st = fscopes[si].has_cont ? JoinStates(fscopes[si].cont_st, st) : st;
                    fscopes[si].has_cont = true;
                    break;
                }
                return false;
            }
            if (auto vd = Is<VarDecl>(n)) {
                if (!vd->lowered_stmts.empty()) {
                    for (auto ls : vd->lowered_stmts) {
                        if (!walk_stmt(ls, st, emit)) return false;
                    }
                    return true;
                }
                // Multi-return `let h, ok = alloc()` (defs.size() > 1 && inits.size() == 1).
                if (vd->defs.size() > 1 && vd->inits.size() == 1 && vd->inits[0]) {
                    string sname;
                    bool is_src = is_source_call(vd->inits[0], sname);
                    if (!walk_expr(vd->inits[0], st, emit)) return false;
                    for (auto def : vd->defs) {
                        if (is_src && def->type && def->type->kind != TY_BOOL)
                            st[def] = { VS_VALID, sname, vd->inits[0]->line.line, "", 0 };
                        else
                            st.erase(def);
                    }
                    return true;
                }
                for (size_t i = 0; i < vd->defs.size(); i++) {
                    auto def = vd->defs[i];
                    Node *init = i < vd->inits.size() ? vd->inits[i] : nullptr;
                    if (!init) continue;
                    string sname;
                    auto stripped = StripCasts(init);
                    if (is_source_call(init, sname)) {
                        if (!walk_expr(init, st, emit)) return false;
                        st[def] = { VS_VALID, sname, init->line.line, "", 0 };
                    } else if (auto rhs_id = Is<Ident>(stripped); rhs_id && rhs_id->vdef && st.count(rhs_id->vdef)) {
                        TrackInfo copy_ti = st[rhs_id->vdef];
                        if (!walk_expr(init, st, emit)) return false;
                        if (copy_ti.st == VS_VALID) st[def] = copy_ti;
                        else st.erase(def);
                    } else {
                        if (!walk_expr(init, st, emit)) return false;
                        st.erase(def);
                    }
                }
                return true;
            }
            if (auto a = Is<Assign>(n)) {
                string sname;
                bool src_rhs = (a->op == T_ASSIGN) && is_source_call(a->rhs, sname);
                auto stripped_rhs = (a->op == T_ASSIGN) ? StripCasts(a->rhs) : nullptr;
                Ident *rhs_id = stripped_rhs ? Is<Ident>(stripped_rhs) : nullptr;
                TrackInfo copy_ti;
                bool copy_valid = rhs_id && rhs_id->vdef && st.count(rhs_id->vdef) &&
                                  st[rhs_id->vdef].st == VS_VALID;
                if (copy_valid) copy_ti = st[rhs_id->vdef];

                if (!walk_expr(a->rhs, st, emit)) return false;

                if (auto lid = Is<Ident>(a->lval); lid && lid->vdef) {
                    if (a->op != T_ASSIGN) {
                        if (emit && st.count(lid->vdef)) record_use(lid->vdef, st[lid->vdef], lid->line);
                    } else if (src_rhs) {
                        st[lid->vdef] = { VS_VALID, sname, a->rhs->line.line, "", 0 };
                    } else if (copy_valid) {
                        st[lid->vdef] = copy_ti;
                    } else {
                        st.erase(lid->vdef);
                    }
                } else {
                    if (!walk_expr(a->lval, st, emit)) return false;
                }
                return true;
            }
            if (auto inc = Is<IncDec>(n)) {
                return walk_expr(inc->lval, st, emit);
            }
            if (auto w = Is<While>(n)) return run_loop_fixpoint(w->cond, w->body, st, emit, false);
            if (auto lp = Is<LoopExpr>(n)) return run_loop_fixpoint(nullptr, lp->body, st, emit, true);
            if (auto fl = Is<ForLoop>(n)) {
                if (!walk_expr(fl->iter, st, emit)) return false;
                return run_loop_fixpoint(nullptr, fl->body, st, emit, false);
            }
            return walk_expr(n, st, emit);
        };

        StateMap init_st;
        (void)walk_stmt(sp->body, init_st, true);
    }

    if (checked_fns == 0) {
        fprintf(stderr, "goose query validity: no matching function `%s`\n", fn_pat.c_str());
        return 1;
    }

    if (fmt == "json") {
        fprintf(out, "{\"query\":\"validity\",\"fn\":%s,\"checked_fns\":%d,\"ok\":%s,\"findings\":[",
                JsonQ(fn_pat).c_str(), checked_fns, findings.empty() ? "true" : "false");
        for (size_t i = 0; i < findings.size(); i++) {
            auto &f = findings[i];
            if (i > 0) fputc(',', out);
            fprintf(out, "{\"fn\":%s,\"file\":%s,\"var\":%s,\"source\":%s,\"source_line\":%d,"
                         "\"invalidator\":%s,\"invalidator_line\":%d,\"use_line\":%d}",
                    JsonQ(f.fn_name).c_str(), JsonQ(f.file).c_str(), JsonQ(f.var_name).c_str(),
                    JsonQ(f.src_name).c_str(), f.src_line, JsonQ(f.inv_name).c_str(),
                    f.inv_line, f.use_line);
        }
        fprintf(out, "]}\n");
    } else if (findings.empty()) {
        fprintf(out, "query validity: OK (%d fn(s) checked, 0 stale-handle uses)\n", checked_fns);
    } else {
        fprintf(out, "query validity: FAIL (%zu stale-handle use(s) across %d fn(s)):\n",
                findings.size(), checked_fns);
        for (auto &f : findings) {
            fprintf(out, "  %s:%d: `%s` in `%s` (from `%s` L%d, invalidated by `%s` L%d)\n",
                    f.file.c_str(), f.use_line, f.var_name.c_str(), f.fn_name.c_str(),
                    f.src_name.c_str(), f.src_line, f.inv_name.c_str(), f.inv_line);
        }
    }
    return findings.empty() ? 0 : 1;
}

// Stage 36B + Step 44-0 (`CP-024a`): `goose query effects <file> <Fn|*> [--require ...] [--assumptions]`
// Reports transitive Axiom A3 effects per matching function with exact blame chains, and with
// `--assumptions` emits a Coq `Print Assumptions`-style transitive TCB slice.
int RunQueryEffects(Ast &ast, const Purity &purity,
                           const string &fn_pat, const string &req_csv,
                           const string &fmt, FILE *out, bool assumptions) {
    using namespace query_detail;
    auto reqs = SplitCsv(req_csv);
    struct ReqSpec { string raw; uint32_t forbid_bit; bool require_pure; };
    vector<ReqSpec> parsed_reqs;
    for (auto &r : reqs) {
        string low = r;
        for (auto &ch : low) if (ch >= 'A' && ch <= 'Z') ch = (char)(ch - 'A' + 'a');
        if (low == "pure") {
            parsed_reqs.push_back({ r, 0u, true });
            continue;
        }
        string_view stem = low;
        if (stem.rfind("no", 0) != 0 || stem.size() <= 2) {
            fprintf(stderr, "goose query effects: unknown --require item '%s' "
                            "(expected pure, noalloc, noblock, nopanic/noabort, nosuspend, noostime, nofs, nonet, nothread, noextern, notrusted, nonarrow)\n",
                    r.c_str());
            return 1;
        }
        stem.remove_prefix(2);
        uint32_t bit = ParseEffectBit(stem);
        if (!bit || bit == EF_PURE_SENTINEL) {
            fprintf(stderr, "goose query effects: unknown --require item '%s' "
                            "(expected pure, noalloc, noblock, nopanic/noabort, nosuspend, noostime, nofs, nonet, nothread, noextern, notrusted, nonarrow)\n",
                    r.c_str());
            return 1;
        }
        parsed_reqs.push_back({ r, bit, false });
    }

    struct TcbSlice {
        vector<string> ext_fns, trusted_fns, as_narrow_fns, z3_opaque_fns, partial_rec_fns, declassify_fns;
    };
    auto collect_tcb = [&](SFunction *root_sf) -> TcbSlice {
        TcbSlice sl;
        if (!assumptions || !root_sf) return sl;
        unordered_set<FnSpec *> vis;
        vector<FnSpec *> q;
        for (auto sp : root_sf->specs) if (sp && !sp->isfunval && vis.insert(sp).second) q.push_back(sp);
        set<string> s_ext, s_tr, s_nar, s_opaq, s_rec, s_dec;
        if (root_sf->isextern && (purity.ClassifyExternEffects(ast, root_sf) & EF_EXTERN))
            s_ext.insert(string(root_sf->qname));
        for (size_t qi = 0; qi < q.size(); qi++) {
            auto sp = q[qi];
            auto sf = sp->sf;
            if (!sf) continue;
            if (sf->isextern && (purity.ClassifyExternEffects(ast, sf) & EF_EXTERN))
                s_ext.insert(string(sf->qname));
            if (sf->trusted) s_tr.insert(string(sf->qname));
            if (purity.EffectsOf(sp) & EF_AS_NARROW) s_nar.insert(string(sf->qname));
            bool has_dec = false;
            for (auto &nt : sf->notes) {
                if (nt.name == "z3::opaque" || (nt.name == "opaque" && nt.ns == "z3")) s_opaq.insert(string(sf->qname));
                if (nt.name == "z3::decreases" || (nt.name == "decreases" && nt.ns == "z3")) has_dec = true;
            }
            if (sp->body) {
                // Collect reachable specs and detect both direct and mutual recursion cycles (`sp ->+ sp`).
                bool in_cycle = false;
                vector<FnSpec *> cwork;
                set<FnSpec *> cvis;
                auto scan_body = [&](FnSpec *cur_c, bool enqueue_global) {
                    if (!cur_c || !cur_c->body) return;
                    function<void(Node *)> walk = [&](Node *n) {
                        if (!n) return;
                        if (auto c = Is<Call>(n); c && c->builtin < 0) {
                            auto visit_cal = [&](FnSpec *cal) {
                                if (!cal) return;
                                if (enqueue_global && vis.insert(cal).second) q.push_back(cal);
                                if (cal == sp || (cal->sf && cal->sf == sf)) in_cycle = true;
                                else if (!in_cycle && cvis.insert(cal).second) cwork.push_back(cal);
                            };
                            visit_cal(c->spec);
                            for (auto ds : c->dispatch) visit_cal(ds);
                        }
                        RunChildren(n, walk);
                    };
                    walk(cur_c->body);
                };
                scan_body(sp, true);
                while (!cwork.empty() && !in_cycle) {
                    auto next_c = cwork.back();
                    cwork.pop_back();
                    scan_body(next_c, false);
                }
                if (in_cycle && !has_dec) s_rec.insert(string(sf->qname));
            }
            for (auto &ds : purity.declassify_sites) {
                if (ds.caller == sp && ds.callee)
                    s_dec.insert(cat(sf->qname, " -> ", ds.callee->qname, ":", ds.line.line));
            }
        }
        sl.ext_fns.assign(s_ext.begin(), s_ext.end());
        sl.trusted_fns.assign(s_tr.begin(), s_tr.end());
        sl.as_narrow_fns.assign(s_nar.begin(), s_nar.end());
        sl.z3_opaque_fns.assign(s_opaq.begin(), s_opaq.end());
        sl.partial_rec_fns.assign(s_rec.begin(), s_rec.end());
        sl.declassify_fns.assign(s_dec.begin(), s_dec.end());
        return sl;
    };

    struct FnEffRow {
        string name, file;
        int line = 0;
        bool is_pure = false;
        uint32_t mask = 0;
        vector<pair<string, string>> violations;  // (req_name, blame)
        TcbSlice tcb;
    };
    vector<FnEffRow> rows;
    int total_violations = 0;
    set<SFunction *> seen_sf;
    for (auto sp : ast.fnspecs) {
        if (!sp || sp->isfunval || !sp->sf) continue;
        auto sf = sp->sf;
        if (sf->line.fileidx < 0 || sf->line.fileidx >= (int)ast.sources.size()) continue;
        if (fn_pat == "*" && ast.StdlibFile(sf->line.fileidx)) continue;
        if (fn_pat != "*" && sf->name != fn_pat && sf->qname != fn_pat) continue;
        if (!seen_sf.insert(sf).second) continue;

        FnEffRow row;
        row.name = string(sf->qname);
        row.file = ast.sources[sf->line.fileidx].first;
        row.line = sf->line.line;
        row.is_pure = purity.IsPureFn(sf);
        row.mask = purity.EffectsOfFn(sf);
        for (auto &rq : parsed_reqs) {
            if (rq.require_pure && !row.is_pure) {
                string bl = "impure";
                for (auto cand : sf->specs) {
                    if (cand && !cand->isfunval && purity.impure.count(cand)) {
                        bl = purity.Describe(cand);
                        break;
                    }
                }
                row.violations.push_back({ rq.raw, bl });
                total_violations++;
            } else if (!rq.require_pure && (row.mask & rq.forbid_bit) != 0) {
                string bl;
                for (auto cand : sf->specs) {
                    if (cand && !cand->isfunval && (purity.EffectsOf(cand) & rq.forbid_bit)) {
                        bl = purity.DescribeEffect(cand, rq.forbid_bit);
                        break;
                    }
                }
                row.violations.push_back({ rq.raw, bl });
                total_violations++;
            }
        }
        row.tcb = collect_tcb(sf);
        rows.push_back(std::move(row));
    }

    if (rows.empty()) {
        fprintf(stderr, "goose query effects: no matching function `%s`\n", fn_pat.c_str());
        return 1;
    }

    if (fmt == "json") {
        fprintf(out, "{\"query\":\"effects\",\"fn\":%s,\"ok\":%s,\"functions\":[",
                JsonQ(fn_pat).c_str(), total_violations == 0 ? "true" : "false");
        for (size_t i = 0; i < rows.size(); i++) {
            auto &r = rows[i];
            fprintf(out, "%s{\"fn\":%s,\"file\":%s,\"line\":%d,\"pure\":%s,\"mask\":%u,\"effects\":%s,\"violations\":[",
                    i ? "," : "", JsonQ(r.name).c_str(), JsonQ(r.file).c_str(), r.line,
                    r.is_pure ? "true" : "false", r.mask,
                    JsonQ(FormatEffectMask(r.mask, r.is_pure)).c_str());
            for (size_t j = 0; j < r.violations.size(); j++) {
                fprintf(out, "%s{\"require\":%s,\"blame\":%s}",
                        j ? "," : "", JsonQ(r.violations[j].first).c_str(),
                        JsonQ(r.violations[j].second).c_str());
            }
            fprintf(out, "]");
            if (assumptions) {
                auto emit_arr = [&](const char *k, const vector<string> &v, bool comma) {
                    fprintf(out, "%s\"%s\":[", comma ? "," : "", k);
                    for (size_t vi = 0; vi < v.size(); vi++)
                        fprintf(out, "%s%s", vi ? "," : "", JsonQ(v[vi]).c_str());
                    fprintf(out, "]");
                };
                fprintf(out, ",\"assumptions\":{");
                emit_arr("extern", r.tcb.ext_fns, false);
                emit_arr("trusted", r.tcb.trusted_fns, true);
                emit_arr("as_narrow", r.tcb.as_narrow_fns, true);
                emit_arr("z3_opaque", r.tcb.z3_opaque_fns, true);
                emit_arr("partial_recursive", r.tcb.partial_rec_fns, true);
                emit_arr("secret_declassify", r.tcb.declassify_fns, true);
                fprintf(out, "}");
            }
            fprintf(out, "}");
        }
        fprintf(out, "]}\n");
    } else {
        fprintf(out, "query effects: %s (%zu fn(s), %d violation(s))\n",
                total_violations == 0 ? "OK" : "FAIL", rows.size(), total_violations);
        for (auto &r : rows) {
            fprintf(out, "  %s (%s:%d): [%s]\n", r.name.c_str(), r.file.c_str(), r.line,
                    FormatEffectMask(r.mask, r.is_pure).c_str());
            for (auto &[rq, bl] : r.violations)
                fprintf(out, "    FAIL --require %s: %s\n", rq.c_str(), bl.c_str());
            if (assumptions) {
                auto show = [&](const char *lbl, const vector<string> &v) {
                    if (v.empty()) return;
                    fprintf(out, "    assumptions.%s:", lbl);
                    for (auto &s : v) fprintf(out, " %s", s.c_str());
                    fprintf(out, "\n");
                };
                show("extern", r.tcb.ext_fns);
                show("trusted", r.tcb.trusted_fns);
                show("as_narrow", r.tcb.as_narrow_fns);
                show("z3_opaque", r.tcb.z3_opaque_fns);
                show("partial_recursive", r.tcb.partial_rec_fns);
                show("secret_declassify", r.tcb.declassify_fns);
            }
        }
    }
    return total_violations == 0 ? 0 : 1;
}

// Stage 36B: `goose query cache [<file.goose>]` — inspects unified BLAKE3-256 CAS state & per-fn keys.
int RunQueryCache(const Ast *ast, const string &filename, const string &fmt, FILE *out) {
    using namespace query_detail;
    auto base = cas::BaseDir();
    uint64_t total_objs = 0, total_bytes = 0;
    std::error_code ec;
    if (!base.empty() && filesystem::exists(filesystem::path(base), ec)) {
        filesystem::recursive_directory_iterator it(
            filesystem::path(base), filesystem::directory_options::skip_permission_denied, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            std::error_code fec;
            if (it->is_regular_file(fec) && !fec) {
                total_objs++;
                auto sz = it->file_size(fec);
                if (!fec) total_bytes += sz;
            }
        }
    }
    string file_b3, verdict_key;
    bool verdict_hit = false;
    struct FnCacheRow { string name, fn_hash, badge_key; bool badge_hit; };
    vector<FnCacheRow> fn_rows;
    if (ast && !ast->sources.empty() && ast->sources[0].second) {
        file_b3 = Blake3::HashHex(*ast->sources[0].second);
        verdict_key = cas::KeyHex("verdict", file_b3);
        verdict_hit = cas::Exists(verdict_key, "badges");
        ast_hash::AstSemanticHasher hasher(*ast);
        for (auto sf : ast->functions) {
            if (!sf || sf->line.fileidx != 0 || sf->line.line <= 0) continue;
            string fh = hasher.HashFunction(sf);
            string bk = cas::KeyHex("fn_badge", fh);
            fn_rows.push_back({ string(sf->qname), fh, bk, cas::Exists(bk, "badges") });
        }
    }
    if (fmt == "json") {
        fprintf(out, "{\"query\":\"cache\",\"cas_dir\":%s,\"objects\":%llu,\"bytes\":%llu",
                JsonQ(base).c_str(), (unsigned long long)total_objs, (unsigned long long)total_bytes);
        if (!filename.empty()) {
            fprintf(out, ",\"file\":%s,\"blake3\":%s,\"verdict_key\":%s,\"verdict_hit\":%s,\"functions\":[",
                    JsonQ(filename).c_str(), JsonQ(file_b3).c_str(), JsonQ(verdict_key).c_str(),
                    verdict_hit ? "true" : "false");
            for (size_t i = 0; i < fn_rows.size(); i++) {
                auto &r = fn_rows[i];
                fprintf(out, "%s{\"fn\":%s,\"ast_hash\":%s,\"badge_hit\":%s}",
                        i ? "," : "", JsonQ(r.name).c_str(), JsonQ(r.fn_hash).c_str(),
                        r.badge_hit ? "true" : "false");
            }
            fprintf(out, "]");
        }
        fprintf(out, "}\n");
    } else {
        fprintf(out, "query cache: cas_dir=%s objects=%llu bytes=%llu\n",
                base.c_str(), (unsigned long long)total_objs, (unsigned long long)total_bytes);
        if (!filename.empty()) {
            fprintf(out, "  file: %s blake3=%s verdict_badge=%s\n",
                    filename.c_str(), file_b3.c_str(), verdict_hit ? "HIT" : "MISS");
            for (auto &r : fn_rows)
                fprintf(out, "  fn %s: ast=%s badge=%s\n",
                        r.name.c_str(), r.fn_hash.substr(0, 16).c_str(), r.badge_hit ? "HIT" : "MISS");
        }
    }
    return 0;
}

// Step 44-0 (`CP-144` Agda/Idris 2 Hole Oracle): `goose query goals <file> [--format=text|json]`
// Reports every `todo()` / `todo<T>()` hole in user source with its inferred goal type, visible
// local bindings (flagging `linear` bindings), and enclosing function's `requires`/`ensures`.
int RunQueryGoals(Ast &ast, const string &fmt, FILE *out) {
    using namespace query_detail;
    struct GoalLocal { string name, type; bool is_linear = false; };
    struct GoalRow {
        string file, fn, goal_type;
        int line = 0, col = 0;
        vector<GoalLocal> locals;
        vector<string> requires_clauses, ensures_clauses;
    };
    vector<GoalRow> goals;
    set<tuple<int, int, int>> seen;
    auto type_str = [](const TypeExpr *t) -> string {
        if (!t) return "void";
        string s;
        t->Dump(s);
        return s.empty() ? "void" : s;
    };
    auto node_str = [](const Node *n) -> string {
        if (!n) return "";
        string s;
        n->Dump(s, 0);
        return s;
    };
    for (auto sp : ast.fnspecs) {
        if (!sp || sp->isfunval || !sp->sf || !sp->body) continue;
        auto sf = sp->sf;
        if (sf->line.fileidx < 0 || sf->line.fileidx >= (int)ast.sources.size()) continue;
        if (ast.StdlibFile(sf->line.fileidx)) continue;
        vector<string> reqs, enss;
        for (auto r : sf->requires_) reqs.push_back(node_str(r));
        for (auto e : sf->ensures_) enss.push_back(node_str(e));

        vector<VarDef *> scope;
        for (auto p : sp->params) if (p) scope.push_back(p);
        function<void(Node *)> walk = [&](Node *n) {
            if (!n) return;
            if (auto c = Is<Call>(n); c && c->spec && c->spec->sf &&
                c->spec->sf->name == "todo" && (c->spec->sf->ns.empty() || c->spec->sf->ns == "std")) {
                Line ln = c->line;
                if (ln.fileidx >= 0 && ln.fileidx < (int)ast.sources.size() &&
                    !ast.StdlibFile(ln.fileidx) &&
                    seen.insert({ ln.fileidx, ln.line, ln.col }).second) {
                    GoalRow g;
                    g.file = ast.sources[ln.fileidx].first;
                    g.fn = string(sf->qname);
                    g.line = max(1, ln.line);
                    g.col = max(1, ln.col);
                    g.goal_type = type_str(c->exprtype);
                    g.requires_clauses = reqs;
                    g.ensures_clauses = enss;
                    set<string> seen_v;
                    for (auto it = scope.rbegin(); it != scope.rend(); ++it) {
                        auto vd = *it;
                        if (!vd || vd->name.empty() || vd->name.rfind("__", 0) == 0) continue;
                        if (!seen_v.insert(string(vd->name)).second) continue;
                        bool lin = vd->type && vd->type->lq;
                        g.locals.push_back({ string(vd->name), type_str(vd->type), lin });
                    }
                    std::reverse(g.locals.begin(), g.locals.end());
                    goals.push_back(std::move(g));
                }
                return;
            }
            if (auto bl = Is<Block>(n)) {
                size_t mark = scope.size();
                for (auto st : bl->stmts) {
                    walk(st);
                    if (auto vd = Is<VarDecl>(st)) {
                        for (auto d : vd->defs) if (d) scope.push_back(d);
                    }
                }
                if (bl->tail) walk(bl->tail);
                scope.resize(mark);
                return;
            }
            if (auto fl = Is<ForLoop>(n)) {
                walk(fl->iter);
                size_t mark = scope.size();
                if (fl->vdef) scope.push_back(fl->vdef);
                if (fl->idxdef) scope.push_back(fl->idxdef);
                walk(fl->body);
                scope.resize(mark);
                return;
            }
            if (auto me = Is<MatchExpr>(n)) {
                walk(me->scrutinee);
                for (auto &arm : me->arms) {
                    size_t mark = scope.size();
                    if (arm.binder) scope.push_back(arm.binder);
                    for (auto cap : arm.captures) if (cap) scope.push_back(cap);
                    walk(arm.guard);
                    walk(arm.body);
                    scope.resize(mark);
                }
                return;
            }
            RunChildren(n, walk);
        };
        walk(sp->body);
    }

    if (fmt == "json") {
        fprintf(out, "{\"query\":\"goals\",\"count\":%zu,\"goals\":[", goals.size());
        for (size_t i = 0; i < goals.size(); i++) {
            auto &g = goals[i];
            fprintf(out, "%s{\"file\":%s,\"line\":%d,\"col\":%d,\"fn\":%s,\"goal_type\":%s,\"locals\":[",
                    i ? "," : "", JsonQ(g.file).c_str(), g.line, g.col, JsonQ(g.fn).c_str(),
                    JsonQ(g.goal_type).c_str());
            for (size_t j = 0; j < g.locals.size(); j++) {
                fprintf(out, "%s{\"name\":%s,\"type\":%s,\"linear\":%s}",
                        j ? "," : "", JsonQ(g.locals[j].name).c_str(), JsonQ(g.locals[j].type).c_str(),
                        g.locals[j].is_linear ? "true" : "false");
            }
            fprintf(out, "],\"requires\":[");
            for (size_t j = 0; j < g.requires_clauses.size(); j++)
                fprintf(out, "%s%s", j ? "," : "", JsonQ(g.requires_clauses[j]).c_str());
            fprintf(out, "],\"ensures\":[");
            for (size_t j = 0; j < g.ensures_clauses.size(); j++)
                fprintf(out, "%s%s", j ? "," : "", JsonQ(g.ensures_clauses[j]).c_str());
            fprintf(out, "]}");
        }
        fprintf(out, "]}\n");
    } else {
        fprintf(out, "query goals: %zu goal(s)\n", goals.size());
        for (size_t i = 0; i < goals.size(); i++) {
            auto &g = goals[i];
            fprintf(out, "  ?%zu (%s:%d:%d in %s) : %s\n",
                    i, g.file.c_str(), g.line, g.col, g.fn.c_str(), g.goal_type.c_str());
            for (auto &l : g.locals)
                fprintf(out, "    %s%s : %s\n", l.is_linear ? "linear " : "", l.name.c_str(), l.type.c_str());
            for (auto &rq : g.requires_clauses) fprintf(out, "    requires %s\n", rq.c_str());
            for (auto &en : g.ensures_clauses) fprintf(out, "    ensures %s\n", en.c_str());
        }
    }
    return 0;
}

// Stage 49C (`CP-184b`): Mask-driven `goose query tables <file> [--table=<csv|all>] [--format=jsonl|slab]`
// Directly exposes `ComptimeDeclTables` (`EnsureDeclTables(..., todo)`) as streaming JSONL (for `gjq`/`gawk`)
// or compact BLAKE3-signed binary SoA slab (`GFTBLv1\0`, `<0.2 ms` load into `gfork_mem`).
int RunQueryTables(const Ast &ast, const Purity &purity, const string &table_csv,
                   bool has_table_opt, const string &fmt, FILE *out) {
    using namespace query_detail;
    struct TableSpec { const char *name; DeclTable dt; int words; };
    static const TableSpec kSpecs[] = {
        { "structs",        DT_STRUCT,       5 }, { "fields",         DT_FIELD,        9 },
        { "enums",          DT_ENUM,         2 }, { "variants",       DT_VARIANT,      4 },
        { "aliases",        DT_ALIAS,        4 }, { "globals",        DT_GLOBAL,       5 },
        { "fns",            DT_FN,           6 }, { "params",         DT_PARAM,        6 },
        { "rets",           DT_RET,          3 }, { "clauses",        DT_CLAUSE,       4 },
        { "notes",          DT_NOTE,         9 }, { "call_edges",     DT_CALL_EDGE,    6 },
        { "effects",        DT_EFFECT,       7 }, { "fn_locs",        DT_FN_LOC,       5 },
        { "body_nodes",     DT_BODY_NODE,    5 }, { "layouts",        DT_LAYOUT,       5 },
        { "field_layouts",  DT_FIELD_LAYOUT, 7 }, { "field_accesses", DT_FIELD_ACCESS, 7 },
        { "claims",         DT_CLAIM,        7 },
    };
    uint64_t todo = 0;
    string csv = has_table_opt ? table_csv : "fns,effects,call_edges";
    for (size_t pos = 0; pos < csv.size();) {
        size_t sep = csv.find(',', pos);
        string tok = csv.substr(pos, sep == string::npos ? string::npos : sep - pos);
        pos = (sep == string::npos) ? csv.size() : sep + 1;
        if (tok.empty()) continue;
        if (tok == "all") {
            for (auto &sp : kSpecs) todo |= (1ULL << sp.dt);
        } else {
            bool found = false;
            for (auto &sp : kSpecs) {
                if (tok == sp.name) { todo |= (1ULL << sp.dt); found = true; break; }
            }
            if (!found) {
                fprintf(stderr, "goose query tables: unknown --table name `%s`\n", tok.c_str());
                return 1;
            }
        }
    }
    if (todo == 0) {
        fprintf(stderr, "goose query tables: empty --table list\n");
        return 1;
    }

    ComptimeDecl decl;
    EnsureDeclTables(ast, decl, &purity, todo, false);
    const string &pool = decl.tab[DT_POOL];
    auto rd_i64 = [](const string &b, size_t wi) -> int64_t {
        uint64_t v = 0;
        for (int k = 0; k < 8; k++) v |= (uint64_t)(uint8_t)b[wi * 8 + k] << (k * 8);
        return (int64_t)v;
    };
    auto rd_str = [&](const string &b, size_t wi) -> string {
        int64_t off = rd_i64(b, wi), len = rd_i64(b, wi + 1);
        if (off < 0 || len < 0 || (uint64_t)off > pool.size() || (uint64_t)len > pool.size() - (uint64_t)off)
            return "";
        return pool.substr((size_t)off, (size_t)len);
    };

    if (fmt == "slab") {
        if (pool.size() > UINT32_MAX) {
            fprintf(stderr, "goose query tables: string pool exceeds 4 GiB slab limit\n");
            return 1;
        }
        size_t total_pay = 8 + pool.size();
        uint32_t ntab = 0;
        for (auto &sp : kSpecs) {
            if (!(todo & (1ULL << sp.dt))) continue;
            if (decl.tab[sp.dt].size() > UINT32_MAX) {
                fprintf(stderr, "goose query tables: table `%s` exceeds 4 GiB slab limit\n", sp.name);
                return 1;
            }
            total_pay += 5 + decl.tab[sp.dt].size();
            ntab++;
        }
        string pay;
        pay.reserve(total_pay);
        auto push_u32 = [&](uint32_t v) {
            for (int k = 0; k < 4; k++) pay += (char)((v >> (k * 8)) & 0xFFu);
        };
        push_u32((uint32_t)pool.size());
        pay.append(pool);
        push_u32(ntab);
        for (auto &sp : kSpecs) {
            if (!(todo & (1ULL << sp.dt))) continue;
            pay += (char)(uint8_t)sp.dt;
            push_u32((uint32_t)decl.tab[sp.dt].size());
            pay.append(decl.tab[sp.dt]);
        }
        uint8_t dig[32];
        Blake3 b3;
        b3.Update(pay);
        b3.Finalize(dig);
#ifdef _WIN32
        _setmode(_fileno(out), _O_BINARY);
#endif
        static const char kMagic[8] = { 'G','F','T','B','L','v','1','\0' };
        if (fwrite(kMagic, 1, 8, out) != 8 ||
            fwrite(dig, 1, 32, out) != 32 ||
            (!pay.empty() && fwrite(pay.data(), 1, pay.size(), out) != pay.size()) ||
            fflush(out) != 0) {
            fprintf(stderr, "goose query tables: failed to write binary slab\n");
            return 1;
        }
        return 0;
    }

    // Default `--format=jsonl`: one JSON object per row (pipes straight into `gjq` / `gawk`).
    for (auto &sp : kSpecs) {
        if (!(todo & (1ULL << sp.dt))) continue;
        const string &b = decl.tab[sp.dt];
        size_t stride = (size_t)sp.words * 8;
        if (stride == 0) continue;
        size_t nrows = b.size() / stride;
        for (size_t r = 0; r < nrows; r++) {
            size_t w = r * (size_t)sp.words;
            fprintf(out, "{\"table\":\"%s\"", sp.name);
            if (sp.dt == DT_FN) {
                fprintf(out, ",\"idx\":%zu,\"name\":%s,\"flags\":%lld,\"file\":%s,\"line\":%lld}\n",
                        r, JsonQ(rd_str(b, w)).c_str(), (long long)rd_i64(b, w + 2),
                        JsonQ(rd_str(b, w + 3)).c_str(), (long long)rd_i64(b, w + 5));
            } else if (sp.dt == DT_STRUCT) {
                fprintf(out, ",\"name\":%s,\"file\":%s,\"line\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str(), (long long)rd_i64(b, w + 4));
            } else if (sp.dt == DT_FIELD) {
                fprintf(out, ",\"owner\":%s,\"name\":%s,\"type\":%s,\"file\":%s,\"line\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str(),
                        JsonQ(rd_str(b, w + 4)).c_str(), JsonQ(rd_str(b, w + 6)).c_str(), (long long)rd_i64(b, w + 8));
            } else if (sp.dt == DT_ENUM) {
                fprintf(out, ",\"name\":%s}\n", JsonQ(rd_str(b, w)).c_str());
            } else if (sp.dt == DT_VARIANT) {
                fprintf(out, ",\"enum\":%s,\"name\":%s}\n", JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str());
            } else if (sp.dt == DT_ALIAS) {
                fprintf(out, ",\"name\":%s,\"target\":%s}\n", JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str());
            } else if (sp.dt == DT_GLOBAL) {
                fprintf(out, ",\"kind\":%lld,\"name\":%s,\"type\":%s}\n",
                        (long long)rd_i64(b, w), JsonQ(rd_str(b, w + 1)).c_str(), JsonQ(rd_str(b, w + 3)).c_str());
            } else if (sp.dt == DT_PARAM) {
                int64_t pf = rd_i64(b, w + 5);
                fprintf(out, ",\"fn_idx\":%lld,\"name\":%s,\"type\":%s,\"is_var\":%lld,\"is_distinct\":%lld}\n",
                        (long long)rd_i64(b, w), JsonQ(rd_str(b, w + 1)).c_str(),
                        JsonQ(rd_str(b, w + 3)).c_str(), (long long)(pf & 1), (long long)((pf >> 1) & 1));
            } else if (sp.dt == DT_RET) {
                fprintf(out, ",\"fn_idx\":%lld,\"type\":%s}\n", (long long)rd_i64(b, w), JsonQ(rd_str(b, w + 1)).c_str());
            } else if (sp.dt == DT_CLAUSE) {
                fprintf(out, ",\"owner_idx\":%lld,\"kind\":%lld,\"expr\":%s}\n",
                        (long long)rd_i64(b, w), (long long)rd_i64(b, w + 1), JsonQ(rd_str(b, w + 2)).c_str());
            } else if (sp.dt == DT_CALL_EDGE) {
                fprintf(out, ",\"caller\":%lld,\"callee\":%lld,\"file\":%s,\"line\":%lld,\"discarded\":%lld}\n",
                        (long long)rd_i64(b, w), (long long)rd_i64(b, w + 1),
                        JsonQ(rd_str(b, w + 2)).c_str(), (long long)rd_i64(b, w + 4), (long long)rd_i64(b, w + 5));
            } else if (sp.dt == DT_EFFECT) {
                fprintf(out, ",\"fn_idx\":%lld,\"kind\":%lld,\"desc\":%s,\"file\":%s,\"val\":%lld}\n",
                        (long long)rd_i64(b, w), (long long)rd_i64(b, w + 1),
                        JsonQ(rd_str(b, w + 2)).c_str(), JsonQ(rd_str(b, w + 4)).c_str(), (long long)rd_i64(b, w + 6));
            } else if (sp.dt == DT_FN_LOC) {
                fprintf(out, ",\"fn_idx\":%lld,\"file\":%s,\"line\":%lld,\"flags\":%lld}\n",
                        (long long)rd_i64(b, w), JsonQ(rd_str(b, w + 1)).c_str(),
                        (long long)rd_i64(b, w + 3), (long long)rd_i64(b, w + 4));
            } else if (sp.dt == DT_BODY_NODE) {
                fprintf(out, ",\"fn_idx\":%lld,\"kind\":%lld,\"target\":%s,\"line\":%lld}\n",
                        (long long)rd_i64(b, w), (long long)rd_i64(b, w + 1),
                        JsonQ(rd_str(b, w + 2)).c_str(), (long long)rd_i64(b, w + 4));
            } else if (sp.dt == DT_NOTE) {
                fprintf(out, ",\"owner\":%s,\"note\":%s,\"args\":%s,\"file\":%s,\"line\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str(),
                        JsonQ(rd_str(b, w + 4)).c_str(), JsonQ(rd_str(b, w + 6)).c_str(), (long long)rd_i64(b, w + 8));
            } else if (sp.dt == DT_FIELD_ACCESS) {
                fprintf(out, ",\"fn_idx\":%lld,\"owner\":%s,\"field\":%s,\"mask\":%lld,\"line\":%lld}\n",
                        (long long)rd_i64(b, w), JsonQ(rd_str(b, w + 1)).c_str(),
                        JsonQ(rd_str(b, w + 3)).c_str(), (long long)rd_i64(b, w + 5), (long long)rd_i64(b, w + 6));
            } else if (sp.dt == DT_LAYOUT) {
                fprintf(out, ",\"name\":%s,\"size\":%lld,\"align\":%lld,\"flags\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), (long long)rd_i64(b, w + 2),
                        (long long)rd_i64(b, w + 3), (long long)rd_i64(b, w + 4));
            } else if (sp.dt == DT_FIELD_LAYOUT) {
                fprintf(out, ",\"owner\":%s,\"field\":%s,\"offset\":%lld,\"size\":%lld,\"align\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), JsonQ(rd_str(b, w + 2)).c_str(),
                        (long long)rd_i64(b, w + 4), (long long)rd_i64(b, w + 5), (long long)rd_i64(b, w + 6));
            } else if (sp.dt == DT_CLAIM) {
                fprintf(out, ",\"fn\":%s,\"abort_mask\":%lld,\"kept_check_cnt\":%lld,\"would_hold\":%lld,\"distinct_mask\":%lld,\"simd_lowered\":%lld}\n",
                        JsonQ(rd_str(b, w)).c_str(), (long long)rd_i64(b, w + 2),
                        (long long)rd_i64(b, w + 3), (long long)rd_i64(b, w + 4),
                        (long long)rd_i64(b, w + 5), (long long)rd_i64(b, w + 6));
            }
        }
    }
    return 0;
}
