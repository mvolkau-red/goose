// Goose compiler — Z3 contract prover translation unit.
#include "tu_common.h"
#include "json.h"
#include "purity.h"
#include "gpu_emit.h"
#include "z3prove.h"

namespace goose {

struct Z3Session {
#ifdef GOOSE_Z3
    unique_ptr<ContractProver> prover;
#endif
};

void Z3SessionDeleter::operator()(Z3Session *p) const { delete p; }

Z3SessionPtr Z3SnapshotContracts(Ast &ast, Purity &purity, bool report, FILE *msgs, unsigned rlimit) {
#ifdef GOOSE_Z3
    if (!ContractProver::AnyClauses(ast)) return nullptr;
    Z3SessionPtr sess(new Z3Session());
    sess->prover = make_unique<ContractProver>(ast, rlimit ? rlimit : 2000000u, report, msgs);
    sess->prover->pure = &purity;
    sess->prover->Snapshot();
    return sess;
#else
    (void)ast; (void)purity; (void)report; (void)msgs; (void)rlimit;
    return nullptr;
#endif
}

int Z3VerifyContracts(Ast &ast, Z3SessionPtr &sess, Purity &purity, const BceSummary *bce,
                      const Z3RunConfig &cfg) {
    if (cfg.elide_all) {
        if (cfg.verdict) {
            fprintf(stderr, "error: --contracts=off cannot be combined with --verdict\n");
            return 1;
        }
        // Contracts were already stripped across `ast.fnspecs` and root trees before BCE (`src/main.cpp`).
        ast.SaveSpecBadges();
        return 0;
    }
#ifdef GOOSE_Z3
    auto anycontract = ContractProver::HasAlgebraicNotes(ast) || !ast.gpu_reqs.empty() ||
                       ContractProver::HasSealedInvariants(ast) ||
                       (bce && !bce->checkfreefails.empty());
    auto hotset = (cfg.z3bounds == 2 && bce) ? &bce->hotnodes : nullptr;
    for (auto sp : ast.fnspecs)
        anycontract = anycontract ||
                      (sp->live && sp->body &&
                       (Ast::IsGpuKernel(sp->sf) ||
                        (sp->sf && sp->sf->checkfree && !sp->sf->requires_.empty()) ||
                        ContractProver::HasContract(ast, sp->body, cfg.z3bounds, hotset)));
    if (!sess && !anycontract && !cfg.verdict) {
        ast.SaveSpecBadges();
        return 0;
    }
    if (!sess) {
        sess.reset(new Z3Session());
        sess->prover = make_unique<ContractProver>(ast, cfg.z3_rlimit ? cfg.z3_rlimit : 2000000u, cfg.report, cfg.msgs);
        sess->prover->pure = &purity;
        if (ContractProver::AnyClauses(ast)) sess->prover->Snapshot();
    }
    auto &prover = sess->prover;
    if (cfg.z3_rlimit > 0) prover->rlimit = cfg.z3_rlimit;
    prover->bce = bce;
    prover->bounds_mode = cfg.z3bounds;
    prover->pure = &purity;
    prover->spec_audit = (cfg.verdict_mode == "audit" || cfg.verdict_mode == "full");
    prover->collect_claims = (cfg.verdict_mode == "claims" || cfg.verdict_mode == "full");
    prover->z3_stats = cfg.z3_stats;
    prover->z3_quake = cfg.z3_quake;
    prover->dump_smt_dir = cfg.dump_smt_dir;
    prover->enable_fn_cache = !cfg.report && !cfg.test &&
                              !cfg.z3_stats && cfg.z3_quake == 0 && cfg.dump_smt_dir.empty();
    prover->require_proved = cfg.require_proved;
    prover->want_failures = cfg.verdict && cfg.verdict_format == "json";
    prover->fast_escalated_only = cfg.fast_escalated_only;
    prover->check_refute_user = cfg.check_refute_user;
    if (cfg.mutate) prover->Mutate();
    prover->Run();
    return prover->FinishAndReport(bce, cfg);
#else
    (void)sess; (void)purity; (void)bce; (void)cfg;
    if (cfg.require_proved || cfg.verdict) {
        fprintf(stderr, "error: built without Z3 support\n");
        return 1;
    }
    ast.SaveSpecBadges();
    return 0;
#endif
}

#ifdef GOOSE_Z3
// Stage 38A: Single shared Z3 unsat-core extractor (`core.minimize=true`, 0 ms when unused).
static bool Z3ExtractUnsatCore(Z3_context ctx, unsigned rlimit,
                               const vector<Z3_ast> &assertions,
                               vector<unsigned> &core_indices) {
    core_indices.clear();
    if (assertions.empty()) return false;
    auto s = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, s);
    auto p = Z3_mk_params(ctx);
    Z3_params_inc_ref(ctx, p);
    unsigned eff_rl = rlimit ? rlimit : 2000000u;
    Z3_params_set_uint(ctx, p, Z3_mk_string_symbol(ctx, "rlimit"), eff_rl);
    Z3_params_set_bool(ctx, p, Z3_mk_string_symbol(ctx, "core.minimize"), true);
    Z3_solver_set_params(ctx, s, p);
    auto bsort = Z3_mk_bool_sort(ctx);
    unordered_map<Z3_ast, unsigned> lit_to_idx;
    for (unsigned i = 0; i < assertions.size(); i++) {
        auto lit = Z3_mk_const(ctx, Z3_mk_string_symbol(ctx, cat("__uc_", i).c_str()), bsort);
        lit_to_idx[lit] = i;
        Z3_solver_assert_and_track(ctx, s, assertions[i], lit);
    }
    bool is_unsat = (Z3_solver_check(ctx, s) == Z3_L_FALSE);
    if (is_unsat) {
        auto core = Z3_solver_get_unsat_core(ctx, s);
        Z3_ast_vector_inc_ref(ctx, core);
        unsigned n = Z3_ast_vector_size(ctx, core);
        for (unsigned j = 0; j < n; j++) {
            auto a = Z3_ast_vector_get(ctx, core, j);
            if (auto it = lit_to_idx.find(a); it != lit_to_idx.end()) core_indices.push_back(it->second);
        }
        Z3_ast_vector_dec_ref(ctx, core);
        std::sort(core_indices.begin(), core_indices.end());
    }
    Z3_params_dec_ref(ctx, p);
    Z3_solver_dec_ref(ctx, s);
    return is_unsat;
}

static bool RunSpacerChc(const char *src_or_path, bool is_file, unsigned rlimit,
                         vector<Z3_lbool> &out_res, bool log_unknown) {
    out_res.clear();
    if (!ContractProver::EnsureZ3DllLoaded()) {
        fprintf(stderr, "error: Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose)\n");
        return false;
    }
    auto cfg = Z3_mk_config();
    if (!cfg) {
        fprintf(stderr, "error: Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose)\n");
        return false;
    }
    unsigned eff_rl = rlimit ? rlimit : 2000000u;
    Z3_set_param_value(cfg, "rlimit", to_string(eff_rl).c_str());
    auto ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    if (!ctx) {
        fprintf(stderr, "error: Z3 context creation failed\n");
        return false;
    }
    Z3_set_error_handler(ctx, [](Z3_context, Z3_error_code) {});
    auto fp = Z3_mk_fixedpoint(ctx);
    Z3_fixedpoint_inc_ref(ctx, fp);
    auto params = Z3_mk_params(ctx);
    Z3_params_inc_ref(ctx, params);
    Z3_params_set_symbol(ctx, params, Z3_mk_string_symbol(ctx, "engine"), Z3_mk_string_symbol(ctx, "spacer"));
    Z3_params_set_bool(ctx, params, Z3_mk_string_symbol(ctx, "spacer.global"), true);
    Z3_fixedpoint_set_params(ctx, fp, params);
    if (Z3_get_error_code(ctx) != Z3_OK) {
        fprintf(stderr, "spacer: param error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
    }
    auto queries = is_file ? Z3_fixedpoint_from_file(ctx, fp, src_or_path)
                           : Z3_fixedpoint_from_string(ctx, fp, src_or_path);
    bool ok_parse = false;
    if (queries) {
        Z3_ast_vector_inc_ref(ctx, queries);
        if (Z3_get_error_code(ctx) != Z3_OK) {
            fprintf(stderr, "spacer: parse error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
        } else {
            ok_parse = true;
            unsigned n = Z3_ast_vector_size(ctx, queries);
            out_res.reserve(n);
            for (unsigned i = 0; i < n; i++) {
                auto q = Z3_ast_vector_get(ctx, queries, i);
                auto r = Z3_fixedpoint_query(ctx, fp, q);
                if (r == Z3_L_UNDEF && log_unknown) {
                    auto why = Z3_fixedpoint_get_reason_unknown(ctx, fp);
                    if (why && *why) fprintf(stderr, "spacer: query %u unknown: %s\n", i, why);
                }
                out_res.push_back(r);
            }
        }
        Z3_ast_vector_dec_ref(ctx, queries);
    } else if (Z3_get_error_code(ctx) != Z3_OK) {
        fprintf(stderr, "spacer: parse error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
    }
    Z3_params_dec_ref(ctx, params);
    Z3_fixedpoint_dec_ref(ctx, fp);
    Z3_del_context(ctx);
    return ok_parse;
}
#endif

int Z3CheckChcFile(const char *path, unsigned rlimit, FILE *out) {
#ifdef GOOSE_Z3
    if (!path || !*path) {
        fprintf(stderr, "error: --tla-spacer requires a CHC/SMT2 file path\n");
        return 2;
    }
    vector<Z3_lbool> res;
    if (!RunSpacerChc(path, true, rlimit, res, true)) return 2;
    unsigned ok = 0, bad = 0, unk = 0;
    uint64_t mask = 0;
    for (unsigned i = 0; i < (unsigned)res.size(); i++) {
        if (res[i] == Z3_L_FALSE) {
            ok++;
            if (i < 63) mask |= (1ull << i);
        } else if (res[i] == Z3_L_TRUE) {
            bad++;
        } else {
            unk++;
        }
    }
    fprintf(out ? out : stdout, "spacer: safe=%u/%zu mask=%llu unsafe=%u unknown=%u\n",
            ok, res.size(), (unsigned long long)mask, bad, unk);
    return (!res.empty() && ok == res.size()) ? 0 : (bad > 0 ? 1 : 2);
#else
    (void)path; (void)rlimit; (void)out;
    fprintf(stderr, "error: built without Z3 support\n");
    return 2;
#endif
}

int Z3ProveTlaFile(const char *path, unsigned max_k, unsigned bmc_depth, unsigned rlimit,
                   const string &format, FILE *out) {
#ifdef GOOSE_Z3
    if (!path || !*path) {
        fprintf(stderr, "error: --tla-prove requires an SMT2 file path\n");
        return 2;
    }
    string src;
    if (!LoadFile(path, src)) {
        fprintf(stderr, "error: --tla-prove cannot read %s\n", path);
        return 2;
    }

    struct ProveVar { string name; string sort; };
    struct ProveInv { unsigned idx; string name; };
    vector<ProveVar> vars;
    vector<ProveInv> invs;
    string spec_name = path;

    auto valid_sym = [](const string &s) {
        if (s.empty()) return false;
        for (unsigned char c : s) {
            if (!(isalnum(c) || c == '_' || c == '.' || c == '-')) return false;
        }
        return true;
    };
    auto valid_sort = [](const string &s) {
        if (s.empty()) return false;
        int depth = 0;
        for (unsigned char c : s) {
            if (c == ';' || c == '\n' || c == '\r') return false;
            if (c == '(') depth++;
            else if (c == ')' && --depth < 0) return false;
        }
        return depth == 0;
    };
    {
        size_t pos = 0;
        while (pos < src.size()) {
            size_t nl = src.find('\n', pos);
            string line = src.substr(pos, nl == string::npos ? string::npos : nl - pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            pos = (nl == string::npos) ? src.size() : nl + 1;
            size_t nb = line.find_first_not_of(" \t");
            if (nb == string::npos) continue;
            if (line[nb] != ';') break;   // stop scanning metadata once SMT2 commands begin
            string cl = line.substr(nb);
            if (cl.rfind("; tla2goose-prove ", 0) == 0) {
                auto sp = cl.find("spec=");
                if (sp != string::npos) {
                    string s = cl.substr(sp + 5);
                    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
                    if (!s.empty()) spec_name = std::move(s);
                }
            } else if (cl.rfind("; var ", 0) == 0) {
                string rest = cl.substr(6);
                auto sp = rest.find(' ');
                if (sp != string::npos) {
                    string vn = rest.substr(0, sp);
                    string vs = rest.substr(sp + 1);
                    while (!vs.empty() && (vs.back() == ' ' || vs.back() == '\t')) vs.pop_back();
                    if (valid_sym(vn) && valid_sort(vs)) vars.push_back({std::move(vn), std::move(vs)});
                }
            } else if (cl.rfind("; inv ", 0) == 0) {
                string rest = cl.substr(6);
                auto sp = rest.find(' ');
                if (sp != string::npos) {
                    string idxs = rest.substr(0, sp);
                    string nm = rest.substr(sp + 1);
                    while (!nm.empty() && (nm.back() == ' ' || nm.back() == '\t')) nm.pop_back();
                    char *end = nullptr;
                    errno = 0;
                    unsigned long idx = strtoul(idxs.c_str(), &end, 10);
                    if (end && end != idxs.c_str() && *end == '\0' && errno != ERANGE && idx <= UINT_MAX && !nm.empty())
                        invs.push_back({(unsigned)idx, std::move(nm)});
                }
            }
        }
    }
    if (vars.empty() || invs.empty()) {
        fprintf(stderr, "error: --tla-prove file missing `; var` or `; inv` metadata headers\n");
        return 2;
    }
    if (max_k == 0) max_k = 1;

    // Single shared Z3_context for all Stage P1/P2 checks; per-solver deterministic rlimit via Z3_params.
    if (!ContractProver::EnsureZ3DllLoaded()) {
        fprintf(stderr, "error: Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose)\n");
        return 2;
    }
    auto cfg = Z3_mk_config();
    if (!cfg) {
        fprintf(stderr, "error: Z3 failed to initialize (ensure libz3.dll / libz3.so is on PATH or beside goose)\n");
        return 2;
    }
    auto ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    if (!ctx) {
        fprintf(stderr, "error: Z3 context creation failed\n");
        return 2;
    }
    Z3_set_error_handler(ctx, [](Z3_context, Z3_error_code) {});

    auto slv_params = Z3_mk_params(ctx);
    Z3_params_inc_ref(ctx, slv_params);
    unsigned eff_rl = rlimit ? rlimit : 2000000u;
    Z3_params_set_uint(ctx, slv_params, Z3_mk_string_symbol(ctx, "rlimit"), eff_rl);

    // Parse src ONCE into template ASTs: init_ast, next_ast, inv_asts[0..M-1], and exact Z3 sorts.
    string tmpl_smt = src + "\n";
    for (auto &v : vars) {
        tmpl_smt += "(declare-const __p_v_" + v.name + " " + v.sort + ")\n";
        tmpl_smt += "(declare-const __p_n_" + v.name + " " + v.sort + ")\n";
    }
    auto arg_list = [&](const string &pfx) {
        string s;
        for (auto &v : vars) s += " " + pfx + "_" + v.name;
        return s;
    };
    string pv_args = arg_list("__p_v");
    string pn_args = arg_list("__p_n");
    tmpl_smt += "(assert (__init" + pv_args + "))\n";
    tmpl_smt += "(assert (__next" + pv_args + pn_args + "))\n";
    for (auto &iv : invs) tmpl_smt += "(assert (__inv_" + to_string(iv.idx) + pv_args + "))\n";
    for (size_t j = 0; j < vars.size(); j++) {
        auto &v = vars[j];
        string js = to_string(j);
        tmpl_smt += "(declare-fun __pin_v_" + js + " (" + v.sort + ") Bool)\n";
        tmpl_smt += "(declare-fun __pin_n_" + js + " (" + v.sort + ") Bool)\n";
        tmpl_smt += "(assert (__pin_v_" + js + " __p_v_" + v.name + "))\n";
        tmpl_smt += "(assert (__pin_n_" + js + " __p_n_" + v.name + "))\n";
    }

    auto parsed = Z3_parse_smtlib2_string(ctx, tmpl_smt.c_str(), 0, nullptr, nullptr, 0, nullptr, nullptr);
    if (!parsed || Z3_get_error_code(ctx) != Z3_OK) {
        fprintf(stderr, "prove: smt parse error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
        if (parsed) { Z3_ast_vector_inc_ref(ctx, parsed); Z3_ast_vector_dec_ref(ctx, parsed); }
        Z3_params_dec_ref(ctx, slv_params);
        Z3_del_context(ctx);
        return 2;
    }
    Z3_ast_vector_inc_ref(ctx, parsed);
    const size_t nv = vars.size();
    const size_t ni = invs.size();
    if (Z3_ast_vector_size(ctx, parsed) != 2 + ni + 2 * nv) {
        fprintf(stderr, "prove: unexpected assertion count from SMT2 parse\n");
        Z3_ast_vector_dec_ref(ctx, parsed);
        Z3_params_dec_ref(ctx, slv_params);
        Z3_del_context(ctx);
        return 2;
    }
    Z3_ast init_ast = Z3_ast_vector_get(ctx, parsed, 0);
    Z3_ast next_ast = Z3_ast_vector_get(ctx, parsed, 1);
    vector<Z3_ast> inv_asts(ni);
    for (size_t i = 0; i < ni; i++) inv_asts[i] = Z3_ast_vector_get(ctx, parsed, (unsigned)(2 + i));
    vector<Z3_ast> tmpl_v(nv), tmpl_n(nv), tmpl_vn(2 * nv);
    vector<Z3_sort> var_sorts(nv);
    for (size_t j = 0; j < nv; j++) {
        auto pv_app = Z3_to_app(ctx, Z3_ast_vector_get(ctx, parsed, (unsigned)(2 + ni + 2 * j)));
        auto pn_app = Z3_to_app(ctx, Z3_ast_vector_get(ctx, parsed, (unsigned)(2 + ni + 2 * j + 1)));
        if (Z3_get_app_num_args(ctx, pv_app) != 1 || Z3_get_app_num_args(ctx, pn_app) != 1) {
            fprintf(stderr, "prove: internal error extracting template variables\n");
            Z3_ast_vector_dec_ref(ctx, parsed);
            Z3_params_dec_ref(ctx, slv_params);
            Z3_del_context(ctx);
            return 2;
        }
        tmpl_v[j] = Z3_get_app_arg(ctx, pv_app, 0);
        tmpl_n[j] = Z3_get_app_arg(ctx, pn_app, 0);
        tmpl_vn[j] = tmpl_v[j];
        tmpl_vn[nv + j] = tmpl_n[j];
        var_sorts[j] = Z3_get_sort(ctx, tmpl_v[j]);
    }

    // Lazily cached state constant vectors s_0, s_1, ...
    vector<vector<Z3_ast>> states;
    auto ensure_state = [&](unsigned d) -> const vector<Z3_ast> & {
        while (states.size() <= d) {
            unsigned idx = (unsigned)states.size();
            vector<Z3_ast> st(nv);
            for (size_t j = 0; j < nv; j++) {
                string nm = "s" + to_string(idx) + "_" + vars[j].name;
                st[j] = Z3_mk_const(ctx, Z3_mk_string_symbol(ctx, nm.c_str()), var_sorts[j]);
            }
            states.push_back(std::move(st));
        }
        return states[d];
    };
    auto inst1 = [&](Z3_ast a, unsigned d) -> Z3_ast {
        auto &st = ensure_state(d);
        return Z3_substitute(ctx, a, (unsigned)nv, tmpl_v.data(), st.data());
    };
    auto inst2 = [&](Z3_ast a, unsigned d0, unsigned d1) -> Z3_ast {
        ensure_state(std::max(d0, d1));
        auto &s0 = states[d0];
        auto &s1 = states[d1];
        vector<Z3_ast> to(2 * nv);
        for (size_t j = 0; j < nv; j++) { to[j] = s0[j]; to[nv + j] = s1[j]; }
        return Z3_substitute(ctx, a, (unsigned)(2 * nv), tmpl_vn.data(), to.data());
    };
    auto flatten_ws = [](string s) {
        string r;
        r.reserve(s.size());
        bool sp = false;
        for (unsigned char c : s) {
            if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
                if (!sp && !r.empty()) { r.push_back(' '); sp = true; }
            } else { r.push_back((char)c); sp = false; }
        }
        if (!r.empty() && r.back() == ' ') r.pop_back();
        return r;
    };
    auto eval_str = [&](Z3_model m, Z3_ast e) {
        Z3_ast v = nullptr;
        if (Z3_model_eval(ctx, m, e, true, &v) && v) return flatten_ws(Z3_ast_to_string(ctx, v));
        return string("*");
    };
    auto fmt_state = [&](Z3_model m, unsigned d) {
        auto &st = ensure_state(d);
        string s = "{";
        for (size_t j = 0; j < nv; j++) {
            if (j > 0) s += ", ";
            s += vars[j].name + "=" + eval_str(m, st[j]);
        }
        s += "}";
        return s;
    };
    auto fmt_trace = [&](Z3_model m, unsigned depth) {
        string tr;
        for (unsigned d = 0; d <= depth; d++) {
            if (d > 0) tr += " -> ";
            tr += "S" + to_string(d) + fmt_state(m, d);
        }
        return tr;
    };
    auto is_scalar_sort = [](const string &s) { return s == "Int" || s == "Bool"; };

    enum class InvStatus { UNKNOWN, PROVED, BUG };
    struct InvResult {
        unsigned idx;
        string name;
        InvStatus status = InvStatus::UNKNOWN;
        string method = "none";
        string detail;
        int base_ok_depth = -1;
        bool base_failed = false;
        bool has_cti = false;
        bool cti_unreachable_bmc = false;
        bool cti_checked_all_bmc = true;
        string cti_diff;
        vector<Z3_ast> cti_s0_vals;   // nullptr for non-scalar / don't-care vars
        bool tautology = false;
        string subsumed_by;
    };
    vector<InvResult> results(ni);
    for (size_t i = 0; i < ni; i++) { results[i].idx = invs[i].idx; results[i].name = invs[i].name; }

    auto bmc_slv = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, bmc_slv);
    Z3_solver_set_params(ctx, bmc_slv, slv_params);
    Z3_solver_assert(ctx, bmc_slv, inst1(init_ast, 0));
    unsigned bmc_loaded = 0;

    auto step_slv = Z3_mk_solver(ctx);
    Z3_solver_inc_ref(ctx, step_slv);
    Z3_solver_set_params(ctx, step_slv, slv_params);

    auto advance_bmc_to = [&](unsigned d) {
        while (bmc_loaded < d) {
            Z3_solver_assert(ctx, bmc_slv, inst2(next_ast, bmc_loaded, bmc_loaded + 1));
            bmc_loaded++;
        }
    };
    // `54A-Z3-DBC-CHECK-DEEP`: Conjunctive VC Split bridge for `--tla-prove` (`Z3_L_UNDEF` fallback only;
    // 0% overhead on fast path, sound by `(P => A /\ B) <=> (P => A) /\ (P => B)`).
    auto check_goal_split = [&](Z3_solver slv, Z3_ast goal, Z3_model *model_out) -> Z3_lbool {
        if (model_out) *model_out = nullptr;
        Z3_solver_push(ctx, slv);
        Z3_solver_assert(ctx, slv, Z3_mk_not(ctx, goal));
        auto cr = Z3_solver_check(ctx, slv);
        if (cr == Z3_L_TRUE && model_out) {
            auto m = Z3_solver_get_model(ctx, slv);
            if (m) { Z3_model_inc_ref(ctx, m); *model_out = m; }
        }
        Z3_solver_pop(ctx, slv, 1);
        if (cr != Z3_L_UNDEF) return cr;
        vector<Z3_ast> conjs;
        ContractProver::FlattenAndAst(ctx, goal, conjs);
        if (conjs.size() < 2) return Z3_L_UNDEF;
        bool any_undef = false;
        for (auto cj : conjs) {
            Z3_solver_push(ctx, slv);
            Z3_solver_assert(ctx, slv, Z3_mk_not(ctx, cj));
            auto cjr = Z3_solver_check(ctx, slv);
            if (cjr == Z3_L_TRUE) {
                if (model_out) {
                    auto m = Z3_solver_get_model(ctx, slv);
                    if (m) { Z3_model_inc_ref(ctx, m); *model_out = m; }
                }
                Z3_solver_pop(ctx, slv, 1);
                return Z3_L_TRUE;
            }
            Z3_solver_pop(ctx, slv, 1);
            if (cjr != Z3_L_FALSE) any_undef = true;
        }
        return any_undef ? Z3_L_UNDEF : Z3_L_FALSE;
    };
    auto check_base_at = [&](unsigned d) {
        for (size_t i = 0; i < ni; i++) {
            auto &r = results[i];
            if (r.status != InvStatus::UNKNOWN || r.base_failed) continue;
            if (r.base_ok_depth >= (int)d) continue;
            Z3_model m = nullptr;
            auto cr = check_goal_split(bmc_slv, inst1(inv_asts[i], d), &m);
            if (cr == Z3_L_TRUE) {
                string det;
                if (m) {
                    det = (d == 0) ? ("initial state violates " + r.name + ": " + fmt_state(m, 0))
                                   : ("real bug trace: " + fmt_trace(m, d));
                    Z3_model_dec_ref(ctx, m);
                }
                r.status = InvStatus::BUG;
                r.method = "BMC(depth=" + to_string(d) + ")";
                r.detail = std::move(det);
            } else if (cr == Z3_L_FALSE) {
                r.base_ok_depth = (int)d;
            } else {
                r.base_failed = true;
            }
        }
    };

    // Stage P1: Incremental base checks (0..k-1) + Sound Houdini mutual k-induction (k = 1..max_k)
    for (unsigned k = 1; k <= max_k; k++) {
        advance_bmc_to(k - 1);
        check_base_at(k - 1);

        vector<size_t> active;
        for (size_t i = 0; i < ni; i++) {
            if (results[i].status == InvStatus::UNKNOWN && !results[i].base_failed &&
                results[i].base_ok_depth >= (int)(k - 1))
                active.push_back(i);
        }
        if (active.empty()) break;

        // At k == 1, check each invariant individually first (with already-proved invariants)
        // so unproved/contradictory siblings never mask a real CTI.
        bool k1_proved = false;
        if (k == 1) {
            vector<size_t> rem;
            for (size_t i : active) {
                Z3_solver_reset(ctx, step_slv);
                Z3_solver_set_params(ctx, step_slv, slv_params);
                for (size_t p = 0; p < ni; p++) {
                    if (results[p].status == InvStatus::PROVED)
                        Z3_solver_assert(ctx, step_slv, inst1(inv_asts[p], 0));
                }
                Z3_solver_assert(ctx, step_slv, inst1(inv_asts[i], 0));
                Z3_solver_assert(ctx, step_slv, inst2(next_ast, 0, 1));
                Z3_model m = nullptr;
                auto cr = check_goal_split(step_slv, inst1(inv_asts[i], 1), &m);
                if (cr == Z3_L_FALSE) {
                    results[i].status = InvStatus::PROVED;
                    results[i].method = "1-induction";
                    results[i].detail = "inductive invariant proved for all reachable states";
                    k1_proved = true;
                } else {
                    if (cr == Z3_L_TRUE && m) {
                        results[i].has_cti = true;
                        results[i].cti_s0_vals.assign(nv, nullptr);
                        string diff;
                        ensure_state(1);
                        auto &s0 = states[0];
                        auto &s1 = states[1];
                        for (size_t j = 0; j < nv; j++) {
                            string v0 = eval_str(m, s0[j]);
                            string v1 = eval_str(m, s1[j]);
                            if (is_scalar_sort(vars[j].sort)) {
                                Z3_ast ev = nullptr;
                                if (Z3_model_eval(ctx, m, s0[j], true, &ev) && ev) results[i].cti_s0_vals[j] = ev;
                            }
                            if (j > 0) diff += ", ";
                            if (v0 == v1) diff += vars[j].name + "=" + v0;
                            else diff += vars[j].name + ": " + v0 + " -> " + v1;
                        }
                        results[i].cti_diff = std::move(diff);
                        Z3_model_dec_ref(ctx, m);
                    } else if (m) {
                        Z3_model_dec_ref(ctx, m);
                    }
                    rem.push_back(i);
                }
            }
            active = std::move(rem);
        }

        // Sound Houdini simultaneous mutual k-induction fixed point:
        // Only mark `active` PROVED once every member holds assuming ONLY `proved /\ active`.
        while (!active.empty() && (k > 1 || active.size() > 1 || k1_proved)) {
            Z3_solver_reset(ctx, step_slv);
            Z3_solver_set_params(ctx, step_slv, slv_params);
            for (unsigned d = 0; d < k; d++) {
                Z3_solver_assert(ctx, step_slv, inst2(next_ast, d, d + 1));
                for (size_t p = 0; p < ni; p++) {
                    if (results[p].status == InvStatus::PROVED)
                        Z3_solver_assert(ctx, step_slv, inst1(inv_asts[p], d));
                }
                for (size_t a : active) Z3_solver_assert(ctx, step_slv, inst1(inv_asts[a], d));
            }
            vector<size_t> next_active;
            for (size_t a : active) {
                auto cr = check_goal_split(step_slv, inst1(inv_asts[a], k), nullptr);
                if (cr == Z3_L_FALSE) next_active.push_back(a);
            }
            if (next_active.size() == active.size()) {
                string meth = (k == 1) ? "1-induction(mutual)" : ("k-induction(k=" + to_string(k) + ")");
                for (size_t a : active) {
                    results[a].status = InvStatus::PROVED;
                    results[a].method = meth;
                    results[a].detail = "inductive invariant proved for all reachable states";
                }
                break;
            }
            active = std::move(next_active);
        }
    }

    // Stage P2: Incremental SMT BMC reachability triage up to bmc_depth
    bool any_unk = false;
    for (auto &r : results) if (r.status == InvStatus::UNKNOWN) any_unk = true;
    if (any_unk && bmc_depth > 0) {
        // Direct invariant violation BMC from max_k..bmc_depth on the existing incremental bmc_slv
        check_base_at(bmc_loaded);
        for (unsigned d = bmc_loaded + 1; d <= bmc_depth; d++) {
            bool need = false;
            for (auto &r : results)
                if (r.status == InvStatus::UNKNOWN && !r.base_failed) need = true;
            if (!need) break;
            advance_bmc_to(d);
            check_base_at(d);
        }
        // Check CTI reachability across 0..bmc_depth using a fresh incremental CTI solver
        // (checking depth d BEFORE asserting Next(d, d+1) so deadlocks never hide reachable CTIs).
        vector<size_t> cti_idx;
        for (size_t i = 0; i < ni; i++) {
            if (results[i].status != InvStatus::UNKNOWN || !results[i].has_cti) continue;
            bool has_sc = false;
            for (auto a : results[i].cti_s0_vals) if (a) { has_sc = true; break; }
            if (has_sc) cti_idx.push_back(i);
        }
        if (!cti_idx.empty()) {
            auto cti_slv = Z3_mk_solver(ctx);
            Z3_solver_inc_ref(ctx, cti_slv);
            Z3_solver_set_params(ctx, cti_slv, slv_params);
            Z3_solver_assert(ctx, cti_slv, inst1(init_ast, 0));
            for (unsigned d = 0; d <= bmc_depth; d++) {
                if (d > 0) Z3_solver_assert(ctx, cti_slv, inst2(next_ast, d - 1, d));
                auto &sd = ensure_state(d);
                for (size_t i : cti_idx) {
                    if (!results[i].cti_checked_all_bmc) continue;
                    Z3_solver_push(ctx, cti_slv);
                    for (size_t j = 0; j < nv; j++) {
                        if (results[i].cti_s0_vals[j])
                            Z3_solver_assert(ctx, cti_slv, Z3_mk_eq(ctx, sd[j], results[i].cti_s0_vals[j]));
                    }
                    auto rc = Z3_solver_check(ctx, cti_slv);
                    Z3_solver_pop(ctx, cti_slv, 1);
                    if (rc != Z3_L_FALSE) results[i].cti_checked_all_bmc = false;
                }
            }
            for (size_t i : cti_idx)
                if (results[i].cti_checked_all_bmc) results[i].cti_unreachable_bmc = true;
            Z3_solver_dec_ref(ctx, cti_slv);
        }
    }

    // Stage 38A: Unbounded Z3 spec-audit on Init (unsat-core) + Invariants (tautology & TypeOK/pairwise subsumption).
    vector<unsigned> init_unsat_core;
    {
        auto audit_slv = Z3_mk_solver(ctx);
        Z3_solver_inc_ref(ctx, audit_slv);
        Z3_solver_set_params(ctx, audit_slv, slv_params);
        Z3_ast init0 = inst1(init_ast, 0);
        Z3_solver_push(ctx, audit_slv);
        Z3_solver_assert(ctx, audit_slv, init0);
        if (Z3_solver_check(ctx, audit_slv) == Z3_L_FALSE) {
            vector<Z3_ast> conjs;
            ContractProver::FlattenAndAst(ctx, init0, conjs);
            if (conjs.empty()) conjs.push_back(init0);
            Z3ExtractUnsatCore(ctx, rlimit, conjs, init_unsat_core);
        }
        Z3_solver_pop(ctx, audit_slv, 1);

        vector<Z3_ast> inv0(ni);
        vector<bool> inv_sat(ni, false);
        for (size_t i = 0; i < ni; i++) inv0[i] = inst1(inv_asts[i], 0);
        for (size_t i = 0; i < ni; i++) {
            Z3_solver_push(ctx, audit_slv);
            Z3_solver_assert(ctx, audit_slv, Z3_mk_not(ctx, inv0[i]));
            if (Z3_solver_check(ctx, audit_slv) == Z3_L_FALSE) results[i].tautology = true;
            Z3_solver_pop(ctx, audit_slv, 1);
            if (!results[i].tautology) {
                Z3_solver_push(ctx, audit_slv);
                Z3_solver_assert(ctx, audit_slv, inv0[i]);
                if (Z3_solver_check(ctx, audit_slv) == Z3_L_TRUE) inv_sat[i] = true;
                Z3_solver_pop(ctx, audit_slv, 1);
            }
        }
        // Check TypeOK subsumption first, then pairwise subsumption (capped at ni <= 16 for O(1) latency).
        // Skip unsatisfiable invariants (`!inv_sat[j]`) so a broken invariant cannot falsely subsume valid ones.
        size_t typeok_idx = ni;
        for (size_t j = 0; j < ni; j++)
            if (invs[j].name == "TypeOK") { typeok_idx = j; break; }
        for (size_t i = 0; i < ni; i++) {
            if (results[i].tautology) continue;
            auto check_sub = [&](size_t j) -> bool {
                if (j == i || j >= ni || results[j].tautology || !inv_sat[j] || !results[j].subsumed_by.empty()) return false;
                Z3_solver_push(ctx, audit_slv);
                Z3_solver_assert(ctx, audit_slv, inv0[j]);
                Z3_solver_assert(ctx, audit_slv, Z3_mk_not(ctx, inv0[i]));
                bool sub = (Z3_solver_check(ctx, audit_slv) == Z3_L_FALSE);
                Z3_solver_pop(ctx, audit_slv, 1);
                if (sub) { results[i].subsumed_by = invs[j].name; return true; }
                return false;
            };
            if (typeok_idx < ni && check_sub(typeok_idx)) continue;
            if (ni <= 16) {
                for (size_t j = 0; j < ni; j++)
                    if (j != typeok_idx && check_sub(j)) break;
            }
            // CP-168b: Full-conjunction subsumption (detects `I_1 /\ I_2 => I_i` missed by pairwise checks).
            if (results[i].subsumed_by.empty() && ni >= 3 && ni <= 16) {
                vector<Z3_ast> others;
                vector<size_t> oidx;
                for (size_t j = 0; j < ni; j++) {
                    if (j == i || results[j].tautology || !inv_sat[j] || !results[j].subsumed_by.empty()) continue;
                    others.push_back(inv0[j]);
                    oidx.push_back(j);
                }
                if (others.size() >= 2) {
                    Z3_solver_push(ctx, audit_slv);
                    for (auto a : others) Z3_solver_assert(ctx, audit_slv, a);
                    bool conj_sat = (Z3_solver_check(ctx, audit_slv) == Z3_L_TRUE);
                    if (conj_sat) {
                        Z3_solver_assert(ctx, audit_slv, Z3_mk_not(ctx, inv0[i]));
                        if (Z3_solver_check(ctx, audit_slv) == Z3_L_FALSE) {
                            vector<Z3_ast> core_in = others;
                            core_in.push_back(Z3_mk_not(ctx, inv0[i]));
                            vector<unsigned> core_ids;
                            Z3ExtractUnsatCore(ctx, rlimit, core_in, core_ids);
                            string label;
                            for (unsigned cid : core_ids) {
                                if ((size_t)cid < oidx.size()) {
                                    if (!label.empty()) label += "&";
                                    label += invs[oidx[(size_t)cid]].name;
                                }
                            }
                            if (label.empty()) label = "conjunction";
                            results[i].subsumed_by = std::move(label);
                        }
                    }
                    Z3_solver_pop(ctx, audit_slv, 1);
                }
            }
        }
        Z3_solver_dec_ref(ctx, audit_slv);
    }

    Z3_solver_dec_ref(ctx, step_slv);
    Z3_solver_dec_ref(ctx, bmc_slv);
    Z3_ast_vector_dec_ref(ctx, parsed);
    Z3_params_dec_ref(ctx, slv_params);
    Z3_del_context(ctx);

    // Stage P3: One shared Z3 Spacer CHC run across all still-undecided invariants
    vector<size_t> spacer_idx;
    for (size_t i = 0; i < ni; i++)
        if (results[i].status == InvStatus::UNKNOWN) spacer_idx.push_back(i);
    if (!spacer_idx.empty()) {
        string chc = src + "\n(declare-rel __chc_inv (";
        for (size_t j = 0; j < nv; j++) {
            if (j > 0) chc += " ";
            chc += vars[j].sort;
        }
        chc += "))\n";
        for (size_t i : spacer_idx) chc += "(declare-rel __chc_bad_" + to_string(results[i].idx) + " ())\n";
        for (auto &v : vars) {
            chc += "(declare-var v_" + v.name + " " + v.sort + ")\n";
            chc += "(declare-var next_" + v.name + " " + v.sort + ")\n";
        }
        string vargs = arg_list("v");
        string nargs = arg_list("next");
        chc += "(rule (=> (__init" + vargs + ") (__chc_inv" + vargs + ")))\n";
        chc += "(rule (=> (and (__chc_inv" + vargs + ") (__next" + vargs + nargs + ")) (__chc_inv" + nargs + ")))\n";
        for (size_t i : spacer_idx) {
            string is = to_string(results[i].idx);
            chc += "(rule (=> (and (__chc_inv" + vargs + ") (not (__inv_" + is + vargs + "))) __chc_bad_" + is + "))\n";
            chc += "(query __chc_bad_" + is + ")\n";
        }
        vector<Z3_lbool> sres;
        if (RunSpacerChc(chc.c_str(), false, rlimit, sres, false) && sres.size() == spacer_idx.size()) {
            for (size_t qi = 0; qi < spacer_idx.size(); qi++) {
                auto &r = results[spacer_idx[qi]];
                if (sres[qi] == Z3_L_FALSE) {
                    r.status = InvStatus::PROVED;
                    r.method = "Spacer-CHC";
                    r.detail = "synthesized inductive invariant proved for all reachable states";
                } else if (sres[qi] == Z3_L_TRUE) {
                    r.status = InvStatus::BUG;
                    r.method = "Spacer-CHC";
                    r.detail = "Spacer found reachable counterexample violating " + r.name;
                }
            }
        }
    }

    unsigned ok = 0, bad = 0, unk = 0;
    uint64_t mask = 0;
    for (auto &r : results) {
        if (r.status == InvStatus::UNKNOWN) {
            if (r.has_cti) {
                r.method = r.cti_unreachable_bmc ? ("CTI-unreachable-BMC(" + to_string(bmc_depth) + ")") : "CTI";
                r.detail = (r.cti_unreachable_bmc
                            ? ("UNREACHABLE CTI (up to depth " + to_string(bmc_depth) + "); strengthen invariant to exclude: ")
                            : "CTI transition: ") + r.cti_diff;
            } else {
                r.detail = "solver returned unknown within rlimit";
            }
            unk++;
        } else if (r.status == InvStatus::PROVED) {
            ok++;
            if (r.idx < 63) mask |= (1ull << r.idx);
        } else {
            bad++;
        }
    }

    auto desc_of = [](const InvResult &r, const char *&st, const char *&rule, const char *&lvl) {
        if (r.status == InvStatus::PROVED) { st = "PROVED"; rule = "tla/prove/proved"; lvl = "note"; }
        else if (r.status == InvStatus::BUG) { st = "BUG"; rule = "tla/prove/bug"; lvl = "error"; }
        else { st = "UNKNOWN"; rule = r.has_cti ? "tla/prove/cti" : "tla/prove/unknown"; lvl = "warning"; }
    };
    FILE *dst = out ? out : stdout;
    string spec_q = JsonQ(spec_name);
    bool pass = (ok == results.size() && bad == 0 && unk == 0);
    if (format == "json") {
        fprintf(dst, "{\"verdict\":\"%s\",\"tool\":\"tla-prove\",\"spec\":%s,\"z3_unbounded\":true,"
                     "\"proved\":%u,\"total\":%zu,\"unsafe\":%u,\"unknown\":%u,\"mask\":%llu,"
                     "\"init_unsat_core\":[",
                pass ? "PASS" : "FAIL", spec_q.c_str(),
                ok, results.size(), bad, unk, (unsigned long long)mask);
        for (size_t i = 0; i < init_unsat_core.size(); i++)
            fprintf(dst, "%s%u", i == 0 ? "" : ",", init_unsat_core[i]);
        fprintf(dst, "],\"tautologies\":[");
        bool tf = true;
        for (auto &r : results) {
            if (!r.tautology) continue;
            fprintf(dst, "%s%s", tf ? "" : ",", JsonQ(r.name).c_str());
            tf = false;
        }
        fprintf(dst, "],\"subsumed\":[");
        bool sf = true;
        for (auto &r : results) {
            if (r.subsumed_by.empty()) continue;
            fprintf(dst, "%s{\"inv\":%s,\"by\":%s}", sf ? "" : ",", JsonQ(r.name).c_str(), JsonQ(r.subsumed_by).c_str());
            sf = false;
        }
        fprintf(dst, "],\"items\":[");
        for (size_t i = 0; i < results.size(); i++) {
            const char *st, *rule, *lvl;
            desc_of(results[i], st, rule, lvl);
            string msg = results[i].name + " [" + results[i].method + "]: " + results[i].detail;
            fprintf(dst, "%s{\"rule\":%s,\"level\":%s,\"file\":%s,\"line\":1,\"col\":1,\"message\":%s}",
                    i == 0 ? "" : ",", JsonQ(rule).c_str(), JsonQ(lvl).c_str(),
                    spec_q.c_str(), JsonQ(msg).c_str());
        }
        fprintf(dst, "]}\n");
    } else if (format == "sarif") {
        fprintf(dst, "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\","
                     "\"runs\":[{\"tool\":{\"driver\":{\"name\":\"tla-prove\",\"informationUri\":\"https://github.com/mvolkau-red/goose\","
                     "\"rules\":[{\"id\":\"tla/prove/proved\"},{\"id\":\"tla/prove/bug\"},{\"id\":\"tla/prove/cti\"},{\"id\":\"tla/prove/unknown\"}]}},"
                     "\"properties\":{\"verdict\":\"%s\",\"proved\":%u,\"total\":%zu,\"unsafe\":%u,\"unknown\":%u},\"results\":[",
                pass ? "PASS" : "FAIL", ok, results.size(), bad, unk);
        for (size_t i = 0; i < results.size(); i++) {
            const char *st, *rule, *lvl;
            desc_of(results[i], st, rule, lvl);
            string msg = results[i].name + " [" + results[i].method + "]: " + results[i].detail;
            fprintf(dst, "%s{\"ruleId\":%s,\"level\":%s,\"message\":{\"text\":%s},"
                         "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":%s},"
                         "\"region\":{\"startLine\":1,\"startColumn\":1}}}]}",
                    i == 0 ? "" : ",", JsonQ(rule).c_str(), JsonQ(lvl).c_str(),
                    JsonQ(msg).c_str(), spec_q.c_str());
        }
        fprintf(dst, "]}]}\n");
    } else {
        for (auto &r : results) {
            const char *st, *rule, *lvl;
            desc_of(r, st, rule, lvl);
            fprintf(dst, "  %s: %s (%s) -- %s\n", r.name.c_str(), st, r.method.c_str(), r.detail.c_str());
        }
        fprintf(dst, "prove: safe=%u/%zu mask=%llu unsafe=%u unknown=%u\n",
                ok, results.size(), (unsigned long long)mask, bad, unk);
    }
    return pass ? 0 : (bad > 0 ? 1 : 2);
#else
    (void)path; (void)max_k; (void)bmc_depth; (void)rlimit; (void)format; (void)out;
    fprintf(stderr, "error: built without Z3 support\n");
    return 2;
#endif
}

bool Z3EnsureDllLoaded() {
#ifdef GOOSE_Z3
    return ContractProver::EnsureZ3DllLoaded();
#else
    return false;
#endif
}

}  // namespace goose
