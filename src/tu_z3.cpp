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

Z3SessionPtr Z3SnapshotContracts(Ast &ast, Purity &purity, bool report, FILE *msgs) {
#ifdef GOOSE_Z3
    if (!ContractProver::AnyClauses(ast)) return nullptr;
    Z3SessionPtr sess(new Z3Session());
    sess->prover = make_unique<ContractProver>(ast, 2000000, report, msgs);
    sess->prover->pure = &purity;
    sess->prover->Snapshot();
    return sess;
#else
    (void)ast; (void)purity; (void)report; (void)msgs;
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
        function<void(Node *)> drop = [&](Node *n) {
            if (!n) return;
            if (auto ife = Is<IfExpr>(n); ife && ife->contract) {
                auto b = ast.New<BoolLit>(ife->cond->line, true);
                b->exprtype = ife->cond->exprtype;
                ife->cond = b;
            }
            n->Children(drop);
        };
        for (auto sp : ast.fnspecs)
            if (sp->live && sp->body) drop(sp->body);
        return 0;
    }
#ifdef GOOSE_Z3
    auto anycontract = ContractProver::HasAlgebraicNotes(ast) || !ast.gpu_reqs.empty() ||
                       ContractProver::HasSealedInvariants(ast);
    auto hotset = (cfg.z3bounds == 2 && bce) ? &bce->hotnodes : nullptr;
    for (auto sp : ast.fnspecs)
        anycontract = anycontract ||
                      (sp->live && sp->body &&
                       (Ast::IsGpuKernel(sp->sf) || ContractProver::HasContract(sp->body, cfg.z3bounds, hotset)));
    if (!sess && !anycontract && !cfg.verdict) return 0;
    if (!sess) {
        sess.reset(new Z3Session());
        sess->prover = make_unique<ContractProver>(ast, 2000000, cfg.report, cfg.msgs);
    }
    auto &prover = sess->prover;
    prover->bce = bce;
    prover->bounds_mode = cfg.z3bounds;
    prover->pure = &purity;
    if (cfg.mutate) prover->Mutate();
    prover->Run();
    return prover->FinishAndReport(bce, cfg);
#else
    (void)ast; (void)sess; (void)purity; (void)bce; (void)cfg;
    if (cfg.require_proved || cfg.verdict) {
        fprintf(stderr, "error: built without Z3 support\n");
        return 1;
    }
    return 0;
#endif
}

int Z3CheckChcFile(const char *path, unsigned rlimit, FILE *out) {
#ifdef GOOSE_Z3
    if (!path || !*path) {
        fprintf(stderr, "error: --tla-spacer requires a CHC/SMT2 file path\n");
        return 2;
    }
    auto cfg = Z3_mk_config();
    if (rlimit > 0) {
        auto rls = to_string(rlimit);
        Z3_set_param_value(cfg, "rlimit", rls.c_str());
    }
    auto ctx = Z3_mk_context(cfg);
    Z3_del_config(cfg);
    Z3_set_error_handler(ctx, [](Z3_context, Z3_error_code) {});
    auto fp = Z3_mk_fixedpoint(ctx);
    Z3_fixedpoint_inc_ref(ctx, fp);
    auto params = Z3_mk_params(ctx);
    Z3_params_inc_ref(ctx, params);
    Z3_params_set_symbol(ctx, params, Z3_mk_string_symbol(ctx, "engine"), Z3_mk_string_symbol(ctx, "spacer"));
    Z3_params_set_bool(ctx, params, Z3_mk_string_symbol(ctx, "spacer.global"), true);
    Z3_params_set_uint(ctx, params, Z3_mk_string_symbol(ctx, "timeout"), 5000);
    Z3_fixedpoint_set_params(ctx, fp, params);
    if (Z3_get_error_code(ctx) != Z3_OK) {
        fprintf(stderr, "spacer: param error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
    }
    auto queries = Z3_fixedpoint_from_file(ctx, fp, path);
    int exit_code = 2;
    if (Z3_get_error_code(ctx) != Z3_OK || !queries) {
        fprintf(stderr, "spacer: parse error: %s\n", Z3_get_error_msg(ctx, Z3_get_error_code(ctx)));
    } else {
        Z3_ast_vector_inc_ref(ctx, queries);
        unsigned n = Z3_ast_vector_size(ctx, queries);
        unsigned ok = 0, bad = 0, unk = 0;
        uint64_t mask = 0;
        for (unsigned i = 0; i < n; i++) {
            auto q = Z3_ast_vector_get(ctx, queries, i);
            auto r = Z3_fixedpoint_query(ctx, fp, q);
            if (r == Z3_L_FALSE) {
                ok++;
                if (i < 64) mask |= (1ull << i);
            } else if (r == Z3_L_TRUE) {
                bad++;
            } else {
                unk++;
                auto why = Z3_fixedpoint_get_reason_unknown(ctx, fp);
                if (why && *why) fprintf(stderr, "spacer: query %u unknown: %s\n", i, why);
            }
        }
        fprintf(out ? out : stdout, "spacer: safe=%u/%u mask=%llu unsafe=%u unknown=%u\n",
                ok, n, (unsigned long long)mask, bad, unk);
        exit_code = (n > 0 && ok == n) ? 0 : (bad > 0 ? 1 : 2);
        Z3_ast_vector_dec_ref(ctx, queries);
    }
    Z3_params_dec_ref(ctx, params);
    Z3_fixedpoint_dec_ref(ctx, fp);
    Z3_del_context(ctx);
    return exit_code;
#else
    (void)path; (void)rlimit; (void)out;
    fprintf(stderr, "error: built without Z3 support\n");
    return 2;
#endif
}

}  // namespace goose
