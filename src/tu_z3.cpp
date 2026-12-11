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
    auto anycontract = ContractProver::HasAlgebraicNotes(ast) || !ast.gpu_reqs.empty();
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

}  // namespace goose
