// Goose compiler — Z3 contract prover translation unit.
#include "tu_common.h"
#include "purity.h"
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
    auto anycontract = false;
    for (auto sp : ast.fnspecs)
        anycontract = anycontract ||
                      (sp->live && sp->body && ContractProver::HasContract(sp->body, cfg.z3bounds));
    if (!sess && !anycontract) return 0;
    if (!sess) {
        sess.reset(new Z3Session());
        sess->prover = make_unique<ContractProver>(ast, 2000000, cfg.report, cfg.msgs);
    }
    auto &prover = sess->prover;
    prover->bce = bce;
    prover->allbounds = cfg.z3bounds;
    prover->pure = &purity;
    if (cfg.mutate) prover->Mutate();
    prover->Run();
    if (cfg.stats && prover->total)
        fprintf(cfg.msgs, "contracts: %d check(s), %d proved by z3 (%d vacuously), %d not proved, "
                "%d unknown, %d function(s) over budget\n", prover->total, prover->proven,
                prover->vacuous, prover->refuted, prover->unknown, prover->overbudget);
    if (cfg.stats && prover->sitetotal)
        fprintf(cfg.msgs, "calls: %d of %d requires judged at a call that is not inlined proved\n",
                prover->siteproven, prover->sitetotal);
    if (cfg.stats && prover->ovftotal)
        fprintf(cfg.msgs, "overflow: %d of %d signed +, - and * the debug build checks proved free of overflow\n",
                prover->ovfproved, prover->ovftotal);
    if (cfg.stats && prover->idxtotal)
        fprintf(cfg.msgs, "z3 bounds: %d of %d index check(s) BCE kept proved\n",
                prover->idxproved, prover->idxtotal);
    if (cfg.stats && !prover->mutants.empty()) {
        auto killed = 0;
        for (auto &m : prover->mutants) killed += m.killed;
        fprintf(cfg.msgs, "mutants: %d made, %d killed, %d survived; %d of %d clause(s) no mutant breaks\n",
                (int)prover->mutants.size(), killed, (int)prover->mutants.size() - killed,
                prover->Unbroken(), (int)prover->breaks.size());
    }
    if (cfg.test) {
        if (auto fails = prover->VerifyAnnotations()) {
            fprintf(stderr, "contracts-test: %d annotation failure(s)\n", fails);
            return 1;
        }
        fprintf(cfg.msgs, "contracts-test: all annotations verified\n");
    }
    if (cfg.require_proved && prover->total > prover->proven) {
        fprintf(stderr, "contracts=prove: %d of %d contract check(s) could not be proved statically\n",
                prover->total - prover->proven, prover->total);
        return 1;
    }
    return 0;
#else
    (void)ast; (void)sess; (void)purity; (void)bce; (void)cfg;
    if (cfg.require_proved) {
        fprintf(stderr, "contracts=prove: built without Z3 support\n");
        return 1;
    }
    return 0;
#endif
}

}  // namespace goose
