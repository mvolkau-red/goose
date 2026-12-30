// Goose compiler — optimizer, par check & audit translation unit.
#include "tu_common.h"
#include "optimize.h"
#include "optimize_basecase.h"
#include "optimize_tre.h"
#include "optimize_loops.h"
#include "optimize_reassoc.h"
#include "par.h"
#include "purity.h"
#include "audit.h"

namespace goose {

void RunParCheck(Ast &ast) {
    ParCheck(ast).Run();
}

AuditSnapshot CaptureAuditSnapshot(Ast &ast) {
    AuditSnapshot snap;
    AuditCollect(ast, snap.found, &snap.reached_specs, &snap.call_parent);
    AuditCollectGlobals(ast, snap.global_snaps);
    return snap;
}

void RunAuditReport(Ast &ast, FILE *msgs, const string &format) {
    AuditReport(ast, msgs, format);
}

string RunAuditReportJson(Ast &ast) {
    return AuditReportJson(ast);
}

void RunAuditPolicy(Ast &ast, const string &policy_path, const Purity *purity,
                    const AuditSnapshot *snap) {
    AuditCheckPolicy(ast, policy_path, purity, snap);
}

OptStats RunOptimizer(Ast &ast, int optlevel, string *dumpspecs, bool fast,
                      int opt_limit, int *opt_used) {
    Optimizer opt(ast, optlevel, fast && !dumpspecs, opt_limit, opt_used);
    if (dumpspecs) opt.DumpSpecs(*dumpspecs);
    return { opt.inlined, opt.basecases, opt.folded, opt.propagated,
             opt.tailloops, opt.reassociated };
}

bool ComputeConstEffects(Ast &ast, ConstQuery *q, const unordered_set<FnSpec *> &active_specs,
                         bool &is_pure_out, uint32_t &mask_out, string &err_out) {
    Purity pu(ast);
    pu.quiet = true;
    pu.comptimeok = true;
    pu.skip_specs = active_specs;
    pu.Run();
    if (!active_specs.empty()) {
        vector<FnSpec *> roots;
        if (q->resolved_spec) roots.push_back(q->resolved_spec);
        else if (q->resolved_sf && !q->types.empty()) roots = pu.MatchEffectSpecs(q);
        else if (q->resolved_sf) {
            for (auto sp : q->resolved_sf->specs) if (sp && !sp->isfunval) roots.push_back(sp);
        }
        if (pu.ReachesAnySpec(roots, active_specs)) {
            err_out = cat("effects<", q->resolved_sf ? q->resolved_sf->qname : q->name,
                          ">(): cannot query a function that transitively calls a function currently being typechecked (cycle)");
            return false;
        }
    }
    FnSpec *blame_sp = nullptr;
    auto [ok, mask] = pu.EvalEffectQueryMask(q, is_pure_out, blame_sp, err_out);
    if (!ok) return false;
    mask_out = mask;
    return true;
}

}  // namespace goose
