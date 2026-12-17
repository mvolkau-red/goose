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
    AuditCollect(ast, snap.found, &snap.reached_specs);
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

OptStats RunOptimizer(Ast &ast, int optlevel, string *dumpspecs, bool fast) {
    Optimizer opt(ast, optlevel, fast && !dumpspecs);
    if (dumpspecs) opt.DumpSpecs(*dumpspecs);
    return { opt.inlined, opt.basecases, opt.folded, opt.propagated,
             opt.tailloops, opt.reassociated };
}

}  // namespace goose
