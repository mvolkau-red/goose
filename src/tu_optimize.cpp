// Goose compiler — optimizer, par check & audit translation unit.
#include "tu_common.h"
#include "optimize.h"
#include "optimize_basecase.h"
#include "optimize_tre.h"
#include "optimize_loops.h"
#include "optimize_reassoc.h"
#include "par.h"
#include "audit.h"

namespace goose {

void RunParCheck(Ast &ast) {
    ParCheck(ast).Run();
}

void RunAuditReport(Ast &ast, FILE *msgs, const string &format) {
    AuditReport(ast, msgs, format);
}

void RunAuditPolicy(Ast &ast, const string &policy_path) {
    AuditCheckPolicy(ast, policy_path);
}

OptStats RunOptimizer(Ast &ast, int optlevel, string *dumpspecs, bool fast) {
    Optimizer opt(ast, optlevel, fast && !dumpspecs);
    if (dumpspecs) opt.DumpSpecs(*dumpspecs);
    return { opt.inlined, opt.basecases, opt.folded, opt.propagated,
             opt.tailloops, opt.reassociated };
}

}  // namespace goose
