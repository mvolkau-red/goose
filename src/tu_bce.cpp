// Goose compiler — bounds-check elimination translation unit.
#include "tu_common.h"
#include "bce.h"
#include "bce_claims.h"

namespace goose {

BceSummary RunBcePass(Ast &ast, bool verify_annotations, bool collect_claims,
                      bool defer_checkfree, int opt_limit, int *opt_used,
                      bool strict_no_extern_bce,
                      const unordered_set<FnSpec *> *scope_specs) {
    struct LiveScopeGuard {
        vector<FnSpec *> paused;
        LiveScopeGuard(Ast &a, const unordered_set<FnSpec *> *scope) {
            if (!scope) return;
            for (auto sp : a.fnspecs) {
                if (sp && sp->live && !scope->count(sp)) {
                    sp->live = false;
                    paused.push_back(sp);
                }
            }
        }
        ~LiveScopeGuard() {
            for (auto sp : paused) sp->live = true;
        }
    } scope_guard(ast, scope_specs);
    BceSummary out;
    BCE bce(ast);
    bce.opt_limit = opt_limit;
    bce.opt_used = opt_used;
    bce.strict_no_extern_bce = strict_no_extern_bce;
    if (collect_claims) bce.claims = &out.claims;
    bce.RunAll();
    if (!bce.checkfreefails.empty() && !defer_checkfree) throw bce.CheckfreeError();
    if (verify_annotations) out.annotation_fails = bce.VerifyAnnotations();
    out.effects = std::move(bce.effects);
    out.nsites = std::move(bce.nsites);
    out.opaquesites = std::move(bce.opaquesites);
    out.lineout = std::move(bce.lineout);
    out.hotchecks = std::move(bce.hotchecks);
    out.hotnodes = std::move(bce.hotnodes);
    out.checkfreefails = std::move(bce.checkfreefails);
    out.idxelided = bce.idxelided;
    out.idxtotal = bce.idxtotal;
    out.slelided = bce.slelided;
    out.sltotal = bce.sltotal;
    out.popelided = bce.popelided;
    out.assertelided = bce.assertelided;
    out.nochkelided = bce.nochkelided;
    return out;
}

static bool NodeNobcDischarged(const Node *n) {
    if (!n) return false;
    if (auto ix = Is<Index>(n)) return ix->nobc;
    if (auto se = Is<SliceExpr>(n)) return se->nobc;
    if (auto ac = Is<AsCast>(n)) return ac->nobc;
    if (auto cl = Is<Call>(n)) return cl->nobc;
    return false;
}

void ThrowUnresolvedCheckfree(Ast &ast, const BceSummary &bce) {
    CompileError e;
    for (auto &f : bce.checkfreefails) {
        bool all_proved = !f.nodes.empty();
        for (auto n : f.nodes)
            if (!NodeNobcDischarged(n)) { all_proved = false; break; }
        if (all_proved) continue;
        Diagnostic d;
        d.where = { f.line.fileidx, f.line.line, f.line.col, f.line.line, f.line.col };
        d.message = f.msg;
        d.text = ast.DiagnosticText(d);
        if (!e.msg.empty()) e.msg += "\n";
        e.msg += d.text;
        e.diags.push_back(std::move(d));
    }
    if (!e.diags.empty()) throw e;
}

}  // namespace goose
