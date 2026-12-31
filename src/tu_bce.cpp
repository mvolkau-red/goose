// Goose compiler — bounds-check elimination, loop-dependence & claims translation unit.
#include "tu_common.h"
#include "json.h"
#include "typecheck.h"
#include "bce.h"
#include "loopdep.h"
#include "bce_claims.h"
#include "claims.h"
#include "claims_since.h"

namespace goose {

struct BceSession {
    BCE bce;
    explicit BceSession(Ast &ast) : bce(ast) {}
};

void BceSessionDeleter::operator()(BceSession *p) const { delete p; }

map<FnSpec *, BceEffects> RunBceRefuteAll(Ast &ast, bool strict_no_extern_bce,
                                          bool skip_stdlib_internal) {
    return BCE::RefuteAll(ast, strict_no_extern_bce, skip_stdlib_internal);
}

BceSummary RunBcePass(Ast &ast, bool verify_annotations, bool collect_claims,
                      bool defer_checkfree, int opt_limit, int *opt_used,
                      bool strict_no_extern_bce,
                      const unordered_set<FnSpec *> *scope_specs,
                      bool explain, map<FnSpec *, BceEffects> *written,
                      BceSessionPtr *session_out, bool skip_run) {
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
    auto sess = BceSessionPtr(new BceSession(ast));
    auto &bce = sess->bce;
    bce.opt_limit = opt_limit;
    bce.opt_used = opt_used;
    bce.strict_no_extern_bce = strict_no_extern_bce;
    bce.explain = explain;
    if (written) bce.written = std::move(*written);
    if (collect_claims) bce.claims = &out.claims;
    if (!skip_run) {
        bce.RunAll();
        if (!bce.claimfails.empty() && !defer_checkfree && !bce.ClaimsNoAbort())
            throw bce.ClaimError();
        if (verify_annotations) out.annotation_fails = bce.VerifyAnnotations();
    }
    out.claims_no_abort = bce.ClaimsNoAbort();
    out.effects = bce.effects;
    out.nsites = bce.nsites;
    out.opaquesites = bce.opaquesites;
    out.lineout = bce.lineout;
    out.hotchecks = bce.hotchecks;
    out.hotnodes = bce.hotnodes;
    out.checkfreefails = bce.claimfails;
    for (auto &l : bce.loops) out.loops.push_back({ l.f, l.why });
    out.idxelided = bce.idxelided;
    out.idxtotal = bce.idxtotal;
    out.slelided = bce.slelided;
    out.sltotal = bce.sltotal;
    out.abelided = bce.abelided;
    out.abtotal = bce.abtotal;
    out.popelided = bce.popelided;
    out.assertelided = bce.assertelided;
    out.nochkelided = bce.nochkelided;
    if (session_out) *session_out = std::move(sess);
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
        d.where = f.node ? LocOf(f.node) : LocOf(f.line);
        d.message = f.msg;
        d.related = f.related;
        d.text = ast.DiagnosticText(d);
        if (!e.msg.empty()) e.msg += "\n";
        e.msg += d.text;
        e.diags.push_back(std::move(d));
    }
    if (!e.diags.empty()) throw e;
}

void BceRefuseAborts(BceSession *sess, const vector<AbortSite> &aborts, bool throw_on_fail) {
    if (!sess) return;
    sess->bce.RefuseAborts(aborts);
    // Filter out checkfree failures already discharged by Z3 (`f.nodes` all `nobc`).
    auto &cf = sess->bce.claimfails;
    cf.erase(std::remove_if(cf.begin(), cf.end(), [](const BceCheckfreeFail &f) {
        if (f.nodes.empty()) return false;
        for (auto n : f.nodes) if (!NodeNobcDischarged(n)) return false;
        return true;
    }), cf.end());
    if (throw_on_fail && !cf.empty()) throw sess->bce.ClaimError();
}

void BceEmitClaims(BceSession *sess, const vector<AbortSite> &aborts, int optlevel,
                   bool claims, bool claimsjson, FILE *claimsout,
                   const string &claimssince, const Json *earlier) {
    if (!sess) return;
    Claims report(sess->bce.ast, sess->bce, aborts);
    if (claims)
        fputs((claimsjson ? report.JsonText(optlevel) : report.Text()).c_str(), claimsout);
    if (!claimssince.empty() && earlier)
        fputs(ClaimsSince(report, *earlier, optlevel).Text().c_str(), claims ? stderr : claimsout);
}

Json LoadClaimsReport(const string &path) {
    return LoadClaims(path);
}

unordered_map<const SFunction *, ComptimeClaimInfo> CollectComptimeClaims(const Ast &cast_ast) {
    Ast &ast = const_cast<Ast &>(cast_ast);
    // At `#check` time (pre-Optimizer), `sp->live` is still false on all specs.
    // Temporarily mark body-bearing specs live so upstream `Claims` walks them cleanly.
    vector<pair<FnSpec *, bool>> saved_live;
    saved_live.reserve(ast.fnspecs.size());
    for (auto sp : ast.fnspecs) {
        if (!sp || !sp->body) continue;
        saved_live.push_back({ sp, sp->live });
        sp->live = true;
    }
    unordered_map<const SFunction *, ComptimeClaimInfo> out;
    BCE bce(ast);
    Claims report(ast, bce, {});
    for (auto &[sf, fn] : report.fns) {
        ComptimeClaimInfo ci;
        for (auto &[_, c] : fn.checks) if (!c.proven) ci.kept_checks++;
        if (sf->issimd) ci.simd_loops++;
        for (auto sp : fn.specs) {
            if (!sp || !sp->body) continue;
            function<void(Node *)> w = [&](Node *nd) {
                if (!nd) return;
                if (auto fl = Is<ForLoop>(nd); fl && (fl->par & PF_SIMD)) ci.simd_loops++;
                RunChildren(nd, w);
            };
            w(sp->body);
        }
        ci.abort_free = fn.aborts.empty() && fn.below.empty();
        ci.bounds_free = !fn.boundsbelow;
        out[sf] = ci;
    }
    for (auto &[sp, was] : saved_live) sp->live = was;
    return out;
}

}  // namespace goose
