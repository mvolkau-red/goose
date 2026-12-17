// Goose compiler — bounds-check elimination translation unit.
#include "tu_common.h"
#include "bce.h"
#include "bce_claims.h"

namespace goose {

BceSummary RunBcePass(Ast &ast, bool verify_annotations, bool collect_claims) {
    BceSummary out;
    BCE bce(ast);
    if (collect_claims) bce.claims = &out.claims;
    bce.RunAll();
    if (!bce.checkfreefails.empty()) throw bce.CheckfreeError();
    if (verify_annotations) out.annotation_fails = bce.VerifyAnnotations();
    out.effects = std::move(bce.effects);
    out.nsites = std::move(bce.nsites);
    out.opaquesites = std::move(bce.opaquesites);
    out.lineout = std::move(bce.lineout);
    out.hotchecks = std::move(bce.hotchecks);
    out.hotnodes = std::move(bce.hotnodes);
    out.idxelided = bce.idxelided;
    out.idxtotal = bce.idxtotal;
    out.slelided = bce.slelided;
    out.sltotal = bce.sltotal;
    return out;
}

}  // namespace goose
