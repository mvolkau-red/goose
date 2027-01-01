// Goose compiler — typechecker core/types & expansion translation unit.
#include "tu_common.h"
#include "typecheck.h"
#include "typecheck_types.h"
#include "typecheck_expansion.h"

namespace goose {

void TypeCheckProgram(Ast &ast, bool library, bool nomain, bool skip_unreached) {
    TypeCheck tc(ast, library, nomain, skip_unreached);
}

Ast &TypeCheckProgram(unique_ptr<Ast> &tree, bool library, bool nomain,
                      const function<void()> &reindex) {
    TypeCheck::GlobalViews views;
    for (;;) {
        auto count = views.size();
        vector<Diagnostic> diags;
        try {
            TypeCheck::Saved<decltype(tree->sink)> sink(tree->sink,
                [&](const Diagnostic &d) { diags.push_back(d); });
            TypeCheck tc(*tree, library, nomain, views);
        } catch (const CompileError &) {
            for (auto &d : diags) tree->Emit(d);
            throw;
        }
        if (views.size() == count || !tree->errors.empty()) {
            for (auto &d : diags) tree->Emit(d);
            return *tree;
        }
        tree = ReparseForViews(*tree);
        if (reindex) reindex();
    }
}

RecheckStatus RecheckSingleFnSpec(Ast &ast, FnSpec *sp, Block *new_body) {
    TypeCheck tc(TypeCheck::SingleSpecTag {}, ast);
    return tc.RecheckSingleSpec(sp, new_body);
}

void ResetTypeCheckState(Ast &ast) {
    for (auto t : ast.alltypes) {
        if (t->kind == TY_STRUCT && t->struc) t->struc->inst = nullptr;
        else if (t->kind == TY_ENUM && t->enu) t->enu->inst = nullptr;
        else if (t->kind == TY_REF && t->ref) t->ref->pool = nullptr;
        if (t->ix) t->ix->arr = nullptr;
    }
    for (auto g : ast.globals) g->defs.clear();
    for (auto sf : ast.functions) {
        sf->specs.clear();
        sf->single_ref_safe = false;
        sf->body_borrowed = false;
    }
    for (auto st : ast.structs) st->insts.clear();
    for (auto en : ast.enums) en->insts.clear();
    for (auto i : ast.structinsts) delete i;
    for (auto i : ast.enuminsts) delete i;
    for (auto sp : ast.fnspecs) delete sp;
    for (auto sp : ast.exemplarspecs) delete sp;
    for (auto sp : ast.fvenvs) delete sp;
    ast.structinsts.clear();
    ast.enuminsts.clear();
    ast.fnspecs.clear();
    ast.exemplarspecs.clear();
    ast.fvenvs.clear();
    ast.gpu_reqs.clear();
    ast.proved_monoids.clear();
    ast.proved_assoc.clear();
    ast.gpu_verdict_items.clear();
    ast.gpu_verified = false;
    ast.gpu_kernels_total = ast.gpu_kernels_proved = ast.gpu_kernels_failed = 0;
}

}  // namespace goose
