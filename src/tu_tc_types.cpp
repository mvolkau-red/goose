// Goose compiler — typechecker core/types & expansion translation unit.
#include "tu_common.h"
#include "typecheck.h"
#include "typecheck_types.h"
#include "typecheck_expansion.h"

namespace goose {

void TypeCheckProgram(Ast &ast, bool library, bool nomain) {
    TypeCheck tc(ast, library, nomain);
}

void ResetTypeCheckState(Ast &ast) {
    for (auto g : ast.globals) g->defs.clear();
    for (auto sf : ast.functions) sf->specs.clear();
    for (auto st : ast.structs) st->insts.clear();
    for (auto en : ast.enums) en->insts.clear();
    for (auto i : ast.structinsts) delete i;
    for (auto i : ast.enuminsts) delete i;
    for (auto sp : ast.fnspecs) delete sp;
    for (auto sp : ast.exemplarspecs) delete sp;
    ast.structinsts.clear();
    ast.enuminsts.clear();
    ast.fnspecs.clear();
    ast.exemplarspecs.clear();
}

}  // namespace goose
