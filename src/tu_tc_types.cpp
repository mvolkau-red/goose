// Goose compiler — typechecker core/types & expansion translation unit.
#include "tu_common.h"
#include "typecheck.h"
#include "typecheck_types.h"
#include "typecheck_expansion.h"

namespace goose {

void TypeCheckProgram(Ast &ast, bool library, bool nomain) {
    TypeCheck tc(ast, library, nomain);
}

}  // namespace goose
