// Goose compiler — C codegen calls, rendering, emission & stacks translation unit.
#include "tu_common.h"
#include "json.h"
#include "codegen.h"
#include "codegen_calls.h"
#include "codegen_soa.h"
#include "codegen_render.h"
#include "codegen_emit.h"
#include "codegen_stacks.h"
#include "codegen_merge.h"
#include "codegen_coro.h"
#include "codegen_spmd.h"
#include "codegen_debugmap.h"

namespace goose {

vector<AbortSite> CollectCodeGenAborts(Ast &ast) {
    CodeGen cg(ast, {}, false, false, false, 0, false, false, false, false, false,
               false, "", nullptr, false, false, true, true);
    return std::move(cg.abortsites);
}

}  // namespace goose
