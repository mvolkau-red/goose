// Goose compiler — compile-time execution & query driver translation unit (Phase 39 Step 0).
#include "tu_common.h"
#include "type_queries.h"
#include "purity.h"
#include "propgen.h"
#include "codegen.h"
#include "runtime_inline.h"
#include "process.h"
#include "jit.h"
#include "progress.h"
#include "buildfile.h"
#include "json.h"
#include "blake3.h"
#include "toolchain.h"
#include "builtin.h"
#include "build.h"
#include "packages.h"
#include "native.h"
#include "comptime_iface.h"
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
#ifdef GOOSE_Z3
#include <z3.h>
#endif

namespace goose {

const char *CompilerVersion();
string DirOf(const string &path);
bool FileExists(const string &path);
string RuntimeVersion();
void ParseProgram(Ast &ast, const string &rootpath, const vector<string> &stdlibdirs,
                  const string &exedir, const SourceProvider &sources = {},
                  const SourceProvider &overlay = {});
string AssembleC(CodeGen &cg, const string &filename, const vector<string> &cdefines,
                 const vector<string> &inc_headers, bool separate, bool embedded = false);
CodeGen::StackConfig StackConfigOf(const vector<string> &cdefines);

#include "comptime.h"
#include "unslop.h"
#include "unslop_structural.h"
#include "query.h"

}  // namespace goose
