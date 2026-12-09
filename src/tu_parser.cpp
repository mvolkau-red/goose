// Goose compiler — parser, resolver & formatter translation unit.
#include "tu_common.h"
#include "parser.h"
#include "resolve.h"
#include "format.h"

namespace goose {

vector<Import> ParseFileTop(Ast &ast, const string &filename, const string &source, int fileidx,
                            function<int(const string &, string, Line)> addsource) {
    Parser parser(ast, filename, source, fileidx);
    parser.addsource = std::move(addsource);
    parser.ParseTop();
    return std::move(parser.imports);
}

}  // namespace goose
