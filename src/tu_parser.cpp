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

bool InjectContractClause(Ast &ast, SFunction *sf, bool is_ensures, const string &expr) {
    if (!sf || !sf->body || sf->isextern) return false;
    auto saved = std::make_unique<string>(expr);
    int fidx = (int)ast.sources.size();
    ast.sources.emplace_back(cat("<check-contract:", sf->qname, ">"), std::move(saved));
    if (ast.filepkg.size() < ast.sources.size()) ast.filepkg.push_back(0);
    Parser p(ast, ast.sources[fidx].first, *ast.sources[fidx].second, fidx);
    p.curfn = sf;
    p.curns = sf->ns;
    auto old_count = sf->olds.size();
    p.oldsink = is_ensures ? &sf->olds : nullptr;
    Node *clause = nullptr;
    try {
        clause = p.ParseExpr();
    } catch (...) {
        return false;
    }
    p.oldsink = nullptr;
    if (!clause) return false;
    auto text = ast.Intern(expr);
    if (!is_ensures) {
        sf->requires_.push_back(clause);
        sf->requires_src.push_back(text);
        vector<Node *> pre;
        vector<Node *> one = { clause };
        vector<string_view> onet = { text };
        p.PushChecks(pre, one, onet, "requires");
        sf->body->stmts.insert(sf->body->stmts.begin(), pre.begin(), pre.end());
    } else {
        sf->ensures_.push_back(clause);
        sf->ensures_src.push_back(text);
        if (sf->olds.size() > old_count) {
            vector<Node *> snaps;
            for (size_t k = old_count; k < sf->olds.size(); k++) {
                auto d = p.New<VarDecl>(sf->olds[k]->line, false);
                d->names.push_back(ast.Intern(cat("__old", k)));
                d->inits.push_back(sf->olds[k]);
                snaps.push_back(d);
            }
            auto at = min(sf->requires_.size(), sf->body->stmts.size());
            sf->body->stmts.insert(sf->body->stmts.begin() + at, snaps.begin(), snaps.end());
        }
        // Wrap all Return statements & tail expression with the newly added ensures clause.
        function<void(Node *)> wrap = [&](Node *n) {
            if (!n) return;
            if (auto r = Is<Return>(n)) {
                if (r->vals.size() == 1) {
                    auto b = p.New<Block>(r->line);
                    auto d = p.New<VarDecl>(r->line, false);
                    d->names.push_back("result");
                    d->inits.push_back(r->vals[0]);
                    b->stmts.push_back(d);
                    vector<Node *> one = { clause };
                    vector<string_view> onet = { text };
                    p.PushChecks(b->stmts, one, onet, "ensures");
                    b->tail = p.New<Ident>(r->line, "result", sf->ns);
                    r->vals[0] = b;
                }
                return;
            }
            RunChildren(n, wrap);
        };
        wrap(sf->body);
        if (sf->body->tail) {
            auto b = p.New<Block>(sf->body->tail->line);
            auto d = p.New<VarDecl>(sf->body->tail->line, false);
            d->names.push_back("result");
            d->inits.push_back(sf->body->tail);
            b->stmts.push_back(d);
            vector<Node *> one = { clause };
            vector<string_view> onet = { text };
            p.PushChecks(b->stmts, one, onet, "ensures");
            b->tail = p.New<Ident>(sf->body->tail->line, "result", sf->ns);
            sf->body->tail = b;
        } else if (sf->rets.empty()) {
            vector<Node *> one = { clause };
            vector<string_view> onet = { text };
            p.PushChecks(sf->body->stmts, one, onet, "ensures");
        }
    }
    return true;
}

}  // namespace goose
