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
        auto wrap_return_value = [&](Return *r) {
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
        };
        function<void(Node *)> wrap = [&](Node *n) {
            if (!n || Is<FnDecl>(n) || Is<FunVal>(n)) return;
            if (auto blk = Is<Block>(n)) {
                for (size_t i = 0; i < blk->stmts.size(); i++) {
                    if (auto r = Is<Return>(blk->stmts[i])) {
                        if (r->vals.empty()) {
                            vector<Node *> checks;
                            vector<Node *> one = { clause };
                            vector<string_view> onet = { text };
                            p.PushChecks(checks, one, onet, "ensures");
                            blk->stmts.insert(blk->stmts.begin() + i, checks.begin(), checks.end());
                            i += checks.size();
                        } else {
                            wrap_return_value(r);
                        }
                        continue;
                    }
                    wrap(blk->stmts[i]);
                }
                if (auto r = Is<Return>(blk->tail)) {
                    if (r->vals.empty()) {
                        vector<Node *> one = { clause };
                        vector<string_view> onet = { text };
                        p.PushChecks(blk->stmts, one, onet, "ensures");
                    } else {
                        wrap_return_value(r);
                    }
                } else {
                    wrap(blk->tail);
                }
                return;
            }
            if (auto m = Is<MatchExpr>(n)) {
                wrap(m->scrutinee);
                for (auto &arm : m->arms) {
                    wrap(arm.guard);
                    if (auto r = Is<Return>(arm.body)) {
                        if (r->vals.empty()) {
                            auto wb = p.New<Block>(r->line);
                            vector<Node *> one = { clause };
                            vector<string_view> onet = { text };
                            p.PushChecks(wb->stmts, one, onet, "ensures");
                            wb->tail = r;
                            arm.body = wb;
                        } else {
                            wrap_return_value(r);
                        }
                    } else {
                        wrap(arm.body);
                    }
                }
                return;
            }
            if (auto r = Is<Return>(n)) {
                wrap_return_value(r);
                return;
            }
            RunChildren(n, wrap);
        };
        wrap(sf->body);
        if (sf->body->tail && !Is<Return>(sf->body->tail)) {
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

bool InstrumentFnBody(Ast &ast, SFunction *sf, const string &before_code, const string &after_code) {
    if (!sf || !sf->body || sf->isextern) return false;
    auto parse_stmts = [&](const string &code, vector<Node *> &out) -> bool {
        if (code.empty()) return true;
        auto saved = std::make_unique<string>(cat("{\n", code, "\n}"));
        int fidx = (int)ast.sources.size();
        ast.sources.emplace_back(cat("<instrument:", sf->qname, ">"), std::move(saved));
        if (ast.filepkg.size() < ast.sources.size()) ast.filepkg.push_back(0);
        Parser p(ast, ast.sources[fidx].first, *ast.sources[fidx].second, fidx);
        p.curfn = sf;
        p.curns = sf->ns;
        Block *blk = nullptr;
        try {
            blk = p.ParseBlockExpr("instrument");
        } catch (...) {
            return false;
        }
        if (!blk) return false;
        for (auto st : blk->stmts) out.push_back(st);
        if (blk->tail) out.push_back(blk->tail);
        return true;
    };
    // Insert entry instrumentation at the top of sf->body (after any leading requires checks & __old snaps).
    if (!before_code.empty()) {
        vector<Node *> pre;
        if (!parse_stmts(before_code, pre)) return false;
        size_t at = 0;
        while (at < sf->body->stmts.size()) {
            auto s = sf->body->stmts[at];
            if (auto ie = Is<IfExpr>(s); ie && ie->contract == 1) { at++; continue; }
            if (auto vd = Is<VarDecl>(s); vd && vd->names.size() == 1 && vd->names[0].rfind("__old", 0) == 0) {
                at++; continue;
            }
            break;
        }
        sf->body->stmts.insert(sf->body->stmts.begin() + at, pre.begin(), pre.end());
    }
    // Insert exit instrumentation before every Return and at tail/fallthrough.
    if (!after_code.empty()) {
        bool ok = true;
        int ret_id = 0;
        auto wrap_ret_val = [&](Return *r) {
            if (r->vals.size() == 1) {
                vector<Node *> post;
                if (!parse_stmts(after_code, post)) { ok = false; return; }
                auto wb = ast.New<Block>(r->line);
                auto nm = ast.Intern(cat("__gs_wrap_ret_", ret_id++));
                auto vd = ast.New<VarDecl>(r->line, false);
                vd->names.push_back(nm);
                vd->inits.push_back(r->vals[0]);
                wb->stmts.push_back(vd);
                for (auto ps : post) wb->stmts.push_back(ps);
                wb->tail = ast.New<Ident>(r->line, nm, sf->ns);
                r->vals[0] = wb;
            }
        };
        function<void(Node *)> walk = [&](Node *n) {
            if (!n || !ok || Is<FnDecl>(n) || Is<FunVal>(n)) return;
            if (auto blk = Is<Block>(n)) {
                for (size_t i = 0; i < blk->stmts.size(); i++) {
                    if (auto r = Is<Return>(blk->stmts[i])) {
                        if (r->vals.empty()) {
                            vector<Node *> post;
                            if (!parse_stmts(after_code, post)) { ok = false; return; }
                            blk->stmts.insert(blk->stmts.begin() + i, post.begin(), post.end());
                            i += post.size();
                        } else {
                            wrap_ret_val(r);
                        }
                        continue;
                    }
                    walk(blk->stmts[i]);
                }
                if (auto r = Is<Return>(blk->tail)) {
                    if (r->vals.empty()) {
                        vector<Node *> post;
                        if (!parse_stmts(after_code, post)) { ok = false; return; }
                        for (auto ps : post) blk->stmts.push_back(ps);
                    } else {
                        wrap_ret_val(r);
                    }
                } else {
                    walk(blk->tail);
                }
                return;
            }
            if (auto m = Is<MatchExpr>(n)) {
                walk(m->scrutinee);
                for (auto &arm : m->arms) {
                    walk(arm.guard);
                    if (auto r = Is<Return>(arm.body)) {
                        if (r->vals.empty()) {
                            vector<Node *> post;
                            if (!parse_stmts(after_code, post)) { ok = false; return; }
                            auto wb = ast.New<Block>(r->line);
                            for (auto ps : post) wb->stmts.push_back(ps);
                            wb->tail = r;
                            arm.body = wb;
                        } else {
                            wrap_ret_val(r);
                        }
                    } else {
                        walk(arm.body);
                    }
                }
                return;
            }
            if (auto r = Is<Return>(n)) {
                wrap_ret_val(r);
                return;
            }
            RunChildren(n, walk);
        };
        walk(sf->body);
        if (!ok) return false;
        if (sf->body->tail && !Is<Return>(sf->body->tail)) {
            vector<Node *> post;
            if (!parse_stmts(after_code, post)) return false;
            auto wb = ast.New<Block>(sf->body->tail->line);
            auto nm = ast.Intern(cat("__gs_wrap_ret_", ret_id++));
            auto vd = ast.New<VarDecl>(sf->body->tail->line, false);
            vd->names.push_back(nm);
            vd->inits.push_back(sf->body->tail);
            wb->stmts.push_back(vd);
            for (auto ps : post) wb->stmts.push_back(ps);
            wb->tail = ast.New<Ident>(sf->body->tail->line, nm, sf->ns);
            sf->body->tail = wb;
        } else if (sf->rets.empty()) {
            bool ends_with_ret = !sf->body->stmts.empty() && Is<Return>(sf->body->stmts.back());
            if (!ends_with_ret) {
                vector<Node *> post;
                if (!parse_stmts(after_code, post)) return false;
                for (auto ps : post) sf->body->stmts.push_back(ps);
            }
        }
    }
    return true;
}

}  // namespace goose
