// Goose compiler — parser, resolver & formatter translation unit.
#include "tu_common.h"
#include "parser.h"
#include "resolve.h"
#include "format.h"

namespace goose {

vector<Import> ParseFileTop(Ast &ast, const string &filename, const string &source, int fileidx,
                            function<int(const string &, string, Line)> addsource,
                            string_view filens,
                            const unordered_map<string_view, string_view> *nsaliases,
                            bool is_sub) {
    Parser parser(ast, filename, source, fileidx);
    parser.addsource = std::move(addsource);
    if (is_sub) {
        parser.is_sub_parser = true;
        parser.filens = filens;
        if (nsaliases) parser.nsaliases = *nsaliases;
        parser.declseen = true;
    }
    parser.ParseTop();
    return std::move(parser.imports);
}

// Phase 29B: Lexical interface hash + top-level function body byte spans.
// Hashes every token outside top-level function `{ ... }` bodies so any edit to
// imports, types, globals, notes, directives, or signatures invalidates cleanly.
uint64_t ScanFileInterface(const string &source, const string &filename, vector<FnBodySpan> &spans) {
    spans.clear();
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&](uint64_t v) { h = (h ^ v) * 1099511628211ULL; };
    auto mix_sv = [&](string_view s) {
        for (unsigned char c : s) { h ^= c; h *= 1099511628211ULL; }
        h = (h ^ 0xFF) * 1099511628211ULL;
    };
    try {
        Lexer lex(filename, source.c_str(), 0);
        int depth = 0, pdepth = 0, bdepth = 0;
        bool in_fn_sig = false;
        bool seen_params = false;
        string cur_fn;
        bool expect_fn_name = false;
        while (lex.tok != T_EOF) {
            TType tok = lex.tok;
            string_view attr = lex.attr;
            if (depth == 0 && pdepth == 0 && bdepth == 0 && tok == T_FN) {
                in_fn_sig = true;
                seen_params = false;
                expect_fn_name = true;
                cur_fn.clear();
                mix((uint64_t)tok);
                lex.Next();
                continue;
            }
            if (expect_fn_name) {
                if (tok == T_IDENT) cur_fn.assign(attr.data(), attr.size());
                expect_fn_name = false;
            }
            // Contract clauses (`requires`/`ensures`) may contain struct-literal braces and require full lowering:
            // hash them as part of the interface so edits there trigger a sound full rebuild.
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && seen_params &&
                tok == T_IDENT && (attr == "requires" || attr == "ensures")) {
                in_fn_sig = false;
                cur_fn.clear();
            }
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && seen_params && tok == T_LCURLY) {
                // Skip tokens inside top-level function body, recording exact `{`..`}` byte span.
                size_t open_off = (size_t)(attr.data() - source.data());
                mix((uint64_t)T_LCURLY);
                int body_depth = 1;
                size_t close_off = open_off;
                lex.Next();
                while (lex.tok != T_EOF && body_depth > 0) {
                    if (lex.tok == T_LCURLY) body_depth++;
                    else if (lex.tok == T_RCURLY) {
                        body_depth--;
                        if (body_depth == 0) close_off = (size_t)(lex.attr.data() - source.data());
                    }
                    lex.Next();
                }
                if (body_depth == 0) spans.push_back({ cur_fn, open_off, close_off });
                in_fn_sig = false;
                seen_params = false;
                cur_fn.clear();
                continue;
            }
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && (tok == T_SEMI || tok == T_ASSIGN)) {
                in_fn_sig = false;
                seen_params = false;
                cur_fn.clear();
            }
            if (tok == T_LPAREN) pdepth++;
            else if (tok == T_RPAREN && pdepth > 0) {
                pdepth--;
                if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig) seen_params = true;
            } else if (tok == T_LBRACKET) bdepth++;
            else if (tok == T_RBRACKET && bdepth > 0) bdepth--;
            else if (tok == T_LCURLY) depth++;
            else if (tok == T_RCURLY && depth > 0) depth--;
            mix((uint64_t)tok);
            mix_sv(attr);
            lex.Next();
        }
        return h ? h : 1;
    } catch (const CompileError &) {
        spans.clear();
        return 0;
    }
}

// Phase 29B: Parse a single replacement function body block starting at `open_off` directly into `ast`.
Block *ParseFnBodyAt(Ast &ast, const string &filename, const string &sub_src, int fileidx,
                     int start_line, SFunction *sf) {
    if (!sf || sub_src.empty() || sub_src[0] != '{') return nullptr;
    size_t first_type = ast.alltypes.size();
    auto err_before = ast.errors.size();
    Block *blk = nullptr;
    try {
        Parser parser(ast, filename, sub_src, fileidx);
        parser.curns = sf->ns;
        parser.curfn = sf;
        for (auto &na : ast.nsaliases)
            if (na.fileidx == fileidx) parser.nsaliases[na.name] = na.target;
        blk = parser.ParseBlockExpr("function body");
        if (blk && parser.lex.tok != T_EOF) parser.Error("unexpected trailing tokens after function body");
    } catch (CompileError &e) {
        if (!e.diags.empty()) {
            for (auto &d : e.diags) ast.Report(d);
        } else {
            Diagnostic d;
            d.where = LocOf(Line { fileidx, start_line, 1 });
            d.message = e.msg;
            ast.Report(std::move(d));
        }
        return nullptr;
    }
    if (!blk || ast.errors.size() > err_before) return nullptr;
    // Shift line numbers in the newly parsed block & types back to original file lines.
    int delta = start_line - 1;
    if (delta > 0) {
        for (size_t i = first_type; i < ast.alltypes.size(); i++)
            if (ast.alltypes[i]->line.fileidx == fileidx) ast.alltypes[i]->line.line += delta;
        function<void(Node *)> shift = [&](Node *x) {
            if (!x) return;
            if (x->line.fileidx == fileidx) x->line.line += delta;
            if (x->end.fileidx == fileidx) x->end.line += delta;
            x->Children(shift);
        };
        shift(blk);
    }
    ResolveTypeNames(ast, first_type);
    if (ast.errors.size() > err_before) return nullptr;
    return blk;
}

}  // namespace goose
