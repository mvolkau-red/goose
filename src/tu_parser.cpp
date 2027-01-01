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
                            bool is_sub,
                            const vector<CachedToken> *ctoks,
                            const vector<string> *csvals) {
    Parser parser(ast, filename, source, fileidx, ctoks, csvals);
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

Node *ParseStandaloneExpr(Ast &ast, const string &src) {
    auto saved = std::make_unique<string>(src);
    int fidx = (int)ast.sources.size();
    ast.sources.emplace_back("<note-eval>", std::move(saved));
    Parser p(ast, ast.sources[fidx].first, *ast.sources[fidx].second, fidx);
    try {
        Node *e = p.ParseExpr();
        return (e && p.lex.tok == T_EOF) ? e : nullptr;
    } catch (...) { return nullptr; }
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
        bool in_contract = false;
        bool seen_params = false;
        string cur_fn;
        bool expect_fn_name = false;
        TType prev_tok = T_EOF;
        while (lex.tok != T_EOF) {
            TType tok = lex.tok;
            string_view attr = lex.attr;
            if (depth == 0 && pdepth == 0 && bdepth == 0 && tok == T_FN) {
                in_fn_sig = true;
                in_contract = false;
                seen_params = false;
                expect_fn_name = true;
                cur_fn.clear();
                mix((uint64_t)tok);
                prev_tok = tok;
                lex.Next();
                continue;
            }
            if (expect_fn_name) {
                if (tok == T_IDENT) cur_fn.assign(attr.data(), attr.size());
                expect_fn_name = false;
            }
            // Contract clauses (`requires`/`ensures`) are hashed into the interface so any edit to a
            // contract triggers a full rebuild, while body-only edits stay incremental (`ApplyFnContractChecks`).
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && seen_params &&
                tok == T_IDENT && (attr == "requires" || attr == "ensures")) {
                in_contract = true;
            }
            if (in_contract && (tok == T_IF || tok == T_MATCH)) return 0;
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && seen_params && tok == T_LCURLY) {
                if (in_contract && prev_tok == T_DOT) return 0; // Anonymous struct literal `.{` in contract -> full rebuild.
                // Skip top-level function body via fast raw-byte `{...}` scan, falling back to full
                // lexer only if `${...}` interpolation appears inside a string literal.
                size_t open_off = (size_t)(attr.data() - source.data());
                mix((uint64_t)T_LCURLY);
                int body_depth = 1;
                size_t close_off = open_off;
                bool fast_ok = true;
                const char *q = source.data() + open_off + 1;
                const char *e = source.data() + source.size();
                int cur_line = lex.line;
                const char *cur_ls = lex.linestart;
                while (q < e && body_depth > 0) {
                    char c = *q++;
                    if (c == '\n') { cur_line++; cur_ls = q; continue; }
                    if (c == '{') { body_depth++; continue; }
                    if (c == '}') {
                        body_depth--;
                        if (body_depth == 0) { close_off = (size_t)((q - 1) - source.data()); break; }
                        continue;
                    }
                    if (c == '/' && q < e && *q == '/') {
                        q++;
                        while (q < e && *q != '\n') q++;
                        continue;
                    }
                    if (c == '/' && q < e && *q == '*') {
                        q++;
                        int cd = 1;
                        while (q < e && cd > 0) {
                            if (*q == '\n') { cur_line++; cur_ls = q + 1; q++; }
                            else if (*q == '/' && q + 1 < e && q[1] == '*') { cd++; q += 2; }
                            else if (*q == '*' && q + 1 < e && q[1] == '/') { cd--; q += 2; }
                            else q++;
                        }
                        continue;
                    }
                    if (c == '"') {
                        if (q + 1 < e && q[0] == '"' && q[1] == '"') {
                            q += 2;
                            while (q + 2 < e && !(q[0] == '"' && q[1] == '"' && q[2] == '"')) {
                                if (*q == '\n') { cur_line++; cur_ls = q + 1; }
                                q++;
                            }
                            if (q + 2 < e) q += 3; else q = e;
                        } else {
                            while (q < e && *q != '"') {
                                if (*q == '\\' && q + 1 < e) {
                                    if (q[1] == '\n') { cur_line++; cur_ls = q + 2; }
                                    q += 2;
                                    continue;
                                }
                                if (*q == '$' && q + 1 < e && q[1] == '{') { fast_ok = false; break; }
                                if (*q == '\n') { cur_line++; cur_ls = q + 1; }
                                q++;
                            }
                            if (!fast_ok) break;
                            if (q < e) q++;
                        }
                        continue;
                    }
                    if (c == '\'') {
                        while (q < e && *q != '\'' && *q != '\n') {
                            if (*q == '\\' && q + 1 < e) {
                                if (q[1] == '\n') { cur_line++; cur_ls = q + 2; }
                                q += 2;
                                continue;
                            }
                            q++;
                        }
                        if (q < e && *q == '\'') q++;
                        continue;
                    }
                }
                if (fast_ok && body_depth == 0) {
                    lex.p = q;
                    lex.line = cur_line;
                    lex.linestart = cur_ls;
                    lex.curlies = 0;
                    lex.Next();
                } else {
                    body_depth = 1;
                    close_off = open_off;
                    lex.Next();
                    while (lex.tok != T_EOF && body_depth > 0) {
                        if (lex.tok == T_LCURLY) body_depth++;
                        else if (lex.tok == T_RCURLY) {
                            body_depth--;
                            if (body_depth == 0) close_off = (size_t)(lex.attr.data() - source.data());
                        }
                        lex.Next();
                    }
                }
                if (in_contract) {
                    bool ok_after = lex.tok == T_EOF || lex.tok == T_RCURLY || lex.tok == T_SEMI ||
                                    lex.tok == T_AT || lex.tok == T_HASH || lex.tok == T_FN ||
                                    lex.tok == T_STRUCT || lex.tok == T_ENUM || lex.tok == T_TYPE ||
                                    lex.tok == T_LET || lex.tok == T_VAR || lex.tok == T_CONST ||
                                    lex.tok == T_IMPORT || lex.tok == T_NAMESPACE || lex.tok == T_EXTERN ||
                                    lex.tok == T_EXPORT || lex.tok == T_THREADFN || lex.tok == T_SIMD ||
                                    (lex.tok == T_IDENT && lex.attr != "requires" && lex.attr != "ensures");
                    if (!ok_after) return 0; // Struct literal or non-body brace inside contract -> safe full rebuild.
                }
                if (body_depth == 0) spans.push_back({ cur_fn, open_off, close_off });
                in_fn_sig = false;
                in_contract = false;
                seen_params = false;
                cur_fn.clear();
                prev_tok = T_RCURLY;
                continue;
            }
            if (depth == 0 && pdepth == 0 && bdepth == 0 && in_fn_sig && (tok == T_SEMI || tok == T_ASSIGN)) {
                in_fn_sig = false;
                in_contract = false;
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
            prev_tok = tok;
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
        if (blk && ast.errors.size() == err_before) {
            // Shift newly parsed body lines BEFORE ApplyFnContractChecks (whose `requires`/`ensures`/`olds`
            // already hold absolute original file lines); skip already-absolute `EnsureReturn` checks.
            int delta = start_line - 1;
            if (delta > 0) {
                for (size_t i = first_type; i < ast.alltypes.size(); i++)
                    if (ast.alltypes[i]->line.fileidx == fileidx) ast.alltypes[i]->line.line += delta;
                function<void(Node *)> shift = [&](Node *x) {
                    if (!x) return;
                    if (auto ie = Is<IfExpr>(x); ie && ie->contract != 0) return;
                    if (x->line.fileidx == fileidx) x->line.line += delta;
                    if (x->end.fileidx == fileidx) x->end.line += delta;
                    x->Children(shift);
                };
                shift(blk);
            }
            parser.ApplyFnContractChecks(sf, blk);
        }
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
    ResolveTypeNames(ast, first_type);
    if (ast.errors.size() > err_before) return nullptr;
    return blk;
}

unique_ptr<Ast> ReparseForViews(Ast &old) {
    auto a = make_unique<Ast>();
    a->cancel = old.cancel;
    a->exemplars = old.exemplars;
    a->sources = std::move(old.sources);
    a->filepkg = std::move(old.filepkg);
    a->packages = std::move(old.packages);
    a->imports = std::move(old.imports);
    a->shaders = std::move(old.shaders);
    a->embeddedinputs = std::move(old.embeddedinputs);
    a->keep_parsed_bodies = old.keep_parsed_bodies;
    a->linemaps = std::move(old.linemaps);
    a->target = old.target;
    a->propmode = old.propmode;
    a->comptime = old.comptime;
    a->platform_has_hook = old.platform_has_hook;
    a->has_platform = old.has_platform;
    a->platform = std::move(old.platform);
    a->check_requests = std::move(old.check_requests);
    a->whole_program_inserts = std::move(old.whole_program_inserts);
    a->snippet_origin = std::move(old.snippet_origin);
    a->sink = [](const Diagnostic &) {};
    for (size_t i = 0; i < a->sources.size(); i++) {
        auto &[file, source] = a->sources[i];
        Parser(*a, file, *source, (int)i).ParseTop();
    }
    vector<size_t> order(a->sources.size());
    for (size_t i = 0; i < old.globals.size(); i++) order[old.globals[i]->line.fileidx] = i;
    std::stable_sort(a->globals.begin(), a->globals.end(), [&](VarDecl *x, VarDecl *y) {
        return order[x->line.fileidx] < order[y->line.fileidx];
    });
    ResolveTypeNames(*a);
    a->sink = std::move(old.sink);
    return a;
}

}  // namespace goose
